import { Router } from 'express';
import { type AuthedRequest, getCurrentUser } from '../auth.ts';
import {
  BYO_PROVIDER_CATALOG,
  deleteUserByoLlm,
  fetchModelsForProvider,
  getServerKeyForProvider,
  getUserByoLlm,
  isValidProviderId,
  markUserByoLlmVerified,
  normalizeProviderId,
  saveUserByoLlm,
  toPublicByoConfig,
  verifyLlmConnection,
} from '../services/byoLlm.ts';
import { settings } from '../config.ts';

export const byoLlmRouter = Router();

function buildCatalogList(userId: number) {
  const saved = getUserByoLlm(userId);
  return Object.values(BYO_PROVIDER_CATALOG).map((entry) => {
    const serverReady =
      entry.id === 'ollama' ? settings.ollamaEnabled : Boolean(getServerKeyForProvider(entry.id));
    const byoReady =
      Boolean(
        saved &&
          saved.provider === entry.id &&
          (entry.id === 'ollama' ? settings.ollamaEnabled || Boolean(saved.baseUrl) : Boolean(saved.apiKey))
      );
    return {
      ...entry,
      baseUrl: byoReady && saved?.baseUrl ? saved.baseUrl : entry.baseUrl,
      serverConfigured: serverReady,
      byoConfigured: byoReady,
      configured: byoReady || serverReady,
      keySource: byoReady ? 'byo' : serverReady ? 'server' : 'none',
    };
  });
}

byoLlmRouter.get('/api/llm/config', getCurrentUser, (req: AuthedRequest, res) => {
  const userId = req.currentUser!.id;
  const saved = getUserByoLlm(userId);
  const providers = buildCatalogList(userId);

  const hasActiveByo =
    Boolean(saved?.enabled) &&
    Boolean(
      saved &&
        (saved.provider === 'ollama'
          ? settings.ollamaEnabled || Boolean(saved.baseUrl)
          : Boolean(saved.apiKey))
    );
  const hasServerLlm = providers.some((p) => p.serverConfigured);

  res.json({
    config: toPublicByoConfig(saved),
    providers,
    activeSource: hasActiveByo ? 'byo' : hasServerLlm ? 'server' : 'local',
  });
});

byoLlmRouter.put('/api/llm/config', getCurrentUser, (req: AuthedRequest, res) => {
  const userId = req.currentUser!.id;
  const body = (req.body || {}) as Record<string, unknown>;
  const rawProvider = normalizeProviderId(String(body.provider || 'gemini'));

  if (!isValidProviderId(rawProvider)) {
    res.status(400).json({ detail: `Unsupported LLM provider '${rawProvider}'.` });
    return;
  }

  try {
    const saved = saveUserByoLlm(userId, {
      enabled: body.enabled !== false,
      provider: rawProvider,
      model: typeof body.model === 'string' ? body.model : BYO_PROVIDER_CATALOG[rawProvider].defaultModel,
      apiKey: typeof body.apiKey === 'string' ? body.apiKey : undefined,
      clearApiKey: body.clearApiKey === true,
      baseUrl: typeof body.baseUrl === 'string' ? body.baseUrl : undefined,
      supportsVision: typeof body.supportsVision === 'boolean' ? body.supportsVision : undefined,
      temperature: typeof body.temperature === 'number' ? body.temperature : Number(body.temperature),
      maxTokens: typeof body.maxTokens === 'number' ? body.maxTokens : Number(body.maxTokens),
    });

    res.json({
      ok: true,
      config: toPublicByoConfig(saved),
      providers: buildCatalogList(userId),
    });
  } catch (err) {
    res.status(400).json({
      detail: err instanceof Error ? err.message : 'Invalid LLM configuration.',
    });
  }
});

byoLlmRouter.delete('/api/llm/config', getCurrentUser, (req: AuthedRequest, res) => {
  const userId = req.currentUser!.id;
  deleteUserByoLlm(userId);
  res.json({
    ok: true,
    config: null,
    providers: buildCatalogList(userId),
  });
});

byoLlmRouter.post('/api/llm/models', getCurrentUser, async (req: AuthedRequest, res) => {
  const userId = req.currentUser!.id;
  const body = (req.body || {}) as Record<string, unknown>;
  const rawProvider = normalizeProviderId(
    String(body.provider || req.query?.provider || req.header('x-llm-provider') || 'gemini')
  );

  if (!isValidProviderId(rawProvider)) {
    res.status(400).json({ ok: false, detail: `Unknown provider '${rawProvider}'.` });
    return;
  }

  try {
    const out = await fetchModelsForProvider({
      provider: rawProvider,
      apiKey:
        typeof body.apiKey === 'string'
          ? body.apiKey
          : req.header('x-llm-api-key') || undefined,
      baseUrl:
        typeof body.baseUrl === 'string'
          ? body.baseUrl
          : req.header('x-llm-base-url') || undefined,
      userId,
    });
    if (out.error) {
      res.status(out.status || 502).json({
        ok: false,
        provider: rawProvider,
        detail: out.error,
      });
      return;
    }
    res.json({
      ok: true,
      provider: rawProvider,
      models: out.models,
      modelDetails: out.modelDetails,
      source: out.source,
    });
  } catch (err) {
    res.status(400).json({
      ok: false,
      provider: rawProvider,
      detail: err instanceof Error ? err.message : 'Unable to fetch models for this provider.',
    });
  }
});

byoLlmRouter.post('/api/llm/test', getCurrentUser, async (req: AuthedRequest, res) => {
  const userId = req.currentUser!.id;
  const body = (req.body || {}) as Record<string, unknown>;
  const saved = getUserByoLlm(userId);
  const rawProvider = normalizeProviderId(
    String(body.provider || req.header('x-llm-provider') || saved?.provider || 'gemini')
  );

  if (!isValidProviderId(rawProvider)) {
    res.status(400).json({ ok: false, status: 400, reason: `Unsupported provider: ${rawProvider}` });
    return;
  }

  const model =
    typeof body.model === 'string'
      ? body.model
      : req.header('x-llm-model') || undefined;
  const result = await verifyLlmConnection({
    provider: rawProvider,
    model,
    apiKey:
      typeof body.apiKey === 'string'
        ? body.apiKey
        : req.header('x-llm-api-key') || undefined,
    baseUrl:
      typeof body.baseUrl === 'string'
        ? body.baseUrl
        : req.header('x-llm-base-url') || undefined,
    userId,
  });

  if (result.ok && saved && saved.provider === rawProvider && saved.model === result.model) {
    markUserByoLlmVerified(userId, rawProvider, result.model);
  }

  res.status(result.ok ? 200 : result.status || 400).json(result);
});
