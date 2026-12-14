import { Router } from 'express';
import { type AuthedRequest, getCurrentUser } from '../auth.ts';
import {
  fetchModelsForProvider,
  isValidProviderId,
  markUserByoLlmVerified,
  normalizeProviderId,
  verifyLlmConnection,
} from '../services/byoLlm.ts';

export const llmVerifyRouter = Router();

llmVerifyRouter.get('/models', getCurrentUser, async (req: AuthedRequest, res) => {
  const provider = normalizeProviderId(
    String(req.query?.provider || req.header('x-llm-provider') || 'gemini')
  );
  if (!isValidProviderId(provider)) {
    res.status(400).json({ ok: false, detail: `Unknown provider '${provider}'.` });
    return;
  }

  try {
    const out = await fetchModelsForProvider({
      provider,
      apiKey: req.header('x-llm-api-key') || undefined,
      baseUrl: req.header('x-llm-base-url') || undefined,
      userId: req.currentUser?.id,
    });
    if (out.error) {
      res.status(out.status || 502).json({
        ok: false,
        provider,
        detail: out.error,
      });
      return;
    }
    res.json({
      ok: true,
      provider,
      models: out.models,
      modelDetails: out.modelDetails,
      source: out.source,
    });
  } catch (err) {
    res.status(400).json({
      ok: false,
      detail: err instanceof Error ? err.message : 'Unable to fetch provider models.',
    });
  }
});

llmVerifyRouter.post('/verify', getCurrentUser, async (req: AuthedRequest, res) => {
  const body = (req.body || {}) as Record<string, unknown>;
  const provider = normalizeProviderId(
    String(req.query?.provider || body.provider || req.header('x-llm-provider') || 'gemini')
  );
  const model = String(req.query?.model || body.model || req.header('x-llm-model') || '').trim();

  if (!isValidProviderId(provider)) {
    res.status(400).json({ ok: false, status: 400, reason: `Unsupported provider: ${provider}` });
    return;
  }

  const result = await verifyLlmConnection({
    provider,
    model: model || undefined,
    apiKey:
      typeof body.apiKey === 'string'
        ? body.apiKey
        : req.header('x-llm-api-key') || undefined,
    baseUrl:
      typeof body.baseUrl === 'string'
        ? body.baseUrl
        : req.header('x-llm-base-url') || undefined,
    userId: req.currentUser?.id,
  });

  if (result.ok && req.currentUser?.id) {
    markUserByoLlmVerified(req.currentUser.id, provider, result.model);
  }

  res.json(result);
});
