import { settings } from '../config.ts';
import { createGeminiClient } from './geminiClient.ts';

export type ByoLlmProviderId =
  | 'gemini'
  | 'openai'
  | 'groq'
  | 'openrouter'
  | 'ollama';

export interface ProviderCatalogEntry {
  id: ByoLlmProviderId;
  label: string;
  tag: string;
  envKey: string;
  baseUrl: string;
  defaultModel: string;
  models: string[];
  freeModels: string[];
  paidModels: string[];
  visionModels: string[];
  keyUrl: string;
  keyUrlText: string;
  keyPlaceholder: string;
  requiresApiKey: boolean;
  requiresBaseUrl: boolean;
  supportsCustomBaseUrl?: boolean;
  external: boolean;
  description: string;
}

export interface ModelDetail {
  id: string;
  free: boolean | null;
}

export const BYO_PROVIDER_CATALOG: Record<ByoLlmProviderId, ProviderCatalogEntry> = {
  gemini: {
    id: 'gemini',
    label: 'Google Gemini',
    tag: 'Free tier',
    envKey: 'GEMINI_API_KEY',
    baseUrl: 'https://generativelanguage.googleapis.com/v1beta',
    defaultModel: 'gemini-4-hydrogen',
    models: ['gemini-4-hydrogen', 'gemini-3.1-flash-lite', 'gemini-4-neon'],
    freeModels: ['gemini-4-hydrogen', 'gemini-3.1-flash-lite'],
    paidModels: ['gemini-4-neon'],
    visionModels: ['gemini-4-hydrogen', 'gemini-3.1-flash-lite', 'gemini-4-neon'],
    keyUrl: 'https://aistudio.google.com/app/apikey',
    keyUrlText: 'Get free key',
    keyPlaceholder: 'AIzaSy...',
    requiresApiKey: true,
    requiresBaseUrl: false,
    external: true,
    description: 'Google Gemini SDK with multimodal text, URL, and screenshot vision support.',
  },
  openai: {
    id: 'openai',
    label: 'OpenAI',
    tag: 'API credits',
    envKey: 'OPENAI_API_KEY',
    baseUrl: 'https://api.openai.com/v1',
    defaultModel: 'gpt-4o-mini',
    models: ['gpt-4o-mini', 'gpt-4.1-mini', 'gpt-4o'],
    freeModels: ['gpt-4o-mini', 'gpt-4.1-mini', 'gpt-4o'],
    paidModels: [],
    visionModels: ['gpt-4o-mini', 'gpt-4.1-mini', 'gpt-4o'],
    keyUrl: 'https://platform.openai.com/api-keys',
    keyUrlText: 'Get key',
    keyPlaceholder: 'sk-proj-...',
    requiresApiKey: true,
    requiresBaseUrl: false,
    external: true,
    description: 'OpenAI Chat Completions API with multimodal vision analysis.',
  },
  groq: {
    id: 'groq',
    label: 'Groq',
    tag: 'Free tier',
    envKey: 'GROQ_API_KEY',
    baseUrl: 'https://api.groq.com/openai/v1',
    defaultModel: 'qwen/qwen3.8-27b',
    models: ['qwen/qwen3.8-27b', 'openai/gpt-oss-120b', 'openai/gpt-oss-20b'],
    freeModels: ['qwen/qwen3.8-27b', 'openai/gpt-oss-120b', 'openai/gpt-oss-20b'],
    paidModels: [],
    visionModels: ['qwen/qwen3.8-27b'],
    keyUrl: 'https://console.groq.com/keys',
    keyUrlText: 'Get free key',
    keyPlaceholder: 'gsk_...',
    requiresApiKey: true,
    requiresBaseUrl: false,
    external: true,
    description: 'Low-latency OpenAI-compatible inference on Groq LPU.',
  },
  openrouter: {
    id: 'openrouter',
    label: 'OpenRouter',
    tag: 'Free models',
    envKey: 'OPENROUTER_API_KEY',
    baseUrl: 'https://openrouter.ai/api/v1',
    defaultModel: 'google/gemma-4-31b-it:free',
    models: ['google/gemma-4-31b-it:free', 'openrouter/free', 'openai/gpt-4o-mini'],
    freeModels: ['google/gemma-4-31b-it:free', 'openrouter/free'],
    paidModels: ['openai/gpt-4o-mini'],
    visionModels: ['google/gemma-4-31b-it:free', 'openai/gpt-4o-mini'],
    keyUrl: 'https://openrouter.ai/keys',
    keyUrlText: 'Get key',
    keyPlaceholder: 'sk-or-v1-...',
    requiresApiKey: true,
    requiresBaseUrl: false,
    external: true,
    description: 'Unified gateway to open-weight and commercial chat/vision models.',
  },
  ollama: {
    id: 'ollama',
    label: 'Custom / Ollama',
    tag: 'Self-hosted',
    envKey: '',
    baseUrl: 'http://127.0.0.1:11434/v1',
    defaultModel: 'llama3.2',
    models: ['llama3.2', 'mistral'],
    freeModels: ['llama3.2', 'mistral'],
    paidModels: [],
    visionModels: [],
    keyUrl: 'https://ollama.com',
    keyUrlText: 'Ollama docs',
    keyPlaceholder: 'ollama (optional)',
    requiresApiKey: false,
    requiresBaseUrl: false,
    supportsCustomBaseUrl: true,
    external: false,
    description: 'Local Ollama or custom OpenAI-compatible runtime (default http://127.0.0.1:11434/v1).',
  },
};

export interface UserByoLlmConfig {
  userId: number;
  enabled: boolean;
  provider: ByoLlmProviderId;
  model: string;
  apiKey: string;
  baseUrl: string;
  supportsVision: boolean;
  temperature: number;
  maxTokens: number;
  verifiedAt: string | null;
  updatedAt: string;
}

export interface PublicByoLlmConfig {
  enabled: boolean;
  provider: ByoLlmProviderId;
  model: string;
  baseUrl: string;
  supportsVision: boolean;
  temperature: number;
  maxTokens: number;
  hasApiKey: boolean;
  apiKeyHint: string;
  verifiedAt: string | null;
  updatedAt: string;
}

const userByoStore = new Map<number, UserByoLlmConfig>();

export function normalizeProviderId(raw: string): string {
  const pid = String(raw || '').toLowerCase().trim();
  return pid === 'custom' ? 'ollama' : pid;
}

export function isValidProviderId(raw: string): raw is ByoLlmProviderId {
  return Object.prototype.hasOwnProperty.call(BYO_PROVIDER_CATALOG, raw);
}

export function validateCustomBaseUrl(rawUrl: string): string {
  const cleaned = rawUrl.trim().replace(/\/+$/, '');
  let parsed: URL;
  try {
    parsed = new URL(cleaned);
  } catch {
    throw new Error('Use a valid http:// or https:// base URL.');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Base URL must start with http:// or https://.');
  }
  return cleaned;
}

export function isValidModelId(model: string): boolean {
  return (
    Boolean(model) &&
    model.length <= 160 &&
    /^[A-Za-z0-9_.:/-]+$/.test(model) &&
    !model.includes('..')
  );
}

export function maskApiKey(key: string): string {
  const trimmed = key.trim();
  if (!trimmed) return '';
  if (trimmed.length <= 8) return '••••';
  return `${trimmed.slice(0, 4)}••••${trimmed.slice(-4)}`;
}

export function getServerKeyForProvider(provider: string): string {
  if (provider === 'gemini') return settings.geminiApiKey || (process.env.GEMINI_API_KEY || '').trim();
  if (provider === 'openai') return settings.openaiApiKey || (process.env.OPENAI_API_KEY || '').trim();
  if (provider === 'groq') return settings.groqApiKey || (process.env.GROQ_API_KEY || '').trim();
  if (provider === 'openrouter') return settings.openrouterApiKey || (process.env.OPENROUTER_API_KEY || '').trim();
  return '';
}

export function toPublicByoConfig(cfg: UserByoLlmConfig | null): PublicByoLlmConfig | null {
  if (!cfg) return null;
  return {
    enabled: cfg.enabled,
    provider: cfg.provider,
    model: cfg.model,
    baseUrl: cfg.baseUrl,
    supportsVision: cfg.supportsVision,
    temperature: cfg.temperature,
    maxTokens: cfg.maxTokens,
    hasApiKey: Boolean(cfg.apiKey),
    apiKeyHint: maskApiKey(cfg.apiKey),
    verifiedAt: cfg.verifiedAt,
    updatedAt: cfg.updatedAt,
  };
}

export function getUserByoLlm(userId?: number | null): UserByoLlmConfig | null {
  if (!userId) return null;
  return userByoStore.get(userId) || null;
}

export function saveUserByoLlm(
  userId: number,
  input: {
    enabled: boolean;
    provider: ByoLlmProviderId;
    model: string;
    apiKey?: string;
    clearApiKey?: boolean;
    baseUrl?: string;
    supportsVision?: boolean;
    temperature?: number;
    maxTokens?: number;
  }
): UserByoLlmConfig {
  const existing = userByoStore.get(userId) || null;
  const catalog = BYO_PROVIDER_CATALOG[input.provider];

  const cleanModel = (input.model || catalog.defaultModel).trim();
  if (!isValidModelId(cleanModel)) {
    throw new Error('Invalid model identifier.');
  }
  if (input.provider === 'gemini' && cleanModel.includes('/')) {
    throw new Error('Invalid Gemini model identifier.');
  }

  let normalizedBaseUrl = '';
  if (input.provider === 'ollama') {
    const candidateBase =
      typeof input.baseUrl === 'string' && input.baseUrl.trim()
        ? input.baseUrl.trim()
        : existing && existing.provider === 'ollama' && existing.baseUrl
          ? existing.baseUrl
          : catalog.baseUrl;
    normalizedBaseUrl = validateCustomBaseUrl(candidateBase);
  } else if (typeof input.baseUrl === 'string' && input.baseUrl.trim()) {
    const cleaned = input.baseUrl.trim().replace(/\/+$/, '');
    if (cleaned !== catalog.baseUrl.replace(/\/+$/, '')) {
      throw new Error('Use the configured provider URL.');
    }
  }

  let resolvedKey = '';
  if (input.clearApiKey) {
    resolvedKey = '';
  } else if (typeof input.apiKey === 'string' && input.apiKey.trim()) {
    resolvedKey = input.apiKey.trim();
  } else if (existing && existing.provider === input.provider) {
    resolvedKey = existing.apiKey;
  }

  if (resolvedKey.length > 512) {
    throw new Error('API key exceeds maximum allowed length.');
  }

  const rawTemp = Number(input.temperature);
  const temperature = Number.isFinite(rawTemp) ? Math.min(1, Math.max(0, Number(rawTemp.toFixed(2)))) : 0.2;

  const rawTokens = Number(input.maxTokens);
  const maxTokens = Number.isFinite(rawTokens) ? Math.min(4096, Math.max(128, Math.round(rawTokens))) : 700;

  const supportsVision = catalog.visionModels.length > 0;

  const next: UserByoLlmConfig = {
    userId,
    enabled: Boolean(input.enabled),
    provider: input.provider,
    model: cleanModel,
    apiKey: resolvedKey,
    baseUrl: normalizedBaseUrl,
    supportsVision,
    temperature,
    maxTokens,
    verifiedAt:
      existing &&
      existing.provider === input.provider &&
      existing.model === cleanModel &&
      existing.apiKey === resolvedKey &&
      existing.baseUrl === normalizedBaseUrl
        ? existing.verifiedAt
        : null,
    updatedAt: new Date().toISOString(),
  };

  userByoStore.set(userId, next);
  return next;
}

export function markUserByoLlmVerified(
  userId: number,
  provider: ByoLlmProviderId,
  model: string
): UserByoLlmConfig | null {
  const existing = userByoStore.get(userId);
  if (!existing || existing.provider !== provider || existing.model !== model) {
    return existing || null;
  }
  const updated: UserByoLlmConfig = {
    ...existing,
    verifiedAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
  userByoStore.set(userId, updated);
  return updated;
}

export function deleteUserByoLlm(userId: number): void {
  userByoStore.delete(userId);
}

const NON_CHAT_TOKENS = [
  'whisper',
  'tts',
  'orpheus',
  'embed',
  'moderation',
  'image',
  'dall-e',
  'realtime',
  'audio',
  'transcribe',
  'guard',
  'babbage',
  'davinci',
  'search',
  'diarize',
  'live',
];

function isChatModel(modelId: string): boolean {
  const low = modelId.toLowerCase();
  return !NON_CHAT_TOKENS.some((tok) => low.includes(tok));
}

async function parseProviderError(resp: Response): Promise<string> {
  let msg = '';
  try {
    let data: unknown = await resp.json();
    if (Array.isArray(data) && data.length > 0) data = data[0];
    if (typeof data === 'object' && data !== null) {
      const obj = data as Record<string, unknown>;
      const err = obj.error ?? obj;
      if (typeof err === 'object' && err !== null) {
        const errObj = err as Record<string, unknown>;
        msg = String(errObj.message || errObj.detail || JSON.stringify(err));
      } else {
        msg = String(err);
      }
    } else {
      msg = String(data);
    }
  } catch {
    msg = await resp.text().catch(() => '');
  }

  const clean = (msg || `HTTP ${resp.status}`).trim();
  const low = clean.toLowerCase();
  if (low.includes('experiencing high demand') || low.includes('unavailable')) {
    return 'This model is currently experiencing high demand upstream. Spikes in demand are usually temporary. Please try another model or retry shortly.';
  }
  return clean.slice(0, 240);
}

function formatVerifyFailure(status: number, provErr: string): string {
  if (status === 401) {
    if (provErr.includes('User not found')) {
      return "OpenRouter rejected this key ('User not found'). Note: This key is an account Management/Provisioning key, which cannot be used for model inference. Please generate a standard API key on openrouter.ai/keys.";
    }
    return 'The provider rejected this API key.';
  }
  if (status === 403) {
    return 'This key is not permitted to use this model.';
  }
  if (status === 404) {
    return 'Model not found or not available to this key.';
  }
  if (status === 429) {
    return 'Key is valid but currently rate-limited or out of quota/credits.';
  }
  if (status === 503 || provErr.toLowerCase().includes('experiencing high demand')) {
    return 'This model is currently experiencing high demand upstream. Spikes in demand are usually temporary. Please try another model or retry shortly.';
  }
  return provErr;
}

export async function fetchModelsForProvider(params: {
  provider: ByoLlmProviderId;
  apiKey?: string;
  baseUrl?: string;
  userId?: number | null;
}): Promise<{
  models: string[];
  modelDetails: ModelDetail[];
  source: 'provider_api' | 'preset';
  error?: string;
  status?: number;
}> {
  const catalog = BYO_PROVIDER_CATALOG[params.provider];
  const saved = getUserByoLlm(params.userId);
  const explicitKey = (params.apiKey || '').trim();
  const resolvedKey =
    explicitKey ||
    (saved && saved.provider === params.provider ? saved.apiKey : '') ||
    getServerKeyForProvider(params.provider);
  const presetDetails: ModelDetail[] = catalog.models.map((id) => ({
    id,
    free: catalog.paidModels.includes(id) ? false : true,
  }));

  if (params.provider === 'ollama') {
    const rawBase =
      (params.baseUrl || '').trim() ||
      (saved && saved.provider === 'ollama' ? saved.baseUrl : '') ||
      catalog.baseUrl;
    let ollamaBase = catalog.baseUrl;
    try {
      ollamaBase = validateCustomBaseUrl(rawBase);
    } catch (err) {
      return {
        models: catalog.models,
        modelDetails: presetDetails,
        source: 'preset',
        error: err instanceof Error ? err.message : 'Invalid Ollama base URL.',
        status: 400,
      };
    }

    if (settings.ollamaEnabled || Boolean(params.baseUrl?.trim()) || Boolean(saved?.baseUrl)) {
      const originBase = ollamaBase.replace(/\/v1$/i, '');
      const candidates = [
        `${ollamaBase.replace(/\/+$/, '')}${ollamaBase.endsWith('/v1') ? '/models' : '/v1/models'}`,
        `${originBase}/api/tags`,
      ];
      for (const endpoint of candidates) {
        try {
          const resp = await fetch(endpoint, {
            headers: explicitKey ? { Authorization: `Bearer ${explicitKey}` } : undefined,
            signal: AbortSignal.timeout(8000),
          });
          if (resp.ok) {
            const json = (await resp.json()) as {
              data?: Array<{ id?: string }>;
              models?: Array<{ name?: string; id?: string }>;
            };
            const rawIds = [
              ...(json.data || []).map((m) => String(m.id || '').trim()),
              ...(json.models || []).map((m) => String(m.name || m.id || '').trim()),
            ].filter(Boolean);
            const names = Array.from(new Set(rawIds)).sort((a, b) => a.localeCompare(b));
            if (names.length > 0) {
              return {
                models: names,
                modelDetails: names.map((id) => ({ id, free: true })),
                source: 'provider_api',
              };
            }
          }
        } catch {
          // try next endpoint or fall back
        }
      }
      if (params.baseUrl?.trim()) {
        return {
          models: catalog.models,
          modelDetails: presetDetails,
          source: 'preset',
          error: `Could not reach Ollama/custom endpoint at ${ollamaBase}.`,
          status: 502,
        };
      }
    }
    return { models: catalog.models, modelDetails: presetDetails, source: 'preset' };
  }

  if (!resolvedKey) {
    return { models: catalog.models, modelDetails: presetDetails, source: 'preset' };
  }

  if (params.provider === 'gemini') {
    try {
      const resp = await fetch('https://generativelanguage.googleapis.com/v1beta/models', {
        headers: { 'x-goog-api-key': resolvedKey },
        signal: AbortSignal.timeout(15_000),
      });
      if (resp.status === 401 || resp.status === 403) {
        if (explicitKey) {
          return {
            models: catalog.models,
            modelDetails: presetDetails,
            source: 'preset',
            error: 'The provider rejected this API key.',
            status: 401,
          };
        }
      } else if (!resp.ok) {
        if (explicitKey) {
          const detail = await parseProviderError(resp);
          return {
            models: catalog.models,
            modelDetails: presetDetails,
            source: 'preset',
            error: detail,
            status: 502,
          };
        }
      } else {
        const json = (await resp.json()) as {
          models?: Array<{ name?: string; supportedGenerationMethods?: string[] }>;
        };
        const ids = Array.from(
          new Set(
            (json.models || [])
              .filter(
                (m) =>
                  Array.isArray(m.supportedGenerationMethods) &&
                  m.supportedGenerationMethods.includes('generateContent')
              )
              .map((m) => String(m.name || '').replace(/^models\//, '').trim())
              .filter((id) => Boolean(id) && isChatModel(id))
          )
        ).sort((a, b) => a.localeCompare(b));
        if (ids.length > 0) {
          return {
            models: ids,
            modelDetails: ids.map((id) => ({ id, free: null })),
            source: 'provider_api',
          };
        }
      }
    } catch {
      if (explicitKey) {
        return {
          models: catalog.models,
          modelDetails: presetDetails,
          source: 'preset',
          error: 'Could not reach the provider. Request timed out or provider is unreachable.',
          status: 502,
        };
      }
    }
    return { models: catalog.models, modelDetails: presetDetails, source: 'preset' };
  }

  const base = catalog.baseUrl;

  try {
    const resp = await fetch(`${base.replace(/\/+$/, '')}/models`, {
      headers: {
        Authorization: `Bearer ${resolvedKey}`,
        'Content-Type': 'application/json',
      },
      signal: AbortSignal.timeout(15_000),
    });
    if (resp.status === 401 || resp.status === 403) {
      if (explicitKey) {
        return {
          models: catalog.models,
          modelDetails: presetDetails,
          source: 'preset',
          error: 'The provider rejected this API key.',
          status: 401,
        };
      }
    } else if (!resp.ok) {
      if (explicitKey) {
        const detail = await parseProviderError(resp);
        return {
          models: catalog.models,
          modelDetails: presetDetails,
          source: 'preset',
          error: detail,
          status: 502,
        };
      }
    } else {
      const json = (await resp.json()) as {
        data?: Array<{ id?: string; pricing?: { prompt?: unknown; completion?: unknown } }>;
      };
      const detailsMap = new Map<string, ModelDetail>();
      for (const m of json.data || []) {
        const mid = String(m.id || '').replace(/^models\//, '').trim();
        if (!mid || !isChatModel(mid)) continue;
        let free: boolean | null = null;
        if (params.provider === 'openrouter') {
          const pricing = m.pricing || {};
          const promptPrice = Number(pricing.prompt ?? 1);
          const completionPrice = Number(pricing.completion ?? 1);
          free =
            !Number.isNaN(promptPrice) &&
            !Number.isNaN(completionPrice) &&
            promptPrice === 0 &&
            completionPrice === 0;
        }
        detailsMap.set(mid, { id: mid, free });
      }
      const details = Array.from(detailsMap.values()).sort((a, b) => a.id.localeCompare(b.id));
      if (details.length > 0) {
        return {
          models: details.map((d) => d.id),
          modelDetails: details,
          source: 'provider_api',
        };
      }
    }
  } catch {
    if (explicitKey) {
      return {
        models: catalog.models,
        modelDetails: presetDetails,
        source: 'preset',
        error: 'Could not reach the provider. Request timed out or provider is unreachable.',
        status: 502,
      };
    }
  }

  return { models: catalog.models, modelDetails: presetDetails, source: 'preset' };
}

export async function verifyLlmConnection(params: {
  provider: ByoLlmProviderId;
  model?: string;
  apiKey?: string;
  baseUrl?: string;
  userId?: number | null;
}): Promise<{ ok: boolean; status: number; reason: string; latency_ms: number; model: string }> {
  const startedAt = Date.now();
  const catalog = BYO_PROVIDER_CATALOG[params.provider];
  const saved = getUserByoLlm(params.userId);
  const model = (
    params.model ||
    (saved?.provider === params.provider ? saved.model : '') ||
    catalog.defaultModel
  ).trim();

  if (!isValidModelId(model)) {
    return {
      ok: false,
      status: 400,
      reason: 'Invalid model identifier.',
      latency_ms: Date.now() - startedAt,
      model,
    };
  }
  if (params.provider === 'gemini' && model.includes('/')) {
    return {
      ok: false,
      status: 400,
      reason: 'Invalid Gemini model identifier.',
      latency_ms: Date.now() - startedAt,
      model,
    };
  }

  if (params.provider === 'ollama') {
    const rawBase =
      (params.baseUrl || '').trim() ||
      (saved?.provider === 'ollama' ? saved.baseUrl : '') ||
      catalog.baseUrl;
    const explicitKey = (params.apiKey || '').trim();
    if (!settings.ollamaEnabled && !params.baseUrl?.trim() && !saved?.baseUrl) {
      return {
        ok: false,
        status: 503,
        reason: 'Ollama is disabled on the server. Enter your Ollama/custom base URL or enable OLLAMA_ENABLED=true.',
        latency_ms: Date.now() - startedAt,
        model,
      };
    }
    let ollamaBase = catalog.baseUrl;
    try {
      ollamaBase = validateCustomBaseUrl(rawBase);
    } catch (err) {
      return {
        ok: false,
        status: 400,
        reason: err instanceof Error ? err.message : 'Invalid Ollama base URL.',
        latency_ms: Date.now() - startedAt,
        model,
      };
    }

    try {
      const chatBase = ollamaBase.endsWith('/v1') ? ollamaBase : `${ollamaBase}/v1`;
      const resp = await fetch(`${chatBase}/chat/completions`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${explicitKey || 'ollama'}`,
        },
        body: JSON.stringify({
          model,
          messages: [{ role: 'user', content: 'Reply with OK.' }],
          max_tokens: 64,
        }),
        signal: AbortSignal.timeout(15_000),
      });
      if (resp.ok) {
        return {
          ok: true,
          status: 200,
          reason: `Verified Ollama model ${model}`,
          latency_ms: Date.now() - startedAt,
          model,
        };
      }
      const provErr = await parseProviderError(resp);
      return {
        ok: false,
        status: resp.status,
        reason: formatVerifyFailure(resp.status, provErr),
        latency_ms: Date.now() - startedAt,
        model,
      };
    } catch (err) {
      return {
        ok: false,
        status: 502,
        reason: err instanceof Error ? err.message : 'Unable to reach Ollama/custom endpoint.',
        latency_ms: Date.now() - startedAt,
        model,
      };
    }
  }

  const resolvedKey =
    (params.apiKey || '').trim() ||
    (saved && saved.provider === params.provider ? saved.apiKey : '') ||
    getServerKeyForProvider(params.provider);

  if (!resolvedKey) {
    return {
      ok: false,
      status: 400,
      reason: `Enter a ${catalog.label} API key or configure it on the server first.`,
      latency_ms: Date.now() - startedAt,
      model,
    };
  }

  try {
    if (params.provider === 'gemini') {
      const ai = createGeminiClient(resolvedKey);
      const response = await ai.models.generateContent({
        model,
        contents: 'Reply with OK.',
      });
      const text = (response.text ?? '').trim();
      return {
        ok: Boolean(text),
        status: text ? 200 : 502,
        reason: text ? `Verified Gemini model ${model}` : 'Gemini returned an empty response.',
        latency_ms: Date.now() - startedAt,
        model,
      };
    }

    const base = catalog.baseUrl;

    const payload: Record<string, unknown> = {
      model,
      messages: [{ role: 'user', content: 'Reply with OK.' }],
    };
    payload[params.provider === 'openai' ? 'max_completion_tokens' : 'max_tokens'] = 64;

    let resp = await fetch(`${base.replace(/\/+$/, '')}/chat/completions`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${resolvedKey}`,
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(30_000),
    });

    if (resp.status === 503) {
      await new Promise((resolve) => setTimeout(resolve, 500));
      resp = await fetch(`${base.replace(/\/+$/, '')}/chat/completions`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${resolvedKey}`,
        },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(30_000),
      });
    }

    if (resp.ok) {
      try {
        let jsonPayload: unknown = await resp.json();
        if (Array.isArray(jsonPayload) && jsonPayload.length > 0) jsonPayload = jsonPayload[0];
        if (typeof jsonPayload === 'object' && jsonPayload !== null && 'error' in jsonPayload) {
          const errVal = (jsonPayload as Record<string, unknown>).error;
          let errMsg =
            typeof errVal === 'object' && errVal !== null
              ? String((errVal as Record<string, unknown>).message || 'Upstream error.')
              : String(errVal);
          if (
            errMsg.toLowerCase().includes('experiencing high demand') ||
            errMsg.toLowerCase().includes('unavailable')
          ) {
            errMsg =
              'This model is currently experiencing high demand upstream. Spikes in demand are usually temporary. Please try another model or retry shortly.';
          }
          return {
            ok: false,
            status: 502,
            reason: `Model error: ${errMsg.slice(0, 200)}`,
            latency_ms: Date.now() - startedAt,
            model,
          };
        }
      } catch {
        // Ignore JSON inspection error on OK response
      }
      return {
        ok: true,
        status: 200,
        reason: `Verified ${catalog.label} model ${model}`,
        latency_ms: Date.now() - startedAt,
        model,
      };
    }

    const provErr = await parseProviderError(resp);
    return {
      ok: false,
      status: resp.status,
      reason: formatVerifyFailure(resp.status, provErr),
      latency_ms: Date.now() - startedAt,
      model,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : '';
    const isAuth = /401|403|api_key_invalid|permission_denied/i.test(msg);
    const isRate = /429|resource_exhausted|quota/i.test(msg);
    return {
      ok: false,
      status: isAuth ? 401 : isRate ? 429 : 502,
      reason: isAuth
        ? 'The provider rejected the API key.'
        : isRate
          ? 'Key is valid but currently rate-limited or out of quota/credits.'
          : 'Could not reach the provider within timeout. Check the key, model, or network.',
      latency_ms: Date.now() - startedAt,
      model,
    };
  }
}
