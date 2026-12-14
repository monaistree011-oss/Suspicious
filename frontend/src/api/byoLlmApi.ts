import { api } from './client';
import { clearCustomLlmConfig, getCustomLlmConfig, setCustomLlmConfig } from './byoLlmStorage';
import { extractApiError, formatErrorMessage, type ModelDetail } from './multimodalApi';

export type ByoLlmProviderId =
  | 'gemini'
  | 'openai'
  | 'groq'
  | 'openrouter'
  | 'ollama';

export interface ByoLlmCatalogEntry {
  id: ByoLlmProviderId;
  label: string;
  tag?: string;
  envKey: string;
  baseUrl: string;
  defaultModel: string;
  models: string[];
  freeModels?: string[];
  paidModels?: string[];
  visionModels: string[];
  keyUrl?: string;
  keyUrlText?: string;
  keyPlaceholder?: string;
  requiresApiKey: boolean;
  requiresBaseUrl: boolean;
  supportsCustomBaseUrl?: boolean;
  external: boolean;
  description: string;
  serverConfigured: boolean;
  byoConfigured: boolean;
  configured: boolean;
  keySource: 'byo' | 'server' | 'none';
}

export interface ByoLlmConfig {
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

export interface ByoLlmConfigResponse {
  config: ByoLlmConfig | null;
  providers: ByoLlmCatalogEntry[];
  activeSource: 'byo' | 'server' | 'local';
}

export interface ByoLlmSavePayload {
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

export async function getByoLlmConfig(): Promise<ByoLlmConfigResponse> {
  const { data } = await api.get<ByoLlmConfigResponse>('/llm/config');
  return data;
}

export async function saveByoLlmConfig(
  payload: ByoLlmSavePayload
): Promise<{ ok: boolean; config: ByoLlmConfig | null; providers: ByoLlmCatalogEntry[] }> {
  const { data } = await api.put<{
    ok: boolean;
    config: ByoLlmConfig | null;
    providers: ByoLlmCatalogEntry[];
  }>('/llm/config', payload, { timeout: 20_000 });
  if (payload.clearApiKey) {
    clearCustomLlmConfig();
  } else if (payload.apiKey?.trim() || (payload.provider === 'ollama' && payload.baseUrl?.trim())) {
    setCustomLlmConfig({
      provider: payload.provider,
      apiKey: payload.apiKey?.trim(),
      model: payload.model,
      baseUrl: payload.baseUrl?.trim(),
      active: payload.enabled,
    });
  } else {
    const existing = getCustomLlmConfig();
    if (existing && existing.provider === payload.provider) {
      setCustomLlmConfig({
        ...existing,
        model: payload.model,
        ...(payload.baseUrl?.trim() ? { baseUrl: payload.baseUrl.trim() } : {}),
        active: payload.enabled,
      });
    }
  }
  return data;
}

export async function deleteByoLlmConfig(): Promise<{
  ok: boolean;
  config: null;
  providers: ByoLlmCatalogEntry[];
}> {
  const { data } = await api.delete<{
    ok: boolean;
    config: null;
    providers: ByoLlmCatalogEntry[];
  }>('/llm/config');
  clearCustomLlmConfig();
  return data;
}

export async function fetchByoProviderModels(params: {
  provider: ByoLlmProviderId;
  apiKey?: string;
  baseUrl?: string;
}): Promise<{
  ok: boolean;
  models?: string[];
  modelDetails?: ModelDetail[];
  source?: string;
  reason?: string;
}> {
  try {
    const headers: Record<string, string> = { 'X-LLM-Provider': params.provider };
    if (params.apiKey) headers['X-LLM-Api-Key'] = params.apiKey;
    if (params.baseUrl) headers['X-LLM-Base-Url'] = params.baseUrl;
    const { data } = await api.post<{
      ok: boolean;
      models?: string[];
      modelDetails?: ModelDetail[];
      source?: string;
      detail?: string;
    }>('/llm/models', params, { headers, timeout: 30_000 });
    return {
      ok: true,
      models: data.models || [],
      modelDetails: data.modelDetails,
      source: data.source,
    };
  } catch (err) {
    return { ok: false, reason: extractApiError(err) };
  }
}

export async function testByoLlmConnection(params: {
  provider: ByoLlmProviderId;
  model?: string;
  apiKey?: string;
  baseUrl?: string;
}): Promise<{ ok: boolean; status?: number; reason: string; latency_ms?: number; model?: string }> {
  try {
    const headers: Record<string, string> = { 'X-LLM-Provider': params.provider };
    if (params.model) headers['X-LLM-Model'] = params.model;
    if (params.apiKey) headers['X-LLM-Api-Key'] = params.apiKey;
    if (params.baseUrl) headers['X-LLM-Base-Url'] = params.baseUrl;
    const { data } = await api.post<{
      ok: boolean;
      status?: number;
      reason: string;
      latency_ms?: number;
      model?: string;
    }>('/llm/test', params, { headers, timeout: 40_000 });
    return {
      ...data,
      reason: data.reason ? formatErrorMessage(data.reason) : 'Connection verified.',
    };
  } catch (err) {
    return {
      ok: false,
      reason: extractApiError(err),
    };
  }
}
