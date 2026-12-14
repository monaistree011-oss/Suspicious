const LLM_STORAGE_KEY = 'ph5_custom_llm_config';
const BYOK_SELECTION_KEY = 'ph5_byok_selection';

export interface CustomLlmRuntimeConfig {
  provider: string;
  apiKey?: string;
  model?: string;
  baseUrl?: string;
  active?: boolean;
}

export interface ByokDraftSelection {
  provider: string;
  model: string;
  baseUrl?: string;
  isCustomModel?: boolean;
}

export function getCustomLlmConfig(): CustomLlmRuntimeConfig | null {
  try {
    const raw = localStorage.getItem(LLM_STORAGE_KEY);
    return raw ? (JSON.parse(raw) as CustomLlmRuntimeConfig) : null;
  } catch {
    return null;
  }
}

export function setCustomLlmConfig(config: CustomLlmRuntimeConfig | null): void {
  try {
    if (!config || (!config.apiKey?.trim() && !(config.provider === 'ollama' && config.baseUrl?.trim()))) {
      localStorage.removeItem(LLM_STORAGE_KEY);
      return;
    }
    localStorage.setItem(
      LLM_STORAGE_KEY,
      JSON.stringify({
        provider: config.provider,
        ...(config.apiKey?.trim() ? { apiKey: config.apiKey.trim() } : {}),
        ...(config.model?.trim() ? { model: config.model.trim() } : {}),
        ...(config.baseUrl?.trim() ? { baseUrl: config.baseUrl.trim() } : {}),
        active: config.active !== false,
      })
    );
  } catch {
    // ignore storage errors
  }
}

export function setCustomLlmActive(active: boolean): void {
  const existing = getCustomLlmConfig();
  if (!existing) return;
  setCustomLlmConfig({ ...existing, active });
}

export function clearCustomLlmConfig(): void {
  try {
    localStorage.removeItem(LLM_STORAGE_KEY);
  } catch {
    // ignore storage errors
  }
}

export function getByokSelection(): ByokDraftSelection | null {
  try {
    const raw = localStorage.getItem(BYOK_SELECTION_KEY);
    return raw ? (JSON.parse(raw) as ByokDraftSelection) : null;
  } catch {
    return null;
  }
}

export function setByokSelection(selection: ByokDraftSelection | null): void {
  try {
    if (!selection) {
      localStorage.removeItem(BYOK_SELECTION_KEY);
    } else {
      localStorage.setItem(BYOK_SELECTION_KEY, JSON.stringify(selection));
    }
  } catch {
    // ignore storage errors
  }
}

export function buildCustomLlmHeaders(): Record<string, string> {
  const custom = getCustomLlmConfig();
  if (!custom || custom.active === false) {
    return {};
  }
  try {
    if (localStorage.getItem('detection_provider') === 'local') {
      return {};
    }
  } catch {
    // ignore storage errors
  }
  const hasCreds =
    Boolean(custom.apiKey?.trim()) || (custom.provider === 'ollama' && Boolean(custom.baseUrl?.trim()));
  if (!hasCreds) {
    return {};
  }
  const headers: Record<string, string> = {};
  if (custom.provider) headers['X-LLM-Provider'] = custom.provider;
  if (custom.apiKey) headers['X-LLM-Api-Key'] = custom.apiKey;
  if (custom.model) headers['X-LLM-Model'] = custom.model;
  if (custom.baseUrl) headers['X-LLM-Base-Url'] = custom.baseUrl;
  return headers;
}
