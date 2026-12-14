/// <reference types="vite/client" />
import axios, { type AxiosRequestConfig, type AxiosResponse } from 'axios';
import { buildCustomLlmHeaders } from './byoLlmStorage';
import { getStoredAuthToken } from './client';

const RAW_API_BASE = import.meta.env.VITE_API_BASE || '/api/v1';
export const API_BASE = RAW_API_BASE.replace(/\/+$/, '');

const MAX_CLIENT_UPLOAD_BYTES = 24 * 1024 * 1024;
const IMAGE_EXT_RE = /\.(png|jpe?g|webp|gif|bmp|avif)$/i;

interface RetryableConfig extends AxiosRequestConfig {
  __ph5RetryCount?: number;
}

interface HttpLikeError extends Error {
  code?: string;
  config?: RetryableConfig;
  request?: unknown;
  response?: {
    status?: number;
    data?: unknown;
    headers?: Record<string, string | undefined>;
  };
}

export interface RateLimitNotice {
  isRateLimit: true;
  status: 429;
  cooldownSeconds: number;
  provider: string;
  detail: string;
  suggestion: string;
}

export interface ModelDetail {
  id: string;
  free: boolean | null;
}

const multimodalAxios = axios.create({
  baseURL: API_BASE,
  withCredentials: true,
  timeout: 120_000,
});

multimodalAxios.interceptors.request.use((config) => {
  const token = getStoredAuthToken();
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  const url = String(config.url || '');
  const isVerifyOrModels =
    url.includes('/llm/models') || url.includes('/llm/test') || url.includes('/llm/verify');
  if (!isVerifyOrModels && !config.headers['X-LLM-Api-Key']) {
    const llmHeaders = buildCustomLlmHeaders();
    for (const [k, v] of Object.entries(llmHeaders)) {
      if (!config.headers[k]) {
        config.headers[k] = v;
      }
    }
  }
  return config;
});

function isHtmlGatewayResponse(resp: { status?: number; headers?: Record<string, unknown>; data?: unknown } | undefined): boolean {
  if (!resp) return false;
  const ct = String(resp.headers?.['content-type'] || '').toLowerCase();
  const body = typeof resp.data === 'string' ? resp.data : '';
  return (
    resp.status === 405 ||
    ct.includes('text/html') ||
    body.includes('<!doctype html') ||
    body.includes('<html')
  );
}

function isNetworkFailure(err: unknown): boolean {
  const e = err as HttpLikeError | undefined;
  const status = e?.response?.status;
  const isTransientStatus =
    status === 502 ||
    status === 503 ||
    status === 504 ||
    isHtmlGatewayResponse(e?.response);
  const isTransientNet =
    e?.code === 'ERR_NETWORK' ||
    e?.message === 'Network Error' ||
    (!e?.response && Boolean(e?.request));
  return isTransientStatus || isTransientNet;
}

async function waitForBackendReady(maxWaitMs = 15_000): Promise<boolean> {
  if (typeof fetch !== 'function') return false;
  const deadline = Date.now() + maxWaitMs;
  while (Date.now() < deadline) {
    try {
      const resp = await fetch(`${API_BASE}/health`, {
        method: 'GET',
        cache: 'no-store',
        headers: { Accept: 'application/json' },
      });
      const ct = (resp.headers.get('content-type') || '').toLowerCase();
      if (resp.ok && ct.includes('application/json')) {
        const json = (await resp.json().catch(() => null)) as { status?: string } | null;
        if (json?.status === 'ok') return true;
      }
    } catch {
      // Wait and retry
    }
    await new Promise((resolve) => setTimeout(resolve, 900));
  }
  return false;
}

multimodalAxios.interceptors.response.use(
  (response: AxiosResponse) => {
    if (isHtmlGatewayResponse(response)) {
      const gwErr = new Error('Gateway returned warmup HTML instead of API JSON') as HttpLikeError;
      gwErr.code = 'ERR_NETWORK';
      gwErr.config = response.config as RetryableConfig;
      gwErr.response = response as HttpLikeError['response'];
      return Promise.reject(gwErr);
    }
    return response;
  },
  async (err: unknown) => {
    const e = err as HttpLikeError;
    const config = e?.config;
    const retryCount = config?.__ph5RetryCount || 0;

    if (config && retryCount < 2 && isNetworkFailure(e)) {
      config.__ph5RetryCount = retryCount + 1;
      const delayMs = retryCount === 0 ? 900 : 1800;
      await new Promise((resolve) => setTimeout(resolve, delayMs));
      await waitForBackendReady(retryCount === 0 ? 4500 : 10_000);
      if (typeof FormData !== 'undefined' && config.data instanceof FormData && config.headers) {
        delete (config.headers as Record<string, unknown>)['Content-Type'];
        delete (config.headers as Record<string, unknown>)['content-type'];
      }
      return multimodalAxios.request(config);
    }
    return Promise.reject(err);
  }
);

export function formatErrorMessage(raw: unknown): string {
  if (!raw) return 'Request failed';
  if (typeof raw !== 'string') {
    try {
      if (Array.isArray(raw) && raw.length > 0) {
        return formatErrorMessage(raw[0]);
      }
      if (typeof raw === 'object') {
        const obj = raw as Record<string, unknown>;
        if (obj.error) return formatErrorMessage(obj.error);
        if (obj.message) return String(obj.message);
        if (obj.detail) return formatErrorMessage(obj.detail);
      }
    } catch {
      // fallback to string coercion
    }
  }

  const str = String(raw).trim();
  if ((str.startsWith('[') && str.endsWith(']')) || (str.startsWith('{') && str.endsWith('}'))) {
    try {
      return formatErrorMessage(JSON.parse(str));
    } catch {
      // ignore non-JSON
    }
  }

  if (/timeout of \d+ms exceeded/i.test(str) || /ECONNABORTED/i.test(str)) {
    return 'Request timed out. The server or AI provider took too long to respond. Please check your network and retry.';
  }

  if (str.includes('experiencing high demand') || str.includes('UNAVAILABLE')) {
    return 'This model is currently experiencing high demand upstream. Please try another model or retry in a few moments.';
  }

  return str;
}

export function extractApiError(err: unknown): string {
  const e = err as HttpLikeError | undefined;
  if (e?.code === 'ECONNABORTED' || /timeout/i.test(e?.message || '')) {
    return 'Request timed out. The server or AI provider took too long to respond. Please check your network and retry.';
  }
  const data = e?.response?.data as { detail?: unknown } | undefined;
  if (data?.detail) return formatErrorMessage(data.detail);
  if (data) return formatErrorMessage(data);
  return formatErrorMessage(e?.message || 'Request failed');
}

export function parseRateLimitError(err: unknown): RateLimitNotice | null {
  const e = err as HttpLikeError | undefined;
  if (e?.response?.status !== 429) return null;

  const data = (e.response.data || {}) as {
    retry_after?: number;
    cooldown_seconds?: number;
    provider?: string;
    detail?: string;
    suggestion?: string;
  };
  let retryAfter = data.retry_after || data.cooldown_seconds;
  if (!retryAfter) {
    const headerVal = e.response.headers?.['retry-after'];
    if (headerVal) retryAfter = parseInt(headerVal, 10);
  }
  if (!retryAfter && typeof data.detail === 'string') {
    const match = data.detail.match(/(\d+(?:\.\d+)?)\s*s/i);
    if (match) retryAfter = Math.round(parseFloat(match[1]));
  }

  return {
    isRateLimit: true,
    status: 429,
    cooldownSeconds: Math.max(1, Math.round(retryAfter || 15)),
    provider: data.provider || 'server',
    detail: data.detail || 'Rate limit reached. Provider is cooling down.',
    suggestion:
      data.suggestion ||
      'Bring your own free API key (Gemini, Groq, OpenAI, OpenRouter) to bypass community limits.',
  };
}

function isLikelyImageFile(file: File | Blob | null | undefined): file is File {
  if (!file || !(file instanceof File || file instanceof Blob)) return false;
  if (file.type && file.type.startsWith('image/') && file.type !== 'image/svg+xml') return true;
  return 'name' in file && typeof file.name === 'string' && IMAGE_EXT_RE.test(file.name);
}

export async function optimizeImageForUpload(
  file: File,
  maxDimension = 1280,
  quality = 0.88
): Promise<File> {
  if (!isLikelyImageFile(file) || file.type === 'image/gif') {
    return file;
  }

  return new Promise((resolve) => {
    try {
      const img = new Image();
      const url = URL.createObjectURL(file);
      img.onload = () => {
        URL.revokeObjectURL(url);
        let { width, height } = img;
        if (!width || !height) {
          resolve(file);
          return;
        }
        const isStandardFormat =
          file.type === 'image/png' || file.type === 'image/jpeg' || file.type === 'image/jpg';
        if (isStandardFormat && width <= maxDimension && height <= maxDimension && file.size < 400 * 1024) {
          resolve(file);
          return;
        }

        if (width > height && width > maxDimension) {
          height = Math.round((height * maxDimension) / width);
          width = maxDimension;
        } else if (height > maxDimension) {
          width = Math.round((width * maxDimension) / height);
          height = maxDimension;
        }

        const canvas = document.createElement('canvas');
        canvas.width = Math.max(1, width);
        canvas.height = Math.max(1, height);
        const ctx = canvas.getContext('2d');
        if (!ctx) {
          resolve(file);
          return;
        }
        ctx.drawImage(img, 0, 0, canvas.width, canvas.height);

        canvas.toBlob(
          (blob) => {
            if (!blob) {
              resolve(file);
              return;
            }
            const origName = file.name || 'upload.jpg';
            const safeName = `${origName.replace(/\.[^/.]+$/, '')}.jpg`;
            resolve(
              new File([blob], safeName, {
                type: 'image/jpeg',
                lastModified: Date.now(),
              })
            );
          },
          'image/jpeg',
          quality
        );
      };
      img.onerror = () => {
        URL.revokeObjectURL(url);
        resolve(file);
      };
      img.src = url;
    } catch {
      resolve(file);
    }
  });
}

async function executeFetchFallback<T = unknown>(
  targetUrl: string,
  options: { body: BodyInit; headers?: Record<string, string>; originalErr: unknown }
): Promise<{ data: T; status: number }> {
  await waitForBackendReady(8_000);
  const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), 120_000) : null;
  try {
    const token = getStoredAuthToken();
    const authHeaders: Record<string, string> = token ? { Authorization: `Bearer ${token}` } : {};
    const llmHeaders = buildCustomLlmHeaders();
    const resp = await fetch(targetUrl, {
      method: 'POST',
      body: options.body,
      credentials: 'include',
      headers: {
        ...authHeaders,
        ...llmHeaders,
        ...(options.headers || {}),
      },
      signal: controller ? controller.signal : undefined,
    });
    const text = await resp.text();
    const ct = (resp.headers.get('content-type') || '').toLowerCase();
    if (ct.includes('text/html') || text.includes('<!doctype html')) {
      throw options.originalErr;
    }
    let parsed: unknown = {};
    try {
      parsed = text ? JSON.parse(text) : {};
    } catch {
      parsed = { detail: text || `HTTP ${resp.status}` };
    }
    if (!resp.ok) {
      const pObj = parsed as { error?: string; detail?: string };
      const fallbackErr = new Error(pObj?.error || pObj?.detail || `HTTP ${resp.status}`) as HttpLikeError;
      fallbackErr.response = {
        status: resp.status,
        data: parsed,
        headers: { 'retry-after': resp.headers.get('retry-after') || undefined },
      };
      throw fallbackErr;
    }
    return { data: parsed as T, status: resp.status };
  } catch (fetchErr) {
    const fe = fetchErr as HttpLikeError;
    if (fe?.name === 'AbortError') {
      const timeoutErr = new Error('timeout of 120000ms exceeded') as HttpLikeError;
      timeoutErr.code = 'ECONNABORTED';
      throw timeoutErr;
    }
    if (fe?.response) throw fetchErr;
    throw options.originalErr;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export async function postJsonResilient<T = unknown>(
  urlPath: string,
  payload: unknown,
  base: 'api' | 'v1' = 'v1'
): Promise<{ data: T; status: number }> {
  const prefix = base === 'v1' ? API_BASE : '/api';
  const fullUrl = `${prefix}${urlPath}`;
  try {
    const resp = await multimodalAxios.post<T>(fullUrl, payload, { baseURL: '' });
    return { data: resp.data, status: resp.status };
  } catch (err) {
    if (!isNetworkFailure(err) || typeof fetch !== 'function') {
      throw err;
    }
    return executeFetchFallback<T>(fullUrl, {
      body: JSON.stringify(payload),
      headers: { 'Content-Type': 'application/json' },
      originalErr: err,
    });
  }
}

export async function postMultipartResilient<T = unknown>(
  urlPath: string,
  buildForm: () => FormData,
  base: 'api' | 'v1' = 'v1'
): Promise<{ data: T; status: number }> {
  const prefix = base === 'v1' ? API_BASE : '/api';
  const fullUrl = `${prefix}${urlPath}`;
  try {
    const resp = await multimodalAxios.post<T>(fullUrl, buildForm(), { baseURL: '' });
    return { data: resp.data, status: resp.status };
  } catch (err) {
    if (!isNetworkFailure(err) || typeof fetch !== 'function') {
      throw err;
    }
    return executeFetchFallback<T>(fullUrl, {
      body: buildForm(),
      headers: {},
      originalErr: err,
    });
  }
}

export async function textCheck<T = unknown>(
  text: string,
  mode?: string,
  options?: { senderAddress?: string; subject?: string }
) {
  return postJsonResilient<T>(
    '/analyze/text',
    {
      text,
      ...(mode ? { mode } : {}),
      ...(options?.senderAddress ? { senderAddress: options.senderAddress } : {}),
      ...(options?.subject ? { subject: options.subject } : {}),
    },
    'v1'
  );
}

export async function urlCheck<T = unknown>(
  url: string,
  options?: { legitimateDomain?: string; legitimateUrl?: string }
) {
  return postJsonResilient<T>(
    '/analyze/url',
    {
      url,
      ...(options?.legitimateDomain ? { legitimateDomain: options.legitimateDomain } : {}),
      ...(options?.legitimateUrl ? { legitimateUrl: options.legitimateUrl } : {}),
    },
    'v1'
  );
}

export async function imageCheckFile<T = unknown>(file: File) {
  const safeFile = await optimizeImageForUpload(file);
  if (safeFile && safeFile.size > MAX_CLIENT_UPLOAD_BYTES) {
    const sizeErr = new Error('Image exceeds maximum 25MB upload limit. Please choose a smaller image.') as HttpLikeError;
    sizeErr.response = { status: 413, data: { error: sizeErr.message } };
    throw sizeErr;
  }
  return postMultipartResilient<T>(
    '/analyze/image',
    () => {
      const form = new FormData();
      form.append('file', safeFile);
      return form;
    },
    'v1'
  );
}

export async function multimodalCheck<T = unknown>(params: {
  text?: string;
  url?: string;
  file?: File | null;
} = {}) {
  const safeFile = params.file ? await optimizeImageForUpload(params.file) : null;
  if (safeFile && safeFile.size > MAX_CLIENT_UPLOAD_BYTES) {
    const sizeErr = new Error('Image exceeds maximum 25MB upload limit. Please choose a smaller image.') as HttpLikeError;
    sizeErr.response = { status: 413, data: { error: sizeErr.message } };
    throw sizeErr;
  }
  return postMultipartResilient<T>(
    '/analyze/multimodal',
    () => {
      const form = new FormData();
      if (params.text) form.append('text', params.text);
      if (params.url) form.append('url', params.url);
      if (safeFile) form.append('file', safeFile);
      return form;
    },
    'v1'
  );
}

export async function chatMultipart<T = unknown>(query: string, file?: File | null) {
  const safeFile = file ? await optimizeImageForUpload(file) : null;
  if (safeFile && safeFile.size > MAX_CLIENT_UPLOAD_BYTES) {
    const sizeErr = new Error('Image exceeds maximum 25MB upload limit. Please choose a smaller image.') as HttpLikeError;
    sizeErr.response = { status: 413, data: { error: sizeErr.message } };
    throw sizeErr;
  }
  return postMultipartResilient<T>(
    '/chat',
    () => {
      const form = new FormData();
      form.append('query', query || '');
      if (safeFile) form.append('file', safeFile);
      return form;
    },
    'v1'
  );
}

function bareLlmHeaders(params: {
  provider?: string;
  model?: string;
  apiKey?: string;
  baseUrl?: string;
}): Record<string, string> {
  const headers: Record<string, string> = {};
  if (params.provider) headers['X-LLM-Provider'] = params.provider;
  if (params.model) headers['X-LLM-Model'] = params.model;
  if (params.apiKey) headers['X-LLM-Api-Key'] = params.apiKey;
  if (params.baseUrl) headers['X-LLM-Base-Url'] = params.baseUrl;
  return headers;
}

export async function fetchProviderModels(params: {
  provider: string;
  apiKey?: string;
  baseUrl?: string;
}): Promise<{
  ok: boolean;
  models?: string[];
  modelDetails?: ModelDetail[];
  reason?: string;
}> {
  try {
    const hdrs = bareLlmHeaders(params);
    if (params.apiKey || params.baseUrl) {
      const res = await multimodalAxios.post<{ models?: string[]; modelDetails?: ModelDetail[] }>(
        '/api/llm/models',
        params,
        { baseURL: '', headers: hdrs, timeout: 30_000 }
      );
      return {
        ok: true,
        models: res.data.models || [],
        modelDetails: res.data.modelDetails,
      };
    }
    const res = await multimodalAxios.get<{ models?: string[]; modelDetails?: ModelDetail[] }>('/llm/models', {
      params: { provider: params.provider },
      headers: hdrs,
      timeout: 90_000,
    });
    return {
      ok: true,
      models: res.data.models || [],
      modelDetails: res.data.modelDetails,
    };
  } catch (err) {
    return { ok: false, reason: extractApiError(err) };
  }
}

export async function verifyProviderKey(params: {
  provider: string;
  model: string;
  apiKey?: string;
  baseUrl?: string;
}): Promise<{ ok: boolean; status?: number; reason: string }> {
  try {
    const res = await multimodalAxios.post<{ ok: boolean; status?: number; reason: string }>(
      '/llm/verify',
      {
        provider: params.provider,
        model: params.model,
        ...(params.apiKey ? { apiKey: params.apiKey } : {}),
        ...(params.baseUrl ? { baseUrl: params.baseUrl } : {}),
      },
      {
        headers: bareLlmHeaders(params),
        timeout: 90_000,
      }
    );
    return {
      ...res.data,
      reason: res.data.reason ? formatErrorMessage(res.data.reason) : 'Verified',
    };
  } catch (err) {
    const e = err as HttpLikeError | undefined;
    return {
      ok: false,
      status: e?.response?.status || 0,
      reason: extractApiError(err),
    };
  }
}

export async function getSystemStatus() {
  return multimodalAxios.get('/status');
}

export async function getHealth() {
  return multimodalAxios.get('/health');
}

export default multimodalAxios;

