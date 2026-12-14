import axios from 'axios';
import {
  AppConfig,
  DashboardData,
  Submission,
  SubmissionStatus,
  User,
  Verdict,
} from '../types';
import { buildCustomLlmHeaders } from './byoLlmStorage';

const AUTH_TOKEN_KEY = 'suspicious_access_token';
let memoryAuthToken: string | null = null;

export function getStoredAuthToken(): string | null {
  if (memoryAuthToken) return memoryAuthToken;
  try {
    return localStorage.getItem(AUTH_TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setStoredAuthToken(token: string | null): void {
  memoryAuthToken = token;
  try {
    if (token) {
      localStorage.setItem(AUTH_TOKEN_KEY, token);
    } else {
      localStorage.removeItem(AUTH_TOKEN_KEY);
    }
  } catch {
    // ignore storage errors
  }
}

export const api = axios.create({
  baseURL: '/api',
  withCredentials: true,
  timeout: 8000,
});

api.interceptors.request.use((config) => {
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

export async function fetchHealth(): Promise<AppConfig & { status: string }> {
  const { data } = await api.get('/health');
  return data;
}

export async function fetchConfig(): Promise<AppConfig> {
  const { data } = await api.get('/config');
  return data;
}

export async function apiLoginSSO(): Promise<User> {
  const { data } = await api.post<User & { access_token?: string }>('/auth/sso');
  if (data.access_token) setStoredAuthToken(data.access_token);
  const { access_token: _tok, ...user } = data;
  return user;
}

export async function apiLoginLocal(username: string, password: string): Promise<User> {
  const { data } = await api.post<User & { access_token?: string }>('/auth/login', { username, password });
  if (data.access_token) setStoredAuthToken(data.access_token);
  const { access_token: _tok, ...user } = data;
  return user;
}

export async function apiLogout(): Promise<void> {
  setStoredAuthToken(null);
  await api.post('/auth/logout');
}

export async function apiGetSession(): Promise<User | null> {
  const { data } = await api.get<{ authenticated: boolean; user: User | null }>('/auth/session');
  return data.authenticated ? data.user : null;
}

export async function apiGetMe(): Promise<User> {
  const { data } = await api.get('/me');
  return data;
}

export async function apiUpdateMe(payload: { name?: string; country?: string | null }): Promise<User> {
  const { data } = await api.patch('/me', payload);
  return data;
}

export async function apiListSubmissions(limit = 50): Promise<Submission[]> {
  const { data } = await api.get('/submissions', { params: { limit } });
  return data;
}

export async function apiCreateIndicatorSubmission(
  indicatorsText: string,
  context: string
): Promise<Submission> {
  const { data } = await api.post('/submissions', {
    indicators_text: indicatorsText,
    context: context || null,
  }, { timeout: 120000 });
  return data;
}

export async function apiUploadArtifactSubmission(
  file: File,
  context: string
): Promise<Submission> {
  const form = new FormData();
  form.append('file', file);
  if (context) form.append('context', context);
  const { data } = await api.post('/submissions/upload', form, {
    timeout: 120000,
  });
  return data;
}

export async function apiRecheckSubmission(submissionId: number): Promise<Submission> {
  const { data } = await api.post(`/submissions/${submissionId}/recheck`, {}, { timeout: 20000 });
  return data;
}

export async function apiAddComment(
  submissionId: number,
  body: string,
  isInternal: boolean
) {
  const { data } = await api.post(`/submissions/${submissionId}/comments`, {
    body,
    is_internal: isInternal,
  });
  return data;
}

export async function apiListInvestigation(limit = 50): Promise<Submission[]> {
  const { data } = await api.get('/investigation', { params: { limit } });
  return data;
}

export async function apiUpdateInvestigationCase(
  submissionId: number,
  updates: { verdict?: Verdict; status?: SubmissionStatus; context?: string }
): Promise<Submission> {
  const { data } = await api.patch(`/investigation/${submissionId}`, updates);
  return data;
}

export async function apiGetDashboard(
  month: number,
  year: number,
  scope: string
): Promise<DashboardData> {
  const { data } = await api.get('/dashboard', { params: { month, year, scope } });
  return data;
}

export interface ScanModuleResult {
  url: string;
  input?: string;
  module:
    | 'file_security'
    | 'email_security'
    | 'credential_security'
    | 'sms_security'
    | 'transfer_security'
    | 'web_security'
    | string;
  prediction: 'Safe' | 'Suspicious' | 'Dangerous' | string;
  risk_score: number;
  overall_prediction?: string;
  overall_risk_score?: number;
  confidence?: number;
  threat_level?: string;
  layer1?: Record<string, unknown>;
  layer3?: {
    threat_type?: string;
    severity?: string;
    explanations?: string[];
  };
  fileSecurity?: Record<string, unknown>;
  emailSecurity?: Record<string, unknown>;
  scan?: {
    id: number;
    verdict: Verdict;
    status: SubmissionStatus;
    type: string;
    artifact_display: string;
    date: string;
  };
}

export async function apiScanFile(params: {
  file: File;
  pageUrl?: string;
  destination?: string;
  direction?: string;
  context?: string;
}): Promise<ScanModuleResult> {
  const formData = new FormData();
  formData.append('file', params.file);
  formData.append('pageUrl', params.pageUrl || '');
  formData.append('destination', params.destination || '');
  formData.append('direction', params.direction || 'upload');
  if (params.context?.trim()) {
    formData.append('context', params.context.trim());
  }
  const { data } = await api.post<ScanModuleResult>('/scan/file', formData, {
    timeout: 60000,
  });
  return data;
}

