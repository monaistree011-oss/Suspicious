import { api } from './client';

export type IOCType =
  | 'url'
  | 'domain'
  | 'ip'
  | 'hash_md5'
  | 'hash_sha1'
  | 'hash_sha256'
  | 'filename'
  | 'email';

export type IOCSeverity = 'critical' | 'high' | 'medium' | 'low';

export interface IOCCheckRequest {
  iocType: IOCType;
  iocValue: string;
}

export interface IOCAssessment {
  verdict: 'malicious' | 'suspicious' | 'clean' | 'unknown';
  riskScore: number;
  summary: string;
  indicators: string[];
  normalizedDomain?: string;
  officialBrand?: boolean;
}

export interface VirusTotalEnrichment {
  configured: boolean;
  status: 'checked' | 'not_found' | 'not_configured' | 'unsupported' | 'error';
  verdict?: string;
  malicious?: number;
  suspicious?: number;
  harmless?: number;
  undetected?: number;
  note: string;
}

export interface IOCCheckResponse {
  kind?: IOCType;
  value?: string;
  matchedBy?: 'exact' | 'host' | null;
  found: boolean;
  blocked?: boolean;
  ioc?: {
    iocValue: string;
    iocType: IOCType | string;
    severity: IOCSeverity;
    threatType?: string;
    confidence?: number;
    sources?: number;
    firstSeenAt?: string;
    lastSeenAt?: string;
  };
  confidence?: number;
  enrichment?: Record<string, unknown> & { virustotal?: VirusTotalEnrichment };
  assessment?: IOCAssessment;
}

export interface IOCBulkCheckRequest {
  iocs: IOCCheckRequest[];
}

export interface IOCBulkCheckResponse {
  results: IOCCheckResponse[];
  summary: {
    total: number;
    found: number;
    notFound: number;
    malicious?: number;
    suspicious?: number;
    clean?: number;
    unknown?: number;
  };
}

export interface IOCSearchParams {
  iocType?: string;
  severity?: IOCSeverity;
  threatType?: string;
  search?: string;
  limit?: number;
  offset?: number;
}

export interface IOCSearchResponse {
  iocs: Array<{
    iocValue: string;
    iocType: string;
    severity: IOCSeverity;
    threatType?: string;
    confidence?: number;
    blocked?: boolean;
    firstSeenAt?: string;
    lastSeenAt?: string;
  }>;
  total: number;
  limit: number;
  offset: number;
}

export interface IOCReportRequest {
  iocType: IOCType;
  iocValue: string;
  threatType?: string;
  severity?: IOCSeverity;
  confidence?: number;
  metadata?: Record<string, unknown>;
}

export interface IOCStats {
  total: number;
  blocked?: number;
  byType: Record<string, number>;
  bySeverity: Record<string, number>;
}

function extractApiError(err: unknown, fallback: string): Error {
  const e = err as { response?: { data?: { detail?: string; error?: string } }; message?: string };
  const msg = e?.response?.data?.detail || e?.response?.data?.error || e?.message || fallback;
  return new Error(msg);
}

export async function checkIOC(
  request: IOCCheckRequest,
  enrich = false
): Promise<IOCCheckResponse> {
  try {
    const { data } = await api.post<IOCCheckResponse>('/v1/ioc/check', request, {
      params: { enrich },
      timeout: 15000,
    });
    return data;
  } catch (err) {
    throw extractApiError(err, 'Failed to check IOC');
  }
}

export async function bulkCheckIOC(
  request: IOCBulkCheckRequest
): Promise<IOCBulkCheckResponse> {
  try {
    const { data } = await api.post<IOCBulkCheckResponse>('/v1/ioc/bulk-check', request, {
      timeout: 20000,
    });
    return data;
  } catch (err) {
    throw extractApiError(err, 'Failed to perform bulk IOC check');
  }
}

export async function searchIOCs(params: IOCSearchParams): Promise<IOCSearchResponse> {
  try {
    const { data } = await api.get<IOCSearchResponse>('/v1/ioc/search', {
      params: {
        ...(params.iocType ? { iocType: params.iocType } : {}),
        ...(params.severity ? { severity: params.severity } : {}),
        ...(params.threatType ? { threatType: params.threatType } : {}),
        ...(params.search ? { search: params.search } : {}),
        ...(params.limit !== undefined ? { limit: params.limit } : {}),
        ...(params.offset !== undefined ? { offset: params.offset } : {}),
      },
    });
    return data;
  } catch (err) {
    throw extractApiError(err, 'Unable to search IOCs');
  }
}

export async function reportIOC(request: IOCReportRequest): Promise<unknown> {
  try {
    const { data } = await api.post('/v1/ioc/report', request);
    return data;
  } catch (err) {
    throw extractApiError(err, 'Failed to report IOC');
  }
}

export async function getIOCStats(): Promise<IOCStats> {
  try {
    const { data } = await api.get<IOCStats>('/v1/ioc/stats');
    return data;
  } catch (err) {
    throw extractApiError(err, 'Unable to load IOC statistics');
  }
}

export async function blockIOC(
  iocValue: string,
  iocType?: IOCType,
  threatType?: string
): Promise<{ blocked: boolean; ioc: unknown }> {
  try {
    const { data } = await api.post<{ blocked: boolean; ioc: unknown }>('/v1/ioc/block', {
      iocValue,
      iocType,
      threatType,
    });
    return data;
  } catch (err) {
    throw extractApiError(err, 'Unable to block indicator');
  }
}
