export type Verdict = 'SAFE' | 'INCONCLUSIVE' | 'SUSPICIOUS' | 'DANGEROUS' | 'FAILURE';
export type SubmissionStatus = 'PENDING' | 'RUNNING' | 'DONE' | 'FAILURE';
export type ArtifactType = 'MAIL' | 'URL' | 'FILE' | 'IP' | 'HASH' | 'IOC';
export type MessageClassification = 'Safe' | 'Unwanted' | 'Suspicious' | 'Dangerous';

export interface UserRecord {
  id: number;
  name: string;
  email: string;
  password_hash: string;
  role: 'USER' | 'CERT' | 'ADMIN';
  is_cert: boolean;
  is_admin: boolean;
  country: string | null;
  created_at: string;
}

export interface ArtifactRecord {
  id: number;
  submission_id: number;
  kind: string;
  value: string;
  raw_value: string;
  unwrapped_from?: string | null;
}

export interface AnalysisReportRecord {
  id: number;
  submission_id: number;
  artifact_id: number | null;
  indicator_value: string;
  indicator_kind: string;
  analyzer_name: string;
  analyzer_title: string;
  tier: number;
  verdict: 'malicious' | 'suspicious' | 'clean' | 'inconclusive';
  risk_label: 'High risk' | 'Needs attention' | 'Clean' | 'No detections' | 'Unknown';
  counted: boolean;
  status: 'SUCCESS' | 'ERROR' | 'UNAVAILABLE';
  confidence: number;
  note: string;
  evidence: Record<string, unknown>;
}

export interface CommentRecord {
  id: number;
  submission_id: number;
  user_id: number;
  author_name: string;
  author_email: string;
  is_internal: boolean;
  body: string;
  created_at: string;
}

export interface SubmissionRecord {
  id: number;
  user_id: number;
  artifact_display: string;
  type: ArtifactType;
  status: SubmissionStatus;
  verdict: Verdict;
  score: number;
  confidence: number;
  tests_count: number;
  channel: string;
  context: string | null;
  ai_label: string | null;
  ai_score: number | null;
  ai_confidence: number | null;
  ai_category: string | null;
  raw_payload: Record<string, unknown> | null;
  created_at: string;
}

export interface MessageRecord {
  id: number;
  subject: string;
  sender: string;
  body_text: string;
  source_ref: string | null;
  classification: MessageClassification;
  campaign_name: string | null;
  sent_at: string;
}

export interface ReportedIOCRecord {
  id: number;
  kind: 'url' | 'domain' | 'ip' | 'hash_md5' | 'hash_sha1' | 'hash_sha256' | 'filename' | 'email';
  value: string;
  threat_type: string | null;
  severity: 'low' | 'medium' | 'high' | 'critical';
  confidence: number | null;
  reported_by: number | null;
  created_at: string;
}
