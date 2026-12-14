export type Verdict = 'SAFE' | 'INCONCLUSIVE' | 'SUSPICIOUS' | 'DANGEROUS' | 'FAILURE';
export type SubmissionStatus = 'PENDING' | 'RUNNING' | 'DONE' | 'FAILURE';
export type ArtifactType = 'MAIL' | 'URL' | 'FILE' | 'IP' | 'HASH' | 'IOC';
export type IndicatorKind = 'url' | 'ip' | 'hash' | 'domain';

export interface User {
  id: number;
  name: string;
  email: string;
  role: 'USER' | 'CERT' | 'ADMIN';
  is_cert: boolean;
  is_admin: boolean;
  country: string | null;
  created_at: string;
}

export interface AppConfig {
  org_name: string;
  report_address: string;
  app_name: string;
  version: string;
  virustotal_configured?: boolean;
}

export interface ParsedIndicator {
  raw: string;
  refanged: string;
  kind: IndicatorKind;
  unwrapped_from?: string | null;
}

export interface AnalysisReport {
  id: number;
  submission_id: number;
  artifact_id: number | null;
  indicator_value: string;
  indicator_kind: string; // 'Hash' | 'URL' | 'IP address' | 'Email' | 'File' | 'Domain'
  analyzer_name: string;
  analyzer_title: string; // e.g., 'Hash check'
  tier: number;
  verdict: 'malicious' | 'suspicious' | 'clean' | 'inconclusive';
  risk_label?: 'High risk' | 'Needs attention' | 'Clean' | 'No detections' | 'Unknown';
  counted: boolean;
  status: 'SUCCESS' | 'ERROR' | 'UNAVAILABLE';
  confidence: number;
  note: string;
  evidence: Record<string, unknown>;
}

export interface CommentItem {
  id: number;
  author_name: string;
  author_email: string;
  is_internal: boolean;
  body: string;
  created_at: string;
}

export interface Submission {
  id: number;
  verdict: Verdict;
  status: SubmissionStatus;
  artifact_display: string;
  type: ArtifactType;
  date: string; // ISO string
  tests_count: number;
  reports_count: number;
  score: number; // 0..10
  confidence: number; // 0..100
  user_email: string;
  user_name: string;
  context?: string | null;
  channel?: string;
  ai_classifier?: {
    label: string; // 'Phishing' | 'Benign' | 'Spam'
    score: number;
    confidence: number;
    category: string;
  };
  indicators?: ParsedIndicator[];
  reports?: AnalysisReport[];
  comments?: CommentItem[];
  raw_payload?: Record<string, unknown>;
}

export interface DashboardStats {
  totalUsers: number;
  totalUrlsScanned: number;
  safeUrls: number;
  suspiciousUrls: number;
  dangerousUrls: number;
  todaysScans: number;
  weeklyScans: number;
  totalThreats: number;
  emailsScanned: number;
  credentialsScanned: number;
  filesScanned: number;
  transfersScanned: number;
  smsScanned: number;
  urlsAnalyzed: number;
  suspiciousCases: number;
  safeResults: number;
  totalScans: number;
  activeSessions: number;
}

export interface DashboardData {
  stats?: DashboardStats;
  month: number;
  year: number;
  month_label: string;
  scope: string;
  has_country: boolean;
  reports_total: number;
  prev_reports_total: number;
  reports_delta: number;
  reports_delta_pct: number;
  weekly_sparkline: { week: string; count: number }[];
  dangerous_total: number;
  dangerous_pct_of_verdict: number;
  prev_dangerous_total: number;
  dangerous_delta: number;
  dangerous_delta_pct: number;
  reporters_total: number;
  new_accounts_month: number;
  outcomes_total_with_verdict: number;
  outcomes: {
    safe: { count: number; pct: number };
    inconclusive: { count: number; pct: number };
    suspicious: { count: number; pct: number };
    dangerous: { count: number; pct: number };
    failure: { count: number; pct: number };
  };
  in_progress: number;
  reported_breakdown: {
    emails: number;
    files: number;
    urls: number;
    ips: number;
    hashes: number;
    ioc_groups: number;
  };
}

export type ModelMetricsModality = 'all' | 'url' | 'email' | 'sms' | 'script';

export interface FeatureImportanceItem {
  feature: string;
  label: string;
  importance: number;
  category: 'URL' | 'NLP' | 'Script' | 'Fusion';
}

export interface ModalityPerformanceItem {
  modality: 'url' | 'email' | 'sms' | 'script';
  label: string;
  samples: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1Score: number;
  avgLatencyMs: number;
}

export interface ThresholdSweepPoint {
  threshold: number;
  accuracy: number;
  balancedAccuracy: number;
  precision: number;
  recall: number;
  f1Score: number;
  fpr: number;
  fnr: number;
  confusionMatrix: {
    trueNegative: number;
    falsePositive: number;
    falseNegative: number;
    truePositive: number;
  };
}

export interface ModelMetricsPayload {
  modality: ModelMetricsModality;
  accuracy: number;
  balancedAccuracy: number;
  precision: number;
  recall: number;
  f1Score: number;
  evaluatedSamples: number;
  avgLatencyMs: number;
  confusionMatrix: {
    trueNegative: number;
    falsePositive: number;
    falseNegative: number;
    truePositive: number;
  };
  featureImportances: FeatureImportanceItem[];
  modalityBreakdown: ModalityPerformanceItem[];
  thresholdSweep?: ThresholdSweepPoint[];
  model: {
    algorithm: string;
    fusionAlpha: number;
    decisionThreshold: number;
    featureCount: number;
    activeAnalyzers: string[];
    evaluatedAt: string;
  };
  training: {
    policy: string;
    promoted: boolean;
    baselineF1: number;
    candidateMetrics: {
      accuracy: number;
      precision: number;
      recall: number;
      f1Score: number;
    };
    decisionThreshold: number;
  };
}


