import { api } from './client';
import { isAxiosError } from 'axios';

export function sandboxError(err: unknown, fallback: string): string {
  if (isAxiosError(err)) {
    if (err.response?.status === 401) return 'Your session expired. Sign in again and reopen Samples Sandbox.';
    if (err.code === 'ECONNABORTED' || err.code === 'ETIMEDOUT') {
      return 'The request timed out. Refresh the sample to check whether the run completed before trying again.';
    }
    const message = err.response?.data?.detail ?? err.response?.data?.error;
    if (typeof message === 'string' && message.trim()) return message;
    if (!err.response) return 'Cannot reach the sandbox server. Check that the website is running and retry.';
  }
  return err instanceof Error ? err.message : fallback;
}

export type SandboxProfile =
  | 'windows-10-x64'
  | 'ubuntu-22-lts'
  | 'script-detonation'
  | 'static-triage';

export type SandboxVerdict = 'DANGEROUS' | 'SUSPICIOUS' | 'SAFE';
export type SandboxSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export interface SandboxProfileOption {
  id: SandboxProfile;
  label: string;
  description: string;
}

export interface SandboxProcessEvent {
  pid: number;
  ppid: number;
  image: string;
  commandLine: string;
  integrity: 'System' | 'High' | 'Medium' | 'Low';
  outcome: 'Terminated' | 'Monitored' | 'Blocked';
  suspicious: boolean;
  evidenceId: string;
}

export interface SandboxFileOperation {
  action: 'READ' | 'WRITE' | 'DROP' | 'EXECUTE' | 'MODIFY';
  path: string;
  details: string;
  suspicious: boolean;
  evidenceId: string;
}

export interface SandboxRegistryOperation {
  action: 'QUERY' | 'SET_VALUE' | 'CREATE_KEY';
  key: string;
  value: string;
  suspicious: boolean;
  evidenceId: string;
}

export interface SandboxNetworkIndicator {
  indicator: string;
  kind: 'URL' | 'DOMAIN' | 'IP';
  protocol: string;
  verdict: 'malicious' | 'suspicious' | 'clean' | 'inconclusive';
  confidence: number;
  note: string;
  evidenceId: string;
}

export interface SandboxMitreTechnique {
  id: string;
  tactic: string;
  name: string;
  reason: string;
  evidenceId: string;
}

export interface SandboxEvidenceItem {
  id: string;
  tool: string;
  category: 'HASH' | 'YARA' | 'STATIC' | 'NETWORK' | 'SCRIPT' | 'BEHAVIOR' | 'EXTERNAL_REPORT';
  title: string;
  detail: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  rawSnippet?: string;
}

export interface SandboxExtractedStrings {
  urls: string[];
  ips: string[];
  domains: string[];
  commands: string[];
  pathsAndRegistry: string[];
  printableSample: string[];
  totalExtracted: number;
}

export interface SandboxQuestionAnswer {
  question: string;
  answer: string;
  assessment: 'CONFIRMED' | 'SUSPECTED' | 'NOT_OBSERVED';
  evidenceIds: string[];
}

export interface ReportFormatProposalField {
  value: unknown;
  evidence: string[];
  confidence: 'high' | 'medium' | 'low';
  requires?: string[];
}

export interface ReportFormatProposal {
  v: number;
  fields: Record<string, ReportFormatProposalField>;
  declaration?: Record<string, unknown>;
  failed?: string;
  notes?: string[];
}

export interface AttachedSandboxReport {
  id: string;
  sampleId: string;
  filename: string;
  format: 'cape' | 'cuckoo' | 'anyrun' | 'generic-sandbox' | 'unread';
  taskId: string;
  targetSha256: string | null;
  hashMismatch: boolean;
  warning?: string;
  proposal?: ReportFormatProposal | null;
  uploadedAt: string;
  uploadedBy: string;
  signatureCount: number;
  signatures: Array<{ name: string; severity: string; description: string }>;
  processes: Array<{ pid: number; ppid: number; name: string; commandLine: string }>;
  networkHosts: string[];
  droppedFiles: string[];
}

export interface SandboxAgentRosterEntry {
  key: string;
  name: string;
  role: string;
  messageCount: number;
  toolCount: number;
  status: 'done' | 'warn' | 'idle';
}

export interface SandboxDiscussionEvent {
  id: string;
  round: 'Opening' | 'Round 1' | 'Synthesis';
  kind: 'message' | 'tool_call' | 'notice' | 'failure';
  agentKey: string;
  agentName: string;
  roleLabel: string;
  summary: string;
  claims: Array<{ text: string; evidenceIds: string[] }>;
  fullReport: string;
  confidence: number;
  timestamp: string;
  status?: 'ok' | 'failed';
}

export interface SandboxDebate {
  outcome: string;
  consensusVerdict: SandboxVerdict;
  rounds: Array<{
    round: number;
    title: string;
    mediatorReading: string;
    points: Array<{
      targetAgent: string;
      point: string;
      status: 'corroborated' | 'uncorroborated' | 'revised';
      evidenceIds: string[];
    }>;
  }>;
  agentReports: Array<{
    agentKey: string;
    agentName: string;
    confidence: number;
    summary: string;
    evidenceIds: string[];
  }>;
}

export interface SandboxYaraMatchWithSample {
  rule: string;
  tags: string[];
  description: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  verdict: 'malicious' | 'suspicious';
  confidence: number;
  matchedStrings: string[];
  matchedBy?: Array<'strings' | 'sha256' | 'YARA'>;
  sampleStrings?: Array<{ identifier: string; offset: number | null }>;
  sampleMatchDetail?: string;
}

export interface SandboxStaticImport {
  dll: string;
  function: string;
  risk: 'HIGH' | 'MEDIUM' | 'LOW';
  evidenceId?: string;
}

export interface SandboxKeyFinding {
  text: string;
  evidenceIds: string[];
  basis: 'Corroborated' | 'Static' | 'Dynamic' | 'Network';
  techniqueIds: string[];
}

export interface SandboxDefensiveRecommendation {
  category: 'edr_hunting' | 'firewall' | 'registry_hardening' | 'gpo' | 'patching' | 'user_awareness' | 'other';
  action: string;
  rationale: string;
  priority: 'P0' | 'P1' | 'P2';
  techniqueId?: string;
  detection?: string;
}

export interface SandboxPipelineStage {
  key: string;
  label: string;
  kind: 'analysis' | 'debate' | 'verdict' | 'report';
  ran: boolean;
  reason: string;
  agents: string[];
  durationMs: number;
}

export interface SandboxPESection {
  name: string;
  virtualAddress: string;
  virtualSize: number;
  rawSize: number;
  entropy: number;
  characteristics: string;
  suspicious: boolean;
}

export interface SandboxStaticExport {
  name: string;
  ordinal: number;
  rva: string;
}

export interface SandboxEmbeddedResource {
  type: string;
  location: string;
  size: number;
  entropy: number;
  sha256: string;
  carved: boolean;
}

export interface SandboxDecodedConfig {
  key: string;
  value: string;
  howObtained: string;
  evidenceIds: string[];
}

export interface SandboxCallMapFunction {
  address: string;
  offset: string;
  names: string[];
  read: boolean;
  listedIn: string[];
  calls: string[];
  calledBy: string[];
}

export interface SandboxCallMap {
  imageBase: string | null;
  roots: string[];
  functions: SandboxCallMapFunction[];
}

export interface SandboxSignatureEvent {
  name: string;
  description: string;
  severity: number;
  techniqueIds: string[];
  marks: string[];
  evidenceId: string;
}

export interface SandboxGeneratedRule {
  kind: 'yara' | 'sigma' | 'suricata' | 'snort';
  name: string;
  body: string;
  autoGenerated: boolean;
  matchesSample: boolean | null;
  matchDetail: string;
  sourceEvidence: string[];
  compileError: string | null;
}

export interface SandboxStixBundle {
  type: 'bundle';
  id: string;
  objects: Array<Record<string, unknown>>;
}

export interface RestMappingChannelResult {
  matched: number;
  kept: number;
  dropped: number;
  truncated: boolean;
  error?: string;
}

export interface RestMappingPreview {
  target_sha256: string | null;
  channels: Record<string, RestMappingChannelResult>;
}

export interface SandboxAnalysisRun {
  id: string;
  sampleId: string;
  profile: SandboxProfile;
  staticProvider?: string;
  sandboxProvider?: string;
  status: 'COMPLETED';
  startedAt: string;
  completedAt: string;
  durationMs: number;
  verdict: SandboxVerdict;
  riskScore: number;
  confidence: number;
  severity: SandboxSeverity;
  family: string;
  familyDescription: string;
  tactics: string[];
  executiveSummary: string;
  keyFindings?: SandboxKeyFinding[];
  recommendations?: SandboxDefensiveRecommendation[];
  pipelineStages?: SandboxPipelineStage[];
  hashes: {
    md5: string;
    sha1: string;
    sha256: string;
    sha512?: string;
  };
  entropy: {
    value: number;
    classification: string;
  };
  magicBytes?: string;
  architecture?: string | null;
  packerHint?: string | null;
  staticImports?: SandboxStaticImport[];
  staticSections?: SandboxPESection[];
  staticExports?: SandboxStaticExport[];
  embeddedResources?: SandboxEmbeddedResource[];
  apiCapabilities?: Record<string, number>;
  decodedConfig?: SandboxDecodedConfig[];
  callMap?: SandboxCallMap;
  yaraMatches: SandboxYaraMatchWithSample[];
  hashLookups: Array<{
    algorithm: 'MD5' | 'SHA1' | 'SHA256';
    hash: string;
    verdict: 'malicious' | 'suspicious' | 'clean' | 'inconclusive';
    confidence: number;
    note: string;
    source: string;
  }>;
  extractedStrings: SandboxExtractedStrings;
  hexPreview: string[];
  processes: SandboxProcessEvent[];
  fileOperations: SandboxFileOperation[];
  registryOperations: SandboxRegistryOperation[];
  sandboxSignatures?: SandboxSignatureEvent[];
  networkIndicators: SandboxNetworkIndicator[];
  mitreTechniques: SandboxMitreTechnique[];
  generatedRules?: SandboxGeneratedRule[];
  stixBundle?: SandboxStixBundle;
  evidenceLedger: SandboxEvidenceItem[];
  qaResults: SandboxQuestionAnswer[];
  agentRoster: SandboxAgentRosterEntry[];
  discussionEvents: SandboxDiscussionEvent[];
  debate: SandboxDebate;
  attachedReportSummary: {
    reportId: string;
    filename: string;
    format: string;
    taskId: string;
    hashMismatch: boolean;
    targetSha256: string | null;
    signatureCount: number;
  } | null;
}

export interface SandboxSampleSummary {
  id: string;
  filename: string;
  sha256: string;
  sha512?: string;
  sha1: string;
  md5: string;
  sizeBytes: number;
  mimeType: string;
  magicType: string;
  magicBytes?: string;
  architecture?: string | null;
  extension: string;
  extensionMismatch: boolean;
  doubleExtension: boolean;
  entropy: number;
  isSeeded: boolean;
  uploadedAt: string;
  uploadedBy: string;
  runsCount: number;
  attachedReportsCount: number;
  latestRun: {
    id: string;
    profile: SandboxProfile;
    verdict: SandboxVerdict;
    riskScore: number;
    severity: SandboxSeverity;
    family: string;
    completedAt: string;
    yaraCount: number;
    mitreCount: number;
  } | null;
}

export interface SandboxSampleDetail extends SandboxSampleSummary {
  attachedReports: AttachedSandboxReport[];
  runs: SandboxAnalysisRun[];
}

export async function apiListSandboxSamples(): Promise<{
  samples: SandboxSampleSummary[];
  profiles: SandboxProfileOption[];
}> {
  const { data } = await api.get('/sandbox/samples');
  return data;
}

export async function apiGetSandboxSample(id: string): Promise<SandboxSampleDetail> {
  const { data } = await api.get(`/sandbox/samples/${encodeURIComponent(id)}`, { timeout: 60000 });
  if (data?.id !== id || !Array.isArray(data.runs)) {
    throw new Error('The server returned incomplete sample details. Refresh the sample list.');
  }
  return data;
}

export async function apiUploadSandboxSample(
  file: File,
  profile: SandboxProfile = 'windows-10-x64',
  autoAnalyze = true
): Promise<{
  deduplicated: boolean;
  sample: SandboxSampleDetail;
  latestRun: SandboxAnalysisRun | null;
}> {
  const chunkSize = 2 * 1024 * 1024;
  if (file.size > chunkSize) {
    const bytes = new Uint8Array(await file.arrayBuffer());
    const totalChunks = Math.ceil(bytes.byteLength / chunkSize);
    const uploadId = crypto.randomUUID();
    for (let chunkIndex = 0; chunkIndex < totalChunks; chunkIndex += 1) {
      const chunk = bytes.subarray(chunkIndex * chunkSize, (chunkIndex + 1) * chunkSize);
      let binary = '';
      const blockSize = 0x8000;
      for (let offset = 0; offset < chunk.length; offset += blockSize) {
        binary += String.fromCharCode(...chunk.subarray(offset, offset + blockSize));
      }
      const dataBase64 = btoa(binary);
      const { data } = await api.post('/sandbox/samples/upload-chunk', {
        uploadId,
        filename: file.name,
        profile,
        autoAnalyze,
        chunkIndex,
        totalChunks,
        dataBase64,
      }, { timeout: 60000 });
      if (chunkIndex === totalChunks - 1) return data;
    }
  }

  const form = new FormData();
  form.append('file', file);
  form.append('profile', profile);
  form.append('autoAnalyze', String(autoAnalyze));
  const { data } = await api.post('/sandbox/samples', form, { timeout: 60000 });
  return data;
}

export async function apiDeleteSandboxSample(id: string): Promise<{ deleted: boolean; id: string }> {
  const { data } = await api.delete(`/sandbox/samples/${encodeURIComponent(id)}`);
  return data;
}

export async function apiAttachSandboxReport(
  sampleId: string,
  file: File
): Promise<AttachedSandboxReport> {
  const form = new FormData();
  form.append('file', file);
  const { data } = await api.post(`/sandbox/samples/${encodeURIComponent(sampleId)}/reports`, form, {
    timeout: 30000,
  });
  return data;
}

export async function apiAcceptSandboxReportFormat(
  sampleId: string,
  reportId: string,
  declaration: Record<string, unknown>
): Promise<AttachedSandboxReport> {
  const { data } = await api.post(
    `/sandbox/samples/${encodeURIComponent(sampleId)}/reports/${encodeURIComponent(reportId)}/accept-format`,
    { declaration }
  );
  return data;
}

export async function apiRunSandboxAnalysis(
  sampleId: string,
  payload: {
    profile: SandboxProfile;
    staticProvider?: string;
    sandboxProvider?: string;
    questions?: string[];
    attachedReportId?: string;
  }
): Promise<{ run: SandboxAnalysisRun; sample: SandboxSampleDetail }> {
  const { data } = await api.post(
    `/sandbox/samples/${encodeURIComponent(sampleId)}/analyze`,
    payload,
    { timeout: 60000 }
  );
  if (data?.sample?.id !== sampleId || !data.run?.id || !Array.isArray(data.sample.runs)
      || !data.sample.runs.some((run: SandboxAnalysisRun) => run.id === data.run.id)) {
    throw new Error('The server returned an incomplete report. Refresh the sample to check its run history.');
  }
  return data;
}

export async function apiAskSandboxQuestion(
  sampleId: string,
  question: string,
  runId?: string
): Promise<SandboxQuestionAnswer> {
  const { data } = await api.post(`/sandbox/samples/${encodeURIComponent(sampleId)}/ask`, {
    question,
    runId,
  });
  return data;
}

export async function apiExportSandboxRun(
  sampleId: string,
  runId: string,
  format: 'json' | 'md'
): Promise<Blob> {
  const { data } = await api.get(`/sandbox/samples/${encodeURIComponent(sampleId)}/export`, {
    params: { runId, format },
    responseType: 'blob',
  });
  return data;
}

export async function apiPreviewRestSandboxMapping(
  sample: unknown,
  mapping: Record<string, string>
): Promise<RestMappingPreview> {
  const { data } = await api.post('/sandbox/rest-mapping/preview', { sample, mapping });
  return data;
}
