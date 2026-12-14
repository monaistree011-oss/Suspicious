import { store } from '../store.ts';
import type { AnalysisReportRecord, ArtifactType, SubmissionRecord, Verdict } from '../types.ts';

interface PipelineReportLike {
  source?: string;
  tier?: number;
  verdict?: 'malicious' | 'suspicious' | 'clean' | 'inconclusive';
  risk_label?: string;
  counted?: boolean;
  confidence?: number;
  note?: string;
  evidence?: Record<string, unknown>;
}

export interface RecordDetectionSubmissionParams {
  userId?: number | null;
  mode: string;
  inputText?: string;
  filename?: string | null;
  verdict: Verdict;
  phishingScore: number;
  extractedUrl?: string | null;
  ocrText?: string | null;
  signals?: string[];
  reports?: PipelineReportLike[];
  provider?: string;
  model?: string;
  explanation?: string;
}

function normalizeFirstLine(raw?: string | null, maxLen = 120): string {
  if (!raw) return '';
  const line = raw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .find(Boolean);
  if (!line) return '';
  return line.length > maxLen ? `${line.slice(0, maxLen - 1)}…` : line;
}

function mapModeToTypeAndChannel(
  mode: string,
  hasFilename: boolean,
  hasExtractedUrl: boolean,
  inputText: string
): { type: ArtifactType; channel: string } {
  const m = mode.toLowerCase();
  if (m === 'urls' || m === 'url' || m === 'url_check') {
    return { type: 'URL', channel: 'Detection' };
  }
  if (m === 'emails') {
    return { type: 'MAIL', channel: 'Detection' };
  }
  if (m === 'images' || m === 'image' || m === 'image_check') {
    return { type: 'FILE', channel: 'OCR' };
  }
  if (m === 'script') {
    return { type: 'FILE', channel: 'Script' };
  }
  if (hasFilename) {
    return { type: 'FILE', channel: 'OCR' };
  }
  if (hasExtractedUrl && (!inputText.trim() || inputText.trim().split(/\s+/).length <= 2)) {
    return { type: 'URL', channel: 'Detection' };
  }
  return { type: 'IOC', channel: 'Detection' };
}

function buildArtifactDisplay(params: {
  mode: string;
  inputText: string;
  filename?: string | null;
  extractedUrl?: string | null;
  ocrText?: string | null;
}): string {
  const m = params.mode.toLowerCase();
  if (m === 'emails') {
    const subjMatch = params.inputText.match(/^subject:\s*(.+)$/im);
    if (subjMatch?.[1]?.trim()) {
      return normalizeFirstLine(subjMatch[1], 120);
    }
  }
  if (m === 'urls' || m === 'url' || m === 'url_check') {
    return normalizeFirstLine(params.extractedUrl || params.inputText, 140) || 'URL check';
  }
  if (m === 'images' || m === 'image' || m === 'image_check') {
    if (params.filename?.trim()) return normalizeFirstLine(params.filename, 120);
    if (params.ocrText?.trim()) return normalizeFirstLine(params.ocrText, 120);
    return 'Screenshot upload';
  }
  return (
    normalizeFirstLine(params.inputText, 120) ||
    normalizeFirstLine(params.filename, 120) ||
    normalizeFirstLine(params.extractedUrl, 140) ||
    'Detection scan'
  );
}

export function recordDetectionSubmission(params: RecordDetectionSubmissionParams) {
  if (!params.userId) return null;
  const user = store.users.find((u) => u.id === params.userId);
  if (!user) return null;

  const inputText = params.inputText || '';
  const { type, channel } = mapModeToTypeAndChannel(
    params.mode,
    Boolean(params.filename),
    Boolean(params.extractedUrl),
    inputText
  );
  const artifactDisplay = buildArtifactDisplay({
    mode: params.mode,
    inputText,
    filename: params.filename,
    extractedUrl: params.extractedUrl,
    ocrText: params.ocrText,
  });

  const clampedProb = Math.max(0, Math.min(1, Number(params.phishingScore) || 0));
  const score10 = Number((clampedProb * 10).toFixed(1));
  const confidence = Math.round(Math.max(clampedProb, 1 - clampedProb) * 100);
  const signals = Array.isArray(params.signals) ? params.signals : [];
  const reportsList = Array.isArray(params.reports) ? params.reports : [];

  const submission: SubmissionRecord = {
    id: store.nextSubmissionId(),
    user_id: user.id,
    artifact_display: artifactDisplay,
    type,
    status: 'DONE',
    verdict: params.verdict,
    score: score10,
    confidence,
    tests_count: Math.max(1, reportsList.length || signals.length || 1),
    channel,
    context: params.provider && params.model ? `${params.provider} (${params.model})` : 'Detection scanner',
    ai_label: params.verdict === 'DANGEROUS' ? 'Phishing' : params.verdict === 'SUSPICIOUS' ? 'Suspicious' : params.verdict === 'SAFE' ? 'Benign' : 'Inconclusive',
    ai_score: score10,
    ai_confidence: confidence,
    ai_category: `${channel} · ${params.mode}`,
    raw_payload: {
      mode: params.mode,
      provider: params.provider,
      model: params.model,
      verdict: params.verdict,
      phishing_score: clampedProb,
      extracted_url: params.extractedUrl || null,
      signals,
      explanation: params.explanation || null,
    },
    created_at: new Date().toISOString(),
  };

  store.submissions.push(submission);

  const primaryArtifact = {
    id: store.nextArtifactId(),
    submission_id: submission.id,
    kind: type === 'MAIL' ? 'email' : type === 'FILE' ? 'file' : type === 'URL' ? 'url' : 'text',
    value: artifactDisplay,
    raw_value: inputText.slice(0, 500) || artifactDisplay,
  };
  store.artifacts.push(primaryArtifact);

  if (params.extractedUrl && params.extractedUrl !== artifactDisplay) {
    store.artifacts.push({
      id: store.nextArtifactId(),
      submission_id: submission.id,
      kind: 'url',
      value: params.extractedUrl,
      raw_value: params.extractedUrl,
    });
  }

  if (reportsList.length > 0) {
    for (const r of reportsList) {
      const reportVerdict = r.verdict || (params.verdict === 'DANGEROUS' ? 'malicious' : params.verdict === 'SUSPICIOUS' ? 'suspicious' : params.verdict === 'SAFE' ? 'clean' : 'inconclusive');
      const reportRecord: AnalysisReportRecord = {
        id: store.nextReportId(),
        submission_id: submission.id,
        artifact_id: primaryArtifact.id,
        indicator_value: params.extractedUrl || artifactDisplay,
        indicator_kind: type === 'MAIL' ? 'Email' : type === 'FILE' ? 'File' : type === 'URL' ? 'URL' : 'Content',
        analyzer_name: r.source || 'MultimodalFusion',
        analyzer_title: r.source || 'Multimodal Threat Fusion',
        tier: r.tier ?? 1,
        verdict: reportVerdict,
        risk_label:
          (r.risk_label as AnalysisReportRecord['risk_label']) ||
          (reportVerdict === 'malicious'
            ? 'High risk'
            : reportVerdict === 'suspicious'
              ? 'Needs attention'
              : reportVerdict === 'clean'
                ? 'Clean'
                : 'Unknown'),
        counted: r.counted ?? true,
        status: 'SUCCESS',
        confidence: r.confidence ?? confidence,
        note: r.note || signals[0] || params.explanation?.slice(0, 140) || 'Automated threat inspection',
        evidence: r.evidence || {},
      };
      store.reports.push(reportRecord);
    }
  } else {
    store.reports.push({
      id: store.nextReportId(),
      submission_id: submission.id,
      artifact_id: primaryArtifact.id,
      indicator_value: params.extractedUrl || artifactDisplay,
      indicator_kind: type === 'MAIL' ? 'Email' : type === 'FILE' ? 'File' : type === 'URL' ? 'URL' : 'Content',
      analyzer_name: params.provider || 'MultimodalFusion',
      analyzer_title: params.model || 'Multimodal Threat Analysis',
      tier: 1,
      verdict:
        params.verdict === 'DANGEROUS'
          ? 'malicious'
          : params.verdict === 'SUSPICIOUS'
            ? 'suspicious'
            : params.verdict === 'SAFE'
              ? 'clean'
              : 'inconclusive',
      risk_label:
        params.verdict === 'DANGEROUS'
          ? 'High risk'
          : params.verdict === 'SUSPICIOUS'
            ? 'Needs attention'
            : params.verdict === 'SAFE'
              ? 'Clean'
              : 'Unknown',
      counted: true,
      status: 'SUCCESS',
      confidence,
      note: signals[0] || params.explanation?.slice(0, 160) || 'Automated threat inspection',
      evidence: { mode: params.mode, phishing_score: clampedProb },
    });
  }

  return {
    id: submission.id,
    verdict: submission.verdict,
    status: submission.status,
    type: submission.type,
    artifact_display: submission.artifact_display,
    date: submission.created_at,
    channel: submission.channel,
  };
}
