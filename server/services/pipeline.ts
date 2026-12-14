import { store } from '../store.ts';
import type { AnalysisReportRecord, ArtifactRecord, SubmissionRecord } from '../types.ts';
import {
  type AnalyzerResult,
  computeFinalVerdict,
  refreshVirusTotalHashCheck,
  runAIMailAnalyzer,
  runHashLookup,
  runIpReputation,
  runMailHeaderInspector,
  runStaticFileInspector,
  runTextPatternCheck,
  runUrlReputation,
  runYaraRules,
} from './analyzers.ts';
import { broadcastEvent } from './monitoring.ts';

function evaluateSubmissionOutcome(
  submissionType: SubmissionRecord['type'],
  allResults: AnalyzerResult[]
) {
  let { verdict, score, confidence, aiSummary } = computeFinalVerdict(allResults);

  if (submissionType === 'FILE' && verdict === 'INCONCLUSIVE') {
    const checks = new Map(allResults.map((r) => [r.analyzer_name, r]));
    const hashCheck = checks.get('HashLookup');
    const localChecks = [
      checks.get('StaticFileInspector'),
      checks.get('YaraRules'),
      checks.get('TextPatternCheck'),
    ];
    const vtStatus = hashCheck?.evidence?.virustotal_status;
    const hashVerifiedClean = Boolean(
      hashCheck &&
        hashCheck.status === 'SUCCESS' &&
        hashCheck.verdict === 'clean' &&
        vtStatus === 'checked'
    );

    if (
      hashVerifiedClean &&
      localChecks.every((r) => r && r.status === 'SUCCESS') &&
      !allResults.some((r) => r.verdict === 'malicious' || r.verdict === 'suspicious')
    ) {
      verdict = 'SAFE';
      score = 0.0;
      confidence = 0;
      aiSummary = {
        label: 'No detections',
        score: 0.0,
        confidence: 0,
        category: 'VirusTotal and local checks reported no detections; not a guarantee of safety',
      };
    } else if (vtStatus === 'pending') {
      aiSummary = {
        label: 'Scanning',
        score: 0.0,
        confidence: 0,
        category: 'VirusTotal multi-engine scan in progress',
      };
    }
  }

  return { verdict, score, confidence, aiSummary };
}

function applySubmissionOutcome(
  submission: SubmissionRecord,
  allResults: AnalyzerResult[],
  artifacts: ArtifactRecord[]
) {
  const { verdict, score, confidence, aiSummary } = evaluateSubmissionOutcome(
    submission.type,
    allResults
  );

  submission.status = 'DONE';
  submission.verdict = verdict;
  submission.score = score;
  submission.confidence = confidence;
  submission.tests_count = allResults.length;
  submission.ai_label = aiSummary.label;
  submission.ai_score = aiSummary.score;
  submission.ai_confidence = aiSummary.confidence;
  submission.ai_category = aiSummary.category;
  submission.raw_payload = {
    case_id: submission.id,
    type: submission.type,
    verdict,
    score,
    confidence,
    sources: { Verdict: aiSummary.label.toUpperCase() },
    indicators: artifacts.map((a) => a.value),
  };

  return { verdict, score, confidence };
}

const activePolls = new Set<number>();

export async function recheckSubmissionWithVirusTotal(submissionId: number): Promise<boolean> {
  const submission = store.submissions.find((s) => s.id === submissionId);
  if (!submission) return false;

  const subReports = store.reports.filter((r) => r.submission_id === submissionId);
  const hashReport = subReports.find((r) => r.analyzer_name === 'HashLookup');
  if (!hashReport) return false;

  const hash = String(hashReport.evidence?.hash || '');
  const analysisId =
    typeof hashReport.evidence?.vt_analysis_id === 'string'
      ? hashReport.evidence.vt_analysis_id
      : undefined;
  if (!hash) return false;

  const refreshed = await refreshVirusTotalHashCheck({ hash, analysisId });
  if (refreshed.status === 'checked' && refreshed.result) {
    hashReport.verdict = refreshed.result.verdict;
    hashReport.risk_label = refreshed.result.risk_label;
    hashReport.status = refreshed.result.status;
    hashReport.confidence = refreshed.result.confidence;
    hashReport.note = refreshed.result.note;
    hashReport.evidence = refreshed.result.evidence;

    const allResults: AnalyzerResult[] = subReports.map((r) => ({
      analyzer_name: r.analyzer_name,
      analyzer_title: r.analyzer_title,
      tier: r.tier,
      verdict: r.verdict,
      risk_label: r.risk_label,
      counted: r.counted,
      status: r.status,
      confidence: r.confidence,
      note: r.note,
      evidence: r.evidence,
    }));
    const artifacts = store.artifacts.filter((a) => a.submission_id === submissionId);
    const { verdict, confidence } = applySubmissionOutcome(submission, allResults, artifacts);

    const evtType =
      verdict === 'DANGEROUS'
        ? 'blocked'
        : verdict === 'SUSPICIOUS'
          ? 'threat_detected'
          : 'detection';
    const severity =
      verdict === 'DANGEROUS' ? 'critical' : verdict === 'SUSPICIOUS' ? 'high' : 'low';
    broadcastEvent(evtType, {
      id: `evt-vt-${submission.id}-${Date.now()}`,
      caseId: submission.id,
      verdict,
      severity,
      confidenceScore: confidence,
      message: `Case #${submission.id} VirusTotal scan completed: ${submission.artifact_display} → ${verdict} (${refreshed.result.evidence.detections || 'checked'})`,
      timestamp: new Date().toISOString(),
    });
    return true;
  }

  return false;
}

function scheduleVirusTotalPoll(submissionId: number) {
  if (activePolls.has(submissionId)) return;
  activePolls.add(submissionId);

  const delaysMs = [8000, 12000, 15000, 20000, 25000];
  (async () => {
    try {
      for (const delay of delaysMs) {
        await new Promise((r) => setTimeout(r, delay));
        const sub = store.submissions.find((s) => s.id === submissionId);
        if (!sub) return;
        const hashRep = store.reports.find(
          (r) => r.submission_id === submissionId && r.analyzer_name === 'HashLookup'
        );
        if (!hashRep || hashRep.evidence?.virustotal_status !== 'pending') return;
        const done = await recheckSubmissionWithVirusTotal(submissionId);
        if (done) return;
      }
    } finally {
      activePolls.delete(submissionId);
    }
  })().catch(() => {
    activePolls.delete(submissionId);
  });
}

export async function runSubmissionAnalysis(
  submissionId: number,
  extraMeta: Record<string, unknown> = {}
): Promise<void> {
  const submission = store.submissions.find((s) => s.id === submissionId);
  if (!submission) return;

  submission.status = 'RUNNING';
  try {
    const artifacts = store.artifacts.filter((a) => a.submission_id === submissionId);
    const resultsWithArtifact: Array<{
      art: ArtifactRecord;
      kindLabel: string;
      val: string;
      res: AnalyzerResult;
    }> = [];

    for (const art of artifacts) {
      const payload: Record<string, unknown> = { value: art.value, ...extraMeta };
      let resList: AnalyzerResult[] = [];
      let kindLabel = 'File';

      if (art.kind === 'url' || art.kind === 'domain') {
        resList = [await runUrlReputation(payload)];
        kindLabel = 'URL';
      } else if (art.kind === 'hash') {
        resList = [await runHashLookup(payload)];
        kindLabel = 'Hash';
      } else if (art.kind === 'ip') {
        resList = [await runIpReputation(payload)];
        kindLabel = 'IP address';
      } else if (art.kind === 'email') {
        resList = [
          runAIMailAnalyzer(payload),
          runMailHeaderInspector(payload),
          runYaraRules(payload),
          runTextPatternCheck(payload),
        ];
        const urls = Array.isArray(extraMeta.urls) ? (extraMeta.urls as string[]) : [];
        for (const u of urls.slice(0, 2)) {
          resList.push(await runUrlReputation({ value: u }));
        }
        kindLabel = 'Email';
      } else {
        resList = [
          runStaticFileInspector(payload),
          runYaraRules(payload),
          runTextPatternCheck(payload),
          await runHashLookup({
            value: String(extraMeta.sha256 || ''),
            md5: extraMeta.md5,
            sha1: extraMeta.sha1,
            sha256: extraMeta.sha256,
            filename: extraMeta.filename,
            file_bytes: extraMeta.file_bytes,
          }),
        ];
        kindLabel = 'File';
      }

      for (const r of resList) {
        resultsWithArtifact.push({ art, kindLabel, val: art.value, res: r });
      }
    }

    const allResults = resultsWithArtifact.map((item) => item.res);

    for (const item of resultsWithArtifact) {
      const report: AnalysisReportRecord = {
        id: store.nextReportId(),
        submission_id: submission.id,
        artifact_id: item.art.id,
        indicator_value: item.val,
        indicator_kind: item.kindLabel,
        analyzer_name: item.res.analyzer_name,
        analyzer_title: item.res.analyzer_title,
        tier: item.res.tier,
        verdict: item.res.verdict,
        risk_label: item.res.risk_label,
        counted: item.res.counted,
        status: item.res.status,
        confidence: item.res.confidence,
        note: item.res.note,
        evidence: item.res.evidence,
      };
      store.reports.push(report);
    }

    const { verdict, score, confidence } = applySubmissionOutcome(
      submission,
      allResults,
      artifacts
    );

    const hashCheck = allResults.find((r) => r.analyzer_name === 'HashLookup');
    if (hashCheck?.evidence?.virustotal_status === 'pending') {
      scheduleVirusTotalPoll(submission.id);
    }

    const evtType =
      verdict === 'DANGEROUS'
        ? 'blocked'
        : verdict === 'SUSPICIOUS'
          ? 'threat_detected'
          : submission.type === 'URL'
            ? 'url_analyzed'
            : submission.type === 'MAIL'
              ? 'email_analyzed'
              : 'detection';
    const severity =
      verdict === 'DANGEROUS'
        ? 'critical'
        : verdict === 'SUSPICIOUS'
          ? 'high'
          : 'low';
    broadcastEvent(evtType, {
      id: `evt-sub-${submission.id}`,
      caseId: submission.id,
      verdict,
      severity,
      confidenceScore: confidence,
      url: submission.type === 'URL' ? submission.artifact_display : undefined,
      message: `Case #${submission.id} (${submission.type}): ${submission.artifact_display} → ${verdict} (${allResults.length} checks, score ${score}/10)`,
      timestamp: new Date().toISOString(),
    });
  } catch {
    submission.status = 'FAILURE';
    submission.verdict = 'FAILURE';
  }
}
