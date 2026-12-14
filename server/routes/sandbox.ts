import { Router, type Request, type Response } from 'express';
import multer from 'multer';
import { getCurrentUser, requireCert, type AuthedRequest } from '../auth.ts';
import { settings } from '../config.ts';
import { broadcastEvent } from '../services/monitoring.ts';
import {
  SANDBOX_PROFILES,
  sandboxEngine,
  type SandboxProfile,
} from '../services/sandboxEngine.ts';
import { store } from '../store.ts';
import type { AnalysisReportRecord, SubmissionRecord } from '../types.ts';

export const sandboxRouter = Router();

const MAX_SAMPLE_BYTES = Math.min(15 * 1024 * 1024, Math.max(settings.maxUploadBytes, 15 * 1024 * 1024));
const MAX_REPORT_BYTES = 2 * 1024 * 1024;

const sampleUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_SAMPLE_BYTES },
});

const reportUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_REPORT_BYTES },
});

const VALID_PROFILES = new Set<SandboxProfile>([
  'windows-10-x64',
  'ubuntu-22-lts',
  'script-detonation',
  'static-triage',
]);

sandboxRouter.get('/api/sandbox/profiles', getCurrentUser, (_req: Request, res: Response) => {
  res.json({ profiles: SANDBOX_PROFILES });
});

sandboxRouter.get('/api/sandbox/samples', getCurrentUser, async (_req: Request, res: Response) => {
  await sandboxEngine.ensureReady();
  res.json({
    samples: sandboxEngine.listSamples(),
    profiles: SANDBOX_PROFILES,
  });
});

sandboxRouter.post('/api/sandbox/samples', getCurrentUser, async (req: Request, res: Response) => {
  await sandboxEngine.ensureReady();
  sampleUpload.single('file')(req, res, async (err: unknown) => {
    if (err) {
      if (typeof err === 'object' && err !== null && 'code' in err && (err as { code?: string }).code === 'LIMIT_FILE_SIZE') {
        res.status(413).json({ detail: `Sample exceeds the ${MAX_SAMPLE_BYTES} byte upload limit.` });
        return;
      }
      res.status(400).json({ detail: err instanceof Error ? err.message : 'Sample upload failed.' });
      return;
    }

    if (!req.file) {
      res.status(400).json({ detail: 'A file upload ("file") is required.' });
      return;
    }

    const authed = req as AuthedRequest;
    const actor = authed.currentUser?.name || authed.currentUser?.email || 'Analyst';

    try {
      const { sample, deduplicated } = sandboxEngine.uploadSample({
        filename: req.file.originalname,
        buffer: req.file.buffer,
        mimeType: req.file.mimetype,
        uploadedBy: actor,
      });

      const autoAnalyze = String(req.body?.autoAnalyze ?? 'true').toLowerCase() !== 'false';
      const requestedProfile = String(req.body?.profile || 'windows-10-x64') as SandboxProfile;
      const profile: SandboxProfile = VALID_PROFILES.has(requestedProfile)
        ? requestedProfile
        : 'windows-10-x64';

      let latestRun = sample.runs[0] || null;
      if (autoAnalyze && (!deduplicated || sample.runs.length === 0)) {
        latestRun = await sandboxEngine.runAnalysis(sample.id, { profile });
      }

      const updated = sandboxEngine.getSampleDetail(sample.id) || sample;
      res.status(deduplicated ? 200 : 201).json({
        deduplicated,
        sample: updated,
        latestRun,
      });
    } catch (uploadErr) {
      res.status(400).json({
        detail: uploadErr instanceof Error ? uploadErr.message : 'Unable to ingest sample.',
      });
    }
  });
});

sandboxRouter.get('/api/sandbox/samples/:id', getCurrentUser, async (req: Request, res: Response) => {
  await sandboxEngine.ensureReady();
  const sampleId = String(req.params.id || '');
  const detail = sandboxEngine.getSampleDetail(sampleId);
  if (!detail) {
    res.status(404).json({ detail: 'Sample not found.' });
    return;
  }
  res.json(detail);
});

sandboxRouter.delete('/api/sandbox/samples/:id', getCurrentUser, async (req: Request, res: Response) => {
  await sandboxEngine.ensureReady();
  const sampleId = String(req.params.id || '');
  const removed = sandboxEngine.deleteSample(sampleId);
  if (!removed) {
    res.status(404).json({ detail: 'Sample not found.' });
    return;
  }
  res.json({ deleted: true, id: sampleId });
});

sandboxRouter.post('/api/sandbox/samples/:id/reports', getCurrentUser, async (req: Request, res: Response) => {
  await sandboxEngine.ensureReady();
  const sampleId = String(req.params.id || '');
  const contentType = String(req.headers['content-type'] || '');
  const authed = req as AuthedRequest;
  const actor = authed.currentUser?.name || authed.currentUser?.email || 'Analyst';

  if (contentType.includes('multipart/form-data')) {
    reportUpload.single('file')(req, res, (err: unknown) => {
      if (err) {
        if (typeof err === 'object' && err !== null && 'code' in err && (err as { code?: string }).code === 'LIMIT_FILE_SIZE') {
          res.status(413).json({ detail: `Sandbox report exceeds ${MAX_REPORT_BYTES} byte limit.` });
          return;
        }
        res.status(400).json({ detail: err instanceof Error ? err.message : 'Report upload failed.' });
        return;
      }
      if (!req.file) {
        res.status(400).json({ detail: 'A JSON report file ("file") is required.' });
        return;
      }
      try {
        const report = sandboxEngine.attachSandboxReport({
          sampleId,
          filename: req.file.originalname,
          rawBytes: req.file.buffer,
          uploadedBy: actor,
        });
        res.status(201).json(report);
      } catch (attachErr) {
        const msg = attachErr instanceof Error ? attachErr.message : 'Invalid sandbox report.';
        res.status(msg === 'Sample not found.' ? 404 : 400).json({ detail: msg });
      }
    });
    return;
  }

  try {
    const rawJson =
      typeof req.body === 'string'
        ? req.body
        : JSON.stringify(req.body?.report ?? req.body ?? {});
    const filename =
      typeof req.body?.filename === 'string' && req.body.filename.trim()
        ? req.body.filename.trim()
        : 'sandbox-report.json';
    const report = sandboxEngine.attachSandboxReport({
      sampleId,
      filename,
      rawBytes: Buffer.from(rawJson, 'utf-8'),
      uploadedBy: actor,
    });
    res.status(201).json(report);
  } catch (attachErr) {
    const msg = attachErr instanceof Error ? attachErr.message : 'Invalid sandbox report.';
    res.status(msg === 'Sample not found.' ? 404 : 400).json({ detail: msg });
  }
});

sandboxRouter.post(
  '/api/sandbox/samples/:id/reports/:reportId/accept-format',
  requireCert,
  async (req: Request, res: Response) => {
    await sandboxEngine.ensureReady();
    const sampleId = String(req.params.id || '');
    const reportId = String(req.params.reportId || '');
    const declaration = req.body?.declaration;
    if (!declaration || typeof declaration !== 'object' || Array.isArray(declaration)) {
      res.status(400).json({ detail: 'declaration must be a JSON object.' });
      return;
    }
    try {
      const updated = sandboxEngine.acceptSandboxReportFormat(
        sampleId,
        reportId,
        declaration as Record<string, unknown>
      );
      res.json(updated);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to apply format declaration.';
      res.status(msg.includes('not found') ? 404 : 400).json({ detail: msg });
    }
  }
);

sandboxRouter.post('/api/sandbox/samples/:id/analyze', getCurrentUser, async (req: Request, res: Response) => {
  await sandboxEngine.ensureReady();
  const sampleId = String(req.params.id || '');
  const sampleBefore = sandboxEngine.getSampleDetail(sampleId);
  if (!sampleBefore) {
    res.status(404).json({ detail: 'Sample not found.' });
    return;
  }

  const rawProfile = String(req.body?.profile || 'windows-10-x64') as SandboxProfile;
  if (!VALID_PROFILES.has(rawProfile)) {
    res.status(422).json({
      detail: `profile must be one of: ${Array.from(VALID_PROFILES).join(', ')}`,
    });
    return;
  }

  let questions: string[] | undefined;
  if (Array.isArray(req.body?.questions)) {
    questions = req.body.questions.map((q: unknown) => String(q || '').trim()).filter(Boolean);
  } else if (typeof req.body?.questionsText === 'string') {
    questions = req.body.questionsText
      .split(/\r?\n/)
      .map((q: string) => q.trim())
      .filter(Boolean);
  }

  const attachedReportId =
    typeof req.body?.attachedReportId === 'string' && req.body.attachedReportId.trim()
      ? req.body.attachedReportId.trim()
      : undefined;

  if (attachedReportId && !sampleBefore.attachedReports.some((r) => r.id === attachedReportId)) {
    res.status(404).json({ detail: 'Attached sandbox report not found for this sample.' });
    return;
  }

  const staticProvider =
    typeof req.body?.staticProvider === 'string' && req.body.staticProvider.trim()
      ? req.body.staticProvider.trim()
      : undefined;
  const sandboxProvider =
    typeof req.body?.sandboxProvider === 'string' && req.body.sandboxProvider.trim()
      ? req.body.sandboxProvider.trim()
      : undefined;

  try {
    const run = await sandboxEngine.runAnalysis(sampleId, {
      profile: rawProfile,
      staticProvider,
      sandboxProvider,
      questions,
      attachedReportId,
    });

    const authed = req as AuthedRequest;
    const user = authed.currentUser || store.users[0];
    const score10 = Number((run.riskScore / 10).toFixed(1));
    const submission: SubmissionRecord = {
      id: store.nextSubmissionId(),
      user_id: user.id,
      artifact_display: sampleBefore.filename,
      type: 'FILE',
      status: 'DONE',
      verdict: run.verdict,
      score: score10,
      confidence: run.confidence,
      tests_count: Math.max(1, run.evidenceLedger.length),
      channel: 'Sandbox',
      context: `Sandbox run (${rawProfile}) · SHA-256 ${sampleBefore.sha256.slice(0, 12)}...`,
      ai_label: run.verdict,
      ai_score: score10,
      ai_confidence: run.confidence,
      ai_category: run.mitreTechniques[0]?.name || 'Sandbox detonation',
      raw_payload: {
        sampleId: sampleBefore.id,
        runId: run.id,
        profile: rawProfile,
        sha256: sampleBefore.sha256,
      },
      created_at: run.completedAt,
    };
    store.submissions.push(submission);

    const report: AnalysisReportRecord = {
      id: store.nextReportId(),
      submission_id: submission.id,
      artifact_id: null,
      indicator_value: sampleBefore.filename,
      indicator_kind: 'File',
      analyzer_name: 'SamplesSandbox',
      analyzer_title: `Samples Sandbox (${rawProfile})`,
      tier: 2,
      verdict: run.verdict === 'DANGEROUS' ? 'malicious' : run.verdict === 'SUSPICIOUS' ? 'suspicious' : 'clean',
      risk_label:
        run.verdict === 'DANGEROUS' ? 'High risk' : run.verdict === 'SUSPICIOUS' ? 'Needs attention' : 'Clean',
      counted: true,
      status: 'SUCCESS',
      confidence: run.confidence,
      note: run.executiveSummary,
      evidence: {
        sha256: sampleBefore.sha256,
        yaraMatches: run.yaraMatches.map((m) => m.rule),
        mitreTechniques: run.mitreTechniques.map((t) => t.id),
      },
    };
    store.reports.push(report);

    broadcastEvent(
      run.verdict === 'DANGEROUS' ? 'blocked' : run.verdict === 'SUSPICIOUS' ? 'threat_detected' : 'detection',
      {
        id: `evt-sandbox-${run.id}`,
        caseId: submission.id,
        verdict: run.verdict,
        severity: run.severity.toLowerCase() as 'critical' | 'high' | 'medium' | 'low',
        confidenceScore: run.confidence,
        message: `Sandbox (${rawProfile}): ${sampleBefore.filename} → ${run.verdict} (Risk ${run.riskScore}%)`,
        timestamp: run.completedAt,
      }
    );

    const updatedSample = sandboxEngine.getSampleDetail(sampleId)!;
    res.json({ run, sample: updatedSample });
  } catch (runErr) {
    res.status(500).json({
      detail: runErr instanceof Error ? runErr.message : 'Sandbox analysis failed.',
    });
  }
});

sandboxRouter.post('/api/sandbox/samples/:id/ask', getCurrentUser, async (req: Request, res: Response) => {
  await sandboxEngine.ensureReady();
  const sampleId = String(req.params.id || '');
  const question = typeof req.body?.question === 'string' ? req.body.question.trim() : '';
  const runId = typeof req.body?.runId === 'string' && req.body.runId.trim() ? req.body.runId.trim() : undefined;
  if (!question) {
    res.status(400).json({ detail: 'question is required.' });
    return;
  }
  try {
    const answer = sandboxEngine.askFollowUp(sampleId, question, runId);
    res.json(answer);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Unable to answer question.';
    res.status(msg.includes('not found') ? 404 : 400).json({ detail: msg });
  }
});

sandboxRouter.get('/api/sandbox/samples/:id/export', getCurrentUser, async (req: Request, res: Response) => {
  await sandboxEngine.ensureReady();
  const sampleId = String(req.params.id || '');
  const runId = typeof req.query.runId === 'string' ? req.query.runId : undefined;
  const format = String(req.query.format || 'json').toLowerCase();
  const exported = sandboxEngine.exportRun(sampleId, runId);
  if (!exported) {
    res.status(404).json({ detail: 'Sample or sandbox run not found.' });
    return;
  }

  if (format === 'md' || format === 'markdown') {
    res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
    res.setHeader(
      'Content-Disposition',
      `attachment; filename="${exported.sample.filename.replace(/[^A-Za-z0-9._-]/g, '_')}-sandbox.md"`
    );
    res.send(exported.markdown);
    return;
  }

  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader(
    'Content-Disposition',
    `attachment; filename="${exported.sample.filename.replace(/[^A-Za-z0-9._-]/g, '_')}-sandbox.json"`
  );
  res.json(exported.run);
});

sandboxRouter.post('/api/sandbox/rest-mapping/preview', getCurrentUser, async (req: Request, res: Response) => {
  await sandboxEngine.ensureReady();
  const sample = req.body?.sample;
  const mapping = req.body?.mapping;
  if (!sample || typeof sample !== 'object') {
    res.status(400).json({ detail: 'sample must be a parsed JSON object or array.' });
    return;
  }
  if (!mapping || typeof mapping !== 'object' || Array.isArray(mapping)) {
    res.status(400).json({ detail: 'mapping must be a JSON object of JSONPath expressions.' });
    return;
  }
  res.json(sandboxEngine.previewRestMapping(sample, mapping as Record<string, unknown>));
});
