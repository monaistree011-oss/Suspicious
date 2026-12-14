import { Router, type Request, type Response } from 'express';
import multer from 'multer';
import { getCurrentUser, type AuthedRequest } from '../auth.ts';
import { settings } from '../config.ts';
import { analyzeFileSecurity } from '../modules/fileSecurity.ts';
import { broadcastEvent } from '../services/monitoring.ts';
import { store } from '../store.ts';
import type { AnalysisReportRecord, ArtifactType, SubmissionRecord, Verdict } from '../types.ts';

export const fileScanRouter = Router();

const MAX_ANALYSIS_FILE_BYTES = settings.maxUploadBytes;

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_ANALYSIS_FILE_BYTES },
});

function mapPredictionToVerdict(prediction: string): Verdict {
  const p = String(prediction || '').toLowerCase();
  if (p === 'dangerous' || p === 'phishing') return 'DANGEROUS';
  if (p === 'suspicious') return 'SUSPICIOUS';
  return 'SAFE';
}

export function recordModuleScan(
  resultPayload: Record<string, any>,
  kindLabel: string,
  req: Request,
  alertTitle: string
) {
  const authed = req as AuthedRequest;
  const user = authed.currentUser || store.users[0];
  const verdict = mapPredictionToVerdict(resultPayload.prediction);
  const riskScore100 = Number(resultPayload.risk_score || 0);
  const score10 = Number((riskScore100 / 10).toFixed(1));
  const confidence = Number(resultPayload.confidence || 75);
  const artifactDisplay = String(resultPayload.url || resultPayload.input || 'uploaded-file');
  const isMail = resultPayload.module === 'email_security';
  const subType: ArtifactType = isMail ? 'MAIL' : 'FILE';
  const context = typeof req.body?.context === 'string' && req.body.context.trim() ? req.body.context.trim() : null;

  const submission: SubmissionRecord = {
    id: store.nextSubmissionId(),
    user_id: user.id,
    artifact_display: artifactDisplay,
    type: subType,
    status: 'DONE',
    verdict,
    score: score10,
    confidence,
    tests_count: Math.max(1, Array.isArray(resultPayload.signals) ? resultPayload.signals.length : 1),
    channel: isMail ? 'Mail' : 'Upload',
    context,
    ai_label: String(resultPayload.prediction || verdict),
    ai_score: score10,
    ai_confidence: confidence,
    ai_category: String(resultPayload.layer3?.threat_type || alertTitle),
    raw_payload: resultPayload,
    created_at: new Date().toISOString(),
  };
  store.submissions.push(submission);

  const artifact = {
    id: store.nextArtifactId(),
    submission_id: submission.id,
    kind: isMail ? 'email' : 'file',
    value: artifactDisplay,
    raw_value: artifactDisplay,
  };
  store.artifacts.push(artifact);

  const explanations: string[] = Array.isArray(resultPayload.layer3?.explanations)
    ? resultPayload.layer3.explanations
    : [];
  const report: AnalysisReportRecord = {
    id: store.nextReportId(),
    submission_id: submission.id,
    artifact_id: artifact.id,
    indicator_value: artifactDisplay,
    indicator_kind: isMail ? 'Email' : kindLabel,
    analyzer_name: isMail ? 'EmailSecurityInspector' : 'FileSecurityInspector',
    analyzer_title: isMail ? 'Email & Transfer Security' : 'File & Transfer Security',
    tier: 1,
    verdict: verdict === 'DANGEROUS' ? 'malicious' : verdict === 'SUSPICIOUS' ? 'suspicious' : 'clean',
    risk_label: verdict === 'DANGEROUS' ? 'High risk' : verdict === 'SUSPICIOUS' ? 'Needs attention' : 'No detections',
    counted: true,
    status: 'SUCCESS',
    confidence,
    note: explanations[0] || String(resultPayload.layer3?.threat_type || alertTitle),
    evidence: resultPayload.layer1 || {},
  };
  store.reports.push(report);

  const evtType = verdict === 'DANGEROUS' ? 'blocked' : verdict === 'SUSPICIOUS' ? 'threat_detected' : isMail ? 'email_analyzed' : 'detection';
  const severity = verdict === 'DANGEROUS' ? 'critical' : verdict === 'SUSPICIOUS' ? 'high' : 'low';
  broadcastEvent(evtType, {
    id: `evt-scan-${submission.id}-${Date.now()}`,
    caseId: submission.id,
    verdict,
    severity,
    confidenceScore: confidence,
    message: `${alertTitle}: ${artifactDisplay} → ${resultPayload.prediction} (Risk ${riskScore100}%)`,
    timestamp: submission.created_at,
  });

  return {
    id: submission.id,
    verdict: submission.verdict,
    status: submission.status,
    type: submission.type,
    artifact_display: submission.artifact_display,
    date: submission.created_at,
  };
}

const handleFile = (req: Request, res: Response) => {
  const contentType = String(req.headers['content-type'] || '');
  if (contentType.includes('multipart/form-data')) {
    upload.single('file')(req, res, async (err: unknown) => {
      if (err) {
        if (typeof err === 'object' && err !== null && 'code' in err && (err as { code?: string }).code === 'LIMIT_FILE_SIZE') {
          res.status(413).json({
            error: `File is larger than the ${MAX_ANALYSIS_FILE_BYTES} byte analysis limit`,
          });
          return;
        }
        res.status(400).json({ error: err instanceof Error ? err.message : 'File upload failed' });
        return;
      }
      if (!req.file) {
        res.status(400).json({ error: 'File field is required' });
        return;
      }
      try {
        const payload = {
          ...(req.body || {}),
          filename: req.file.originalname,
          mimeType: req.file.mimetype,
        };
        const resultPayload = await analyzeFileSecurity(payload, req.file.buffer);
        resultPayload.scan = recordModuleScan(resultPayload, 'File', req, 'File Security Alert');
        res.json(resultPayload);
      } catch (analysisErr) {
        res.status(500).json({ error: analysisErr instanceof Error ? analysisErr.message : 'File analysis failed' });
      }
    });
    return;
  }

  analyzeFileSecurity(req.body || {}, null)
    .then((resultPayload) => {
      resultPayload.scan = recordModuleScan(resultPayload, 'File', req, 'File Security Alert');
      res.json(resultPayload);
    })
    .catch((err) => res.status(500).json({ error: err instanceof Error ? err.message : 'File analysis failed' }));
};

fileScanRouter.post('/api/analyze-file', getCurrentUser, handleFile);
fileScanRouter.post('/api/scan/file', getCurrentUser, handleFile);
