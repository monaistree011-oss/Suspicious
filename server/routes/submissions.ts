import crypto from 'node:crypto';
import { Router } from 'express';
import multer from 'multer';
import { getCurrentUser, type AuthedRequest } from '../auth.ts';
import { parseEmlBytes } from '../services/emlParser.ts';
import { parseIndicators, type ParsedIndicatorItem } from '../services/iocParser.ts';
import { recheckSubmissionWithVirusTotal, runSubmissionAnalysis } from '../services/pipeline.ts';
import { store } from '../store.ts';
import type { ArtifactType, SubmissionRecord } from '../types.ts';

export const submissionsRouter = Router();

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 25 * 1024 * 1024 },
});

export function serializeSubmission(sub: SubmissionRecord) {
  const user = store.users.find((u) => u.id === sub.user_id);
  const subArtifacts = store.artifacts.filter((a) => a.submission_id === sub.id);
  const subReports = store.reports.filter((r) => r.submission_id === sub.id);
  const subComments = store.comments.filter((c) => c.submission_id === sub.id);

  const aiClassifier = sub.ai_label
    ? {
        label: sub.ai_label,
        score: sub.ai_score ?? sub.score,
        confidence: sub.ai_confidence ?? sub.confidence,
        category: sub.ai_category || 'Phishing',
      }
    : undefined;

  return {
    id: sub.id,
    verdict: sub.verdict,
    status: sub.status,
    artifact_display: sub.artifact_display,
    type: sub.type,
    date: sub.created_at,
    tests_count: sub.tests_count,
    reports_count: subReports.length,
    score: sub.score,
    confidence: sub.confidence,
    user_email: user?.email ?? '',
    user_name: user?.name ?? '',
    context: sub.context,
    channel: sub.channel,
    ai_classifier: aiClassifier,
    indicators: subArtifacts.map((a) => ({
      raw: a.raw_value || a.value,
      refanged: a.value,
      kind: a.kind,
      unwrapped_from: a.unwrapped_from ?? null,
    })),
    reports: subReports,
    comments: subComments.map((c) => ({
      id: c.id,
      author_name: c.author_name,
      author_email: c.author_email,
      is_internal: c.is_internal,
      body: c.body,
      created_at: c.created_at,
    })),
    raw_payload: sub.raw_payload,
  };
}

submissionsRouter.get('/api/submissions', getCurrentUser, (req: AuthedRequest, res) => {
  const user = req.currentUser!;
  const search = typeof req.query.search === 'string' ? req.query.search.trim().toLowerCase() : '';
  const limitRaw = Number(req.query.limit);
  const limit = Number.isFinite(limitRaw) && limitRaw > 0 ? limitRaw : undefined;

  let rows = store.submissions
    .filter((s) => s.user_id === user.id)
    .sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at) || b.id - a.id);

  if (search) {
    rows = rows.filter(
      (r) =>
        String(r.id).includes(search) ||
        r.verdict.toLowerCase().includes(search) ||
        r.status.toLowerCase().includes(search) ||
        r.artifact_display.toLowerCase().includes(search) ||
        r.type.toLowerCase().includes(search)
    );
  }

  if (limit) rows = rows.slice(0, limit);
  res.json(rows.map(serializeSubmission));
});

submissionsRouter.post('/api/submissions', getCurrentUser, async (req: AuthedRequest, res) => {
  const user = req.currentUser!;
  const indicatorsText = typeof req.body?.indicators_text === 'string' ? req.body.indicators_text : '';
  const indicatorsArr = Array.isArray(req.body?.indicators) ? req.body.indicators : null;
  const context = typeof req.body?.context === 'string' ? req.body.context : null;

  let parsedItems: ParsedIndicatorItem[] = [];
  if (indicatorsText) {
    parsedItems = parseIndicators(indicatorsText).items;
  } else if (indicatorsArr) {
    const joined = indicatorsArr
      .map((i: { refanged?: string; raw?: string }) => i.refanged || i.raw || '')
      .join('\n');
    parsedItems = parseIndicators(joined).items;
  }

  if (!parsedItems.length) {
    res.status(400).json({ detail: 'No valid public indicators found' });
    return;
  }

  let subType: ArtifactType;
  let display: string;
  if (parsedItems.length === 1) {
    const k = parsedItems[0].kind;
    subType = k === 'ip' ? 'IP' : k === 'hash' ? 'HASH' : 'URL';
    display = parsedItems[0].refanged;
  } else {
    subType = 'IOC';
    display = `${parsedItems.length} indicators`;
  }

  const sub: SubmissionRecord = {
    id: store.nextSubmissionId(),
    user_id: user.id,
    artifact_display: display,
    type: subType,
    status: 'PENDING',
    verdict: 'INCONCLUSIVE',
    score: 0,
    confidence: 0,
    tests_count: 0,
    channel: 'Check',
    context,
    ai_label: null,
    ai_score: null,
    ai_confidence: null,
    ai_category: null,
    raw_payload: null,
    created_at: new Date().toISOString(),
  };
  store.submissions.push(sub);

  for (const item of parsedItems) {
    store.artifacts.push({
      id: store.nextArtifactId(),
      submission_id: sub.id,
      kind: item.kind,
      value: item.refanged,
      raw_value: item.raw,
      unwrapped_from: item.unwrapped_from,
    });
  }

  await runSubmissionAnalysis(sub.id);
  res.status(201).json(serializeSubmission(sub));
});

submissionsRouter.post(
  '/api/submissions/upload',
  getCurrentUser,
  (req, res, next) => {
    upload.single('file')(req, res, (err: unknown) => {
      if (err) {
        const msg = err instanceof Error && err.message.includes('File too large')
          ? 'File exceeds the 25 MB limit'
          : 'Failed to process uploaded file';
        res.status(err instanceof Error && err.message.includes('File too large') ? 413 : 400).json({ detail: msg });
        return;
      }
      next();
    });
  },
  async (req: AuthedRequest, res) => {
    const user = req.currentUser!;
    const file = req.file;
    if (!file || !file.buffer.length) {
      res.status(400).json({ detail: 'The uploaded file is empty' });
      return;
    }

    const filename = file.originalname || 'artifact.bin';
    const lower = filename.toLowerCase();
    const context = typeof req.body?.context === 'string' ? req.body.context : null;
    const extraMeta: Record<string, unknown> = { filename };

    if (lower.endsWith('.msg')) {
      res.status(400).json({ detail: 'Outlook .msg files are not supported; export the message as .eml' });
      return;
    }

    let subType: ArtifactType;
    let display: string;
    let artKind: string;
    let channel: string;

    extraMeta.md5 = crypto.createHash('md5').update(file.buffer).digest('hex');
    extraMeta.sha1 = crypto.createHash('sha1').update(file.buffer).digest('hex');
    extraMeta.sha256 = crypto.createHash('sha256').update(file.buffer).digest('hex');

    if (lower.endsWith('.eml')) {
      const parsedMail = parseEmlBytes(file.buffer, filename);
      subType = 'MAIL';
      display = parsedMail.subject;
      artKind = 'email';
      channel = 'Mail';
      Object.assign(extraMeta, parsedMail);
    } else {
      subType = 'FILE';
      display = filename;
      artKind = 'file';
      channel = 'Upload';
      extraMeta.body = file.buffer.subarray(0, 4096).toString('utf-8');
      extraMeta.file_bytes = file.buffer;
    }

    const sub: SubmissionRecord = {
      id: store.nextSubmissionId(),
      user_id: user.id,
      artifact_display: display,
      type: subType,
      status: 'PENDING',
      verdict: 'INCONCLUSIVE',
      score: 0,
      confidence: 0,
      tests_count: 0,
      channel,
      context,
      ai_label: null,
      ai_score: null,
      ai_confidence: null,
      ai_category: null,
      raw_payload: null,
      created_at: new Date().toISOString(),
    };
    store.submissions.push(sub);

    store.artifacts.push({
      id: store.nextArtifactId(),
      submission_id: sub.id,
      kind: artKind,
      value: display,
      raw_value: filename,
    });

    await runSubmissionAnalysis(sub.id, extraMeta);
    res.status(201).json(serializeSubmission(sub));
  }
);

submissionsRouter.get('/api/submissions/:id', getCurrentUser, (req: AuthedRequest, res) => {
  const user = req.currentUser!;
  const sub = store.submissions.find((s) => s.id === Number(req.params.id));
  if (!sub) {
    res.status(404).json({ detail: 'Case not found' });
    return;
  }
  if (!user.is_cert && sub.user_id !== user.id) {
    res.status(403).json({ detail: 'Access denied' });
    return;
  }
  res.json(serializeSubmission(sub));
});

submissionsRouter.get('/api/submissions/:id/analysis', getCurrentUser, (req: AuthedRequest, res) => {
  const user = req.currentUser!;
  const sub = store.submissions.find((s) => s.id === Number(req.params.id));
  if (!sub) {
    res.status(404).json({ detail: 'Case not found' });
    return;
  }
  if (!user.is_cert && sub.user_id !== user.id) {
    res.status(403).json({ detail: 'Access denied' });
    return;
  }
  res.json(serializeSubmission(sub).reports);
});

submissionsRouter.post('/api/submissions/:id/recheck', getCurrentUser, async (req: AuthedRequest, res) => {
  const user = req.currentUser!;
  const sub = store.submissions.find((s) => s.id === Number(req.params.id));
  if (!sub) {
    res.status(404).json({ detail: 'Case not found' });
    return;
  }
  if (!user.is_cert && sub.user_id !== user.id) {
    res.status(403).json({ detail: 'Access denied' });
    return;
  }
  await recheckSubmissionWithVirusTotal(sub.id);
  res.json(serializeSubmission(sub));
});

submissionsRouter.post('/api/submissions/:id/comments', getCurrentUser, (req: AuthedRequest, res) => {
  const user = req.currentUser!;
  const sub = store.submissions.find((s) => s.id === Number(req.params.id));
  if (!sub) {
    res.status(404).json({ detail: 'Case not found' });
    return;
  }
  if (!user.is_cert && sub.user_id !== user.id) {
    res.status(403).json({ detail: 'Access denied' });
    return;
  }

  const body = typeof req.body?.body === 'string' ? req.body.body.trim() : '';
  if (!body) {
    res.status(400).json({ detail: 'Comment cannot be empty' });
    return;
  }

  const comment = {
    id: store.nextCommentId(),
    submission_id: sub.id,
    user_id: user.id,
    author_name: user.name,
    author_email: user.email,
    is_internal: Boolean(req.body?.is_internal) && user.is_cert,
    body,
    created_at: new Date().toISOString(),
  };
  store.comments.push(comment);

  res.status(201).json({
    id: comment.id,
    author_name: comment.author_name,
    author_email: comment.author_email,
    is_internal: comment.is_internal,
    body: comment.body,
    created_at: comment.created_at,
  });
});
