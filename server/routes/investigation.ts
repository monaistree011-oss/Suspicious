import { Router } from 'express';
import { requireCert } from '../auth.ts';
import { store } from '../store.ts';
import type { SubmissionStatus, Verdict } from '../types.ts';
import { serializeSubmission } from './submissions.ts';

export const investigationRouter = Router();

investigationRouter.get('/api/investigation', requireCert, (req, res) => {
  const search = typeof req.query.search === 'string' ? req.query.search.trim().toLowerCase() : '';
  const limitRaw = Number(req.query.limit);
  const limit = Number.isFinite(limitRaw) && limitRaw > 0 ? limitRaw : 100;

  let rows = [...store.submissions].sort(
    (a, b) => Date.parse(b.created_at) - Date.parse(a.created_at) || b.id - a.id
  );

  if (search) {
    rows = rows.filter((r) => {
      const owner = store.users.find((u) => u.id === r.user_id);
      return (
        String(r.id).includes(search) ||
        (owner?.email.toLowerCase().includes(search) ?? false) ||
        r.verdict.toLowerCase().includes(search) ||
        r.status.toLowerCase().includes(search) ||
        r.artifact_display.toLowerCase().includes(search) ||
        r.type.toLowerCase().includes(search)
      );
    });
  }

  res.json(rows.slice(0, limit).map(serializeSubmission));
});

investigationRouter.patch('/api/investigation/:id', requireCert, (req, res) => {
  const sub = store.submissions.find((s) => s.id === Number(req.params.id));
  if (!sub) {
    res.status(404).json({ detail: 'Case not found' });
    return;
  }

  const validVerdicts: Verdict[] = ['SAFE', 'INCONCLUSIVE', 'SUSPICIOUS', 'DANGEROUS', 'FAILURE'];
  const validStatuses: SubmissionStatus[] = ['PENDING', 'RUNNING', 'DONE', 'FAILURE'];

  if (typeof req.body?.verdict === 'string' && validVerdicts.includes(req.body.verdict as Verdict)) {
    sub.verdict = req.body.verdict as Verdict;
  }
  if (typeof req.body?.status === 'string' && validStatuses.includes(req.body.status as SubmissionStatus)) {
    sub.status = req.body.status as SubmissionStatus;
  }
  if (req.body?.context !== undefined) {
    sub.context = typeof req.body.context === 'string' ? req.body.context : null;
  }

  res.json(serializeSubmission(sub));
});
