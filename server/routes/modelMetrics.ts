import { Router } from 'express';
import { getCurrentUser, type AuthedRequest } from '../auth.ts';
import { computeModelMetrics, type ModelMetricsModality } from '../services/modelMetricsService.ts';

export const modelMetricsRouter = Router();

function parseModality(raw: unknown): ModelMetricsModality {
  const val = typeof raw === 'string' ? raw.toLowerCase().trim() : 'all';
  if (val === 'url' || val === 'email' || val === 'sms' || val === 'script') {
    return val;
  }
  return 'all';
}

modelMetricsRouter.get('/api/model/metrics', getCurrentUser, async (req: AuthedRequest, res, next) => {
  try {
    const modality = parseModality(req.query.modality);
    const refresh = req.query.refresh === '1' || req.query.refresh === 'true';
    const payload = await computeModelMetrics(modality, refresh);
    res.json(payload);
  } catch (err) {
    next(err);
  }
});

modelMetricsRouter.post('/api/model/metrics/refresh', getCurrentUser, async (req: AuthedRequest, res, next) => {
  try {
    const modality = parseModality(req.body?.modality ?? req.query.modality);
    const payload = await computeModelMetrics(modality, true);
    res.json(payload);
  } catch (err) {
    next(err);
  }
});
