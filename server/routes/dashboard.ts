import { Router } from 'express';
import { requireCert, type AuthedRequest } from '../auth.ts';
import { computeDashboard } from '../services/dashboardService.ts';

export const dashboardRouter = Router();

dashboardRouter.get('/api/dashboard', requireCert, (req: AuthedRequest, res) => {
  const monthRaw = Number(req.query.month);
  const yearRaw = Number(req.query.year);
  const month = Number.isInteger(monthRaw) && monthRaw >= 1 && monthRaw <= 12 ? monthRaw : 10;
  const year = Number.isInteger(yearRaw) && yearRaw >= 2020 && yearRaw <= 2035 ? yearRaw : 2026;
  const scope = typeof req.query.scope === 'string' && req.query.scope ? req.query.scope : 'Overall';

  res.json(computeDashboard(year, month, scope, req.currentUser!));
});
