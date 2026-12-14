import { Router } from 'express';
import { computeFinalVerdict, runUrlReputation } from '../services/analyzers.ts';
import {
  broadcastEvent,
  getConnectedClientsCount,
  recentLiveEvents,
} from '../services/monitoring.ts';

export const monitoringRouter = Router();

monitoringRouter.get(['/api/v1/monitoring/events', '/api/monitoring/events'], (_req, res) => {
  res.json({
    events: recentLiveEvents,
    connectedClients: getConnectedClientsCount(),
    status: 'operational',
  });
});

monitoringRouter.post(['/api/v1/monitoring/probe', '/api/monitoring/probe'], async (_req, res) => {
  const started = performance.now();
  const probeUrl = 'https://github.com/login';
  const urlReport = await runUrlReputation({ value: probeUrl });
  const summary = computeFinalVerdict([urlReport]);
  const processingTimeMs = Math.max(1, Math.round(performance.now() - started));
  const isThreat = summary.verdict === 'DANGEROUS' || summary.verdict === 'SUSPICIOUS';
  const severity =
    summary.verdict === 'DANGEROUS'
      ? 'critical'
      : summary.verdict === 'SUSPICIOUS'
        ? 'high'
        : 'low';
  const timestamp = new Date().toISOString();

  const result = {
    isThreat,
    verdict: summary.verdict,
    score: summary.score,
    confidenceScore: summary.confidence,
    severity,
    reports: [urlReport],
    metadata: {
      processingTimeMs,
      timestamp,
    },
  };

  broadcastEvent('url_analyzed', {
    id: `evt-probe-${Date.now()}`,
    url: probeUrl,
    severity,
    message: `Live pipeline health probe: ${probeUrl} verified (${isThreat ? `THREAT · ${severity}` : 'Safe'}) in ${processingTimeMs}ms`,
    timestamp,
    result,
  });

  res.json({
    ok: true,
    probeUrl,
    result,
    connectedClients: getConnectedClientsCount(),
  });
});
