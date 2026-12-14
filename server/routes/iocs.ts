import { Router } from 'express';
import { requireCert, type AuthedRequest } from '../auth.ts';
import { lookupVirusTotalIoc } from '../services/analyzers.ts';
import {
  IOC_SEVERITIES,
  IOC_TYPES,
  iocEngine,
  type IOCSeverity,
  type IOCType,
} from '../services/iocEngine.ts';
import { broadcastEvent } from '../services/monitoring.ts';
import { store } from '../store.ts';
import type { ReportedIOCRecord } from '../types.ts';

export const iocsRouter = Router();

const VALID_KINDS = new Set<IOCType>(IOC_TYPES);
const VALID_SEVERITIES = new Set<IOCSeverity>(IOC_SEVERITIES);

function serializeIoc(row: ReportedIOCRecord) {
  return {
    id: row.id,
    kind: row.kind,
    value: row.value,
    threat_type: row.threat_type,
    severity: row.severity,
    confidence: row.confidence,
    created_at: row.created_at,
  };
}

// ============================================================
// v1 IOC Management Endpoints
// ============================================================

iocsRouter.post('/api/v1/ioc/check', requireCert, async (req, res) => {
  const iocType = typeof req.body?.iocType === 'string' ? req.body.iocType.trim() : '';
  const iocValue = typeof req.body?.iocValue === 'string' ? req.body.iocValue.trim() : '';

  if (!VALID_KINDS.has(iocType as IOCType)) {
    res.status(400).json({ error: 'Validation failed', detail: 'Invalid iocType' });
    return;
  }
  if (!iocValue || iocValue.length > 2048) {
    res.status(400).json({ error: 'Validation failed', detail: 'iocValue is required' });
    return;
  }

  const enrich = String(req.query.enrich) === 'true';
  const result = await iocEngine.checkIOCWithEnrichment(iocType as IOCType, iocValue, enrich);
  res.json(result);
});

iocsRouter.post('/api/v1/ioc/bulk-check', requireCert, (req, res) => {
  const rawList = Array.isArray(req.body?.iocs) ? req.body.iocs : null;
  if (!rawList || rawList.length < 1 || rawList.length > 100) {
    res.status(400).json({
      error: 'Validation failed',
      detail: 'iocs array must contain between 1 and 100 items',
    });
    return;
  }

  const validated: Array<{ iocType: IOCType; iocValue: string }> = [];
  for (const item of rawList) {
    const iocType = typeof item?.iocType === 'string' ? item.iocType.trim() : '';
    const iocValue = typeof item?.iocValue === 'string' ? item.iocValue.trim() : '';
    if (!VALID_KINDS.has(iocType as IOCType) || !iocValue || iocValue.length > 2048) {
      res.status(400).json({
        error: 'Validation failed',
        detail: 'Each item requires a valid iocType and non-empty iocValue',
      });
      return;
    }
    validated.push({ iocType: iocType as IOCType, iocValue });
  }

  res.json(iocEngine.bulkCheckIOCs(validated));
});

iocsRouter.get('/api/v1/ioc/search', requireCert, (req, res) => {
  const limitRaw = req.query.limit ? parseInt(String(req.query.limit), 10) : 20;
  const offsetRaw = req.query.offset ? parseInt(String(req.query.offset), 10) : 0;

  res.json(
    iocEngine.searchIOCs({
      iocType: req.query.iocType ? String(req.query.iocType) : undefined,
      severity: req.query.severity ? String(req.query.severity) : undefined,
      threatType: req.query.threatType ? String(req.query.threatType) : undefined,
      search: req.query.search ? String(req.query.search) : undefined,
      limit: Number.isFinite(limitRaw) && limitRaw > 0 ? Math.min(200, limitRaw) : 20,
      offset: Number.isFinite(offsetRaw) && offsetRaw >= 0 ? offsetRaw : 0,
    })
  );
});

iocsRouter.post('/api/v1/ioc/report', requireCert, (req: AuthedRequest, res) => {
  const iocType = typeof req.body?.iocType === 'string' ? req.body.iocType.trim() : '';
  const iocValue = typeof req.body?.iocValue === 'string' ? req.body.iocValue.trim() : '';
  const threatType =
    typeof req.body?.threatType === 'string' && req.body.threatType.trim()
      ? req.body.threatType.trim().slice(0, 140)
      : undefined;
  const severityRaw =
    typeof req.body?.severity === 'string' ? req.body.severity.trim() : undefined;
  const confRaw = req.body?.confidence;
  const metadata =
    req.body?.metadata && typeof req.body.metadata === 'object' && !Array.isArray(req.body.metadata)
      ? (req.body.metadata as Record<string, unknown>)
      : undefined;

  if (!VALID_KINDS.has(iocType as IOCType)) {
    res.status(400).json({ error: 'Validation failed', detail: 'Invalid iocType' });
    return;
  }
  if (!iocValue || iocValue.length > 2048) {
    res.status(400).json({ error: 'Validation failed', detail: 'iocValue is required' });
    return;
  }
  if (severityRaw && !VALID_SEVERITIES.has(severityRaw as IOCSeverity)) {
    res.status(400).json({ error: 'Validation failed', detail: 'Invalid severity' });
    return;
  }

  let confidence: number | undefined;
  if (confRaw !== undefined && confRaw !== null && confRaw !== '') {
    const num = Number(confRaw);
    if (!Number.isFinite(num) || num < 0 || num > 100) {
      res.status(400).json({ error: 'Validation failed', detail: 'confidence must be 0..100' });
      return;
    }
    confidence = Math.round(num);
  }

  const created = iocEngine.reportIOC(
    {
      iocType: iocType as IOCType,
      iocValue,
      threatType,
      severity: (severityRaw as IOCSeverity | undefined) ?? undefined,
      confidence,
      metadata,
    },
    req.currentUser?.id ?? null
  );

  broadcastEvent('alert', {
    id: `evt-ioc-${Date.now()}`,
    severity: created.severity,
    kind: created.iocType,
    value: created.iocValue,
    message: `New IOC reported: ${created.iocValue} (${created.iocType} · ${created.severity})`,
    timestamp: new Date().toISOString(),
  });

  res.status(201).json(created);
});

iocsRouter.post('/api/v1/ioc/block', requireCert, (req, res) => {
  const iocValue = typeof req.body?.iocValue === 'string' ? req.body.iocValue.trim() : '';
  const iocTypeRaw =
    typeof req.body?.iocType === 'string' ? req.body.iocType.trim() : undefined;
  const threatType =
    typeof req.body?.threatType === 'string' && req.body.threatType.trim()
      ? req.body.threatType.trim().slice(0, 140)
      : undefined;

  if (!iocValue || iocValue.length > 2048) {
    res.status(400).json({ error: 'Validation failed', detail: 'iocValue is required' });
    return;
  }
  if (iocTypeRaw && !VALID_KINDS.has(iocTypeRaw as IOCType)) {
    res.status(400).json({ error: 'Validation failed', detail: 'Invalid iocType' });
    return;
  }

  const blocked = iocEngine.blockIOC(
    iocValue,
    iocTypeRaw as IOCType | undefined,
    threatType
  );

  broadcastEvent('blocked', {
    id: `evt-blk-ioc-${Date.now()}`,
    severity: blocked.ioc.severity,
    kind: blocked.ioc.iocType,
    value: blocked.ioc.iocValue,
    message: `Blocked ${blocked.ioc.iocType}: ${blocked.ioc.iocValue} (${blocked.ioc.threatType})`,
    timestamp: new Date().toISOString(),
  });

  res.json(blocked);
});

iocsRouter.get('/api/v1/ioc/stats', requireCert, (_req, res) => {
  res.json(iocEngine.getIOCStats());
});

// ============================================================
// Legacy /api/iocs* Compatibility Endpoints
// ============================================================

function lookupLegacyIoc(kind: string, rawValue: string) {
  const value = rawValue.trim();
  const caseSensitive = kind === 'url' || kind === 'filename';
  const matches = store.reportedIOCs
    .filter((row) => {
      if (row.kind !== kind) return false;
      return caseSensitive ? row.value === value : row.value.toLowerCase() === value.toLowerCase();
    })
    .sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at))
    .slice(0, 50);

  return {
    kind,
    value,
    matches: matches.map(serializeIoc),
    note: 'Matches are analyst reports, not verified threat intelligence. No match does not mean safe.',
  };
}

iocsRouter.post('/api/iocs/check', requireCert, async (req, res) => {
  const kind = String(req.body?.kind || '');
  const value = typeof req.body?.value === 'string' ? req.body.value.trim() : '';
  if (!VALID_KINDS.has(kind as IOCType)) {
    res.status(400).json({ detail: 'Invalid IOC kind' });
    return;
  }
  if (!value || value.length > 2048) {
    res.status(400).json({ detail: 'IOC value cannot be blank' });
    return;
  }
  const local = lookupLegacyIoc(kind, value);
  const virustotal = await lookupVirusTotalIoc(kind, value);
  res.json({ ...local, virustotal });
});

iocsRouter.post('/api/iocs/bulk', requireCert, async (req, res) => {
  const items = Array.isArray(req.body?.items) ? req.body.items : [];
  if (!items.length || items.length > 100) {
    res.status(400).json({ detail: 'Provide between 1 and 100 items' });
    return;
  }
  const normalized: Array<{ kind: string; value: string }> = [];
  for (const item of items) {
    const kind = String(item?.kind || '');
    const value = typeof item?.value === 'string' ? item.value.trim() : '';
    if (!VALID_KINDS.has(kind as IOCType) || !value) {
      res.status(400).json({ detail: 'Each item requires a valid kind and non-blank value' });
      return;
    }
    normalized.push({ kind, value });
  }
  const results = await Promise.all(
    normalized.map(async ({ kind, value }) => {
      const local = lookupLegacyIoc(kind, value);
      const virustotal = await lookupVirusTotalIoc(kind, value);
      return { ...local, virustotal };
    })
  );
  res.json(results);
});

iocsRouter.get('/api/iocs/stats', requireCert, (_req, res) => {
  const stats = iocEngine.getIOCStats();
  res.json({
    total: stats.total,
    by_kind: stats.byType,
    by_severity: stats.bySeverity,
  });
});

iocsRouter.get('/api/iocs', requireCert, (req, res) => {
  const q = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';
  const kind = typeof req.query.kind === 'string' ? req.query.kind : '';
  const severity = typeof req.query.severity === 'string' ? req.query.severity : '';
  const limitRaw = Number(req.query.limit);
  const limit = Number.isInteger(limitRaw) && limitRaw >= 1 && limitRaw <= 200 ? limitRaw : 100;

  let rows = [...store.reportedIOCs];
  if (q) rows = rows.filter((r) => r.value.toLowerCase().includes(q));
  if (kind) rows = rows.filter((r) => r.kind === kind);
  if (severity) rows = rows.filter((r) => r.severity === severity);

  rows.sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));
  res.json(rows.slice(0, limit).map(serializeIoc));
});

iocsRouter.post('/api/iocs', requireCert, (req: AuthedRequest, res) => {
  const kind = String(req.body?.kind || '');
  const value = typeof req.body?.value === 'string' ? req.body.value.trim() : '';
  const severity = String(req.body?.severity || 'medium');
  const threatType =
    typeof req.body?.threat_type === 'string' && req.body.threat_type.trim()
      ? req.body.threat_type.trim().slice(0, 120)
      : undefined;
  const confRaw = req.body?.confidence;
  const confidence =
    confRaw !== null && confRaw !== undefined && Number.isFinite(Number(confRaw))
      ? Math.max(0, Math.min(100, Math.round(Number(confRaw))))
      : undefined;

  if (!VALID_KINDS.has(kind as IOCType)) {
    res.status(400).json({ detail: 'Invalid IOC kind' });
    return;
  }
  if (!value || value.length > 2048) {
    res.status(400).json({ detail: 'IOC value cannot be blank' });
    return;
  }
  if (!VALID_SEVERITIES.has(severity as IOCSeverity)) {
    res.status(400).json({ detail: 'Invalid severity' });
    return;
  }

  const created = iocEngine.reportIOC(
    {
      iocType: kind as IOCType,
      iocValue: value,
      threatType,
      severity: severity as IOCSeverity,
      confidence,
    },
    req.currentUser?.id ?? null
  );

  broadcastEvent('alert', {
    id: `evt-ioc-${Date.now()}`,
    severity: created.severity,
    kind: created.iocType,
    value: created.iocValue,
    message: `IOC alert registered (${created.iocType}): ${created.iocValue} (${created.severity} severity)`,
    timestamp: new Date().toISOString(),
  });
  res.status(201).json({
    id: store.reportedIOCs[0]?.id ?? 1,
    kind: created.iocType,
    value: created.iocValue,
    threat_type: created.threatType,
    severity: created.severity,
    confidence: created.confidence,
    created_at: created.firstSeenAt,
  });
});
