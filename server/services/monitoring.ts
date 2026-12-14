import type http from 'node:http';
import { Server as SocketIOServer } from 'socket.io';
import { store } from '../store.ts';

export type MonitoringEventType =
  | 'detection'
  | 'blocked'
  | 'alert'
  | 'threat_detected'
  | 'url_analyzed'
  | 'email_analyzed';

export interface MonitoringEventRecord {
  id: string;
  type: MonitoringEventType;
  message: string;
  url?: string;
  timestamp: string;
  data?: Record<string, unknown>;
}

let io: SocketIOServer | null = null;

function buildInitialEvents(): MonitoringEventRecord[] {
  const recentCases = [...store.submissions]
    .filter((s) => s.id < 100 || s.id >= 700)
    .sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at) || b.id - a.id)
    .slice(0, 6);

  const seeded = recentCases.map((s, idx): MonitoringEventRecord => {
    const isDangerous = s.verdict === 'DANGEROUS';
    const isSuspicious = s.verdict === 'SUSPICIOUS';
    const eventType: MonitoringEventType = isDangerous
      ? 'blocked'
      : isSuspicious
        ? 'threat_detected'
        : s.type === 'URL'
          ? 'url_analyzed'
          : s.type === 'MAIL'
            ? 'email_analyzed'
            : 'detection';

    const severity = isDangerous ? 'critical' : isSuspicious ? 'high' : 'low';
    const statusLabel = isDangerous ? 'blocked' : isSuspicious ? 'flagged' : s.verdict.toLowerCase();

    return {
      id: `evt-seed-${s.id}`,
      type: eventType,
      message: `${s.type}: ${s.artifact_display} (${severity} severity · ${statusLabel})`,
      url: s.type === 'URL' ? s.artifact_display : undefined,
      timestamp: new Date(Date.now() - (idx + 1) * 120_000).toISOString(),
      data: {
        caseId: s.id,
        severity,
        verdict: s.verdict,
        status: statusLabel,
        source: s.channel || 'Check',
        confidenceScore: s.confidence,
      },
    };
  });

  return [
    {
      id: 'evt-pipeline-boot',
      type: 'detection',
      message: 'Real-time detection and IOC telemetry pipeline online (Heuristics + Hash Lookup + Multimodal AI)',
      timestamp: new Date().toISOString(),
    },
    ...seeded,
  ];
}

export const recentLiveEvents: MonitoringEventRecord[] = buildInitialEvents();

export function getConnectedClientsCount(): number {
  return io?.engine.clientsCount ?? 0;
}

export function recordAndBroadcastEvent(
  eventName: MonitoringEventType,
  payload: Record<string, unknown>
): MonitoringEventRecord {
  const entry: MonitoringEventRecord = {
    id: String(payload.id || `evt-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`),
    type: eventName,
    message: String(payload.message || `Event: ${eventName}`),
    url: typeof payload.url === 'string' ? payload.url : undefined,
    timestamp: String(payload.timestamp || new Date().toISOString()),
    data: payload,
  };

  const filtered = recentLiveEvents.filter((e) => e.id !== entry.id);
  recentLiveEvents.length = 0;
  recentLiveEvents.push(entry, ...filtered.slice(0, 99));

  if (io) {
    io.emit(eventName, payload);
  }
  return entry;
}

export function broadcastEvent(eventName: string, payload: Record<string, unknown>): MonitoringEventRecord {
  const normalizedType: MonitoringEventType =
    eventName === 'threat_detected' ||
    eventName === 'url_analyzed' ||
    eventName === 'email_analyzed' ||
    eventName === 'blocked' ||
    eventName === 'alert' ||
    eventName === 'detection'
      ? eventName
      : 'detection';

  return recordAndBroadcastEvent(normalizedType, payload);
}

export function initMonitoringSocket(httpServer: http.Server): SocketIOServer {
  if (io) return io;

  io = new SocketIOServer(httpServer, {
    path: '/socket.io/',
    cors: {
      origin: true,
      credentials: true,
    },
    transports: ['websocket', 'polling'],
  });

  io.on('connection', (socket) => {
    const authOrg = (socket.handshake.auth as Record<string, unknown> | undefined)?.organizationId;
    const headerOrg = socket.handshake.headers['x-organization-id'];
    const orgId =
      (typeof authOrg === 'string' && authOrg) ||
      (typeof headerOrg === 'string' && headerOrg) ||
      'default-org';

    socket.on('subscribe', (requestedOrgId?: string) => {
      const targetOrg = requestedOrgId || orgId;
      socket.join(`org:${targetOrg}`);
      socket.emit('subscribed', { organizationId: targetOrg });
    });

    socket.on('unsubscribe', (requestedOrgId?: string) => {
      const targetOrg = requestedOrgId || orgId;
      socket.leave(`org:${targetOrg}`);
      socket.emit('unsubscribed', { organizationId: targetOrg });
    });

    socket.on('ping', () => {
      socket.emit('pong', { timestamp: new Date().toISOString() });
    });

    socket.emit('monitoring_history', {
      events: recentLiveEvents,
      connectedClients: io?.engine.clientsCount ?? 0,
    });
  });

  return io;
}
