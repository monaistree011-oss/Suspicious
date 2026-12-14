import { runHashLookup } from '../services/analyzers.ts';
import type { SecuritySignal } from './riskEngine.ts';

export interface HashReputationResult {
  provider: string;
  status: string;
  reputation: 'MALICIOUS' | 'SUSPICIOUS' | 'CLEAN' | 'UNKNOWN';
  detections?: string;
  reason: string;
  vt_url?: string;
}

export async function checkHashReputation(
  hashValue: string,
  meta?: { filename?: string; fileBytes?: Buffer | null }
): Promise<HashReputationResult> {
  const cleanHash = String(hashValue || '').trim().toLowerCase();
  if (!/^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$/.test(cleanHash)) {
    return {
      provider: 'local',
      status: 'UNKNOWN',
      reputation: 'UNKNOWN',
      reason: 'SHA-256 hash unavailable',
    };
  }

  const lookup = await runHashLookup({
    value: cleanHash,
    sha256: cleanHash.length === 64 ? cleanHash : undefined,
    filename: meta?.filename,
    file_bytes: meta?.fileBytes ?? undefined,
  });

  const source = String(lookup.evidence?.source || 'local');
  const detections = typeof lookup.evidence?.detections === 'string' ? lookup.evidence.detections : undefined;
  const vtUrl = typeof lookup.evidence?.vt_url === 'string' ? lookup.evidence.vt_url : undefined;

  if (lookup.verdict === 'malicious') {
    return {
      provider: source,
      status: String(lookup.evidence?.virustotal_status || 'checked').toUpperCase(),
      reputation: 'MALICIOUS',
      detections,
      reason: lookup.note,
      vt_url: vtUrl,
    };
  }

  if (lookup.verdict === 'suspicious') {
    return {
      provider: source,
      status: String(lookup.evidence?.virustotal_status || 'checked').toUpperCase(),
      reputation: 'SUSPICIOUS',
      detections,
      reason: lookup.note,
      vt_url: vtUrl,
    };
  }

  if (lookup.verdict === 'clean') {
    return {
      provider: source,
      status: 'CHECKED',
      reputation: 'CLEAN',
      detections,
      reason: lookup.note,
      vt_url: vtUrl,
    };
  }

  return {
    provider: source,
    status: String(lookup.evidence?.virustotal_status || 'unknown').toUpperCase(),
    reputation: 'UNKNOWN',
    detections,
    reason: lookup.note,
    vt_url: vtUrl,
  };
}

export function reputationSignal(reputation: HashReputationResult, subjectLabel = 'File hash'): SecuritySignal {
  if (reputation.reputation === 'MALICIOUS') {
    return {
      name: 'malicious_hash_reputation',
      severity: 'CRITICAL',
      detected: true,
      reason: `${subjectLabel} flagged malicious (${reputation.detections || reputation.provider}): ${reputation.reason}`,
    };
  }
  if (reputation.reputation === 'SUSPICIOUS') {
    return {
      name: 'suspicious_hash_reputation',
      severity: 'HIGH',
      detected: true,
      reason: `${subjectLabel} flagged suspicious: ${reputation.reason}`,
    };
  }
  return {
    name: 'hash_reputation_checked',
    severity: 'INFO',
    detected: false,
    reason: reputation.reason,
  };
}
