export type SignalSeverity = 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface SecuritySignal {
  name: string;
  severity?: SignalSeverity;
  reason?: string;
  detected?: boolean;
  module?: string;
}

export interface NormalizedSignal {
  name: string;
  severity: SignalSeverity;
  reason: string;
  detected: boolean;
  module?: string;
}

const SEVERITY_POINTS: Record<SignalSeverity, number> = {
  INFO: 0,
  LOW: 10,
  MEDIUM: 25,
  HIGH: 45,
  CRITICAL: 75,
};

export function normalizeSignal(signal: SecuritySignal): NormalizedSignal {
  return {
    name: signal.name,
    severity: signal.severity || 'MEDIUM',
    reason: signal.reason || signal.name.replace(/_/g, ' '),
    detected: signal.detected !== false,
    module: signal.module,
  };
}

export function scoreSignals(signals: NormalizedSignal[], baseScore = 0): number {
  let total = Math.max(0, baseScore);
  for (const sig of signals) {
    if (!sig.detected) continue;
    total += SEVERITY_POINTS[sig.severity] ?? 20;
  }
  return Math.min(100, Math.round(total));
}

export function predictionFromScore(score: number): 'Safe' | 'Suspicious' | 'Dangerous' {
  if (score >= 70) return 'Dangerous';
  if (score >= 35) return 'Suspicious';
  return 'Safe';
}

export function overallLabel(score: number): 'SAFE' | 'SUSPICIOUS' | 'HIGH RISK' {
  if (score >= 70) return 'HIGH RISK';
  if (score >= 35) return 'SUSPICIOUS';
  return 'SAFE';
}

export function severityLabel(score: number): 'High' | 'Medium' | 'Low' {
  if (score >= 70) return 'High';
  if (score >= 35) return 'Medium';
  return 'Low';
}

export function confidenceFromScore(score: number): number {
  if (score >= 70) return Math.min(99, Math.max(82, score));
  if (score >= 35) return Math.min(85, Math.max(55, score + 15));
  return Math.max(70, 95 - score);
}

export function responseFromSignals(
  moduleKey: string,
  moduleName: string,
  inputValue: string,
  details: Record<string, unknown>,
  signals: SecuritySignal[],
  threatType?: string,
  baseScore = 0
): Record<string, any> {
  const normalized = signals.map((signal) => ({
    ...normalizeSignal(signal),
    module: signal.module || moduleName,
  }));
  const active = normalized.filter((signal) => signal.detected);
  const score = scoreSignals(active, baseScore);
  const prediction = predictionFromScore(score);
  const severity = severityLabel(score);

  return {
    url: inputValue,
    input: inputValue,
    module: moduleKey,
    prediction,
    risk_score: score,
    overall_prediction: overallLabel(score),
    overall_risk_score: score,
    confidence: confidenceFromScore(score),
    threat_level: severity.toUpperCase(),
    layer1: details,
    signals: active,
    layer3: {
      threat_type: threatType || (prediction === 'Safe' ? 'No Threat Detected' : moduleName),
      severity,
      explanations: active.length
        ? active.map((s) => `[${s.module}] ${s.reason}`)
        : [`[${moduleName}] No high-confidence security indicators detected`],
    },
  };
}
