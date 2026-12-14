import {
  type AnalyzerResult,
  runAIMailAnalyzer,
  runTextPatternCheck,
  runUrlReputation,
  runYaraRules,
} from './analyzers.ts';
import { datasetService, type DatasetItemType } from './dataset.ts';
import { analyzerResultsToProbability, extractSingleUrl, fuseAll } from './fusion.ts';
import { settings } from '../config.ts';

export type ModelMetricsModality = 'all' | DatasetItemType;

export interface FeatureImportanceItem {
  feature: string;
  label: string;
  importance: number;
  category: 'URL' | 'NLP' | 'Script' | 'Fusion';
}

export interface ModalityPerformanceItem {
  modality: DatasetItemType;
  label: string;
  samples: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1Score: number;
  avgLatencyMs: number;
}

export interface ThresholdSweepPoint {
  threshold: number;
  accuracy: number;
  balancedAccuracy: number;
  precision: number;
  recall: number;
  f1Score: number;
  fpr: number;
  fnr: number;
  confusionMatrix: {
    trueNegative: number;
    falsePositive: number;
    falseNegative: number;
    truePositive: number;
  };
}

export interface ModelMetricsPayload {
  modality: ModelMetricsModality;
  accuracy: number;
  balancedAccuracy: number;
  precision: number;
  recall: number;
  f1Score: number;
  evaluatedSamples: number;
  avgLatencyMs: number;
  confusionMatrix: {
    trueNegative: number;
    falsePositive: number;
    falseNegative: number;
    truePositive: number;
  };
  featureImportances: FeatureImportanceItem[];
  modalityBreakdown: ModalityPerformanceItem[];
  thresholdSweep: ThresholdSweepPoint[];
  model: {
    algorithm: string;
    fusionAlpha: number;
    decisionThreshold: number;
    featureCount: number;
    activeAnalyzers: string[];
    evaluatedAt: string;
  };
  training: {
    policy: string;
    promoted: boolean;
    baselineF1: number;
    candidateMetrics: {
      accuracy: number;
      precision: number;
      recall: number;
      f1Score: number;
    };
    decisionThreshold: number;
  };
}

interface SignalDefinition {
  feature: string;
  label: string;
  category: 'URL' | 'NLP' | 'Script' | 'Fusion';
  match: (content: string, reports: AnalyzerResult[], embeddedUrl: string | null) => boolean;
}

const SIGNAL_DEFINITIONS: SignalDefinition[] = [
  {
    feature: 'brand_impersonation',
    label: 'Brand Impersonation',
    category: 'URL',
    match: (content, reports) =>
      reports.some(
        (r) =>
          r.analyzer_name === 'UrlReputation' &&
          (r.verdict === 'malicious' || r.verdict === 'suspicious') &&
          /look-alike|spoof|brand|impersonat/i.test(r.note)
      ) || /\b(paypa1|micr0soft|g00gle|app1e|amaz0n|netf1ix)\b/i.test(content),
  },
  {
    feature: 'credential_lure_nlp',
    label: 'Credential Lure NLP',
    category: 'NLP',
    match: (content, reports) =>
      reports.some(
        (r) =>
          (r.analyzer_name === 'AIMailAnalyzer' || r.analyzer_name === 'TextPatternCheck') &&
          (r.verdict === 'malicious' || r.verdict === 'suspicious') &&
          /credential|login|password|verify|account/i.test(r.note)
      ) || /\b(verify your account|reset password|confirm identity|login immediately|credentials)\b/i.test(content),
  },
  {
    feature: 'suspicious_tld_pattern',
    label: 'Risky TLD & Domain',
    category: 'URL',
    match: (content, reports) =>
      reports.some(
        (r) =>
          r.analyzer_name === 'UrlReputation' &&
          (r.verdict === 'malicious' || r.verdict === 'suspicious') &&
          /risky tld|credential-lure/i.test(r.note)
      ) || /\.(xyz|top|tk|buzz|monster|click|shop|site|work|cf|gq|ml|ga)\b/i.test(content),
  },
  {
    feature: 'urgency_social_engineering',
    label: 'Urgency & Social Cue',
    category: 'NLP',
    match: (content, reports) =>
      reports.some(
        (r) =>
          r.analyzer_name === 'AIMailAnalyzer' &&
          (r.verdict === 'malicious' || r.verdict === 'suspicious')
      ) || /\b(urgent|suspended|24 hours|unauthorized|wire transfer|otp|security alert)\b/i.test(content),
  },
  {
    feature: 'yara_script_signature',
    label: 'YARA & Payload Rule',
    category: 'Script',
    match: (_content, reports) =>
      reports.some(
        (r) =>
          r.analyzer_name === 'YaraRules' &&
          (r.verdict === 'malicious' || r.verdict === 'suspicious')
      ),
  },
  {
    feature: 'url_lexical_entropy',
    label: 'URL Lexical & Entropy',
    category: 'URL',
    match: (content, _reports, embeddedUrl) => {
      const target = embeddedUrl || (/^https?:\/\//i.test(content) ? content : '');
      if (!target) return false;
      const hyphens = (target.match(/-/g) || []).length;
      const digits = (target.match(/\d/g) || []).length;
      return target.length >= 58 || hyphens >= 3 || digits >= 6 || target.includes('@');
    },
  },
  {
    feature: 'code_execution_pattern',
    label: 'Script Execution Hook',
    category: 'Script',
    match: (content) =>
      /(-encodedcommand|-enc\s+[a-z0-9+/=]{8,}|eval\s*\(|document\.cookie|atob\s*\(|<script\b|Invoke-Expression|powershell)/i.test(
        content
      ),
  },
  {
    feature: 'embedded_url_risk',
    label: 'Embedded URL Fusion',
    category: 'Fusion',
    match: (_content, reports, embeddedUrl) =>
      Boolean(embeddedUrl) &&
      reports.some(
        (r) =>
          r.analyzer_name === 'UrlReputation' &&
          (r.verdict === 'malicious' || r.verdict === 'suspicious')
      ),
  },
  {
    feature: 'ip_or_shortener_host',
    label: 'IP Host / Shortener',
    category: 'URL',
    match: (content, reports) =>
      reports.some(
        (r) =>
          r.analyzer_name === 'UrlReputation' &&
          /ip address|shortener/i.test(r.note)
      ) || /\b\d{1,3}(?:\.\d{1,3}){3}\b|\b(bit\.ly|tinyurl\.com|t\.co|cutt\.ly|rb\.gy)\b/i.test(content),
  },
  {
    feature: 'heuristic_text_patterns',
    label: 'Heuristic Pattern Density',
    category: 'NLP',
    match: (_content, reports) =>
      reports.some(
        (r) =>
          r.analyzer_name === 'TextPatternCheck' &&
          (r.verdict === 'malicious' || r.verdict === 'suspicious')
      ),
  },
];

const DECISION_THRESHOLD = 0.5;
const BASELINE_F1_POLICY = 85.0;
const metricsCache = new Map<ModelMetricsModality, ModelMetricsPayload>();

function roundPct(numerator: number, denominator: number): number {
  if (denominator <= 0) return 0;
  return Number(((numerator / denominator) * 100).toFixed(2));
}

export async function computeModelMetrics(
  modality: ModelMetricsModality = 'all',
  forceRefresh = false
): Promise<ModelMetricsPayload> {
  if (!forceRefresh && metricsCache.has(modality)) {
    return metricsCache.get(modality)!;
  }

  const maxPerClass = modality === 'all' ? 80 : 60;
  const pool = datasetService.getInternalEvalPool(modality, maxPerClass);

  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  let phishingTotal = 0;
  let benignTotal = 0;
  let totalLatencyMs = 0;

  const signalHits = SIGNAL_DEFINITIONS.map(() => ({ phish: 0, benign: 0 }));
  const evaluatedOutcomes: Array<{ score: number; actualPhishing: boolean }> = [];
  const modalityStats: Record<
    DatasetItemType,
    { tp: number; fp: number; tn: number; fn: number; latencyMs: number; count: number }
  > = {
    url: { tp: 0, fp: 0, tn: 0, fn: 0, latencyMs: 0, count: 0 },
    email: { tp: 0, fp: 0, tn: 0, fn: 0, latencyMs: 0, count: 0 },
    sms: { tp: 0, fp: 0, tn: 0, fn: 0, latencyMs: 0, count: 0 },
    script: { tp: 0, fp: 0, tn: 0, fn: 0, latencyMs: 0, count: 0 },
  };

  for (const item of pool) {
    const startNs = process.hrtime.bigint();
    let phishingScore = 0.3;
    const reports: AnalyzerResult[] = [];
    let embeddedUrl: string | null = null;

    if (item.type === 'url') {
      embeddedUrl = item.content;
      const urlReport = await runUrlReputation({ value: item.content }, { skipExternalLookups: true });
      reports.push(urlReport);
      phishingScore = analyzerResultsToProbability([urlReport]) ?? 0.3;
    } else {
      const textReports = [
        runAIMailAnalyzer({ body: item.content, value: item.content }),
        runTextPatternCheck({ body: item.content, value: item.content }),
        runYaraRules({ body: item.content, value: item.content }),
      ];
      reports.push(...textReports);
      const textP = analyzerResultsToProbability(textReports);
      embeddedUrl = extractSingleUrl(item.content);
      let urlP: number | null = null;
      if (embeddedUrl) {
        const urlReport = await runUrlReputation({ value: embeddedUrl }, { skipExternalLookups: true });
        reports.push(urlReport);
        urlP = analyzerResultsToProbability([urlReport]);
      }
      const fused = fuseAll(textP, urlP, null, null, 0.75);
      phishingScore = fused.fused_prob;
    }

    const elapsedMs = Number(process.hrtime.bigint() - startNs) / 1e6;
    totalLatencyMs += elapsedMs;

    const predictedPhishing = phishingScore >= DECISION_THRESHOLD;
    const actualPhishing = item.label === 'phishing';
    evaluatedOutcomes.push({ score: phishingScore, actualPhishing });

    if (actualPhishing) phishingTotal++;
    else benignTotal++;

    const bucket = modalityStats[item.type];
    bucket.count++;
    bucket.latencyMs += elapsedMs;

    if (actualPhishing && predictedPhishing) {
      tp++;
      bucket.tp++;
    } else if (!actualPhishing && predictedPhishing) {
      fp++;
      bucket.fp++;
    } else if (!actualPhishing && !predictedPhishing) {
      tn++;
      bucket.tn++;
    } else {
      fn++;
      bucket.fn++;
    }

    SIGNAL_DEFINITIONS.forEach((sig, idx) => {
      if (sig.match(item.content, reports, embeddedUrl)) {
        if (actualPhishing) signalHits[idx].phish++;
        else signalHits[idx].benign++;
      }
    });
  }

  const total = tp + fp + tn + fn;
  const accuracy = roundPct(tp + tn, total);
  const precision = tp + fp > 0 ? roundPct(tp, tp + fp) : 100;
  const recall = tp + fn > 0 ? roundPct(tp, tp + fn) : 100;
  const specificity = tn + fp > 0 ? roundPct(tn, tn + fp) : 100;
  const balancedAccuracy = Number(((recall + specificity) / 2).toFixed(2));
  const f1Score =
    precision + recall > 0 ? Number(((2 * precision * recall) / (precision + recall)).toFixed(2)) : 0;

  // Compute discriminative signal importance weights from actual hit lift
  const rawWeights = SIGNAL_DEFINITIONS.map((sig, idx) => {
    const phishRate = phishingTotal > 0 ? signalHits[idx].phish / phishingTotal : 0;
    const benignRate = benignTotal > 0 ? signalHits[idx].benign / benignTotal : 0;
    const lift = Math.max(0, phishRate - benignRate * 0.65);
    const support = (signalHits[idx].phish + signalHits[idx].benign) / Math.max(total, 1);
    const score = lift * 0.8 + support * 0.2;
    return { sig, score };
  });

  const weightSum = rawWeights.reduce((acc, item) => acc + item.score, 0);
  const featureImportances: FeatureImportanceItem[] = rawWeights
    .map(({ sig, score }) => ({
      feature: sig.feature,
      label: sig.label,
      category: sig.category,
      importance: weightSum > 0 ? Number(((score / weightSum) * 100).toFixed(2)) : 0,
    }))
    .filter((item) => item.importance > 0)
    .sort((a, b) => b.importance - a.importance);

  const modalityLabels: Record<DatasetItemType, string> = {
    url: 'URLs',
    email: 'Emails',
    sms: 'SMS / Smishing',
    script: 'Scripts & Payloads',
  };

  const modalityBreakdown: ModalityPerformanceItem[] = (['url', 'email', 'sms', 'script'] as const)
    .map((key) => {
      const m = modalityStats[key];
      const mAcc = roundPct(m.tp + m.tn, m.count);
      const mPrec = m.tp + m.fp > 0 ? roundPct(m.tp, m.tp + m.fp) : 100;
      const mRec = m.tp + m.fn > 0 ? roundPct(m.tp, m.tp + m.fn) : 100;
      const mF1 = mPrec + mRec > 0 ? Number(((2 * mPrec * mRec) / (mPrec + mRec)).toFixed(2)) : 0;
      return {
        modality: key,
        label: modalityLabels[key],
        samples: m.count,
        accuracy: mAcc,
        precision: mPrec,
        recall: mRec,
        f1Score: mF1,
        avgLatencyMs: m.count > 0 ? Number((m.latencyMs / m.count).toFixed(2)) : 0,
      };
    })
    .filter((item) => item.samples > 0);

  const thresholdSweep: ThresholdSweepPoint[] = [];
  for (let step = 20; step <= 80; step += 1) {
    const th = Number((step / 100).toFixed(2));
    let sTp = 0;
    let sFp = 0;
    let sTn = 0;
    let sFn = 0;
    for (const row of evaluatedOutcomes) {
      const pred = row.score >= th;
      if (row.actualPhishing && pred) sTp++;
      else if (!row.actualPhishing && pred) sFp++;
      else if (!row.actualPhishing && !pred) sTn++;
      else sFn++;
    }
    const sTotal = sTp + sFp + sTn + sFn;
    const sAcc = roundPct(sTp + sTn, sTotal);
    const sPrec = sTp + sFp > 0 ? roundPct(sTp, sTp + sFp) : 100;
    const sRec = sTp + sFn > 0 ? roundPct(sTp, sTp + sFn) : 100;
    const sSpec = sTn + sFp > 0 ? roundPct(sTn, sTn + sFp) : 100;
    const sBal = Number(((sRec + sSpec) / 2).toFixed(2));
    const sF1 = sPrec + sRec > 0 ? Number(((2 * sPrec * sRec) / (sPrec + sRec)).toFixed(2)) : 0;
    const sFpr = sFp + sTn > 0 ? roundPct(sFp, sFp + sTn) : 0;
    const sFnr = sFn + sTp > 0 ? roundPct(sFn, sFn + sTp) : 0;
    thresholdSweep.push({
      threshold: th,
      accuracy: sAcc,
      balancedAccuracy: sBal,
      precision: sPrec,
      recall: sRec,
      f1Score: sF1,
      fpr: sFpr,
      fnr: sFnr,
      confusionMatrix: {
        trueNegative: sTn,
        falsePositive: sFp,
        falseNegative: sFn,
        truePositive: sTp,
      },
    });
  }

  const promoted = f1Score >= BASELINE_F1_POLICY && recall >= 80;
  const payload: ModelMetricsPayload = {
    modality,
    accuracy,
    balancedAccuracy,
    precision,
    recall,
    f1Score,
    evaluatedSamples: total,
    avgLatencyMs: total > 0 ? Number((totalLatencyMs / total).toFixed(2)) : 0,
    confusionMatrix: {
      trueNegative: tn,
      falsePositive: fp,
      falseNegative: fn,
      truePositive: tp,
    },
    featureImportances,
    modalityBreakdown,
    thresholdSweep,
    model: {
      algorithm: 'Multilayer Fusion Classifier',
      fusionAlpha: settings.fusionAlpha,
      decisionThreshold: DECISION_THRESHOLD,
      featureCount: SIGNAL_DEFINITIONS.length,
      activeAnalyzers: ['UrlReputation', 'AIMailAnalyzer', 'TextPatternCheck', 'YaraRules', 'ScoreFusion'],
      evaluatedAt: new Date().toISOString(),
    },
    training: {
      policy: promoted
        ? 'Guarded evaluation passed — active detection rules meet F1 & recall thresholds.'
        : 'Guarded evaluation active — threshold review recommended before promotion.',
      promoted,
      baselineF1: BASELINE_F1_POLICY,
      candidateMetrics: {
        accuracy,
        precision,
        recall,
        f1Score,
      },
      decisionThreshold: DECISION_THRESHOLD,
    },
  };

  metricsCache.set(modality, payload);
  return payload;
}
