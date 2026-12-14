import type { AnalyzerResult } from './analyzers.ts';

const FULL_URL_PATTERN = /(https?:\/\/[^\s)>\]]+)/i;
const BARE_DOMAIN_PATTERN = /(?<![@/\w.-])([a-zA-Z0-9-]{2,}\.[a-zA-Z]{2,})(\/[^\s)>]*)?/i;

export interface FusionResult {
  fused_prob: number;
  label: 0 | 1;
  text: number | null;
  url: number | null;
  img: number | null;
  ocr: number | null;
}

export function extractSingleUrl(text: string): string | null {
  if (!text) return null;
  const cleaned = text.trim();
  const fullMatch = FULL_URL_PATTERN.exec(cleaned);
  if (fullMatch) return fullMatch[1].replace(/[.,;:!?)(]+$/, '');

  const bareMatch = BARE_DOMAIN_PATTERN.exec(cleaned);
  if (bareMatch) {
    let candidate = bareMatch[0].trim().replace(/[.,;:!?)(]+$/, '');
    const escaped = candidate.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const emailRegex = new RegExp(`\\b[\\w.-]+@${escaped}\\b`);
    if (/\.[a-zA-Z]{2,}$/.test(candidate) && !emailRegex.test(cleaned)) {
      if (!/^https?:\/\//i.test(candidate)) candidate = `https://${candidate}`;
      return candidate;
    }
  }
  return null;
}

export function urlMulticlassToBinary(urlProbs: Record<string, number>): number {
  return Math.min(1.0, (urlProbs.phishing ?? 0) + (urlProbs.malware ?? 0));
}

export function fuseAll(
  textP: number | null,
  urlPBin: number | null,
  imgP: number | null,
  ocrP: number | null,
  alpha = 0.8
): FusionResult {
  const modalities = { text: textP, url: urlPBin, img: imgP, ocr: ocrP };

  let textSignal: number | null = null;
  if (textP !== null && ocrP !== null) textSignal = Math.max(textP, ocrP);
  else if (textP !== null) textSignal = textP;
  else if (ocrP !== null) textSignal = ocrP;

  const available: Record<string, number> = {};
  if (textSignal !== null) available.text = textSignal;
  if (urlPBin !== null) available.url = urlPBin;
  if (imgP !== null) available.img = imgP;

  const keys = Object.keys(available);
  if (keys.length === 0) {
    return { fused_prob: 0.0, label: 0, ...modalities };
  }

  let fused = 0.0;
  if ('text' in available) {
    const others = keys.filter((k) => k !== 'text');
    if (others.length > 0) {
      const share = (1.0 - alpha) / others.length;
      fused = alpha * available.text + others.reduce((acc, k) => acc + share * available[k], 0);
    } else {
      fused = available.text;
    }
  } else {
    fused = keys.reduce((acc, k) => acc + available[k], 0) / keys.length;
  }

  const maxModalitySignal = Math.max(...Object.values(available));
  if (maxModalitySignal >= 0.78) {
    fused = Math.max(fused, Number((maxModalitySignal * 0.92).toFixed(4)));
  }

  const rounded = Number(Math.min(1, Math.max(0, fused)).toFixed(4));
  return {
    fused_prob: rounded,
    label: rounded >= 0.5 ? 1 : 0,
    ...modalities,
  };
}

export function analyzerResultsToProbability(reports: AnalyzerResult[]): number | null {
  const counted = reports.filter((r) => r.counted);
  if (!counted.length) return null;

  let maxProb = 0;
  for (const r of counted) {
    const conf = Math.min(100, Math.max(0, r.confidence || 0)) / 100;
    let p = 0.15;
    if (r.verdict === 'malicious') {
      p = Math.max(0.8, 0.75 + conf * 0.24);
    } else if (r.verdict === 'suspicious') {
      p = Math.max(0.55, 0.45 + conf * 0.35);
    } else if (r.verdict === 'inconclusive') {
      const signals = Array.isArray(r.evidence?.matched_signals) ? r.evidence.matched_signals.length : 0;
      p = Math.min(0.45, 0.18 + signals * 0.05);
    } else {
      p = 0.05;
    }
    if (p > maxProb) maxProb = p;
  }

  return Number(maxProb.toFixed(4));
}

export function verdictToProbability(verdict: string): number {
  const v = verdict.toUpperCase().trim();
  if (v === 'DANGEROUS' || v === 'MALICIOUS' || v === 'PHISHING') return 0.9;
  if (v === 'SUSPICIOUS') return 0.65;
  if (v === 'SAFE' || v === 'BENIGN' || v === 'CLEAN') return 0.08;
  return 0.35;
}

export function fusedProbToVerdict(
  fusedProb: number,
  reports: AnalyzerResult[]
): 'SAFE' | 'INCONCLUSIVE' | 'SUSPICIOUS' | 'DANGEROUS' {
  const hasMalicious = reports.some((r) => r.counted && r.verdict === 'malicious');
  const hasSuspicious = reports.some((r) => r.counted && r.verdict === 'suspicious');
  const hasCleanOnly =
    reports.length > 0 && reports.every((r) => !r.counted || r.verdict === 'clean');

  if (hasMalicious || fusedProb >= 0.78) return 'DANGEROUS';
  if (hasSuspicious || fusedProb >= 0.5) return 'SUSPICIOUS';
  if (hasCleanOnly && fusedProb < 0.2) return 'SAFE';
  return 'INCONCLUSIVE';
}
