import fs from 'node:fs';
import path from 'node:path';
import {
  runAIMailAnalyzer,
  runTextPatternCheck,
  runUrlReputation,
  runYaraRules,
} from './analyzers.ts';
import { analyzerResultsToProbability, extractSingleUrl, fuseAll } from './fusion.ts';

export type DatasetItemType = 'url' | 'email' | 'sms' | 'script';
export type DatasetIocType = 'domain' | 'ip' | 'hash_md5' | 'hash_sha1' | 'hash_sha256';
export type DatasetAnyType = DatasetItemType | DatasetIocType;
export type DatasetLabel = 'phishing' | 'benign';

export interface DatasetRecord {
  id: string;
  type: DatasetAnyType;
  content: string;
  label: DatasetLabel;
  split: string;
  source: string;
}

export interface ContentDatasetRecord extends DatasetRecord {
  type: DatasetItemType;
}

export interface DatasetManifestEntry {
  id: string;
  name: string;
  origin: string;
  type: DatasetAnyType;
  file: string;
  total: number;
  phishing: number;
  benign: number;
}

export interface DatasetManifest {
  generated_at: string;
  datasets: DatasetManifestEntry[];
  total_records: number;
}

export interface DatasetMatch {
  matched: true;
  id: string;
  type: DatasetAnyType;
  ground_truth: DatasetLabel;
  split: string;
  source: string;
}

export interface DatasetQueryOptions {
  type?: 'all' | DatasetAnyType;
  label?: 'all' | DatasetLabel;
  split?: string;
  q?: string;
  limit?: number;
  offset?: number;
}

export interface EvaluationItemResult {
  id: string;
  type: DatasetItemType;
  content: string;
  ground_truth: DatasetLabel;
  predicted: DatasetLabel;
  phishing_score: number;
  correct: boolean;
  latency_ms: number;
}

export interface EvaluationReport {
  type: 'all' | DatasetItemType;
  split: string;
  sample_size: number;
  correct: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1_score: number;
  confusion_matrix: {
    tp: number;
    fp: number;
    tn: number;
    fn: number;
  };
  avg_latency_ms: number;
  total_latency_ms: number;
  results: EvaluationItemResult[];
}

function normalizeUrlKey(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/^www\./, '')
    .replace(/\/+$/, '');
}

function normalizeTextKey(raw: string): string {
  return raw.replace(/\s+/g, ' ').trim().toLowerCase();
}

function normalizeDomainKey(raw: string): string {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/^hxxps?:\/\//i, '')
    .replace(/^https?:\/\//i, '')
    .split('/')[0]
    .split('?')[0]
    .split('#')[0]
    .split(':')[0]
    .replace(/^www\./, '')
    .replace(/\.+$/, '');
  return cleaned;
}

function normalizeIpKey(raw: string): string {
  return raw
    .trim()
    .replace(/^https?:\/\//i, '')
    .split('/')[0]
    .split(':')[0]
    .trim();
}

export class KaggleDatasetService {
  private manifest: DatasetManifest | null = null;
  private urls: ContentDatasetRecord[] = [];
  private emails: ContentDatasetRecord[] = [];
  private sms: ContentDatasetRecord[] = [];
  private scripts: ContentDatasetRecord[] = [];
  private domains: DatasetRecord[] = [];
  private ips: DatasetRecord[] = [];
  private md5s: DatasetRecord[] = [];
  private sha1s: DatasetRecord[] = [];
  private sha256s: DatasetRecord[] = [];
  private interleavedAll: ContentDatasetRecord[] = [];
  private allRecords: DatasetRecord[] = [];
  private urlIndex = new Map<string, DatasetRecord>();
  private textIndex = new Map<string, DatasetRecord>();
  private domainIndex = new Map<string, DatasetRecord>();
  private ipIndex = new Map<string, DatasetRecord>();
  private hashIndex = new Map<string, DatasetRecord>();

  constructor(dataDir?: string) {
    const defaultDir = fs.existsSync(path.resolve(process.cwd(), 'server', 'data', 'kaggle_dataset_manifest.json'))
      ? path.resolve(process.cwd(), 'server', 'data')
      : path.resolve(process.cwd(), 'data');
    this.load(dataDir || defaultDir);
  }

  private readJsonSafe<T>(filePath: string, fallback: T): T {
    try {
      if (!fs.existsSync(filePath)) return fallback;
      return JSON.parse(fs.readFileSync(filePath, 'utf8')) as T;
    } catch {
      return fallback;
    }
  }

  private load(dataDir: string): void {
    this.manifest = this.readJsonSafe<DatasetManifest | null>(
      path.join(dataDir, 'kaggle_dataset_manifest.json'),
      null
    );
    this.urls = this.readJsonSafe<ContentDatasetRecord[]>(path.join(dataDir, 'kaggle_phishing_urls.json'), []);
    this.emails = this.readJsonSafe<ContentDatasetRecord[]>(path.join(dataDir, 'kaggle_phishing_emails.json'), []);
    this.sms = this.readJsonSafe<ContentDatasetRecord[]>(path.join(dataDir, 'kaggle_phishing_sms.json'), []);
    this.scripts = this.readJsonSafe<ContentDatasetRecord[]>(path.join(dataDir, 'kaggle_phishing_scripts.json'), []);
    this.domains = this.readJsonSafe<DatasetRecord[]>(path.join(dataDir, 'kaggle_ioc_domains.json'), []);
    this.ips = this.readJsonSafe<DatasetRecord[]>(path.join(dataDir, 'kaggle_ioc_ips.json'), []);
    this.md5s = this.readJsonSafe<DatasetRecord[]>(path.join(dataDir, 'kaggle_ioc_hashes_md5.json'), []);
    this.sha1s = this.readJsonSafe<DatasetRecord[]>(path.join(dataDir, 'kaggle_ioc_hashes_sha1.json'), []);
    this.sha256s = this.readJsonSafe<DatasetRecord[]>(path.join(dataDir, 'kaggle_ioc_hashes_sha256.json'), []);

    for (const r of this.urls) {
      const key = normalizeUrlKey(r.content);
      if (key) this.urlIndex.set(key, r);
      const rawLower = r.content.trim().toLowerCase();
      if (rawLower) this.urlIndex.set(rawLower, r);
    }

    for (const r of [...this.emails, ...this.sms, ...this.scripts]) {
      const key = normalizeTextKey(r.content);
      if (key) this.textIndex.set(key, r);
    }

    for (const r of this.domains) {
      const key = normalizeDomainKey(r.content);
      if (key) this.domainIndex.set(key, r);
    }

    for (const r of this.ips) {
      const key = normalizeIpKey(r.content);
      if (key) this.ipIndex.set(key, r);
    }

    for (const r of [...this.md5s, ...this.sha1s, ...this.sha256s]) {
      const key = r.content.trim().toLowerCase();
      if (key) this.hashIndex.set(key, r);
    }

    const maxLen = Math.max(this.urls.length, this.emails.length, this.sms.length, this.scripts.length);
    const merged: ContentDatasetRecord[] = [];
    for (let i = 0; i < maxLen; i++) {
      if (i < this.urls.length) merged.push(this.urls[i]);
      if (i < this.emails.length) merged.push(this.emails[i]);
      if (i < this.sms.length) merged.push(this.sms[i]);
      if (i < this.scripts.length) merged.push(this.scripts[i]);
    }
    this.interleavedAll = merged;
    this.allRecords = [
      ...merged,
      ...this.domains,
      ...this.ips,
      ...this.md5s,
      ...this.sha1s,
      ...this.sha256s,
    ];
  }

  getSummary() {
    const all = this.allRecords;
    const totalPhishing = all.filter((x) => x.label === 'phishing').length;
    const totalBenign = all.filter((x) => x.label === 'benign').length;

    return {
      loaded: all.length > 0,
      generated_at: this.manifest?.generated_at || null,
      total_records: all.length,
      breakdown: {
        phishing: totalPhishing,
        benign: totalBenign,
        by_type: {
          url: this.urls.length,
          email: this.emails.length,
          sms: this.sms.length,
          script: this.scripts.length,
          domain: this.domains.length,
          ip: this.ips.length,
          hash_md5: this.md5s.length,
          hash_sha1: this.sha1s.length,
          hash_sha256: this.sha256s.length,
        },
      },
      datasets: this.manifest?.datasets || [],
    };
  }

  lookupUrl(url: string): DatasetMatch | null {
    const trimmed = url.trim().toLowerCase();
    const norm = normalizeUrlKey(url);
    const hit = this.urlIndex.get(trimmed) || this.urlIndex.get(norm);
    if (!hit) return null;
    return {
      matched: true,
      id: hit.id,
      type: hit.type,
      ground_truth: hit.label,
      split: hit.split,
      source: hit.source,
    };
  }

  lookupDomain(domainOrHost: string): DatasetMatch | null {
    const norm = normalizeDomainKey(domainOrHost);
    if (!norm) return null;
    const exact = this.domainIndex.get(norm);
    if (exact) {
      return {
        matched: true,
        id: exact.id,
        type: exact.type,
        ground_truth: exact.label,
        split: exact.split,
        source: exact.source,
      };
    }

    const parts = norm.split('.');
    for (let i = 1; i < parts.length - 1; i++) {
      const parent = parts.slice(i).join('.');
      const parentHit = this.domainIndex.get(parent);
      if (parentHit && parentHit.label === 'phishing') {
        return {
          matched: true,
          id: parentHit.id,
          type: parentHit.type,
          ground_truth: parentHit.label,
          split: parentHit.split,
          source: parentHit.source,
        };
      }
    }
    return null;
  }

  lookupIp(ip: string): DatasetMatch | null {
    const norm = normalizeIpKey(ip);
    if (!norm) return null;
    const hit = this.ipIndex.get(norm);
    if (!hit) return null;
    return {
      matched: true,
      id: hit.id,
      type: hit.type,
      ground_truth: hit.label,
      split: hit.split,
      source: hit.source,
    };
  }

  lookupHash(hash: string): DatasetMatch | null {
    const norm = hash.trim().toLowerCase();
    if (!norm) return null;
    const hit = this.hashIndex.get(norm);
    if (!hit) return null;
    return {
      matched: true,
      id: hit.id,
      type: hit.type,
      ground_truth: hit.label,
      split: hit.split,
      source: hit.source,
    };
  }

  lookupText(text: string): DatasetMatch | null {
    const norm = normalizeTextKey(text);
    if (!norm) return null;
    const hit = this.textIndex.get(norm);
    if (!hit) return null;
    return {
      matched: true,
      id: hit.id,
      type: hit.type,
      ground_truth: hit.label,
      split: hit.split,
      source: hit.source,
    };
  }

  querySamples(opts: DatasetQueryOptions = {}) {
    const type = opts.type || 'all';
    const label = opts.label || 'all';
    const split = (opts.split || 'all').toLowerCase();
    const q = (opts.q || '').trim().toLowerCase();
    const limit = Math.min(100, Math.max(1, Number(opts.limit) || 24));
    const offset = Math.max(0, Number(opts.offset) || 0);

    let pool: DatasetRecord[];
    if (type === 'url') pool = this.urls;
    else if (type === 'email') pool = this.emails;
    else if (type === 'sms') pool = this.sms;
    else if (type === 'script') pool = this.scripts;
    else if (type === 'domain') pool = this.domains;
    else if (type === 'ip') pool = this.ips;
    else if (type === 'hash_md5') pool = this.md5s;
    else if (type === 'hash_sha1') pool = this.sha1s;
    else if (type === 'hash_sha256') pool = this.sha256s;
    else pool = this.allRecords;

    const filtered = pool.filter((item) => {
      if (label !== 'all' && item.label !== label) return false;
      if (split !== 'all' && item.split.toLowerCase() !== split) return false;
      if (q && !item.content.toLowerCase().includes(q) && !item.id.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });

    const items = filtered.slice(offset, offset + limit);
    return {
      total_dataset: this.allRecords.length,
      filtered_total: filtered.length,
      limit,
      offset,
      items,
    };
  }

  getInternalEvalPool(
    type: 'all' | DatasetItemType = 'all',
    maxPerClass = 80
  ): ContentDatasetRecord[] {
    let pool: ContentDatasetRecord[];
    if (type === 'url') pool = this.urls;
    else if (type === 'email') pool = this.emails;
    else if (type === 'sms') pool = this.sms;
    else if (type === 'script') pool = this.scripts;
    else pool = this.interleavedAll;

    const testOrVal = pool.filter((r) => {
      const s = r.split.toLowerCase();
      return s === 'test' || s === 'val' || s === 'validation';
    });
    const sourcePool = testOrVal.length >= 20 ? testOrVal : pool;

    const phishing = sourcePool.filter((r) => r.label === 'phishing');
    const benign = sourcePool.filter((r) => r.label === 'benign');

    const pickSpread = (arr: ContentDatasetRecord[], count: number): ContentDatasetRecord[] => {
      if (arr.length <= count) return arr.slice(0, count);
      const step = arr.length / count;
      const out: ContentDatasetRecord[] = [];
      for (let i = 0; i < count; i++) {
        out.push(arr[Math.min(arr.length - 1, Math.floor(i * step))]);
      }
      return out;
    };

    const chosenPhish = pickSpread(phishing, maxPerClass);
    const chosenBenign = pickSpread(benign, maxPerClass);
    const merged: ContentDatasetRecord[] = [];
    const maxLen = Math.max(chosenPhish.length, chosenBenign.length);
    for (let i = 0; i < maxLen; i++) {
      if (i < chosenPhish.length) merged.push(chosenPhish[i]);
      if (i < chosenBenign.length) merged.push(chosenBenign[i]);
    }
    return merged;
  }

  async evaluateBatch(
    opts: { type?: 'all' | DatasetItemType; limit?: number; split?: string } = {}
  ): Promise<EvaluationReport> {
    const type = opts.type || 'all';
    const split = opts.split || 'all';
    const targetLimit = Math.min(60, Math.max(4, Number(opts.limit) || 20));

    let pool: ContentDatasetRecord[];
    if (type === 'url') pool = this.urls;
    else if (type === 'email') pool = this.emails;
    else if (type === 'sms') pool = this.sms;
    else if (type === 'script') pool = this.scripts;
    else pool = this.interleavedAll;

    if (split !== 'all') {
      const splitFiltered = pool.filter((r) => r.split.toLowerCase() === split.toLowerCase());
      if (splitFiltered.length > 0) pool = splitFiltered;
    }

    const phishingPool = pool.filter((r) => r.label === 'phishing');
    const benignPool = pool.filter((r) => r.label === 'benign');
    const half = Math.floor(targetLimit / 2);

    const pickSpread = (arr: ContentDatasetRecord[], count: number): ContentDatasetRecord[] => {
      if (arr.length <= count) return arr.slice(0, count);
      const step = Math.max(1, Math.floor(arr.length / count));
      const out: ContentDatasetRecord[] = [];
      for (let i = 0; i < arr.length && out.length < count; i += step) {
        out.push(arr[i]);
      }
      return out;
    };

    const chosenPhish = pickSpread(phishingPool, half);
    const chosenBenign = pickSpread(benignPool, targetLimit - chosenPhish.length);
    const batch: ContentDatasetRecord[] = [];
    const maxN = Math.max(chosenPhish.length, chosenBenign.length);
    for (let i = 0; i < maxN; i++) {
      if (i < chosenPhish.length) batch.push(chosenPhish[i]);
      if (i < chosenBenign.length) batch.push(chosenBenign[i]);
    }

    const totalStart = process.hrtime.bigint();
    const results: EvaluationItemResult[] = [];
    let tp = 0;
    let fp = 0;
    let tn = 0;
    let fn = 0;

    for (const item of batch) {
      const itemStart = process.hrtime.bigint();
      let phishingScore = 0.3;

      if (item.type === 'url') {
        const urlReport = await runUrlReputation({ value: item.content }, { skipExternalLookups: true });
        phishingScore = analyzerResultsToProbability([urlReport]) ?? 0.3;
      } else {
        const textReports = [
          runAIMailAnalyzer({ body: item.content, value: item.content }),
          runTextPatternCheck({ body: item.content, value: item.content }),
          runYaraRules({ body: item.content, value: item.content }),
        ];
        const textP = analyzerResultsToProbability(textReports);
        const embeddedUrl = extractSingleUrl(item.content);
        let urlP: number | null = null;
        if (embeddedUrl) {
          const urlReport = await runUrlReputation({ value: embeddedUrl }, { skipExternalLookups: true });
          urlP = analyzerResultsToProbability([urlReport]);
        }
        const fused = fuseAll(textP, urlP, null, null, 0.75);
        phishingScore = fused.fused_prob;
      }

      const latencyMs = Number((Number(process.hrtime.bigint() - itemStart) / 1e6).toFixed(1));
      const predicted: DatasetLabel = phishingScore >= 0.5 ? 'phishing' : 'benign';
      const correct = predicted === item.label;

      if (item.label === 'phishing' && predicted === 'phishing') tp++;
      else if (item.label === 'benign' && predicted === 'phishing') fp++;
      else if (item.label === 'benign' && predicted === 'benign') tn++;
      else fn++;

      results.push({
        id: item.id,
        type: item.type,
        content: item.content,
        ground_truth: item.label,
        predicted,
        phishing_score: Number(phishingScore.toFixed(4)),
        correct,
        latency_ms: latencyMs,
      });
    }

    const totalLatencyMs = Number((Number(process.hrtime.bigint() - totalStart) / 1e6).toFixed(1));
    const sampleSize = results.length;
    const correctCount = tp + tn;
    const accuracy = sampleSize > 0 ? Number((correctCount / sampleSize).toFixed(4)) : 0;
    const precision = tp + fp > 0 ? Number((tp / (tp + fp)).toFixed(4)) : 1;
    const recall = tp + fn > 0 ? Number((tp / (tp + fn)).toFixed(4)) : 1;
    const f1Score =
      precision + recall > 0 ? Number(((2 * precision * recall) / (precision + recall)).toFixed(4)) : 0;
    const avgLatencyMs = sampleSize > 0 ? Number((totalLatencyMs / sampleSize).toFixed(1)) : 0;

    return {
      type,
      split,
      sample_size: sampleSize,
      correct: correctCount,
      accuracy,
      precision,
      recall,
      f1_score: f1Score,
      confusion_matrix: { tp, fp, tn, fn },
      avg_latency_ms: avgLatencyMs,
      total_latency_ms: totalLatencyMs,
      results,
    };
  }
}

export const datasetService = new KaggleDatasetService();
