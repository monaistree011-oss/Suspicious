import { ParsedIndicator, IndicatorKind } from '../types';

const PRIVATE_IP_RE = /^(?:0\.|10\.|127\.|192\.168\.|192\.0\.0\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.|198\.(?:18|19)\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|2(?:2[4-9]|3\d|4\d|5[0-5])\.|::1$)/i;
const INTERNAL_HOST_RE = /^(localhost|.*\.local|.*\.internal|.*\.corp|.*\.lan)$/i;
const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
const HASH_RE = /^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$/;
const URL_RE = /^https?:\/\/[^\s/$.?#].[^\s]*$/i;
const DOMAIN_RE = /^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(?:\/[^\s]*)?$/;

export function refangToken(token: string): string {
  return token
    .trim()
    .replace(/^hxxps:\/\//i, 'https://')
    .replace(/^hxxp:\/\//i, 'http://')
    .replace(/\[\.\]/g, '.')
    .replace(/\(\.\)/g, '.')
    .replace(/\[dot\]/gi, '.')
    .replace(/\[@\]/g, '@')
    .replace(/^\s*["'<>()]+|["'<>(),;]+\s*$/g, '');
}

export function unwrapProtectedUrl(urlStr: string): { url: string; unwrappedFrom: string | null } {
  try {
    const parsed = new URL(urlStr);
    // Microsoft SafeLinks: *.safelinks.protection.outlook.com/?url=...
    if (parsed.hostname.toLowerCase().includes('safelinks.protection.outlook.com')) {
      const target = parsed.searchParams.get('url');
      if (target) {
        return { url: decodeURIComponent(target), unwrappedFrom: 'SafeLinks' };
      }
    }
    // Proofpoint URLDefense v2/v3: urldefense.proofpoint.com/v2/url?u=... or urldefense.com/v3/__...__
    if (parsed.hostname.toLowerCase().includes('urldefense')) {
      const uParam = parsed.searchParams.get('u');
      if (uParam) {
        const decoded = decodeURIComponent(uParam.replace(/-/g, '%').replace(/_/g, '/'));
        return { url: decoded, unwrappedFrom: 'URLDefense' };
      }
      const v3Match = urlStr.match(/__([^_]+)__/);
      if (v3Match?.[1]) {
        return { url: v3Match[1], unwrappedFrom: 'URLDefense' };
      }
    }
  } catch {
    // ignore invalid URL
  }
  return { url: urlStr, unwrappedFrom: null };
}

function extractHost(urlStr: string): string {
  try {
    return new URL(urlStr).hostname;
  } catch {
    return urlStr.split('/')[0].split(':')[0];
  }
}

export function isPrivateOrInternal(value: string, kind: IndicatorKind): boolean {
  if (kind === 'ip') {
    return PRIVATE_IP_RE.test(value);
  }
  if (kind === 'url' || kind === 'domain') {
    const host = kind === 'url' ? extractHost(value) : value.split('/')[0];
    return PRIVATE_IP_RE.test(host) || INTERNAL_HOST_RE.test(host);
  }
  return false;
}

export function parseIndicators(input: string): {
  indicators: ParsedIndicator[];
  skippedCount: number;
} {
  const rawTokens = input
    .split(/[\r\n,\s]+/)
    .map((t) => t.trim())
    .filter(Boolean);

  const seen = new Set<string>();
  const indicators: ParsedIndicator[] = [];
  let skippedCount = 0;

  for (const raw of rawTokens) {
    let refanged = refangToken(raw);
    if (!refanged) continue;

    let unwrappedFrom: string | null = null;
    if (/^https?:\/\//i.test(refanged)) {
      const unwrapped = unwrapProtectedUrl(refanged);
      refanged = refangToken(unwrapped.url);
      unwrappedFrom = unwrapped.unwrappedFrom;
    }

    let kind: IndicatorKind | null = null;
    if (HASH_RE.test(refanged)) {
      kind = 'hash';
    } else if (IPV4_RE.test(refanged)) {
      kind = 'ip';
    } else if (URL_RE.test(refanged)) {
      kind = 'url';
    } else if (DOMAIN_RE.test(refanged)) {
      kind = refanged.includes('/') ? 'url' : 'domain';
      if (kind === 'url') {
        refanged = `https://${refanged}`;
      }
    }

    if (!kind) continue;

    if (isPrivateOrInternal(refanged, kind)) {
      skippedCount += 1;
      continue;
    }

    const dedupeKey = `${kind}:${refanged.toLowerCase()}`;
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);

    indicators.push({
      raw,
      refanged,
      kind,
      unwrapped_from: unwrappedFrom,
    });
  }

  return { indicators, skippedCount };
}
