import net from 'node:net';

export interface ParsedIndicatorItem {
  raw: string;
  refanged: string;
  kind: 'url' | 'ip' | 'domain' | 'hash';
  unwrapped_from: string | null;
}

const HASH_RE = /^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$/;
const URL_RE = /^https?:\/\/[^\s/$.?#].[^\s]*$/i;
const DOMAIN_RE = /^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(?:\/[^\s]*)?$/;
const INTERNAL_HOST_RE = /^(localhost|.*\.local|.*\.internal|.*\.corp|.*\.lan)$/i;

export function refangToken(token: string): string {
  let s = token.trim();
  s = s.replace(/^hxxps:\/\//i, 'https://');
  s = s.replace(/^hxxp:\/\//i, 'http://');
  s = s.replaceAll('[.]', '.').replaceAll('(.)', '.');
  s = s.replace(/\[dot\]/gi, '.');
  s = s.replaceAll('[@]', '@');
  s = s.replace(/^[ "'<>(),;]+|[ "'<>(),;]+$/g, '');
  return s;
}

export function unwrapProtectedUrl(urlStr: string): [string, string | null] {
  try {
    const parsed = new URL(urlStr);
    const host = parsed.hostname.toLowerCase();
    if (host.includes('safelinks.protection.outlook.com')) {
      const target = parsed.searchParams.get('url');
      if (target) {
        return [decodeURIComponent(target), 'SafeLinks'];
      }
    }
    if (host.includes('urldefense')) {
      const u = parsed.searchParams.get('u');
      if (u) {
        const encoded = u.replaceAll('-', '%').replaceAll('_', '/');
        return [decodeURIComponent(encoded), 'URLDefense'];
      }
      const m = urlStr.match(/__([^_]+)__/);
      if (m) {
        return [m[1], 'URLDefense'];
      }
    }
  } catch {
    // ignore malformed URL
  }
  return [urlStr, null];
}

function isPrivateIpv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 10) return true;
  if (a === 127) return true;
  if (a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

function isPrivateIpv6(ip: string): boolean {
  const lower = ip.toLowerCase();
  return (
    lower === '::1' ||
    lower === '::' ||
    lower.startsWith('fc') ||
    lower.startsWith('fd') ||
    lower.startsWith('fe80:') ||
    lower.startsWith('ff')
  );
}

export function isPrivateOrInternal(value: string, kind: string): boolean {
  if (kind === 'ip') {
    const ipVersion = net.isIP(value);
    if (ipVersion === 4) return isPrivateIpv4(value);
    if (ipVersion === 6) return isPrivateIpv6(value);
    return true;
  }

  if (kind === 'url' || kind === 'domain') {
    let host = '';
    if (kind === 'url') {
      try {
        host = new URL(value).hostname;
      } catch {
        return true;
      }
    } else {
      host = value.split('/')[0];
    }
    if (!host) return true;
    if (INTERNAL_HOST_RE.test(host)) return true;
    const ipVersion = net.isIP(host);
    if (ipVersion === 4) return isPrivateIpv4(host);
    if (ipVersion === 6) return isPrivateIpv6(host);
    return false;
  }

  return false;
}

export function parseIndicators(rawText: string): { items: ParsedIndicatorItem[]; skipped: number } {
  const tokens = (rawText || '')
    .split(/[\r\n,\s]+/)
    .map((t) => t.trim())
    .filter(Boolean);

  const seen = new Set<string>();
  const items: ParsedIndicatorItem[] = [];
  let skipped = 0;

  for (const raw of tokens) {
    let refanged = refangToken(raw);
    if (!refanged) continue;

    let unwrappedFrom: string | null = null;
    if (/^https?:\/\//i.test(refanged)) {
      const [unwrapped, src] = unwrapProtectedUrl(refanged);
      unwrappedFrom = src;
      refanged = refangToken(unwrapped);
    }

    let kind: ParsedIndicatorItem['kind'] | null = null;
    if (HASH_RE.test(refanged)) {
      kind = 'hash';
    } else if (net.isIP(refanged) !== 0) {
      kind = 'ip';
    } else if (URL_RE.test(refanged)) {
      kind = 'url';
    } else if (DOMAIN_RE.test(refanged)) {
      if (refanged.includes('/')) {
        kind = 'url';
        refanged = `https://${refanged}`;
      } else {
        kind = 'domain';
      }
    }

    if (!kind) continue;

    if (isPrivateOrInternal(refanged, kind)) {
      skipped += 1;
      continue;
    }

    const key = `${kind}:${refanged.toLowerCase()}`;
    if (seen.has(key)) continue;
    seen.add(key);

    items.push({
      raw,
      refanged,
      kind,
      unwrapped_from: unwrappedFrom,
    });
  }

  return { items, skipped };
}
