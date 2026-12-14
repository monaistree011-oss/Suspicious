import type { SecuritySignal } from './riskEngine.ts';

function parseUrl(raw: unknown, base?: string | null): URL | null {
  const val = String(raw || '').trim();
  if (!val) return null;
  try {
    if (base) return new URL(val, base);
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(val)) {
      return new URL(val);
    }
    if (val.includes('.')) {
      return new URL(`https://${val}`);
    }
    return null;
  } catch {
    return null;
  }
}

function normalizeHostname(host: string): string {
  return host.trim().toLowerCase().replace(/^www\./, '');
}

function isSameSite(a: string, b: string): boolean {
  const na = normalizeHostname(a);
  const nb = normalizeHostname(b);
  if (!na || !nb) return false;
  return na === nb || na.endsWith(`.${nb}`) || nb.endsWith(`.${na}`);
}

const SUSPICIOUS_TLDS = ['.xyz', '.top', '.tk', '.ml', '.ga', '.cf', '.gq', '.click', '.work', '.buzz', '.zip'];

function looksSuspiciousDomain(host: string): boolean {
  const h = normalizeHostname(host);
  if (!h) return false;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(h)) return true;
  if (h.includes('xn--')) return true;
  if (SUSPICIOUS_TLDS.some((tld) => h.endsWith(tld))) return true;
  if (/(verify|login|secure|account|update|wallet|payroll).*-/.test(h)) return true;
  return false;
}

export function analyzeTransferSecurity(payload: Record<string, any> | null | undefined) {
  const data = payload || {};
  const pageUrl = data.pageUrl || data.page_url || data.sourceUrl || '';
  const destination = data.destination || data.formAction || data.url || pageUrl;
  const direction = data.direction || data.transferDirection || 'upload';
  const expectedDomains: string[] = Array.isArray(data.expectedDomains || data.expected_domains)
    ? data.expectedDomains || data.expected_domains
    : [];

  const parsedPage = parseUrl(pageUrl);
  const parsedDestination = parseUrl(destination, pageUrl ? String(pageUrl) : null);
  const sourceHost = normalizeHostname(parsedPage?.hostname || '');
  const destinationHost = normalizeHostname(parsedDestination?.hostname || '');
  const protocol = (
    parsedDestination?.protocol.replace(':', '') ||
    parsedPage?.protocol.replace(':', '') ||
    ''
  ).toLowerCase();

  const encrypted = protocol === 'https';
  const sameSite = sourceHost && destinationHost ? isSameSite(sourceHost, destinationHost) : false;
  const expected = expectedDomains.some((item) => isSameSite(destinationHost, String(item)));
  const external = Boolean(destinationHost && sourceHost && !sameSite && !expected);
  const suspiciousDestination = looksSuspiciousDomain(destinationHost);

  const signals: SecuritySignal[] = [];
  if (protocol === 'http') {
    signals.push({
      name: 'unencrypted_transfer',
      severity: 'HIGH',
      reason: 'File transfer uses HTTP instead of HTTPS/TLS',
    });
  } else if (!protocol && (pageUrl || destination)) {
    signals.push({
      name: 'unknown_transfer_protocol',
      severity: 'LOW',
      reason: 'Transfer protocol could not be determined',
    });
  }
  if (external) {
    signals.push({
      name: 'external_transfer_destination',
      severity: 'MEDIUM',
      reason: 'File transfer destination is outside the current site',
    });
  }
  if (suspiciousDestination) {
    signals.push({
      name: 'suspicious_transfer_destination',
      severity: 'HIGH',
      reason: 'Transfer destination has suspicious domain characteristics',
    });
  }

  return {
    protocol: protocol ? protocol.toUpperCase() : 'UNKNOWN',
    encrypted: protocol ? encrypted : null,
    direction: String(direction),
    source: sourceHost || 'Local Device',
    destination: destinationHost || 'UNKNOWN',
    same_domain: sameSite,
    external_destination: external,
    suspicious_destination: suspiciousDestination,
    signals,
  };
}
