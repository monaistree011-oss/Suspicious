import { lookupVirusTotalIoc } from './analyzers.ts';
import { datasetService, type DatasetMatch } from './dataset.ts';
import { store } from '../store.ts';
import type { ReportedIOCRecord } from '../types.ts';

export type IOCType =
  | 'url'
  | 'domain'
  | 'ip'
  | 'hash_md5'
  | 'hash_sha1'
  | 'hash_sha256'
  | 'filename'
  | 'email';

export type IOCSeverity = 'critical' | 'high' | 'medium' | 'low';

export interface StoredIOC {
  id: string;
  iocType: IOCType;
  iocValue: string;
  threatType: string;
  severity: IOCSeverity;
  confidence: number;
  sources: number;
  firstSeenAt: string;
  lastSeenAt: string;
  metadata?: Record<string, unknown>;
}

export interface IOCAssessment {
  verdict: 'malicious' | 'suspicious' | 'clean' | 'unknown';
  riskScore: number;
  summary: string;
  indicators: string[];
  normalizedDomain?: string;
  officialBrand?: boolean;
}

export interface IOCCheckResult {
  found: boolean;
  blocked: boolean;
  ioc?: {
    iocValue: string;
    iocType: IOCType;
    severity: IOCSeverity;
    threatType?: string;
    confidence?: number;
    sources?: number;
    firstSeenAt?: string;
    lastSeenAt?: string;
  };
  confidence?: number;
  assessment: IOCAssessment;
  enrichment?: Record<string, unknown>;
}

export const IOC_TYPES: readonly IOCType[] = [
  'url',
  'domain',
  'ip',
  'hash_md5',
  'hash_sha1',
  'hash_sha256',
  'filename',
  'email',
] as const;

export const IOC_SEVERITIES: readonly IOCSeverity[] = [
  'critical',
  'high',
  'medium',
  'low',
] as const;

export function refangIOCValue(raw: string): string {
  return raw
    .trim()
    .replace(/^hxxps?:\/\//i, (m) => (m.toLowerCase().startsWith('hxxps') ? 'https://' : 'http://'))
    .replace(/\[\.\]/g, '.')
    .replace(/\(\.\)/g, '.')
    .replace(/\[dot\]/gi, '.')
    .replace(/\[@\]/g, '@')
    .replace(/\[at\]/gi, '@')
    .replace(/\[:\]/g, ':');
}

export function isValidIPv4(value: string): boolean {
  const match = value.trim().match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!match) return false;
  return match.slice(1).every((oct) => {
    const n = Number(oct);
    return n >= 0 && n <= 255;
  });
}

export function normalizeHostOrDomain(raw: string): string {
  const cleaned = refangIOCValue(raw).trim().toLowerCase();
  if (!cleaned) return '';

  if (cleaned.includes('@') && !cleaned.startsWith('http://') && !cleaned.startsWith('https://')) {
    const parts = cleaned.split('@');
    const host = (parts[parts.length - 1] || '').split('/')[0].split(':')[0].replace(/\.+$/, '');
    return host;
  }

  try {
    const candidate = /^https?:\/\//i.test(cleaned) ? cleaned : `https://${cleaned}`;
    const parsed = new URL(candidate);
    return parsed.hostname.toLowerCase().replace(/^www\./, '').replace(/\.+$/, '');
  } catch {
    return cleaned
      .replace(/^https?:\/\//i, '')
      .split('/')[0]
      .split('?')[0]
      .split('#')[0]
      .split(':')[0]
      .replace(/^www\./, '')
      .replace(/\.+$/, '');
  }
}

export function matchesDomainOrSubdomain(candidateHost: string, targetDomain: string): boolean {
  const host = candidateHost.toLowerCase().replace(/\.+$/, '');
  const target = targetDomain.toLowerCase().replace(/\.+$/, '');
  if (!host || !target) return false;
  return host === target || host.endsWith(`.${target}`);
}

const KNOWN_BRANDS = [
  'paypal',
  'microsoft',
  'office365',
  'outlook',
  'apple',
  'icloud',
  'google',
  'gmail',
  'amazon',
  'docusign',
  'dropbox',
  'adobe',
  'chase',
  'wellsfargo',
  'bankofamerica',
  'netflix',
  'github',
  'linkedin',
  'okta',
  'meridian',
  'stripe',
  'coinbase',
  'binance',
];

const OFFICIAL_BRAND_DOMAINS = [
  'paypal.com',
  'paypal.me',
  'microsoft.com',
  'office.com',
  'office365.com',
  'live.com',
  'outlook.com',
  'microsoftonline.com',
  'apple.com',
  'icloud.com',
  'google.com',
  'gmail.com',
  'googleapis.com',
  'amazon.com',
  'aws.amazon.com',
  'docusign.com',
  'docusign.net',
  'dropbox.com',
  'adobe.com',
  'chase.com',
  'wellsfargo.com',
  'bankofamerica.com',
  'netflix.com',
  'github.com',
  'githubusercontent.com',
  'linkedin.com',
  'okta.com',
  'stripe.com',
  'coinbase.com',
  'meridian.example',
];

const FREE_WEBMAIL_DOMAINS = new Set([
  'gmail.com',
  'yahoo.com',
  'outlook.com',
  'hotmail.com',
  'live.com',
  'aol.com',
  'proton.me',
  'protonmail.com',
  'icloud.com',
  'mail.com',
  'yandex.com',
  'gmx.com',
  'zoho.com',
]);

const CLEAN_PUBLIC_DNS_IPS = new Set([
  '1.1.1.1',
  '1.0.0.1',
  '8.8.8.8',
  '8.8.4.4',
  '9.9.9.9',
  '208.67.222.222',
  '208.67.220.220',
]);

const SUSPICIOUS_TLDS = new Set([
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'xyz',
  'top',
  'click',
  'work',
  'zip',
  'mov',
  'loan',
  'cam',
  'icu',
  'rest',
  'buzz',
  'monster',
  'shop',
  'live',
]);

const LURE_TOKENS = [
  'login',
  'signin',
  'sign-in',
  'verify',
  'security',
  'update',
  'account',
  'mfa',
  'sso',
  'auth',
  'password',
  'unlock',
  'suspended',
  'billing',
  'invoice',
  'payroll',
  'confirm',
  'wallet',
  'support',
  'portal',
  'recover',
  'helpdesk',
];

const HOMOGLYPH_BRAND_REGEXES: Array<{ brand: string; re: RegExp }> = [
  { brand: 'paypal', re: /paypa[1l]|p[a@]ypa[l1]/i },
  { brand: 'amazon', re: /amaz[0o]n|arnazon/i },
  { brand: 'microsoft', re: /micr[0o]s[0o]ft|rnicrosoft/i },
  { brand: 'google', re: /g[0o][0o]gle|goog[1l]e/i },
  { brand: 'apple', re: /app[1l]e|app[l1]e-?id/i },
  { brand: 'netflix', re: /netf[1l]ix/i },
  { brand: 'github', re: /g[1i]thub/i },
  { brand: 'office365', re: /[0o]ffice365/i },
];

export function isOfficialAnyBrandHost(host: string): boolean {
  const normalized = normalizeHostOrDomain(host);
  if (!normalized) return false;
  return OFFICIAL_BRAND_DOMAINS.some((official) => matchesDomainOrSubdomain(normalized, official));
}

function daysAgoIso(days: number, hour = 10): string {
  const d = new Date(Date.now() - days * 86400_000);
  d.setUTCHours(hour, 15, 0, 0);
  return d.toISOString();
}

class IOCEngine {
  private iocs: StoredIOC[] = [];
  private blockedValues = new Set<string>();

  constructor() {
    this.seedInitialIOCs();
  }

  private seedInitialIOCs() {
    this.iocs = [
      {
        id: 'ioc-seed-1',
        iocType: 'domain',
        iocValue: 'paypa1-security-verify.tk',
        threatType: 'Credential Harvesting / Brand Typosquatting',
        severity: 'critical',
        confidence: 97,
        sources: 3,
        firstSeenAt: daysAgoIso(9, 14),
        lastSeenAt: daysAgoIso(0, 8),
        metadata: {
          pattern: 'Homoglyph (paypa1) + High-Risk Free TLD (.tk)',
          targetBrand: 'PayPal',
        },
      },
      {
        id: 'ioc-seed-2',
        iocType: 'url',
        iocValue: 'https://login-office365-mfa.click/auth',
        threatType: 'AiTM Credential Phishing',
        severity: 'critical',
        confidence: 95,
        sources: 3,
        firstSeenAt: daysAgoIso(6, 11),
        lastSeenAt: daysAgoIso(0, 6),
        metadata: {
          pattern: 'M365 MFA Phishing Kit + .click TLD',
          targetBrand: 'Microsoft Office 365',
        },
      },
      {
        id: 'ioc-seed-3',
        iocType: 'ip',
        iocValue: '185.220.101.47',
        threatType: 'Command & Control (C2) / Phishing Proxy',
        severity: 'high',
        confidence: 91,
        sources: 2,
        firstSeenAt: daysAgoIso(12, 9),
        lastSeenAt: daysAgoIso(1, 17),
        metadata: {
          pattern: 'Known Threat Relay / Anonymizer Exit IP',
          asn: 'AS205100',
        },
      },
      {
        id: 'ioc-seed-4',
        iocType: 'email',
        iocValue: 'hr-benefits-update@amaz0n-portal.top',
        threatType: 'BEC / Look-alike Sender',
        severity: 'high',
        confidence: 93,
        sources: 2,
        firstSeenAt: daysAgoIso(5, 13),
        lastSeenAt: daysAgoIso(1, 10),
        metadata: {
          pattern: 'Zero-Substitution Homoglyph (amaz0n) + .top TLD',
          targetBrand: 'Amazon',
        },
      },
      {
        id: 'ioc-seed-5',
        iocType: 'url',
        iocValue: 'https://meridian-payroll-update.example/sso',
        threatType: 'Credential Harvesting',
        severity: 'critical',
        confidence: 95,
        sources: 3,
        firstSeenAt: daysAgoIso(4, 14),
        lastSeenAt: daysAgoIso(0, 9),
        metadata: {
          pattern: 'Internal Payroll SSO Impersonation',
          campaign: 'Payroll update credential lure',
        },
      },
      {
        id: 'ioc-seed-6',
        iocType: 'domain',
        iocValue: 'meridian-sso-verify.example',
        threatType: 'Look-alike Login Portal',
        severity: 'high',
        confidence: 86,
        sources: 2,
        firstSeenAt: daysAgoIso(7, 8),
        lastSeenAt: daysAgoIso(2, 12),
        metadata: {
          pattern: 'Corporate SSO Verification Lure',
        },
      },
      {
        id: 'ioc-seed-7',
        iocType: 'ip',
        iocValue: '203.0.113.77',
        threatType: 'Bulletproof Phishing Hosting',
        severity: 'medium',
        confidence: 78,
        sources: 2,
        firstSeenAt: daysAgoIso(8, 15),
        lastSeenAt: daysAgoIso(3, 10),
        metadata: {
          pattern: 'Shared Phishing Kit Infrastructure',
          asn: 'AS64512',
        },
      },
      {
        id: 'ioc-seed-8',
        iocType: 'hash_md5',
        iocValue: '9f2b4c7a51e0d3c8a6b7f1e2d4c5a8b9',
        threatType: 'Credential Stealer Payload',
        severity: 'critical',
        confidence: 98,
        sources: 3,
        firstSeenAt: daysAgoIso(10, 14),
        lastSeenAt: daysAgoIso(1, 8),
        metadata: {
          pattern: 'Known Stealer Payload Hash',
          detections: '42/68 engines',
        },
      },
      {
        id: 'ioc-seed-9',
        iocType: 'hash_sha256',
        iocValue: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
        threatType: 'EICAR Test Signature',
        severity: 'low',
        confidence: 99,
        sources: 1,
        firstSeenAt: daysAgoIso(14, 10),
        lastSeenAt: daysAgoIso(14, 10),
        metadata: {
          pattern: 'Standard Antivirus EICAR Test File Hash',
        },
      },
      {
        id: 'ioc-seed-10',
        iocType: 'filename',
        iocValue: 'Invoice_Q3_meridian.xlsm',
        threatType: 'Macro Dropper Attachment',
        severity: 'high',
        confidence: 94,
        sources: 2,
        firstSeenAt: daysAgoIso(6, 16),
        lastSeenAt: daysAgoIso(2, 11),
        metadata: {
          pattern: 'VBA AutoExec Macro + Obfuscated PowerShell',
        },
      },
      {
        id: 'ioc-seed-11',
        iocType: 'filename',
        iocValue: 'Q4_Payroll_Adjustment_Form.html',
        threatType: 'HTML Smuggling Lure',
        severity: 'high',
        confidence: 88,
        sources: 2,
        firstSeenAt: daysAgoIso(3, 12),
        lastSeenAt: daysAgoIso(1, 9),
        metadata: {
          pattern: 'Payroll Credential Smuggling Form',
        },
      },
      {
        id: 'ioc-seed-12',
        iocType: 'domain',
        iocValue: 'secure-docusign-review.buzz',
        threatType: 'Document Signing Phishing',
        severity: 'high',
        confidence: 89,
        sources: 2,
        firstSeenAt: daysAgoIso(2, 11),
        lastSeenAt: daysAgoIso(0, 7),
        metadata: {
          pattern: 'DocuSign Brand Lure + .buzz TLD',
        },
      },
    ];

    // Sync initial seeded IOCs into legacy store.reportedIOCs if empty
    if (store.reportedIOCs.length === 0) {
      for (const item of this.iocs) {
        store.reportedIOCs.push({
          id: store.nextIocId(),
          kind: item.iocType,
          value: item.iocValue,
          threat_type: item.threatType,
          severity: item.severity,
          confidence: item.confidence,
          reported_by: 1,
          created_at: item.firstSeenAt,
        });
      }
    }
  }

  private isBlocked(value: string): boolean {
    if (!value) return false;
    const normalized = value.trim().toLowerCase();
    return this.blockedValues.has(normalized);
  }

  analyzeUrlFeatures(candidateUrl: string): { score: number; indicators: string[] } {
    const indicators: string[] = [];
    let score = 0;

    let parsed: URL | null = null;
    try {
      parsed = new URL(/^https?:\/\//i.test(candidateUrl) ? candidateUrl : `https://${candidateUrl}`);
    } catch {
      return { score: 0.25, indicators: ['malformed_url_structure'] };
    }

    const host = parsed.hostname.toLowerCase();
    const pathAndQuery = `${parsed.pathname}${parsed.search}`.toLowerCase();

    if (isValidIPv4(host)) {
      score += 0.4;
      indicators.push('raw_ip_url_host');
    }

    if (host.includes('xn--')) {
      score += 0.35;
      indicators.push('punycode_idn_domain');
    }

    const tld = host.split('.').pop() || '';
    if (SUSPICIOUS_TLDS.has(tld)) {
      score += 0.32;
      indicators.push(`high_risk_tld_.${tld}`);
    }

    const homoglyphHit = HOMOGLYPH_BRAND_REGEXES.find((h) => h.re.test(host));
    if (homoglyphHit && !isOfficialAnyBrandHost(host)) {
      score += 0.45;
      indicators.push(`homoglyph_brand_${homoglyphHit.brand}`);
    }

    const brandHit = KNOWN_BRANDS.find((b) => host.includes(b));
    if (brandHit && !isOfficialAnyBrandHost(host)) {
      score += 0.35;
      indicators.push(`brand_impersonation_${brandHit}`);
    }

    const lureHostHits = LURE_TOKENS.filter((tok) => host.includes(tok));
    if (lureHostHits.length > 0) {
      score += Math.min(0.4, 0.16 * lureHostHits.length);
      indicators.push(`phishing_lure_keywords(${lureHostHits.slice(0, 3).join(',')})`);
    }

    const lurePathHits = LURE_TOKENS.filter((tok) => pathAndQuery.includes(tok));
    if (lurePathHits.length > 0 && !isOfficialAnyBrandHost(host)) {
      score += Math.min(0.25, 0.1 * lurePathHits.length);
      indicators.push(`credential_path(${lurePathHits.slice(0, 3).join(',')})`);
    }

    const hyphenCount = (host.match(/-/g) || []).length;
    if (hyphenCount >= 2) {
      score += 0.15;
      indicators.push('excessive_domain_hyphens');
    }

    const subdomainParts = host.split('.');
    if (subdomainParts.length >= 4 && !isValidIPv4(host)) {
      score += 0.15;
      indicators.push('deep_subdomain_nesting');
    }

    if (parsed.protocol === 'http:' && lurePathHits.length > 0) {
      score += 0.12;
      indicators.push('insecure_http_auth_path');
    }

    if (candidateUrl.includes('@') && parsed.username) {
      score += 0.35;
      indicators.push('userinfo_at_symbol_obfuscation');
    }

    return {
      score: Math.min(0.98, Math.round(score * 100) / 100),
      indicators,
    };
  }

  checkIOC(iocType: IOCType, iocValue: string, enrich = false): IOCCheckResult {
    const refanged = refangIOCValue(iocValue);
    const needle = refanged.trim().toLowerCase();
    const isHostBased = iocType === 'domain' || iocType === 'url' || iocType === 'email';
    const needleHost = isHostBased ? normalizeHostOrDomain(needle) : '';
    const needleIp =
      iocType === 'ip'
        ? needle.replace(/^https?:\/\//i, '').split('/')[0].split(':')[0]
        : isValidIPv4(needleHost)
          ? needleHost
          : '';

    // 1. Exact IOC value + type match first
    let match = this.iocs.find(
      (i) => i.iocValue.toLowerCase() === needle && i.iocType === iocType
    );

    // 2. Exact value across compatible types (or stripped IP)
    if (!match) {
      match = this.iocs.find(
        (i) =>
          i.iocValue.toLowerCase() === needle ||
          (needleIp && i.iocType === 'ip' && i.iocValue.toLowerCase() === needleIp)
      );
    }

    // 3. Normalized domain/host/IP cross-match
    if (!match && (needleHost || needleIp)) {
      match = this.iocs.find((i) => {
        if (i.iocType === 'ip' && needleIp) {
          return i.iocValue.toLowerCase() === needleIp;
        }
        if (i.iocType !== 'domain' && i.iocType !== 'url' && i.iocType !== 'email') {
          return false;
        }
        const storedHost = normalizeHostOrDomain(i.iocValue);
        if (!storedHost) return false;
        return (
          storedHost === needleHost ||
          (needleHost ? matchesDomainOrSubdomain(needleHost, storedHost) : false)
        );
      });
    }

    if (match) {
      const blocked =
        this.isBlocked(match.iocValue) ||
        (needleHost ? this.isBlocked(needleHost) : false) ||
        (needleIp ? this.isBlocked(needleIp) : false);
      const response: IOCCheckResult = {
        found: true,
        blocked,
        ioc: {
          iocValue: match.iocValue,
          iocType: match.iocType,
          severity: match.severity,
          threatType: match.threatType,
          confidence: match.confidence,
          sources: match.sources,
          firstSeenAt: match.firstSeenAt,
          lastSeenAt: match.lastSeenAt,
        },
        confidence: match.confidence,
        assessment: {
          verdict: 'malicious',
          riskScore: match.confidence,
          summary: `Matched active threat intelligence record (${match.threatType}) across ${match.sources} feed source${match.sources === 1 ? '' : 's'}.`,
          indicators: [
            match.threatType,
            ...(match.metadata?.pattern ? [String(match.metadata.pattern)] : []),
          ],
          normalizedDomain: needleHost || needleIp || undefined,
          officialBrand: false,
        },
      };

      if (enrich) {
        response.enrichment = {
          sourcesCount: match.sources,
          firstSeenAt: match.firstSeenAt,
          lastSeenAt: match.lastSeenAt,
          normalizedDomain: needleHost || needleIp || undefined,
          blocked,
          ...(match.metadata || {}),
          feeds: ['PhishTank', 'MISP', 'AlienVault OTX'].slice(0, Math.min(3, match.sources)),
        };
      }

      return response;
    }

    // 3b. Reference threat intelligence corpus (Domain, IP, URL, MD5, SHA-1, SHA-256)
    let dsMatch: DatasetMatch | null = null;
    if (iocType === 'domain') {
      dsMatch = datasetService.lookupDomain(needleHost || needle);
    } else if (iocType === 'url') {
      dsMatch = datasetService.lookupUrl(needle) || (needleHost ? datasetService.lookupDomain(needleHost) : null);
    } else if (iocType === 'email' && needleHost) {
      dsMatch = datasetService.lookupDomain(needleHost);
    } else if (iocType === 'ip') {
      dsMatch = datasetService.lookupIp(needleIp || needle);
    } else if (iocType === 'hash_md5' || iocType === 'hash_sha1' || iocType === 'hash_sha256') {
      dsMatch = datasetService.lookupHash(needle);
    }

    if (dsMatch) {
      const displayVal = needleIp || needleHost || needle;
      const blocked =
        this.isBlocked(needle) ||
        (needleHost ? this.isBlocked(needleHost) : false) ||
        (needleIp ? this.isBlocked(needleIp) : false);
      const isMalicious = dsMatch.ground_truth === 'phishing' || blocked;
      const officialBrand =
        !isMalicious && iocType !== 'ip' && !iocType.startsWith('hash_') && Boolean(needleHost)
          ? isOfficialAnyBrandHost(needleHost)
          : false;

      const response: IOCCheckResult = {
        found: true,
        blocked,
        ioc: {
          iocValue: displayVal,
          iocType,
          severity: isMalicious ? 'high' : 'low',
          threatType: isMalicious ? dsMatch.source : 'Verified Benign Reference',
          confidence: isMalicious ? 95 : 94,
          sources: 2,
          firstSeenAt: daysAgoIso(14, 9),
          lastSeenAt: daysAgoIso(0, 8),
        },
        confidence: isMalicious ? 95 : 94,
        assessment: {
          verdict: isMalicious ? 'malicious' : 'clean',
          riskScore: isMalicious ? 95 : 4,
          summary: isMalicious
            ? `Matched malicious ${iocType.replace('hash_', '').toUpperCase()} indicator in threat intelligence corpus (${dsMatch.id}).`
            : `Matched verified benign ${iocType.replace('hash_', '').toUpperCase()} indicator in reference intelligence corpus (${dsMatch.id}).`,
          indicators: [isMalicious ? 'threat_intel_corpus_match' : 'verified_benign_reference', dsMatch.id],
          normalizedDomain: needleHost || needleIp || undefined,
          officialBrand,
        },
      };

      if (enrich) {
        response.enrichment = {
          databaseMatch: true,
          corpusId: dsMatch.id,
          corpusType: dsMatch.type,
          split: dsMatch.split,
          normalizedDomain: needleHost || needleIp || undefined,
          blocked,
        };
      }

      return response;
    }

    // 4. Not in database: live heuristic & reputation assessment per IOC type
    let assessment: IOCAssessment;

    if (iocType === 'email') {
      const isValidEmail = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(needle);
      if (!isValidEmail) {
        assessment = {
          verdict: 'unknown',
          riskScore: 15,
          summary: 'Email address format appears invalid or incomplete.',
          indicators: ['invalid_email_format'],
          normalizedDomain: needleHost || undefined,
          officialBrand: false,
        };
      } else {
        const localPart = needle.split('@')[0] || '';
        const isFreeWebmail = FREE_WEBMAIL_DOMAINS.has(needleHost);
        const mentionedBrandInLocal = KNOWN_BRANDS.find((b) => localPart.includes(b));
        const hasSpoofOrBecLure =
          /(?:security|verify|support|billing|urgent|wire|payroll|account|locked|suspended|admin|helpdesk|ceo|cfo|hr[-_.]?update|mfa|password|refund)/i.test(
            localPart
          );

        if (isFreeWebmail && (mentionedBrandInLocal || hasSpoofOrBecLure)) {
          const isHighRisk =
            Boolean(mentionedBrandInLocal && hasSpoofOrBecLure) ||
            /(?:ceo|cfo|urgent[-_.]?wire|wire[-_.]?transfer|paypal|microsoft|apple|docusign|bank)/i.test(
              localPart
            );
          const indicators = [
            ...(mentionedBrandInLocal ? ['free_webmail_brand_impersonation'] : []),
            ...(hasSpoofOrBecLure ? ['bec_or_support_lure_sender'] : []),
          ];
          assessment = {
            verdict: isHighRisk ? 'malicious' : 'suspicious',
            riskScore: isHighRisk ? 82 : 56,
            summary: `Sender uses free webmail (${needleHost}) with an impersonation or BEC lure local-part (${localPart}).`,
            indicators,
            normalizedDomain: needleHost,
            officialBrand: false,
          };
        } else {
          const officialBrand = isOfficialAnyBrandHost(needleHost);
          const urlCheck = this.analyzeUrlFeatures(`https://${needleHost}`);
          const riskScore = officialBrand ? 4 : Math.round(urlCheck.score * 100);
          const indicators = officialBrand ? [] : urlCheck.indicators;
          const verdict: IOCAssessment['verdict'] = officialBrand
            ? 'clean'
            : riskScore >= 60
              ? 'malicious'
              : riskScore >= 25
                ? 'suspicious'
                : 'clean';

          assessment = {
            verdict,
            riskScore,
            summary: officialBrand
              ? `Verified official email domain (${needleHost}). No malicious sender indicators detected.`
              : verdict === 'malicious'
                ? `Sender domain ${needleHost} triggered high-risk phishing domain heuristics (${indicators.join(', ')}).`
                : verdict === 'suspicious'
                  ? `Sender domain ${needleHost} flagged moderate risk heuristics (${indicators.join(', ')}).`
                  : `Email domain ${needleHost} is not listed as malicious and passed domain heuristics.`,
            indicators,
            normalizedDomain: needleHost,
            officialBrand,
          };
        }
      }
    } else if ((iocType === 'domain' || iocType === 'url') && needleHost && (needleHost.includes('.') || needleIp)) {
      const candidateUrl =
        iocType === 'url' && /^https?:\/\//i.test(needle) ? needle : `https://${needleHost}`;
      const officialBrand = !needleIp && isOfficialAnyBrandHost(needleHost);
      const urlCheck = this.analyzeUrlFeatures(candidateUrl);
      const riskScore = officialBrand ? 4 : Math.round(urlCheck.score * 100);
      const indicators = officialBrand ? [] : urlCheck.indicators;
      const verdict: IOCAssessment['verdict'] = officialBrand
        ? 'clean'
        : riskScore >= 60
          ? 'malicious'
          : riskScore >= 25
            ? 'suspicious'
            : 'clean';

      const summary = officialBrand
        ? `Verified official domain (${needleHost}). Not flagged in the IOC database and no phishing indicators detected.`
        : verdict === 'malicious'
          ? `Not yet listed in the local IOC database, but live domain analysis detected high-risk phishing signals (${indicators.join(', ') || 'suspicious domain pattern'}).`
          : verdict === 'suspicious'
            ? `Not listed in the IOC database, but live heuristics flagged moderate risk signals (${indicators.join(', ') || 'unusual domain structure'}).`
            : `Not listed in the IOC database and no malicious domain heuristics were triggered for ${needleHost}.`;

      assessment = {
        verdict,
        riskScore,
        summary,
        indicators,
        normalizedDomain: needleHost,
        officialBrand,
      };
    } else if (iocType === 'filename') {
      const hasDoubleExtension =
        /\.(?:pdf|docx?|xlsx?|pptx?|txt|png|jpe?g|csv|zip)\.(?:exe|scr|bat|cmd|ps1|vbs|js|jse|hta|html?|lnk|msi|dll|iso|img)$/i.test(
          needle
        );
      const isExecutableOrMacro =
        /\.(?:exe|scr|bat|cmd|ps1|vbs|vbe|jse|hta|lnk|msi|dll|iso|img|vhd|docm|xlsm|pptm|jar)$/i.test(
          needle
        );
      const isHtmlSmugglingCandidate = /\.(?:html?|svg)$/i.test(needle);
      const hasPhishFilenameLure =
        /(?:invoice|payroll|payment|remittance|urgent|verify|login|signin|docusign|receipt|tax|w2|password|mfa|unlock|billing|statement|dropper|payload|keygen|crack)/i.test(
          needle
        );
      const isSafeDocOrAsset =
        /\.(?:pdf|txt|csv|png|jpe?g|gif|webp|css|md|json|docx|xlsx|pptx)$/i.test(needle);

      if (hasDoubleExtension) {
        assessment = {
          verdict: 'malicious',
          riskScore: 92,
          summary:
            'Double-extension file masquerading detected (high-risk phishing/malware delivery technique).',
          indicators: ['double_extension_masquerade'],
        };
      } else if (isExecutableOrMacro) {
        assessment = {
          verdict: hasPhishFilenameLure ? 'malicious' : 'suspicious',
          riskScore: hasPhishFilenameLure ? 84 : 62,
          summary: hasPhishFilenameLure
            ? 'Executable or macro-enabled file uses a phishing lure filename.'
            : 'Not in the IOC database, but the file extension can execute active code or macros.',
          indicators: [
            'high_risk_executable_or_macro_extension',
            ...(hasPhishFilenameLure ? ['phishing_lure_filename'] : []),
          ],
        };
      } else if (isHtmlSmugglingCandidate && hasPhishFilenameLure) {
        assessment = {
          verdict: 'suspicious',
          riskScore: 68,
          summary:
            'HTML/SVG file matches credential-harvesting or HTML smuggling naming lures.',
          indicators: ['html_smuggling_lure_filename'],
        };
      } else if (isSafeDocOrAsset || (isHtmlSmugglingCandidate && !hasPhishFilenameLure)) {
        assessment = {
          verdict: 'clean',
          riskScore: 5,
          summary: 'Filename is not in the threat database and uses a standard non-malicious pattern.',
          indicators: [],
        };
      } else {
        assessment = {
          verdict: 'unknown',
          riskScore: 10,
          summary: 'Filename is not currently listed in our threat database.',
          indicators: [],
        };
      }
    } else if (iocType === 'ip') {
      const validV4 = isValidIPv4(needleIp);
      const isV6 = needle.includes(':');
      if (!validV4 && !isV6) {
        assessment = {
          verdict: 'unknown',
          riskScore: 15,
          summary: 'IP address format appears invalid.',
          indicators: ['invalid_ip_format'],
        };
      } else {
        const isPrivateIp =
          /^(?:10\.|127\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.)/.test(needleIp) ||
          needle === '::1';
        const isKnownSafeDns = CLEAN_PUBLIC_DNS_IPS.has(needleIp);
        assessment = {
          verdict: isPrivateIp || isKnownSafeDns ? 'clean' : 'unknown',
          riskScore: isPrivateIp || isKnownSafeDns ? 5 : 15,
          summary: isPrivateIp
            ? 'Private/local RFC1918 IP address — not listed as an external threat indicator.'
            : isKnownSafeDns
              ? 'Verified public DNS resolver IP — clean infrastructure.'
              : 'IP address is not currently listed in our threat intelligence feeds.',
          indicators: [],
          normalizedDomain: needleIp || needle,
        };
      }
    } else if (iocType === 'hash_md5' || iocType === 'hash_sha1' || iocType === 'hash_sha256') {
      const expectedLen = iocType === 'hash_md5' ? 32 : iocType === 'hash_sha1' ? 40 : 64;
      const validHex = new RegExp(`^[a-f0-9]{${expectedLen}}$`, 'i').test(needle);
      assessment = {
        verdict: 'unknown',
        riskScore: 10,
        summary: validHex
          ? 'File hash is not currently listed in our threat intelligence feeds.'
          : `Hash does not match valid ${iocType.replace('hash_', '').toUpperCase()} (${expectedLen}-char hex) format.`,
        indicators: validHex ? [] : ['invalid_hash_format'],
      };
    } else {
      assessment = {
        verdict: 'unknown',
        riskScore: 12,
        summary: 'Indicator format could not be resolved to a known host or threat feed record.',
        indicators: [],
      };
    }

    const blocked =
      this.isBlocked(needle) ||
      (needleHost ? this.isBlocked(needleHost) : false) ||
      (needleIp ? this.isBlocked(needleIp) : false);

    return {
      found: false,
      blocked,
      assessment,
      enrichment: enrich
        ? {
            databaseMatch: false,
            liveHeuristicChecked: true,
            checkedAt: new Date().toISOString(),
            ...assessment,
          }
        : undefined,
    };
  }

  async checkIOCWithEnrichment(
    iocType: IOCType,
    iocValue: string,
    enrich = false
  ): Promise<IOCCheckResult> {
    const result = this.checkIOC(iocType, iocValue, enrich);
    if (!enrich) return result;

    const cleaned = refangIOCValue(iocValue);
    try {
      const vt = await lookupVirusTotalIoc(iocType, cleaned);
      result.enrichment = {
        ...(result.enrichment || {}),
        virustotal: vt,
      };
      // If not found in local DB and VT flagged malicious/suspicious, elevate assessment
      if (!result.found && vt.status === 'checked' && (vt.malicious ?? 0) > 0) {
        const malCount = vt.malicious ?? 0;
        const suspCount = vt.suspicious ?? 0;
        const elevatedRisk = Math.max(
          result.assessment.riskScore,
          malCount >= 3 ? Math.min(98, 72 + malCount * 2) : 65
        );
        result.assessment = {
          ...result.assessment,
          verdict: malCount >= 3 ? 'malicious' : 'suspicious',
          riskScore: elevatedRisk,
          summary: `${result.assessment.summary} VirusTotal flagged ${malCount} malicious and ${suspCount} suspicious detections.`,
          indicators: Array.from(
            new Set([...result.assessment.indicators, `virustotal_detections(${malCount})`,])
          ),
        };
      }
    } catch {
      // Keep local/heuristic assessment if VT call fails
    }

    return result;
  }

  blockIOC(iocValue: string, iocType?: IOCType, threatType?: string) {
    const cleaned = refangIOCValue(iocValue);
    const lower = cleaned.toLowerCase();
    const normalizedHost = normalizeHostOrDomain(cleaned);
    if (lower) this.blockedValues.add(lower);
    if (normalizedHost) this.blockedValues.add(normalizedHost);

    const inferredType: IOCType =
      iocType ||
      (cleaned.startsWith('http://') || cleaned.startsWith('https://')
        ? 'url'
        : cleaned.includes('@')
          ? 'email'
          : isValidIPv4(cleaned)
            ? 'ip'
            : /^[a-f0-9]{32}$/i.test(cleaned)
              ? 'hash_md5'
              : /^[a-f0-9]{40}$/i.test(cleaned)
                ? 'hash_sha1'
                : /^[a-f0-9]{64}$/i.test(cleaned)
                  ? 'hash_sha256'
                  : 'domain');

    const stored = this.reportIOC({
      iocType: inferredType,
      iocValue: cleaned,
      threatType: threatType || 'Blocked Malicious Indicator',
      severity: 'high',
      confidence: 92,
      metadata: {
        pattern: 'SOC Blocklist Enforcement',
        blockedAt: new Date().toISOString(),
      },
    });

    return {
      blocked: true,
      ioc: stored,
    };
  }

  bulkCheckIOCs(items: Array<{ iocType: IOCType; iocValue: string }>) {
    const results = items.map((item) => {
      const checked = this.checkIOC(item.iocType, item.iocValue, false);
      if (checked.found) return checked;
      const verdictSeverity: Record<IOCAssessment['verdict'], IOCSeverity> = {
        malicious: 'high',
        suspicious: 'medium',
        clean: 'low',
        unknown: 'low',
      };
      const verdict = checked.assessment?.verdict || 'unknown';
      return {
        found: false,
        blocked: checked.blocked,
        ioc: {
          iocValue: refangIOCValue(item.iocValue),
          iocType: item.iocType,
          severity: verdictSeverity[verdict],
        },
        assessment: checked.assessment,
      };
    });

    const found = results.filter((r) => r.found).length;
    const malicious = results.filter((r) => r.assessment?.verdict === 'malicious').length;
    const suspicious = results.filter((r) => r.assessment?.verdict === 'suspicious').length;
    const clean = results.filter((r) => r.assessment?.verdict === 'clean').length;

    return {
      results,
      summary: {
        total: results.length,
        found,
        notFound: results.length - found,
        malicious,
        suspicious,
        clean,
      },
    };
  }

  searchIOCs(params: {
    iocType?: string;
    severity?: string;
    threatType?: string;
    search?: string;
    limit?: number;
    offset?: number;
  }) {
    let filtered = [...this.iocs];
    if (params.iocType) {
      filtered = filtered.filter((i) => i.iocType === params.iocType);
    }
    if (params.severity) {
      filtered = filtered.filter((i) => i.severity === params.severity);
    }
    if (params.threatType) {
      const tt = params.threatType.toLowerCase();
      filtered = filtered.filter((i) => i.threatType.toLowerCase().includes(tt));
    }
    if (params.search) {
      const q = refangIOCValue(params.search).toLowerCase();
      filtered = filtered.filter(
        (i) =>
          i.iocValue.toLowerCase().includes(q) ||
          i.threatType.toLowerCase().includes(q) ||
          String(i.metadata?.pattern || '').toLowerCase().includes(q)
      );
    }

    const total = filtered.length;
    const offset = Number.isFinite(params.offset) && (params.offset ?? 0) >= 0 ? Number(params.offset) : 0;
    const limit =
      Number.isFinite(params.limit) && (params.limit ?? 0) > 0 && (params.limit ?? 0) <= 200
        ? Number(params.limit)
        : 20;
    const paged = filtered.slice(offset, offset + limit);

    return {
      iocs: paged.map((i) => ({
        iocValue: i.iocValue,
        iocType: i.iocType,
        severity: i.severity,
        threatType: i.threatType,
        confidence: i.confidence,
        blocked: this.isBlocked(i.iocValue) || this.isBlocked(normalizeHostOrDomain(i.iocValue)),
        firstSeenAt: i.firstSeenAt,
        lastSeenAt: i.lastSeenAt,
      })),
      total,
      limit,
      offset,
    };
  }

  reportIOC(
    input: {
      iocType: IOCType;
      iocValue: string;
      threatType?: string;
      severity?: IOCSeverity;
      confidence?: number;
      metadata?: Record<string, unknown>;
    },
    reportedBy: number | null = null
  ): StoredIOC {
    const cleanedValue = refangIOCValue(input.iocValue);
    const existing = this.iocs.find(
      (i) => i.iocValue.toLowerCase() === cleanedValue.toLowerCase()
    );
    const nowIso = new Date().toISOString();
    if (existing) {
      existing.sources += 1;
      existing.lastSeenAt = nowIso;
      if (input.severity) existing.severity = input.severity;
      if (input.confidence !== undefined) existing.confidence = input.confidence;
      if (input.threatType) existing.threatType = input.threatType;
      if (input.metadata) {
        existing.metadata = { ...(existing.metadata || {}), ...input.metadata };
      }
      return existing;
    }

    const created: StoredIOC = {
      id: `ioc-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
      iocType: input.iocType,
      iocValue: cleanedValue,
      threatType: input.threatType || 'User Reported Phishing',
      severity: input.severity || 'high',
      confidence: input.confidence ?? 85,
      sources: 1,
      firstSeenAt: nowIso,
      lastSeenAt: nowIso,
      metadata: input.metadata,
    };
    this.iocs.unshift(created);

    // Keep legacy store.reportedIOCs synchronized
    const legacyRow: ReportedIOCRecord = {
      id: store.nextIocId(),
      kind: created.iocType,
      value: created.iocValue,
      threat_type: created.threatType,
      severity: created.severity,
      confidence: created.confidence,
      reported_by: reportedBy,
      created_at: nowIso,
    };
    store.reportedIOCs.unshift(legacyRow);

    return created;
  }

  getIOCStats() {
    const byType: Record<string, number> = {};
    const bySeverity: Record<string, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
    };

    for (const i of this.iocs) {
      byType[i.iocType] = (byType[i.iocType] || 0) + 1;
      bySeverity[i.severity] = (bySeverity[i.severity] || 0) + 1;
    }

    return {
      total: this.iocs.length,
      byType,
      bySeverity,
    };
  }
}

export const iocEngine = new IOCEngine();
