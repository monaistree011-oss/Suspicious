import type { IOCCheckRequest, IOCType } from '../../api/ioc';

export function refangValue(raw: string): string {
  return raw.trim()
    .replace(/\[:\]/g, ':')
    .replace(/^hxxp(s?):\/\//i, 'http$1://')
    .replace(/\[\.\]|\(\.\)|\[dot\]/gi, '.')
    .replace(/\[@\]|\[at\]/gi, '@');
}

function inferType(value: string): IOCType {
  if (value.includes('/')) return 'url';
  if (value.includes('@')) return 'email';
  if (value.includes(':') || /^(?:\d+\.){3}\d+$/.test(value)) return 'ip';
  if (/^[a-f0-9]{32}$/i.test(value)) return 'hash_md5';
  if (/^[a-f0-9]{40}$/i.test(value)) return 'hash_sha1';
  if (/^[a-f0-9]{64}$/i.test(value)) return 'hash_sha256';
  if (/\.(?:exe|scr|bat|cmd|ps1|vbs|vbe|jse?|hta|html?|lnk|msi|dll|iso|img|vhd|doc[mx]?|xls[mx]?|ppt[mx]?|pdf|txt|csv|zip|rar|7z|tar|gz|jar|svg|png|jpe?g|gif|css|json|md)$/i.test(value)) return 'filename';
  return 'domain';
}

export function parseIOCs(text: string): IOCCheckRequest[] {
  const seen = new Set<string>();
  const parsed: IOCCheckRequest[] = [];
  for (const line of text.split(/\r?\n/)) {
    const value = refangValue(line);
    if (!value) continue;
    const iocType = inferType(value);
    let iocValue = value;
    if (iocType === 'url' && !value.includes('://')) iocValue = 'https://' + value;
    if (iocType.startsWith('hash_')) iocValue = value.toLowerCase();
    const key = iocType === 'url'
      ? iocValue.replace(/^https?:\/\/[^/?#]+/i, host => host.toLowerCase())
      : iocValue.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    parsed.push({ iocType, iocValue });
  }
  return parsed;
}
