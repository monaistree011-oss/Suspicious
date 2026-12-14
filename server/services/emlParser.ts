export interface ParsedEml {
  subject: string;
  from: string;
  return_path: string;
  auth_results: string;
  body: string;
  urls: string[];
  attachments: string[];
}

export function parseEmlBytes(rawBytes: Buffer, filename = 'upload.eml'): ParsedEml {
  const text = rawBytes.toString('utf-8');
  const splitIdx = text.search(/\r?\n\r?\n/);
  const headerSection = splitIdx >= 0 ? text.slice(0, splitIdx) : '';
  const bodySection = splitIdx >= 0 ? text.slice(splitIdx).trim() : text;

  const unfoldedHeaders = headerSection.replace(/\r?\n[ \t]+/g, ' ');
  const getHeader = (name: string): string => {
    const regex = new RegExp(`^${name}:\\s*(.+)$`, 'im');
    const match = unfoldedHeaders.match(regex);
    return match ? match[1].trim() : '';
  };

  const subject = getHeader('Subject') || filename;
  const from = getHeader('From');
  const returnPath = getHeader('Return-Path');
  const authResults = getHeader('Authentication-Results');

  const attachmentMatches = [...text.matchAll(/Content-Disposition:\s*attachment[^]*?filename="?([^"\r\n;]+)"?/gi)];
  const attachments = attachmentMatches.map((m) => m[1].trim()).filter(Boolean);

  const urlMatches = bodySection.match(/https?:\/\/[^\s"'<>]+/gi) || [];
  const urls = Array.from(new Set(urlMatches)).slice(0, 15);

  return {
    subject: subject.trim() || filename,
    from,
    return_path: returnPath,
    auth_results: authResults,
    body: bodySection,
    urls,
    attachments,
  };
}
