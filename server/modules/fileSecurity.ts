import crypto from 'node:crypto';
import path from 'node:path';
import {
  runAIMailAnalyzer,
  runMailHeaderInspector,
  runStaticFileInspector,
  runTextPatternCheck,
  runUrlReputation,
  runYaraRules,
} from '../services/analyzers.ts';
import { parseEmlBytes } from '../services/emlParser.ts';
import { responseFromSignals, type SecuritySignal } from './riskEngine.ts';
import { checkHashReputation, reputationSignal } from './threatIntelligence.ts';
import { analyzeTransferSecurity } from './transferSecurity.ts';

const SUSPICIOUS_EXTENSIONS = new Set([
  '.exe', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.scr', '.msi', '.jar', '.com', '.hta', '.wsf',
]);

const DISPLAYABLE_EXTENSIONS = new Set([
  '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx',
  '.jpg', '.jpeg', '.png', '.gif', '.txt', '.csv', '.zip', '.eml',
]);

const MIME_BY_EXT: Record<string, string> = {
  '.pdf': 'application/pdf',
  '.doc': 'application/msword',
  '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  '.xls': 'application/vnd.ms-excel',
  '.xlsx': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  '.ppt': 'application/vnd.ms-powerpoint',
  '.pptx': 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.png': 'image/png',
  '.gif': 'image/gif',
  '.txt': 'text/plain',
  '.csv': 'text/csv',
  '.zip': 'application/zip',
  '.exe': 'application/x-msdownload',
  '.js': 'application/javascript',
  '.eml': 'message/rfc822',
};

function sanitizeFilename(filename: unknown): string {
  const base = path.basename(String(filename || 'uploaded-file'));
  const safe = base.replace(/[^A-Za-z0-9._ -]/g, '_').trim();
  return safe.slice(0, 160) || 'uploaded-file';
}

function getSuffixes(filename: string): string[] {
  const base = path.basename(filename);
  const parts = base.split('.');
  if (parts.length <= 1) return [];
  return parts.slice(1).map((p) => `.${p.toLowerCase()}`);
}

function detectMagic(fileBytes: Buffer | null) {
  if (!fileBytes || !fileBytes.length) {
    return { magicName: 'Unknown', magicMime: 'application/octet-stream', magicExt: '' };
  }
  if (fileBytes.subarray(0, 2).equals(Buffer.from('MZ'))) {
    return { magicName: 'Windows Executable', magicMime: 'application/x-msdownload', magicExt: '.exe' };
  }
  if (fileBytes.subarray(0, 4).equals(Buffer.from('%PDF'))) {
    return { magicName: 'PDF Document', magicMime: 'application/pdf', magicExt: '.pdf' };
  }
  if (
    fileBytes.subarray(0, 4).equals(Buffer.from([0x50, 0x4b, 0x03, 0x04])) ||
    fileBytes.subarray(0, 4).equals(Buffer.from([0x50, 0x4b, 0x05, 0x06])) ||
    fileBytes.subarray(0, 4).equals(Buffer.from([0x50, 0x4b, 0x07, 0x08]))
  ) {
    return { magicName: 'ZIP / Office Container', magicMime: 'application/zip', magicExt: '.zip' };
  }
  if (fileBytes.subarray(0, 8).equals(Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]))) {
    return { magicName: 'Microsoft Office Compound Document', magicMime: 'application/vnd.ms-office', magicExt: '.doc' };
  }
  if (fileBytes.subarray(0, 4).equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46]))) {
    return { magicName: 'Linux Executable', magicMime: 'application/x-elf', magicExt: '' };
  }
  if (fileBytes.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) {
    return { magicName: 'PNG Image', magicMime: 'image/png', magicExt: '.png' };
  }
  if (fileBytes.subarray(0, 3).equals(Buffer.from([0xff, 0xd8, 0xff]))) {
    return { magicName: 'JPEG Image', magicMime: 'image/jpeg', magicExt: '.jpg' };
  }
  if (fileBytes.subarray(0, 6).equals(Buffer.from('GIF87a')) || fileBytes.subarray(0, 6).equals(Buffer.from('GIF89a'))) {
    return { magicName: 'GIF Image', magicMime: 'image/gif', magicExt: '.gif' };
  }
  if (fileBytes.subarray(0, 6).equals(Buffer.from([0x52, 0x61, 0x72, 0x21, 0x1a, 0x07]))) {
    return { magicName: 'RAR Archive', magicMime: 'application/vnd.rar', magicExt: '.rar' };
  }
  if (fileBytes.subarray(0, 6).equals(Buffer.from([0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]))) {
    return { magicName: '7-Zip Archive', magicMime: 'application/x-7z-compressed', magicExt: '.7z' };
  }
  const headText = fileBytes.subarray(0, 1024).toString('utf-8');
  if (/^(?:Received|Return-Path|From|Delivered-To|Subject|MIME-Version):/im.test(headText)) {
    return { magicName: 'EML Email Message', magicMime: 'message/rfc822', magicExt: '.eml' };
  }
  return { magicName: 'Plain / Generic Payload', magicMime: 'application/octet-stream', magicExt: '' };
}

function detectMime(fileBytes: Buffer | null, filename: string, providedMime = '') {
  const ext = path.extname(filename).toLowerCase();
  const guessed = MIME_BY_EXT[ext] || '';
  const magic = detectMagic(fileBytes);
  const actualMime = fileBytes ? magic.magicMime : providedMime || guessed || 'application/octet-stream';
  return {
    magicName: fileBytes ? magic.magicName : 'Not inspected',
    magicMime: fileBytes ? magic.magicMime : 'UNKNOWN',
    magicExtension: magic.magicExt,
    guessedMime: guessed || 'UNKNOWN',
    providedMime: providedMime || 'UNKNOWN',
    actualMime,
  };
}

function extensionMismatch(apparentExt: string, magicExt: string, actualMime: string): boolean {
  if (!apparentExt || !magicExt) return false;
  if (apparentExt === magicExt) return false;
  if (actualMime === 'application/zip' && new Set(['.zip', '.docx', '.xlsx', '.pptx', '.jar', '.xlsm', '.docm']).has(apparentExt)) {
    return false;
  }
  if (actualMime === 'application/vnd.ms-office' && new Set(['.doc', '.xls', '.ppt']).has(apparentExt)) {
    return false;
  }
  return true;
}

function detectZipEncrypted(fileBytes: Buffer): string {
  try {
    if (fileBytes.includes(Buffer.from('EncryptionInfo')) || fileBytes.includes(Buffer.from('EncryptedPackage'))) {
      return 'YES';
    }
    let offset = 0;
    let foundEntry = false;
    while (offset + 30 <= fileBytes.length) {
      const idx = fileBytes.indexOf(Buffer.from([0x50, 0x4b, 0x03, 0x04]), offset);
      if (idx === -1 || idx + 8 > fileBytes.length) break;
      foundEntry = true;
      const flags = fileBytes.readUInt16LE(idx + 6);
      if ((flags & 0x1) !== 0) return 'YES';
      offset = idx + 4;
    }
    return foundEntry ? 'NO' : 'UNKNOWN';
  } catch {
    return 'UNKNOWN';
  }
}

function detectEncryption(fileBytes: Buffer | null, apparentExt: string, magicMime: string): string {
  if (!fileBytes) return 'UNKNOWN';
  const ext = apparentExt.toLowerCase();
  if (ext === '.pdf' || fileBytes.subarray(0, 4).equals(Buffer.from('%PDF'))) {
    return fileBytes.includes(Buffer.from('/Encrypt')) ? 'YES' : 'NO';
  }
  if (ext === '.zip' || magicMime === 'application/zip' || fileBytes.subarray(0, 2).equals(Buffer.from('PK'))) {
    return detectZipEncrypted(fileBytes);
  }
  if (fileBytes.subarray(0, 8).equals(Buffer.from([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]))) {
    return fileBytes.includes(Buffer.from('EncryptedPackage')) || fileBytes.includes(Buffer.from('EncryptionInfo'))
      ? 'YES'
      : 'UNKNOWN';
  }
  return 'UNKNOWN';
}

export async function analyzeFileSecurity(
  payload: Record<string, any> | null | undefined,
  fileBytes: Buffer | null = null
) {
  const data = payload || {};
  const filename = sanitizeFilename(data.filename || data.name || data.fileName);
  const providedMime = data.mimeType || data.mime || data.contentType || '';
  const allSuffixes = getSuffixes(filename);
  const apparentExtension = allSuffixes.length ? allSuffixes[allSuffixes.length - 1] : '';
  const doubleExtension =
    allSuffixes.length >= 2 &&
    allSuffixes.slice(0, -1).some((ext) => DISPLAYABLE_EXTENSIONS.has(ext));
  const executableIndicator = SUSPICIOUS_EXTENSIONS.has(apparentExtension);

  const hashValue =
    fileBytes !== null
      ? crypto.createHash('sha256').update(fileBytes).digest('hex')
      : String(data.sha256 || data.hash || '');

  const mimeInfo = detectMime(fileBytes, filename, providedMime);
  const mismatch = extensionMismatch(apparentExtension, mimeInfo.magicExtension, mimeInfo.actualMime);
  const encrypted = detectEncryption(fileBytes, apparentExtension, mimeInfo.magicMime);
  const transfer = analyzeTransferSecurity(data);
  const reputation = hashValue
    ? await checkHashReputation(hashValue, { filename, fileBytes })
    : { provider: 'local', status: 'UNKNOWN', reputation: 'UNKNOWN' as const, reason: 'SHA-256 hash unavailable' };

  const signals: SecuritySignal[] = [];

  if (apparentExtension === '.eml' && fileBytes) {
    const parsedMail = parseEmlBytes(fileBytes, filename);
    const mailInput = {
      subject: parsedMail.subject,
      from: parsedMail.from,
      return_path: parsedMail.return_path,
      auth_results: parsedMail.auth_results,
      body: parsedMail.body,
      value: parsedMail.subject,
      filename,
      file_bytes: fileBytes,
    };

    const headerRes = runMailHeaderInspector(mailInput);
    const textRes = runTextPatternCheck(mailInput);
    const yaraRes = runYaraRules(mailInput);
    runAIMailAnalyzer(mailInput);

    const urlChecks = await Promise.all(
      parsedMail.urls.slice(0, 3).map((u) => runUrlReputation({ value: u }, { skipExternalLookups: false }))
    );

    if (headerRes.verdict === 'suspicious') {
      signals.push({ name: 'mail_auth_failure', severity: 'HIGH', module: 'Email Security', reason: headerRes.note });
    }
    if (textRes.verdict === 'malicious') {
      signals.push({ name: 'mail_malicious_payload', severity: 'CRITICAL', module: 'Email Security', reason: textRes.note });
    } else if (textRes.verdict === 'suspicious') {
      signals.push({ name: 'mail_phishing_lure', severity: 'HIGH', module: 'Email Security', reason: textRes.note });
    }
    if (yaraRes.verdict === 'malicious' || yaraRes.verdict === 'suspicious') {
      signals.push({
        name: 'yara_rule_match',
        severity: yaraRes.verdict === 'malicious' ? 'CRITICAL' : 'HIGH',
        module: 'YARA Scanner',
        reason: yaraRes.note,
      });
    }
    for (const uRes of urlChecks) {
      if (uRes.verdict === 'malicious') {
        signals.push({ name: 'malicious_embedded_url', severity: 'HIGH', module: 'URL Reputation', reason: uRes.note });
      } else if (uRes.verdict === 'suspicious') {
        signals.push({ name: 'suspicious_embedded_url', severity: 'MEDIUM', module: 'URL Reputation', reason: uRes.note });
      }
    }
    signals.push(...transfer.signals);
    signals.push(reputationSignal(reputation, 'Email artifact hash'));

    const suspiciousAttachments = parsedMail.attachments.filter((att) =>
      SUSPICIOUS_EXTENSIONS.has(path.extname(att).toLowerCase())
    );
    if (suspiciousAttachments.length > 0) {
      signals.push({
        name: 'executable_email_attachment',
        severity: 'HIGH',
        module: 'Email Security',
        reason: `Email includes executable or script attachment(s): ${suspiciousAttachments.join(', ')}`,
      });
    }

    const emailDetails: Record<string, unknown> = {
      'File Name': filename,
      Subject: parsedMail.subject || filename,
      Sender: parsedMail.from || 'Not specified',
      'Return-Path': parsedMail.return_path || 'Not specified',
      'Auth Results': parsedMail.auth_results || 'Not present',
      'Embedded URLs': parsedMail.urls.length ? `${parsedMail.urls.length} (${parsedMail.urls[0]})` : '0',
      Attachments: parsedMail.attachments.length ? parsedMail.attachments.join(', ') : 'None',
      'Extension Mismatch': mismatch ? 'YES' : 'NO',
      'SHA-256': hashValue || 'UNKNOWN',
      'Transfer Protocol': transfer.protocol,
      Destination: transfer.destination,
      'Threat Reputation': reputation.reputation || 'UNKNOWN',
    };

    const activeRisk = signals.some((s) => s.detected !== false);
    const response = responseFromSignals(
      'email_security',
      'Email Security',
      parsedMail.subject || filename,
      emailDetails,
      signals,
      activeRisk ? 'Suspicious Email Indicators' : 'No Email Threat Detected'
    );
    response.emailSecurity = {
      fileName: filename,
      subject: parsedMail.subject,
      from: parsedMail.from,
      returnPath: parsedMail.return_path,
      authResults: parsedMail.auth_results,
      urls: parsedMail.urls,
      attachments: parsedMail.attachments,
      sha256: hashValue,
      transfer,
      threatIntelligence: reputation,
      result: response.overall_prediction,
    };
    return response;
  }

  const staticCheck = runStaticFileInspector({ filename, file_bytes: fileBytes });
  const yaraCheck = runYaraRules({ filename, file_bytes: fileBytes });

  if (executableIndicator) {
    signals.push({
      name: 'executable_or_script_extension',
      severity: 'HIGH',
      reason: 'File extension can execute code or scripts',
    });
  }
  if (doubleExtension) {
    signals.push({
      name: 'double_extension',
      severity: 'HIGH',
      reason: 'Filename uses a suspicious double extension',
    });
  }
  if (mismatch) {
    signals.push({
      name: 'extension_mismatch',
      severity: 'HIGH',
      reason: 'File signature does not match the apparent extension',
    });
  }
  if (encrypted === 'YES') {
    signals.push({
      name: 'password_protected_file',
      severity: 'LOW',
      reason: 'File appears encrypted or password protected',
    });
  }
  if (staticCheck.verdict === 'malicious') {
    signals.push({ name: 'static_malicious_signature', severity: 'CRITICAL', module: 'Static File Check', reason: staticCheck.note });
  } else if (staticCheck.verdict === 'suspicious') {
    signals.push({ name: 'static_suspicious_signature', severity: 'HIGH', module: 'Static File Check', reason: staticCheck.note });
  }
  if (yaraCheck.verdict === 'malicious' || yaraCheck.verdict === 'suspicious') {
    signals.push({
      name: 'yara_rule_match',
      severity: yaraCheck.verdict === 'malicious' ? 'CRITICAL' : 'HIGH',
      module: 'YARA Scanner',
      reason: yaraCheck.note,
    });
  }
  signals.push(...transfer.signals);
  signals.push(reputationSignal(reputation, 'File hash'));

  const details: Record<string, unknown> = {
    'File Name': filename,
    'File Type': mimeInfo.magicName,
    'Actual MIME Type': mimeInfo.actualMime,
    Extension: apparentExtension || 'NONE',
    'Extension Mismatch': mismatch ? 'YES' : 'NO',
    'Double Extension': doubleExtension ? 'YES' : 'NO',
    'Executable/Script Indicator': executableIndicator ? 'YES' : 'NO',
    'SHA-256': hashValue || 'UNKNOWN',
    'File Encrypted': encrypted,
    'Transfer Protocol': transfer.protocol,
    'Transfer Encrypted': transfer.encrypted === true ? 'YES' : transfer.encrypted === false ? 'NO' : 'UNKNOWN',
    Destination: transfer.destination,
    'External Destination': transfer.external_destination ? 'YES' : 'NO',
    'Threat Reputation': reputation.reputation || 'UNKNOWN',
  };

  const activeRisk = signals.some((s) => s.detected !== false);
  const threatType = activeRisk ? 'File Security Risk' : 'No File Threat Detected';
  const response = responseFromSignals(
    'file_security',
    'File Security',
    filename,
    details,
    signals,
    threatType
  );
  response.fileSecurity = {
    fileName: filename,
    fileType: mimeInfo.magicName,
    mimeType: mimeInfo.actualMime,
    extension: apparentExtension || '',
    extensionMismatch: mismatch,
    doubleExtensionDetected: doubleExtension,
    executableOrScriptIndicator: executableIndicator,
    sha256: hashValue,
    encrypted,
    transfer,
    threatIntelligence: reputation,
    result: response.overall_prediction,
  };
  return response;
}
