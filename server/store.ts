import crypto from 'node:crypto';
import type {
  AnalysisReportRecord,
  ArtifactRecord,
  CommentRecord,
  MessageRecord,
  ReportedIOCRecord,
  SubmissionRecord,
  UserRecord,
} from './types.ts';

function dt(year: number, month: number, day: int, hour = 10, minute = 0): string {
  return new Date(Date.UTC(year, month - 1, day, hour, minute, 0)).toISOString();
}

type int = number;

function makeDemoPasswordHash(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const digest = crypto.pbkdf2Sync(password, salt, 120000, 32, 'sha256').toString('hex');
  return `pbkdf2_sha256$${salt}$${digest}`;
}

function createSeededStore() {
  const pwHash = makeDemoPasswordHash('suspicious');

  const users: UserRecord[] = [
    {
      id: 1,
      name: 'Monaistre',
      email: 'monaistre@meridian.example',
      password_hash: pwHash,
      role: 'ADMIN',
      is_cert: true,
      is_admin: true,
      country: null,
      created_at: dt(2026, 3, 14, 9, 0),
    },
    {
      id: 2,
      name: 'Camila Reyes',
      email: 'camila.reyes@meridian.example',
      password_hash: pwHash,
      role: 'USER',
      is_cert: false,
      is_admin: false,
      country: null,
      created_at: dt(2026, 4, 2, 11, 0),
    },
    {
      id: 3,
      name: 'Haruto Sato',
      email: 'haruto.s@meridian.example',
      password_hash: pwHash,
      role: 'USER',
      is_cert: false,
      is_admin: false,
      country: null,
      created_at: dt(2026, 5, 19, 14, 0),
    },
    {
      id: 4,
      name: 'Samira White',
      email: 'sam.wh@meridian.example',
      password_hash: pwHash,
      role: 'USER',
      is_cert: false,
      is_admin: false,
      country: null,
      created_at: dt(2026, 6, 8, 8, 30),
    },
    {
      id: 5,
      name: 'Jordan Kim',
      email: 'jordan.k@meridian.example',
      password_hash: pwHash,
      role: 'USER',
      is_cert: false,
      is_admin: false,
      country: null,
      created_at: dt(2026, 7, 22, 16, 0),
    },
    {
      id: 6,
      name: 'Adaeze Nwosu',
      email: 'adaeze.x@meridian.example',
      password_hash: pwHash,
      role: 'USER',
      is_cert: false,
      is_admin: false,
      country: null,
      created_at: dt(2026, 8, 10, 12, 0),
    },
  ];

  let userSeq = 7;
  for (let i = 1; i <= 48; i++) {
    users.push({
      id: userSeq++,
      name: `Employee ${i}`,
      email: `employee.${i}@meridian.example`,
      password_hash: pwHash,
      role: 'USER',
      is_cert: false,
      is_admin: false,
      country: null,
      created_at: dt(2026, 8, (i % 28) + 1, 9, 0),
    });
  }

  for (let i = 49; i <= 57; i++) {
    users.push({
      id: userSeq++,
      name: `New Hire ${i}`,
      email: `employee.${i}@meridian.example`,
      password_hash: pwHash,
      role: 'USER',
      is_cert: false,
      is_admin: false,
      country: null,
      created_at: dt(2026, 10, (i % 14) + 1, 9, 30),
    });
  }

  const [monaistre, camila, haruto, sam, jordan, adaeze] = users;

  const submissions: SubmissionRecord[] = [
    {
      id: 43,
      user_id: monaistre.id,
      artifact_display: '3 indicators',
      type: 'IOC',
      status: 'DONE',
      verdict: 'DANGEROUS',
      score: 9.5,
      confidence: 94,
      tests_count: 6,
      channel: 'Check',
      context: 'Reported via IOC paste from HR payroll escalation.',
      ai_label: 'PHISHING',
      ai_score: 9.5,
      ai_confidence: 94,
      ai_category: 'Credential harvesting',
      created_at: dt(2026, 10, 15, 14, 22),
      raw_payload: {
        case_id: 43,
        type: 'IOC',
        verdict: 'DANGEROUS',
        score: 9.5,
        confidence: 94,
        sources: { Verdict: 'PHISHING' },
        indicators: [
          'https://meridian-payroll-update.example/sso',
          '203.0.113.77',
          '9f2b4c7a51e0d3c8a6b7f1e2d4c5a8b9',
        ],
      },
    },
    {
      id: 42,
      user_id: camila.id,
      artifact_display: 'Action required: payroll update for October',
      type: 'MAIL',
      status: 'DONE',
      verdict: 'DANGEROUS',
      score: 9.7,
      confidence: 94,
      tests_count: 7,
      channel: 'Mail',
      context: 'Got this from HR-Payroll, but the link looked odd.',
      ai_label: 'Phishing',
      ai_score: 9.7,
      ai_confidence: 94,
      ai_category: 'Credential harvesting',
      created_at: dt(2026, 10, 15, 11, 5),
      raw_payload: {
        case_id: 42,
        subject: 'Action required: payroll update for October',
        from: 'HR-Payroll <hr-payroll@meridian.example>',
        return_path: 'bounce@meridian-payroll-update.example',
        verdict: 'DANGEROUS',
        score: 9.7,
        confidence: 94,
      },
    },
    {
      id: 41,
      user_id: haruto.id,
      artifact_display: 'https://meridian-sso-verify.example/login',
      type: 'URL',
      status: 'DONE',
      verdict: 'SUSPICIOUS',
      score: 6.8,
      confidence: 81,
      tests_count: 5,
      channel: 'Check',
      context: 'Found this link in a Slack DM claiming MFA reset.',
      ai_label: 'Suspicious',
      ai_score: 6.8,
      ai_confidence: 81,
      ai_category: 'Look-alike login portal',
      created_at: dt(2026, 10, 15, 8, 40),
      raw_payload: { case_id: 41, verdict: 'SUSPICIOUS' },
    },
    {
      id: 40,
      user_id: sam.id,
      artifact_display: 'Invoice_Q3_meridian.xlsm',
      type: 'FILE',
      status: 'DONE',
      verdict: 'DANGEROUS',
      score: 9.1,
      confidence: 92,
      tests_count: 6,
      channel: 'Upload',
      context: 'Attachment from unrecognized vendor invoice email.',
      ai_label: 'Malicious',
      ai_score: 9.1,
      ai_confidence: 92,
      ai_category: 'Macro dropper',
      created_at: dt(2026, 10, 14, 16, 12),
      raw_payload: { case_id: 40, verdict: 'DANGEROUS' },
    },
    {
      id: 39,
      user_id: jordan.id,
      artifact_display: 'Team lunch this Friday?',
      type: 'MAIL',
      status: 'DONE',
      verdict: 'SAFE',
      score: 0.4,
      confidence: 98,
      tests_count: 5,
      channel: 'Mail',
      context: 'Checking if internal invite is authentic.',
      ai_label: 'Benign',
      ai_score: 0.4,
      ai_confidence: 98,
      ai_category: 'Internal communication',
      created_at: dt(2026, 10, 14, 10, 30),
      raw_payload: { case_id: 39, verdict: 'SAFE' },
    },
    {
      id: 38,
      user_id: sam.id,
      artifact_display: '203.0.113.77',
      type: 'IP',
      status: 'DONE',
      verdict: 'INCONCLUSIVE',
      score: 4.1,
      confidence: 52,
      tests_count: 3,
      channel: 'Check',
      context: 'Saw repeated login attempts from this IP.',
      ai_label: 'Inconclusive',
      ai_score: 4.1,
      ai_confidence: 52,
      ai_category: 'Shared hosting IP',
      created_at: dt(2026, 10, 13, 15, 18),
      raw_payload: { case_id: 38, verdict: 'INCONCLUSIVE' },
    },
    {
      id: 37,
      user_id: adaeze.id,
      artifact_display: 'Your parcel could not be delivered',
      type: 'MAIL',
      status: 'DONE',
      verdict: 'SUSPICIOUS',
      score: 7.2,
      confidence: 85,
      tests_count: 6,
      channel: 'Mail',
      context: 'Parcel delivery notification asking for customs fee.',
      ai_label: 'Suspicious',
      ai_score: 7.2,
      ai_confidence: 85,
      ai_category: 'Delivery smishing / phishing',
      created_at: dt(2026, 10, 12, 9, 44),
      raw_payload: { case_id: 37, verdict: 'SUSPICIOUS' },
    },
    {
      id: 36,
      user_id: monaistre.id,
      artifact_display: 'Q4 Security Awareness Training Schedule',
      type: 'MAIL',
      status: 'DONE',
      verdict: 'SAFE',
      score: 0.2,
      confidence: 99,
      tests_count: 5,
      channel: 'Mail',
      context: 'Routine HR announcement verification.',
      ai_label: 'Benign',
      ai_score: 0.2,
      ai_confidence: 99,
      ai_category: 'Internal announcement',
      created_at: dt(2026, 10, 11, 13, 15),
      raw_payload: { case_id: 36, verdict: 'SAFE' },
    },
  ];

  const artifacts: ArtifactRecord[] = [
    {
      id: 1001,
      submission_id: 43,
      kind: 'url',
      value: 'https://meridian-payroll-update.example/sso',
      raw_value: 'hxxps://meridian-payroll-update[.]example/sso',
    },
    {
      id: 1002,
      submission_id: 43,
      kind: 'ip',
      value: '203.0.113.77',
      raw_value: '203.0.113.77',
    },
    {
      id: 1003,
      submission_id: 43,
      kind: 'hash',
      value: '9f2b4c7a51e0d3c8a6b7f1e2d4c5a8b9',
      raw_value: '9f2b4c7a51e0d3c8a6b7f1e2d4c5a8b9',
    },
  ];

  const reports: AnalysisReportRecord[] = [
    {
      id: 101,
      submission_id: 43,
      artifact_id: 1003,
      indicator_value: '9f2b4c7a51e0d3c8a6b7f1e2d4c5a8b9',
      indicator_kind: 'Hash',
      analyzer_name: 'HashLookup',
      analyzer_title: 'Hash check',
      tier: 1,
      verdict: 'malicious',
      risk_label: 'High risk',
      counted: true,
      status: 'SUCCESS',
      confidence: 98,
      note: 'Known credential stealer payload hash (MD5 match in threat feed)',
      evidence: { algorithm: 'MD5', detections: '42/68 engines' },
    },
    {
      id: 102,
      submission_id: 43,
      artifact_id: 1001,
      indicator_value: 'https://meridian-payroll-update.example/sso',
      indicator_kind: 'URL',
      analyzer_name: 'UrlReputation',
      analyzer_title: 'URL reputation',
      tier: 1,
      verdict: 'malicious',
      risk_label: 'High risk',
      counted: true,
      status: 'SUCCESS',
      confidence: 95,
      note: 'Newly registered look-alike domain mimicking meridian.example SSO',
      evidence: { domain_age_days: 2, brand_similarity: 0.91 },
    },
    {
      id: 103,
      submission_id: 43,
      artifact_id: 1002,
      indicator_value: '203.0.113.77',
      indicator_kind: 'IP address',
      analyzer_name: 'IpReputation',
      analyzer_title: 'IP reputation',
      tier: 2,
      verdict: 'suspicious',
      risk_label: 'Needs attention',
      counted: true,
      status: 'SUCCESS',
      confidence: 78,
      note: 'Bulletproof hosting ASN associated with recent phishing kits',
      evidence: { asn: 'AS64512', abuse_confidence: 68 },
    },
    {
      id: 104,
      submission_id: 43,
      artifact_id: 1001,
      indicator_value: 'https://meridian-payroll-update.example/sso',
      indicator_kind: 'URL',
      analyzer_name: 'Sandbox',
      analyzer_title: 'Dynamic URL sandbox',
      tier: 3,
      verdict: 'clean',
      risk_label: 'Clean',
      counted: false,
      status: 'SUCCESS',
      confidence: 65,
      note: 'Landing page returned geo-fenced 404 to automated browser',
      evidence: { http_status: 404 },
    },
    {
      id: 201,
      submission_id: 42,
      artifact_id: null,
      indicator_value: 'Action required: payroll update for October',
      indicator_kind: 'Email',
      analyzer_name: 'AIMailAnalyzer',
      analyzer_title: 'AI Mail Classifier',
      tier: 1,
      verdict: 'malicious',
      risk_label: 'High risk',
      counted: true,
      status: 'SUCCESS',
      confidence: 97,
      note: 'Phishing 97%',
      evidence: { category: 'Credential harvesting' },
    },
    {
      id: 202,
      submission_id: 42,
      artifact_id: null,
      indicator_value: 'https://meridian-payroll-update.example/sso',
      indicator_kind: 'URL',
      analyzer_name: 'UrlReputation',
      analyzer_title: 'URL Reputation',
      tier: 1,
      verdict: 'malicious',
      risk_label: 'High risk',
      counted: true,
      status: 'SUCCESS',
      confidence: 95,
      note: 'Newly registered look-alike domain',
      evidence: { domain_age_days: 2 },
    },
    {
      id: 203,
      submission_id: 42,
      artifact_id: null,
      indicator_value: 'Return-Path: <bounce@meridian-payroll-update.example>',
      indicator_kind: 'Email',
      analyzer_name: 'MailHeaderInspector',
      analyzer_title: 'Mail Header Inspector',
      tier: 2,
      verdict: 'suspicious',
      risk_label: 'Needs attention',
      counted: true,
      status: 'SUCCESS',
      confidence: 84,
      note: 'Return-Path mismatch',
      evidence: { spf: 'fail', dkim: 'none' },
    },
    {
      id: 204,
      submission_id: 42,
      artifact_id: null,
      indicator_value: 'payroll_update_oct.html',
      indicator_kind: 'Email',
      analyzer_name: 'YaraRules',
      analyzer_title: 'YARA Rule Scanner',
      tier: 2,
      verdict: 'suspicious',
      risk_label: 'Needs attention',
      counted: true,
      status: 'SUCCESS',
      confidence: 82,
      note: 'Credential-lure strings',
      evidence: { matched_rules: ['phish_payroll_urgency'] },
    },
    {
      id: 205,
      submission_id: 42,
      artifact_id: null,
      indicator_value: 'https://meridian-payroll-update.example/sso',
      indicator_kind: 'URL',
      analyzer_name: 'Sandbox',
      analyzer_title: 'Dynamic Sandbox',
      tier: 3,
      verdict: 'clean',
      risk_label: 'Clean',
      counted: false,
      status: 'SUCCESS',
      confidence: 60,
      note: 'Landing page blocks bots',
      evidence: { cloaking_detected: true },
    },
    {
      id: 301,
      submission_id: 41,
      artifact_id: null,
      indicator_value: 'https://meridian-sso-verify.example/login',
      indicator_kind: 'URL',
      analyzer_name: 'UrlReputation',
      analyzer_title: 'URL Reputation',
      tier: 1,
      verdict: 'suspicious',
      risk_label: 'Needs attention',
      counted: true,
      status: 'SUCCESS',
      confidence: 83,
      note: 'Domain mimics Meridian SSO naming pattern',
      evidence: { similarity: 0.86 },
    },
    {
      id: 401,
      submission_id: 40,
      artifact_id: null,
      indicator_value: 'Invoice_Q3_meridian.xlsm',
      indicator_kind: 'File',
      analyzer_name: 'YaraRules',
      analyzer_title: 'YARA Rules',
      tier: 2,
      verdict: 'malicious',
      risk_label: 'High risk',
      counted: true,
      status: 'SUCCESS',
      confidence: 94,
      note: 'VBA AutoOpen macro executing obfuscated PowerShell',
      evidence: { rules: ['vba_autoopen_ps'] },
    },
    {
      id: 501,
      submission_id: 39,
      artifact_id: null,
      indicator_value: 'Team lunch this Friday?',
      indicator_kind: 'Email',
      analyzer_name: 'AIMailAnalyzer',
      analyzer_title: 'AI Mail Classifier',
      tier: 1,
      verdict: 'clean',
      risk_label: 'Clean',
      counted: true,
      status: 'SUCCESS',
      confidence: 98,
      note: 'Benign internal message (98%)',
      evidence: { spf: 'pass' },
    },
    {
      id: 601,
      submission_id: 38,
      artifact_id: null,
      indicator_value: '203.0.113.77',
      indicator_kind: 'IP address',
      analyzer_name: 'IpReputation',
      analyzer_title: 'IP Reputation',
      tier: 2,
      verdict: 'inconclusive',
      risk_label: 'Unknown',
      counted: true,
      status: 'SUCCESS',
      confidence: 52,
      note: 'Limited historical telemetry available for this IP',
      evidence: { asn: 'AS64512' },
    },
    {
      id: 701,
      submission_id: 37,
      artifact_id: null,
      indicator_value: 'Your parcel could not be delivered',
      indicator_kind: 'Email',
      analyzer_name: 'AIMailAnalyzer',
      analyzer_title: 'AI Mail Classifier',
      tier: 1,
      verdict: 'suspicious',
      risk_label: 'Needs attention',
      counted: true,
      status: 'SUCCESS',
      confidence: 85,
      note: 'Matches known parcel delivery lure campaign',
      evidence: { campaign: 'Parcel delivery smishing wave' },
    },
    {
      id: 801,
      submission_id: 36,
      artifact_id: null,
      indicator_value: 'Q4 Security Awareness Training Schedule',
      indicator_kind: 'Email',
      analyzer_name: 'AIMailAnalyzer',
      analyzer_title: 'AI Mail Classifier',
      tier: 1,
      verdict: 'clean',
      risk_label: 'Clean',
      counted: true,
      status: 'SUCCESS',
      confidence: 99,
      note: 'Verified internal domain & clean content',
      evidence: { spf: 'pass' },
    },
  ];

  // Synthetic October 2026 cases (240 items)
  const octTypes: Array<SubmissionRecord['type']> = [
    ...Array(138).fill('MAIL'),
    ...Array(30).fill('FILE'),
    ...Array(48).fill('URL'),
    ...Array(11).fill('IP'),
    ...Array(8).fill('HASH'),
    ...Array(5).fill('IOC'),
  ];

  const octOutcomes: Array<[SubmissionRecord['status'], SubmissionRecord['verdict']]> = [
    ...Array(119).fill(['DONE', 'SAFE']),
    ...Array(30).fill(['DONE', 'INCONCLUSIVE']),
    ...Array(50).fill(['DONE', 'SUSPICIOUS']),
    ...Array(34).fill(['DONE', 'DANGEROUS']),
    ...Array(2).fill(['FAILURE', 'FAILURE']),
    ...Array(5).fill(['RUNNING', 'INCONCLUSIVE']),
  ];

  for (let i = 0; i < 240; i++) {
    const u = users[i % users.length];
    const t = octTypes[i];
    const [st, vd] = octOutcomes[i];
    const day = (i % 10) + 1;
    submissions.push({
      id: 100 + i,
      user_id: u.id,
      artifact_display: `Synthetic ${t.toLowerCase()} artifact #${100 + i}`,
      type: t,
      status: st,
      verdict: vd,
      score: vd === 'DANGEROUS' ? 9.0 : vd === 'SUSPICIOUS' ? 6.0 : 0.5,
      confidence: vd === 'DANGEROUS' || vd === 'SAFE' ? 90 : 65,
      tests_count: 4,
      channel: t === 'MAIL' ? 'Mail' : 'Check',
      context: null,
      ai_label: null,
      ai_score: null,
      ai_confidence: null,
      ai_category: null,
      raw_payload: null,
      created_at: dt(2026, 10, day, (i % 12) + 8, i % 60),
    });
  }

  // Synthetic September 2026 cases (205 items)
  for (let i = 0; i < 205; i++) {
    const u = users[i % 54];
    const vd: SubmissionRecord['verdict'] =
      i < 31 ? 'DANGEROUS' : i < 73 ? 'SUSPICIOUS' : i < 99 ? 'INCONCLUSIVE' : 'SAFE';
    const t: SubmissionRecord['type'] = i % 2 === 0 ? 'MAIL' : i % 3 === 0 ? 'URL' : 'FILE';
    submissions.push({
      id: 400 + i,
      user_id: u.id,
      artifact_display: `September ${t.toLowerCase()} report #${i + 1}`,
      type: t,
      status: 'DONE',
      verdict: vd,
      score: vd === 'DANGEROUS' ? 8.8 : 1.2,
      confidence: 88,
      tests_count: 4,
      channel: t === 'MAIL' ? 'Mail' : 'Check',
      context: null,
      ai_label: null,
      ai_score: null,
      ai_confidence: null,
      ai_category: null,
      raw_payload: null,
      created_at: dt(2026, 9, (i % 28) + 1, 10, i % 60),
    });
  }

  // 187 messages across Oct 1..Oct 15, 2026
  const dailyMatrix: Array<[number, number, number, number, number]> = [
    [1, 0, 2, 1, 8],
    [2, 1, 2, 1, 7],
    [3, 0, 2, 1, 9],
    [4, 0, 1, 1, 6],
    [5, 2, 2, 1, 8],
    [6, 1, 3, 1, 8],
    [7, 0, 2, 1, 7],
    [8, 2, 2, 1, 7],
    [9, 6, 3, 1, 5],
    [10, 9, 3, 2, 4],
    [11, 4, 3, 1, 7],
    [12, 2, 3, 1, 6],
    [13, 1, 3, 1, 6],
    [14, 3, 3, 2, 4],
    [15, 6, 2, 2, 4],
  ];

  const messages: MessageRecord[] = [];
  let msgSeq = 1;
  for (const [day, nDang, nSusp, nUnw, nSafe] of dailyMatrix) {
    for (let k = 0; k < nDang; k++) {
      let subj = `Action required: payroll update for October #${day}-${k}`;
      let sender = 'hr-payroll@meridian-payroll-update.example';
      let body = 'Urgent payroll bank verification required immediately via meridian-payroll-update SSO portal.';
      let ref = 'ref-payroll-lure-2026';
      let cname = 'Payroll update credential lure';
      if (day < 9 && day >= 3 && day <= 14) {
        subj = `Overdue Vendor Invoice Q3 macro document #${day}-${k}`;
        sender = 'billing@vendor-invoice-docs.example';
        body = 'Please enable macros in Invoice_Q3_meridian.xlsm to view attached remittance statement.';
        ref = 'ref-invoice-macro-2026';
        cname = 'Fake invoice macro documents';
      }
      messages.push({
        id: msgSeq++,
        subject: subj,
        sender,
        body_text: body,
        source_ref: ref,
        classification: 'Dangerous',
        campaign_name: cname,
        sent_at: dt(2026, 10, day, 9 + (k % 8), (k * 5) % 60),
      });
    }

    for (let k = 0; k < nSusp; k++) {
      let subj = `Unusual account verification notice #${day}-${k}`;
      let sender = 'security-notice@meridian-sso-verify.example';
      let body = 'Verify your single sign-on session before token expiration.';
      let ref: string | null = null;
      let cname: string | null = null;
      if (day >= 6 && day <= 12) {
        subj = `Your parcel could not be delivered #${day}-${k}`;
        sender = 'dispatch@parcel-redelivery-alert.example';
        body = 'Customs fee pending for parcel shipment. Confirm address and pay delivery charge.';
        ref = 'ref-parcel-wave-2026';
        cname = 'Parcel delivery smishing wave';
      } else if (day >= 3 && day <= 14 && k % 2 === 0) {
        subj = `Invoice_Q3_meridian remittance review #${day}-${k}`;
        sender = 'accounts@external-billing-notice.example';
        body = 'Vendor invoice macro workbook attached for immediate accounting sign-off.';
        ref = 'ref-invoice-macro-2026';
        cname = 'Fake invoice macro documents';
      }
      messages.push({
        id: msgSeq++,
        subject: subj,
        sender,
        body_text: body,
        source_ref: ref,
        classification: 'Suspicious',
        campaign_name: cname,
        sent_at: dt(2026, 10, day, 11 + (k % 6), (k * 7) % 60),
      });
    }

    for (let k = 0; k < nUnw; k++) {
      messages.push({
        id: msgSeq++,
        subject: `Exclusive Q4 enterprise webinar & whitepaper #${day}-${k}`,
        sender: 'marketing@saas-events-newsletter.example',
        body_text: 'Register today for our complimentary executive roundtable and promotional newsletter.',
        source_ref: null,
        classification: 'Unwanted',
        campaign_name: null,
        sent_at: dt(2026, 10, day, 13, (k * 10) % 60),
      });
    }

    for (let k = 0; k < nSafe; k++) {
      messages.push({
        id: msgSeq++,
        subject: `Meridian weekly engineering sync & team notes #${day}-${k}`,
        sender: 'team@meridian.example',
        body_text: 'Agenda for Friday sprint planning, lunch poll, and Q4 security training schedule.',
        source_ref: null,
        classification: 'Safe',
        campaign_name: null,
        sent_at: dt(2026, 10, day, 14 + (k % 4), (k * 4) % 60),
      });
    }
  }

  let submissionSeq = 700;
  let artifactSeq = 2000;
  let reportSeq = 2000;
  let commentSeq = 100;
  let iocSeq = 1;

  return {
    users,
    submissions,
    artifacts,
    reports,
    comments: [] as CommentRecord[],
    messages,
    reportedIOCs: [] as ReportedIOCRecord[],
    nextSubmissionId: () => submissionSeq++,
    nextArtifactId: () => artifactSeq++,
    nextReportId: () => reportSeq++,
    nextCommentId: () => commentSeq++,
    nextIocId: () => iocSeq++,
  };
}

export const store = createSeededStore();
