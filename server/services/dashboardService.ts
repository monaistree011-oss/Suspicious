import { store } from '../store.ts';
import type { SubmissionRecord, UserRecord } from '../types.ts';

const MONTH_NAMES = [
  '',
  'January',
  'February',
  'March',
  'April',
  'May',
  'June',
  'July',
  'August',
  'September',
  'October',
  'November',
  'December',
];

function monthBounds(year: number, month: number): [number, number] {
  const start = Date.UTC(year, month - 1, 1, 0, 0, 0, 0);
  const lastDay = new Date(Date.UTC(year, month, 0)).getUTCDate();
  const end = Date.UTC(year, month - 1, lastDay, 23, 59, 59, 999);
  return [start, end];
}

function prevMonth(year: number, month: number): [number, number] {
  if (month === 1) return [year - 1, 12];
  return [year, month - 1];
}

function canonicalResult(verdict: string | undefined, riskScore: number): 'Safe' | 'Suspicious' | 'Dangerous' {
  const v = String(verdict || '').toUpperCase();
  if (v === 'DANGEROUS' || v === 'PHISHING' || v === 'MALICIOUS') return 'Dangerous';
  if (v === 'SUSPICIOUS') return 'Suspicious';
  if (v === 'SAFE' || v === 'CLEAN' || v === 'BENIGN') return 'Safe';
  if (riskScore >= 8) return 'Dangerous';
  if (riskScore >= 4) return 'Suspicious';
  return 'Safe';
}

function urlScans(scans: SubmissionRecord[]) {
  return scans.filter((s) => (s.type || 'URL') === 'URL');
}

function scanResultCounts(scans: SubmissionRecord[]) {
  const counts = { safe: 0, suspicious: 0, dangerous: 0 };
  for (const scan of scans) {
    const riskScore = Number(scan.score ?? 0);
    const res = canonicalResult(scan.verdict, riskScore);
    if (res === 'Dangerous') counts.dangerous++;
    else if (res === 'Suspicious') counts.suspicious++;
    else counts.safe++;
  }
  return counts;
}

function utcDateKey(d: Date): string {
  return d.toISOString().slice(0, 10);
}

function scanDate(s: SubmissionRecord): Date | null {
  const raw = s.created_at;
  if (!raw) return null;
  const parsed = new Date(raw);
  return Number.isNaN(parsed.getTime()) ? null : parsed;
}

function scansOnDate(scans: SubmissionRecord[], targetKey: string) {
  return scans.filter((s) => {
    const d = scanDate(s);
    return d !== null && utcDateKey(d) === targetKey;
  });
}

function scansSince(scans: SubmissionRecord[], startKey: string) {
  return scans.filter((s) => {
    const d = scanDate(s);
    return d !== null && utcDateKey(d) >= startKey;
  });
}

function isSmsScan(item: SubmissionRecord): boolean {
  const mode = typeof item.raw_payload?.mode === 'string' ? item.raw_payload.mode.toLowerCase() : '';
  const mod = typeof item.raw_payload?.module === 'string' ? item.raw_payload.module.toLowerCase() : '';
  return mode === 'sms' || mod === 'sms_security' || /sms/i.test(item.ai_category || '') || /sms/i.test(item.channel || '');
}

function computeDashboardStats(currentUser: UserRecord) {
  const adminView = Boolean(currentUser.is_admin || currentUser.is_cert || currentUser.role === 'ADMIN');
  const allHistory = [...store.submissions];
  const userHistory = !adminView ? allHistory.filter((item) => item.user_id === currentUser.id) : [];

  const globalUrlHistory = urlScans(allHistory);
  const history = adminView ? allHistory : userHistory;
  const urlHistory = adminView ? globalUrlHistory : urlScans(userHistory);

  const { dangerous, suspicious, safe } = scanResultCounts(urlHistory);
  const {
    dangerous: allDangerous,
    suspicious: allSuspicious,
  } = scanResultCounts(history);

  const emails = history.filter((i) => i.type === 'MAIL').length;
  const urls = history.filter((i) => i.type === 'URL').length;
  const credentials = history.filter((i) => i.raw_payload?.module === 'credential_security').length;
  const files = history.filter((i) => i.type === 'FILE').length;
  const transfers = history.filter((i) => i.raw_payload?.module === 'transfer_security').length;
  const smsScans = history.filter((i) => isSmsScan(i)).length;

  const now = new Date();
  const todayKey = utcDateKey(now);
  const weekStartKey = utcDateKey(
    new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - 6))
  );

  const todaysScans = scansOnDate(history, todayKey).length;
  const weeklyScans = scansSince(history, weekStartKey).length;

  const totalUsers = store.users.filter((u) => !u.is_admin && u.role !== 'ADMIN').length;
  const dayAgo = Date.now() - 86_400_000;
  const recentUsers = new Set(
    allHistory.filter((s) => Date.parse(s.created_at) >= dayAgo).map((s) => s.user_id)
  );
  recentUsers.add(currentUser.id);

  return {
    totalUsers: adminView ? totalUsers : 0,
    totalUrlsScanned: urls,
    safeUrls: safe,
    suspiciousUrls: suspicious,
    dangerousUrls: dangerous,
    todaysScans,
    weeklyScans,
    totalThreats: allDangerous + allSuspicious,
    emailsScanned: emails,
    credentialsScanned: credentials,
    filesScanned: files,
    transfersScanned: transfers,
    smsScanned: smsScans,
    urlsAnalyzed: urls,
    suspiciousCases: suspicious,
    safeResults: safe,
    totalScans: history.length,
    activeSessions: recentUsers.size,
  };
}

export function computeDashboard(year: number, month: number, scope: string, currentUser: UserRecord) {
  const [start, end] = monthBounds(year, month);
  const [prevY, prevM] = prevMonth(year, month);
  const [pStart, pEnd] = monthBounds(prevY, prevM);

  let countryUserIds: Set<number> | null = null;
  if (scope !== 'Overall' && currentUser.country) {
    countryUserIds = new Set(store.users.filter((u) => u.country === scope).map((u) => u.id));
  }

  const rows = store.submissions.filter((s) => {
    const t = Date.parse(s.created_at);
    if (t < start || t > end) return false;
    if (countryUserIds && !countryUserIds.has(s.user_id)) return false;
    return true;
  });

  const prevRows = store.submissions.filter((s) => {
    const t = Date.parse(s.created_at);
    if (t < pStart || t > pEnd) return false;
    if (countryUserIds && !countryUserIds.has(s.user_id)) return false;
    return true;
  });

  const reportsTotal = rows.length;
  const prevReportsTotal = prevRows.length;
  const reportsDelta = reportsTotal - prevReportsTotal;
  const reportsDeltaPct = prevReportsTotal > 0 ? Math.round((reportsDelta / prevReportsTotal) * 100) : 0;

  const weekCounts = [0, 0, 0, 0];
  for (const r of rows) {
    const day = new Date(r.created_at).getUTCDate();
    const idx = Math.min(3, Math.floor((day - 1) / 8));
    weekCounts[idx] += 1;
  }
  const weeklySparkline = weekCounts.map((c, idx) => ({ week: `W${idx + 1}`, count: c }));

  const inProgress = rows.filter((r) => r.status === 'PENDING' || r.status === 'RUNNING').length;
  const completed = rows.filter((r) => r.status === 'DONE' || r.status === 'FAILURE');

  const safeC = completed.filter((r) => r.status === 'DONE' && r.verdict === 'SAFE').length;
  const incC = completed.filter((r) => r.status === 'DONE' && r.verdict === 'INCONCLUSIVE').length;
  const suspC = completed.filter((r) => r.status === 'DONE' && r.verdict === 'SUSPICIOUS').length;
  const dangC = completed.filter((r) => r.status === 'DONE' && r.verdict === 'DANGEROUS').length;
  const failC = completed.filter((r) => r.status === 'FAILURE' || r.verdict === 'FAILURE').length;

  const totalVerdict = safeC + incC + suspC + dangC + failC;
  const pct = (n: number) => (totalVerdict > 0 ? Math.round((n / totalVerdict) * 100) : 0);

  const prevDang = prevRows.filter((r) => r.status === 'DONE' && r.verdict === 'DANGEROUS').length;
  const dangDelta = dangC - prevDang;
  const dangDeltaPct = prevDang > 0 ? Math.round((dangDelta / prevDang) * 100) : 0;

  const reporterIds = new Set(rows.map((r) => r.user_id));
  const newAccounts = store.users.filter((u) => {
    const t = Date.parse(u.created_at);
    return t >= start && t <= end;
  }).length;

  return {
    stats: computeDashboardStats(currentUser),
    month,
    year,
    month_label: MONTH_NAMES[month] || '',
    scope,
    has_country: Boolean(currentUser.country),
    reports_total: reportsTotal,
    prev_reports_total: prevReportsTotal,
    reports_delta: reportsDelta,
    reports_delta_pct: reportsDeltaPct,
    weekly_sparkline: weeklySparkline,
    dangerous_total: dangC,
    dangerous_pct_of_verdict: pct(dangC),
    prev_dangerous_total: prevDang,
    dangerous_delta: dangDelta,
    dangerous_delta_pct: dangDeltaPct,
    reporters_total: reporterIds.size,
    new_accounts_month: newAccounts,
    outcomes_total_with_verdict: totalVerdict,
    outcomes: {
      safe: { count: safeC, pct: pct(safeC) },
      inconclusive: { count: incC, pct: pct(incC) },
      suspicious: { count: suspC, pct: pct(suspC) },
      dangerous: { count: dangC, pct: pct(dangC) },
      failure: { count: failC, pct: pct(failC) },
    },
    in_progress: inProgress,
    reported_breakdown: {
      emails: rows.filter((r) => r.type === 'MAIL').length,
      files: rows.filter((r) => r.type === 'FILE').length,
      urls: rows.filter((r) => r.type === 'URL').length,
      ips: rows.filter((r) => r.type === 'IP').length,
      hashes: rows.filter((r) => r.type === 'HASH').length,
      ioc_groups: rows.filter((r) => r.type === 'IOC').length,
    },
  };
}
