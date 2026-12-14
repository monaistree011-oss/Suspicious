import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  FormControl,
  IconButton,
  InputLabel,
  MenuItem,
  Select,
  Tooltip,
  Typography,
} from '@mui/material';
import RefreshRoundedIcon from '@mui/icons-material/RefreshRounded';
import SecurityOutlinedIcon from '@mui/icons-material/SecurityOutlined';
import StorageOutlinedIcon from '@mui/icons-material/StorageOutlined';
import ManageSearchOutlinedIcon from '@mui/icons-material/ManageSearchOutlined';
import InsightsOutlinedIcon from '@mui/icons-material/InsightsOutlined';
import { motion } from 'framer-motion';
import {
  Activity,
  AlertTriangle,
  CalendarDays,
  FileText,
  Globe2,
  MessageSquare,
  ShieldAlert,
  ShieldCheck,
  type LucideIcon,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip as RechartsTooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { useNavigate } from 'react-router-dom';
import { api } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { SkeletonLoader } from '../components/SkeletonLoader';
import { TypeChip } from '../components/TypeChip';
import { TOKENS } from '../theme';
import type { DashboardData, DashboardStats, Submission, Verdict } from '../types';

type StatTone = 'red' | 'blue' | 'green' | 'amber' | 'purple';

const FALLBACK_STATS: DashboardStats = {
  totalUsers: 0,
  totalUrlsScanned: 0,
  safeUrls: 0,
  suspiciousUrls: 0,
  dangerousUrls: 0,
  todaysScans: 0,
  weeklyScans: 0,
  totalThreats: 0,
  emailsScanned: 0,
  credentialsScanned: 0,
  filesScanned: 0,
  transfersScanned: 0,
  smsScanned: 0,
  urlsAnalyzed: 0,
  suspiciousCases: 0,
  safeResults: 0,
  totalScans: 0,
  activeSessions: 0,
};

function formatNumber(value?: number) {
  return Number(value || 0).toLocaleString('en-US');
}

function IconBadge({
  tone = 'blue',
  children,
  size = 'normal',
}: {
  tone?: StatTone;
  children: React.ReactNode;
  size?: 'normal' | 'compact';
}) {
  return <span className={`icon-badge ${tone} ${size}`}>{children}</span>;
}

interface StatCardProps {
  label: string;
  value?: number;
  detail: string;
  tone: StatTone;
  icon: LucideIcon;
  onClick?: () => void;
}

function StatCard({ label, value, detail, tone, icon: CardIcon, onClick }: StatCardProps) {
  const content = (
    <>
      <IconBadge tone={tone}>
        <CardIcon />
      </IconBadge>
      <div className="stat-copy">
        <strong>{formatNumber(value)}</strong>
        <span>{label}</span>
        <small>{detail}</small>
      </div>
    </>
  );

  if (onClick) {
    return (
      <motion.button
        className={`stat-card ${tone} clickable`}
        type="button"
        onClick={onClick}
        initial={{ opacity: 0, y: 8 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.2 }}
        whileHover={{ y: -2 }}
      >
        {content}
      </motion.button>
    );
  }

  return (
    <motion.article
      className={`stat-card ${tone}`}
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.2 }}
      whileHover={{ y: -2 }}
    >
      {content}
    </motion.article>
  );
}

export const SecurityDashboardPage: React.FC = () => {
  const navigate = useNavigate();
  const { investigationCases } = useAuth();

  const [cases, setCases] = useState<Submission[]>([]);
  const [dashboardStats, setDashboardStats] = useState<DashboardStats>(FALLBACK_STATS);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');
  const [days, setDays] = useState<number>(90);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);

  const loadDashboardData = useCallback(async (isRefresh = false) => {
    if (isRefresh) setRefreshing(true);
    else setLoading(true);
    try {
      const [dashboardRes, casesRes] = await Promise.allSettled([
        api.get<DashboardData>('/dashboard'),
        api.get<Submission[]>('/investigation', { params: { limit: 1000 } }),
      ]);

      if (dashboardRes.status === 'fulfilled' && dashboardRes.value.data?.stats) {
        setDashboardStats((current) => ({
          ...current,
          ...(dashboardRes.value.data.stats || {}),
        }));
      }

      if (casesRes.status === 'fulfilled') {
        setCases(casesRes.value.data);
        setError('');
        setLastUpdated(new Date());
      } else if (dashboardRes.status !== 'fulfilled') {
        setError('Could not load security dashboard metrics. Check your connection or sign in again.');
      } else {
        setLastUpdated(new Date());
      }
    } catch {
      setError('Could not load security dashboard metrics. Check your connection or sign in again.');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void loadDashboardData(false);
  }, [loadDashboardData]);

  // Merge any live updates from AuthContext
  const mergedCases = useMemo(() => {
    if (!investigationCases.length) return cases;
    const updatedMap = new Map(investigationCases.map((c) => [c.id, c]));
    return cases.map((c) => updatedMap.get(c.id) ?? c);
  }, [cases, investigationCases]);

  const scopedCases = useMemo(() => {
    const sorted = [...mergedCases].sort(
      (a, b) => Date.parse(b.date) - Date.parse(a.date) || b.id - a.id
    );
    if (days <= 0) return sorted;
    const cutoff = Date.now() - days * 86_400_000;
    return sorted.filter((c) => Date.parse(c.date) >= cutoff);
  }, [mergedCases, days]);

  const verdictCounts = useMemo(() => {
    const counts: Record<Verdict, number> = {
      SAFE: 0,
      INCONCLUSIVE: 0,
      SUSPICIOUS: 0,
      DANGEROUS: 0,
      FAILURE: 0,
    };
    for (const c of scopedCases) {
      counts[c.verdict] = (counts[c.verdict] || 0) + 1;
    }
    return counts;
  }, [scopedCases]);

  const timeline = useMemo(() => {
    if (days > 0 && days <= 30) {
      return Array.from({ length: days }, (_, index) => {
        const d = new Date();
        d.setHours(0, 0, 0, 0);
        d.setDate(d.getDate() - days + index + 1);
        const key = d.toLocaleDateString('en-CA');
        const items = scopedCases.filter(
          (c) => new Date(c.date).toLocaleDateString('en-CA') === key
        );
        return {
          date: d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short' }),
          dangerous: items.filter((c) => c.verdict === 'DANGEROUS').length,
          suspicious: items.filter((c) => c.verdict === 'SUSPICIOUS').length,
          safe: items.filter((c) => c.verdict === 'SAFE').length,
        };
      });
    }

    const buckets = new Map<
      string,
      { ts: number; date: string; dangerous: number; suspicious: number; safe: number }
    >();
    for (const c of scopedCases) {
      const dt = new Date(c.date);
      if (Number.isNaN(dt.getTime())) continue;
      const key = dt.toLocaleDateString('en-CA');
      const existing = buckets.get(key) || {
        ts: new Date(dt.getFullYear(), dt.getMonth(), dt.getDate()).getTime(),
        date: dt.toLocaleDateString('en-GB', { day: 'numeric', month: 'short' }),
        dangerous: 0,
        suspicious: 0,
        safe: 0,
      };
      if (c.verdict === 'DANGEROUS') existing.dangerous += 1;
      else if (c.verdict === 'SUSPICIOUS') existing.suspicious += 1;
      else if (c.verdict === 'SAFE') existing.safe += 1;
      buckets.set(key, existing);
    }
    return Array.from(buckets.values())
      .sort((a, b) => a.ts - b.ts)
      .slice(-20);
  }, [scopedCases, days]);

  const distribution = useMemo(() => {
    const getCategory = (c: Submission): string => {
      const mode = String(c.raw_payload?.mode || '').toLowerCase();
      const mod = String(c.raw_payload?.module || '').toLowerCase();
      const aiCat = String(c.ai_classifier?.category || '').toLowerCase();
      const ch = String(c.channel || '').toLowerCase();

      if (mode === 'sms' || mod === 'sms_security' || aiCat.includes('· sms') || ch === 'sms') {
        return 'SMS';
      }
      if (
        mode === 'images' ||
        mode === 'image' ||
        mode === 'image_check' ||
        ch === 'ocr' ||
        aiCat.includes('· images')
      ) {
        return 'Screenshot & Image OCR';
      }
      if (mode === 'script' || ch === 'script' || aiCat.includes('· script')) {
        return 'Script Inspection';
      }
      if (
        mode === 'text' ||
        mode === 'fusion' ||
        mode === 'chat' ||
        aiCat.includes('· text') ||
        aiCat.includes('· fusion') ||
        aiCat.includes('· chat')
      ) {
        return 'Text Analysis';
      }
      return c.type;
    };

    const categories: Array<{ key: string; label: string; uppercase: boolean }> = [
      { key: 'MAIL', label: 'MAIL', uppercase: true },
      { key: 'URL', label: 'URL', uppercase: true },
      { key: 'FILE', label: 'FILE', uppercase: true },
      { key: 'SMS', label: 'SMS', uppercase: true },
      { key: 'Text Analysis', label: 'Text Analysis', uppercase: false },
      { key: 'Script Inspection', label: 'Script Inspection', uppercase: false },
      { key: 'Screenshot & Image OCR', label: 'Screenshot & Image OCR', uppercase: false },
      { key: 'IOC', label: 'IOC', uppercase: true },
      { key: 'IP', label: 'IP', uppercase: true },
      { key: 'HASH', label: 'HASH', uppercase: true },
    ];

    return categories.map(({ key, label, uppercase }) => {
      const matching = scopedCases.filter((c) => getCategory(c) === key);
      const threats = matching.filter(
        (c) => c.verdict === 'DANGEROUS' || c.verdict === 'SUSPICIOUS'
      ).length;
      const pct = scopedCases.length ? Math.round((matching.length / scopedCases.length) * 100) : 0;
      return { type: key, label, uppercase, count: matching.length, threats, pct };
    });
  }, [scopedCases]);

  const channelBreakdown = useMemo(() => {
    const map = new Map<string, number>();
    for (const c of scopedCases) {
      const ch = c.channel || 'Check';
      map.set(ch, (map.get(ch) || 0) + 1);
    }
    return Array.from(map.entries())
      .sort((a, b) => b[1] - a[1])
      .slice(0, 6);
  }, [scopedCases]);

  const totalCases = scopedCases.length;
  const outcomeRows = [
    { label: 'Safe', count: verdictCounts.SAFE, color: TOKENS.verdict.SAFE.color },
    {
      label: 'Inconclusive',
      count: verdictCounts.INCONCLUSIVE,
      color: TOKENS.verdict.INCONCLUSIVE.color,
    },
    { label: 'Suspicious', count: verdictCounts.SUSPICIOUS, color: TOKENS.verdict.SUSPICIOUS.color },
    { label: 'Dangerous', count: verdictCounts.DANGEROUS, color: TOKENS.verdict.DANGEROUS.color },
  ].map((row) => ({
    ...row,
    pct: totalCases ? Math.round((row.count / totalCases) * 100) : 0,
  }));

  const stats = dashboardStats;
  const cards: StatCardProps[] = [
    {
      label: 'Total URLs Scanned',
      value: stats.totalUrlsScanned ?? stats.urlsAnalyzed,
      detail: `${formatNumber(stats.totalScans)} saved scans`,
      tone: 'purple',
      icon: Globe2,
    },
    {
      label: 'File Scans',
      value: stats.filesScanned,
      detail: 'Your file metadata checks',
      tone: 'blue',
      icon: FileText,
    },
    {
      label: 'SMS Scans',
      value: stats.smsScanned,
      detail: 'Your message security checks',
      tone: 'green',
      icon: MessageSquare,
    },
    {
      label: 'Safe URLs',
      value: stats.safeUrls ?? stats.safeResults,
      detail: 'Only your safe URL scans',
      tone: 'green',
      icon: ShieldCheck,
    },
    {
      label: 'Suspicious URLs',
      value: stats.suspiciousUrls ?? stats.suspiciousCases,
      detail: 'Only your suspicious scans',
      tone: 'amber',
      icon: AlertTriangle,
    },
    {
      label: 'Dangerous URLs',
      value: stats.dangerousUrls,
      detail: 'Only your dangerous scans',
      tone: 'red',
      icon: ShieldAlert,
    },
    {
      label: "Today's Scans",
      value: stats.todaysScans,
      detail: 'Your scans today',
      tone: 'blue',
      icon: CalendarDays,
    },
    {
      label: 'Weekly Scans',
      value: stats.weeklyScans,
      detail: 'Your last seven days',
      tone: 'purple',
      icon: Activity,
    },
  ];

  return (
    <Box sx={{ display: 'grid', gap: 2.5 }}>
      {/* Header Row */}
      <Box
        sx={{
          display: 'flex',
          alignItems: 'flex-start',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: 2,
        }}
      >
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
          <Box
            sx={{
              width: 42,
              height: 42,
              borderRadius: '11px',
              backgroundColor: TOKENS.primarySoftBg,
              border: `1px solid ${TOKENS.primaryBorder}`,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              color: TOKENS.primary,
              flexShrink: 0,
            }}
          >
            <SecurityOutlinedIcon sx={{ fontSize: 22 }} />
          </Box>
          <Box>
            <Typography variant="h4" sx={{ lineHeight: 1.15 }}>
              Security Dashboard
            </Typography>
            <Typography sx={{ fontSize: '13.5px', color: TOKENS.textMuted, mt: 0.35 }}>
              Threat detection outcomes, severity mix, and live scan telemetry
              {lastUpdated ? ` · Updated ${lastUpdated.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })}` : ''}
            </Typography>
          </Box>
        </Box>

        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25, flexWrap: 'wrap' }}>
          <FormControl size="small" sx={{ minWidth: 145 }}>
            <InputLabel>Window</InputLabel>
            <Select
              label="Window"
              value={days}
              onChange={(e) => setDays(Number(e.target.value))}
            >
              <MenuItem value={7}>Last 7 days</MenuItem>
              <MenuItem value={30}>Last 30 days</MenuItem>
              <MenuItem value={90}>Last 90 days</MenuItem>
              <MenuItem value={0}>All time</MenuItem>
            </Select>
          </FormControl>

          <Tooltip title="Refresh security metrics">
            <span>
              <IconButton
                onClick={() => void loadDashboardData(true)}
                disabled={refreshing}
                aria-label="Refresh security dashboard"
                sx={{
                  width: 38,
                  height: 38,
                  borderRadius: '10px',
                  border: `1px solid ${TOKENS.cardBorder}`,
                  backgroundColor: TOKENS.cardSubtle,
                  color: TOKENS.textMuted,
                  '& svg': refreshing
                    ? {
                        animation: 'spin 0.8s linear infinite',
                        '@keyframes spin': {
                          from: { transform: 'rotate(0deg)' },
                          to: { transform: 'rotate(360deg)' },
                        },
                      }
                    : undefined,
                }}
              >
                <RefreshRoundedIcon sx={{ fontSize: 18 }} />
              </IconButton>
            </span>
          </Tooltip>
        </Box>
      </Box>

      {/* Quick Action Shortcuts */}
      <Box sx={{ display: 'flex', gap: 1.25, flexWrap: 'wrap' }}>
        <Button
          size="small"
          variant="outlined"
          startIcon={<SecurityOutlinedIcon />}
          onClick={() => navigate('/detection')}
        >
          Detection Scanner
        </Button>
        <Button
          size="small"
          variant="outlined"
          startIcon={<StorageOutlinedIcon />}
          onClick={() => navigate('/iocs')}
        >
          IOC Management
        </Button>
        <Button
          size="small"
          variant="outlined"
          startIcon={<ManageSearchOutlinedIcon />}
          onClick={() => navigate('/investigation')}
        >
          Investigation Queue
        </Button>
        <Button
          size="small"
          variant="outlined"
          startIcon={<InsightsOutlinedIcon />}
          onClick={() => navigate('/model-performance')}
        >
          Model Performance
        </Button>
      </Box>

      {error && <Alert severity="error">{error}</Alert>}

      {loading ? (
        <SkeletonLoader variant="dashboard" />
      ) : (
        <>
          {/* 8-Card StatGrid */}
          <section className="stat-grid">
            {cards.map((card) => (
              <StatCard key={card.label} {...card} />
            ))}
          </section>

          {/* Row 2: Timeline + Distribution & Outcome Mix */}
          <Box
            sx={{
              display: 'grid',
              gridTemplateColumns: { xs: '1fr', lg: '1.65fr 1fr' },
              gap: 2.25,
            }}
          >
            <Box className="glass-card" sx={{ p: 2.75, minWidth: 0 }}>
              <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 1, mb: 2 }}>
                <Box>
                  <Typography sx={{ fontSize: '16px', fontWeight: 700 }}>
                    Threat Detection Timeline
                  </Typography>
                  <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted }}>
                    {days > 0 && days <= 30
                      ? `Daily detections over the last ${days} days`
                      : `Active detection days (${days > 0 ? `last ${days} days` : 'all time'})`}
                  </Typography>
                </Box>
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 2 }}>
                  {[
                    { label: 'Dangerous', color: TOKENS.verdict.DANGEROUS.color },
                    { label: 'Suspicious', color: TOKENS.verdict.SUSPICIOUS.color },
                    { label: 'Safe', color: TOKENS.verdict.SAFE.color },
                  ].map((item) => (
                    <Box key={item.label} sx={{ display: 'flex', alignItems: 'center', gap: 0.75 }}>
                      <Box sx={{ width: 8, height: 8, borderRadius: '50%', backgroundColor: item.color }} />
                      <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted }}>{item.label}</Typography>
                    </Box>
                  ))}
                </Box>
              </Box>

              {timeline.length === 0 ? (
                <Box sx={{ height: 260, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
                  <Typography color="text.secondary" variant="body2">
                    No cases recorded in this time window.
                  </Typography>
                </Box>
              ) : (
                <Box sx={{ height: 260 }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={timeline} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="var(--g-divider)" vertical={false} />
                      <XAxis
                        dataKey="date"
                        tick={{ fontSize: 11, fill: 'var(--g-text-muted)' }}
                        axisLine={{ stroke: 'var(--g-divider)' }}
                        tickLine={false}
                      />
                      <YAxis
                        allowDecimals={false}
                        tick={{ fontSize: 11, fill: 'var(--g-text-muted)' }}
                        axisLine={false}
                        tickLine={false}
                      />
                      <RechartsTooltip
                        contentStyle={{
                          borderRadius: 10,
                          fontSize: 12.5,
                          backgroundColor: 'var(--g-popover-bg)',
                          border: '1px solid var(--g-card-border)',
                          color: 'var(--g-text)',
                        }}
                      />
                      <Bar dataKey="safe" name="Safe" stackId="a" fill="#10b981" radius={[0, 0, 0, 0]} />
                      <Bar dataKey="suspicious" name="Suspicious" stackId="a" fill="#f59e0b" radius={[0, 0, 0, 0]} />
                      <Bar dataKey="dangerous" name="Dangerous" stackId="a" fill="#ef4444" radius={[4, 4, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </Box>
              )}
            </Box>

            <Box className="glass-card" sx={{ p: 2.75, display: 'flex', flexDirection: 'column', gap: 2.25 }}>
              <Box>
                <Typography sx={{ fontSize: '16px', fontWeight: 700, mb: 0.25 }}>
                  Outcome &amp; Artifact Mix
                </Typography>
                <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted, mb: 1.5 }}>
                  Verdict distribution across {totalCases} cases
                </Typography>

                <Box
                  sx={{
                    display: 'flex',
                    height: 12,
                    borderRadius: '6px',
                    overflow: 'hidden',
                    gap: '2px',
                    backgroundColor: TOKENS.track,
                    mb: 1.5,
                  }}
                >
                  {outcomeRows.map((seg) =>
                    seg.count > 0 ? (
                      <Box
                        key={seg.label}
                        sx={{
                          width: `${Math.max(seg.pct, 2)}%`,
                          backgroundColor: seg.color,
                          height: '100%',
                        }}
                      />
                    ) : null
                  )}
                </Box>

                <Box sx={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: 0.75 }}>
                  {outcomeRows.map((row) => (
                    <Box key={row.label} sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', pr: 1 }}>
                      <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75 }}>
                        <Box sx={{ width: 8, height: 8, borderRadius: '2px', backgroundColor: row.color }} />
                        <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted }}>{row.label}</Typography>
                      </Box>
                      <Typography sx={{ fontSize: '12px', fontWeight: 700, fontVariantNumeric: 'tabular-nums' }}>
                        {row.count}
                      </Typography>
                    </Box>
                  ))}
                </Box>
              </Box>

              <Box sx={{ borderTop: `1px solid ${TOKENS.divider}`, pt: 1.75 }}>
                <Typography sx={{ fontSize: '13.5px', fontWeight: 700, mb: 1.25 }}>
                  By Artifact Type
                </Typography>
                <Box sx={{ display: 'grid', gap: 1.25 }}>
                  {distribution.map((item) => (
                    <Box key={item.type}>
                      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 1, flexWrap: 'wrap', mb: 0.5 }}>
                        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                          <TypeChip label={item.label} uppercase={item.uppercase} />
                          {item.threats > 0 && (
                            <Typography sx={{ fontSize: '11.5px', color: TOKENS.textMuted }}>
                              {item.threats} flagged
                            </Typography>
                          )}
                        </Box>
                        <Typography sx={{ fontSize: '12.5px', fontWeight: 700, fontVariantNumeric: 'tabular-nums' }}>
                          {item.count} ({item.pct}%)
                        </Typography>
                      </Box>
                      <Box
                        sx={{
                          height: 4,
                          borderRadius: '999px',
                          backgroundColor: TOKENS.track,
                          overflow: 'hidden',
                        }}
                      >
                        <Box
                          sx={{
                            height: '100%',
                            width: `${item.count ? Math.max(item.pct, 3) : 0}%`,
                            backgroundColor: TOKENS.primary,
                            borderRadius: '999px',
                          }}
                        />
                      </Box>
                    </Box>
                  ))}
                </Box>
              </Box>

              {channelBreakdown.length > 0 && (
                <Box sx={{ borderTop: `1px solid ${TOKENS.divider}`, pt: 1.5, display: 'flex', gap: 1, flexWrap: 'wrap', alignItems: 'center' }}>
                  <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted, mr: 0.5 }}>
                    Sources:
                  </Typography>
                  {channelBreakdown.map(([ch, cnt]) => (
                    <Typography
                      key={ch}
                      sx={{
                        fontSize: '11.5px',
                        px: 1,
                        py: 0.25,
                        borderRadius: '999px',
                        border: `1px solid ${TOKENS.cardBorder}`,
                        backgroundColor: TOKENS.cardSubtle,
                      }}
                    >
                      {ch} · {cnt}
                    </Typography>
                  ))}
                </Box>
              )}
            </Box>
          </Box>
        </>
      )}
    </Box>
  );
};
