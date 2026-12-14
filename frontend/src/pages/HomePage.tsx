import React, { useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Box, Button, IconButton, Tooltip, Typography } from '@mui/material';
import HistoryRoundedIcon from '@mui/icons-material/HistoryRounded';
import PieChartOutlineRoundedIcon from '@mui/icons-material/PieChartOutlineRounded';
import RefreshRoundedIcon from '@mui/icons-material/RefreshRounded';
import SendRoundedIcon from '@mui/icons-material/SendRounded';
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip as RechartsTooltip } from 'recharts';
import { useAuth } from '../context/AuthContext';
import { TOKENS } from '../theme';
import { CaseIdChip } from '../components/CaseIdChip';
import { StatusPill } from '../components/StatusPill';
import { TypeChip } from '../components/TypeChip';
import { VerdictPill } from '../components/VerdictPill';
import { FlowBackground } from '../components/FlowBackground';
import { CaseDrawer } from '../components/CaseDrawer';
import { Submission } from '../types';

export const HomePage: React.FC = () => {
  const { user, config, submissions, refreshSubmissions } = useAuth();
  const navigate = useNavigate();

  const [selectedCase, setSelectedCase] = useState<Submission | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  useEffect(() => {
    void refreshSubmissions();
  }, [refreshSubmissions]);

  const recentSubmissions = useMemo(
    () =>
      [...submissions]
        .sort((a, b) => Date.parse(b.date) - Date.parse(a.date) || b.id - a.id)
        .slice(0, 5),
    [submissions]
  );

  const handleRefreshRecent = async () => {
    setRefreshing(true);
    try {
      await refreshSubmissions();
    } finally {
      setRefreshing(false);
    }
  };

  // Semantic dark palette for donut chart
  const donutData = [
    { name: 'Safe', value: 121, color: TOKENS.verdict.SAFE.color },
    { name: 'Inconclusive', value: 31, color: TOKENS.verdict.INCONCLUSIVE.color },
    { name: 'Suspicious', value: 52, color: TOKENS.verdict.SUSPICIOUS.color },
    { name: 'Dangerous', value: 37, color: TOKENS.verdict.DANGEROUS.color },
  ];

  const totalVerdicts = donutData.reduce((acc, d) => acc + d.value, 0);
  const firstName = user?.name?.split(' ')[0] || 'Monaistre';

  const formatRecentDate = (iso: string) => {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return { primary: iso, secondary: '' };
    const now = new Date();
    const isToday =
      d.getDate() === now.getDate() &&
      d.getMonth() === now.getMonth() &&
      d.getFullYear() === now.getFullYear();
    const primary = isToday
      ? 'Today'
      : d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' });
    const secondary = d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });
    return { primary, secondary };
  };

  const activeSubmission = selectedCase
    ? submissions.find((s) => s.id === selectedCase.id) ?? selectedCase
    : null;
  const selectedIndex = activeSubmission
    ? recentSubmissions.findIndex((s) => s.id === activeSubmission.id)
    : -1;

  return (
    <Box className="home-flow" sx={{ position: 'relative', isolation: 'isolate' }}>
      <FlowBackground />
      <Box sx={{ position: 'relative', zIndex: 1 }}>
      {/* Top Greeting Header */}
      <Box sx={{ mb: 3 }}>
        <Typography variant="h4" sx={{ mb: 0.5 }}>
          Welcome back,{' '}
          <Box component="span" className="hero-gradient-text">
            {firstName}
          </Box>
        </Typography>
        <Typography sx={{ fontSize: '14px', color: TOKENS.textMuted }}>
          {config.org_name} Phishing &amp; Threat Analysis Overview
        </Typography>
      </Box>

      {/* Top Row: Statistics Donut Card + Submit Now CTA Card */}
      <Box
        sx={{
          display: 'grid',
          gridTemplateColumns: { xs: '1fr', md: '1.15fr 1fr' },
          gap: 2.5,
          mb: 2.75,
        }}
      >
        {/* Statistics Donut Card */}
        <Box className="glass-card" sx={{ p: 2.75 }}>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25, mb: 2 }}>
            <Box
              sx={{
                width: 32,
                height: 32,
                borderRadius: '8px',
                border: `1px solid ${TOKENS.cardBorder}`,
                backgroundColor: TOKENS.cardSubtle,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                color: TOKENS.textPrimary,
              }}
            >
              <PieChartOutlineRoundedIcon sx={{ fontSize: 18 }} />
            </Box>
            <Box>
              <Typography sx={{ fontSize: '15.5px', fontWeight: 700 }}>
                Verdict breakdown
              </Typography>
              <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted }}>
                {totalVerdicts} analyzed cases in current period
              </Typography>
            </Box>
          </Box>

          <Box sx={{ height: 155, position: 'relative', mb: 1.5 }}>
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={donutData}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  innerRadius={48}
                  outerRadius={70}
                  paddingAngle={2}
                  stroke="none"
                >
                  {donutData.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
                </Pie>
                <RechartsTooltip
                  formatter={(value: number, name: string) => [`${value} cases`, name]}
                  contentStyle={{
                    borderRadius: 10,
                    fontSize: 12.5,
                    backgroundColor: 'var(--g-popover-bg)',
                    border: '1px solid var(--g-card-border)',
                    color: 'var(--g-text)',
                  }}
                />
              </PieChart>
            </ResponsiveContainer>
            <Box
              sx={{
                position: 'absolute',
                inset: 0,
                display: 'flex',
                flexDirection: 'column',
                alignItems: 'center',
                justifyContent: 'center',
                pointerEvents: 'none',
              }}
            >
              <Typography sx={{ fontSize: '20px', fontWeight: 800, lineHeight: 1.1 }}>
                {totalVerdicts}
              </Typography>
              <Typography sx={{ fontSize: '11px', color: TOKENS.textMuted }}>Total</Typography>
            </Box>
          </Box>

          {/* Legend matching screenshot 12 */}
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
            {donutData.map((item) => (
              <Box
                key={item.name}
                sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}
              >
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.2 }}>
                  <Box
                    sx={{
                      width: 8,
                      height: 8,
                      borderRadius: '50%',
                      backgroundColor: item.color,
                    }}
                  />
                  <Typography sx={{ fontSize: '13.5px', color: TOKENS.textMuted }}>
                    {item.name}
                  </Typography>
                </Box>
                <Typography sx={{ fontSize: '13.5px', fontWeight: 700, color: TOKENS.textPrimary }}>
                  {item.value}
                </Typography>
              </Box>
            ))}
          </Box>
        </Box>

        {/* Submit Now CTA Card */}
        <Box
          className="glass-card"
          sx={{
            p: 3,
            display: 'flex',
            flexDirection: 'column',
            justifyContent: 'space-between',
          }}
        >
          <Box>
            <Box
              sx={{
                width: 40,
                height: 40,
                borderRadius: '10px',
                backgroundColor: TOKENS.primarySoftBg,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                color: TOKENS.primary,
                mb: 2,
              }}
            >
              <SendRoundedIcon sx={{ fontSize: 20 }} />
            </Box>
            <Typography sx={{ fontSize: '18px', fontWeight: 700, mb: 0.75 }}>
              Spotted something suspicious?
            </Typography>
            <Typography sx={{ fontSize: '13.5px', color: TOKENS.textMuted, lineHeight: 1.55, mb: 2 }}>
              Submit an email (.eml / .msg), suspicious link, file attachment, or list of IOCs.
              Our automated analyzers correlate indicators and return a verdict in seconds.
            </Typography>
          </Box>

          <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', pt: 1 }}>
            <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted }}>
              Or forward to{' '}
              <Box component="span" sx={{ fontWeight: 600, color: TOKENS.primaryLink }}>
                {config.report_address}
              </Box>
            </Typography>
            <Button
              variant="contained"
              onClick={() => navigate('/submit')}
              sx={{ px: 2.5, py: 1, borderRadius: '999px', fontSize: '13.5px' }}
            >
              Submit now
            </Button>
          </Box>
        </Box>
      </Box>

      {/* Bottom Card: Recent Submissions */}
      <Box className="glass-card" sx={{ p: 2.75 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1.5, mb: 1.25, flexWrap: 'wrap' }}>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25 }}>
            <Box
              sx={{
                width: 34,
                height: 34,
                borderRadius: '9px',
                border: `1px solid ${TOKENS.cardBorder}`,
                backgroundColor: TOKENS.cardSubtle,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                color: TOKENS.textPrimary,
              }}
            >
              <HistoryRoundedIcon sx={{ fontSize: 19 }} />
            </Box>
            <Box>
              <Typography sx={{ fontSize: '16px', fontWeight: 700, lineHeight: 1.2 }}>
                Recent submissions
              </Typography>
              <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted, mt: 0.25 }}>
                {recentSubmissions.length > 0
                  ? `Showing latest ${recentSubmissions.length} of ${submissions.length} items (most recent first)`
                  : 'Your latest scans and submissions appear here'}
              </Typography>
            </Box>
          </Box>

          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
            <Tooltip title="Refresh recent submissions">
              <span>
                <IconButton
                  size="small"
                  onClick={() => void handleRefreshRecent()}
                  disabled={refreshing}
                  aria-label="Refresh recent submissions"
                  sx={{
                    width: 34,
                    height: 34,
                    borderRadius: '999px',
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
                  <RefreshRoundedIcon sx={{ fontSize: 17 }} />
                </IconButton>
              </span>
            </Tooltip>

            <Button
              variant="outlined"
              size="small"
              onClick={() => navigate('/submissions')}
              sx={{
                borderRadius: '999px',
                px: 2,
                py: 0.6,
                color: TOKENS.primaryLink,
                borderColor: TOKENS.primaryBorder,
                fontSize: '13px',
                fontWeight: 600,
                whiteSpace: 'nowrap',
              }}
            >
              See more
            </Button>
          </Box>
        </Box>

        {recentSubmissions.length === 0 ? (
          <Box
            sx={{
              py: 4.5,
              px: 2,
              textAlign: 'center',
              borderTop: `1px solid ${TOKENS.divider}`,
              mt: 1,
            }}
          >
            <Typography sx={{ fontSize: '14px', color: TOKENS.textMuted, mb: 1.75 }}>
              No recent submissions yet. Run a threat scan or upload a suspicious artifact.
            </Typography>
            <Box sx={{ display: 'flex', justifyContent: 'center', gap: 1.25, flexWrap: 'wrap' }}>
              <Button variant="outlined" size="small" onClick={() => navigate('/detection')}>
                Open Detection
              </Button>
              <Button variant="contained" size="small" onClick={() => navigate('/submit')}>
                Submit artifact
              </Button>
            </Box>
          </Box>
        ) : (
          <Box sx={{ overflowX: 'auto', mt: 1 }}>
            <Box sx={{ minWidth: 760 }}>
              {/* Table Header */}
              <Box
                sx={{
                  display: 'grid',
                  gridTemplateColumns: '105px 125px 1fr 105px 120px 88px 140px',
                  py: 1.25,
                  px: 1,
                  borderBottom: `1px solid ${TOKENS.divider}`,
                  gap: 1.5,
                }}
              >
                {['ID', 'STATUS', 'ARTIFACT', 'CHANNEL', 'DATE', 'TYPE', 'RESULT'].map((col) => (
                  <Typography
                    key={col}
                    sx={{
                      fontSize: '11px',
                      fontWeight: 700,
                      letterSpacing: '0.05em',
                      color: TOKENS.textMuted,
                    }}
                  >
                    {col}
                  </Typography>
                ))}
              </Box>

              {/* Rows */}
              {recentSubmissions.map((item) => {
                const d = formatRecentDate(item.date);
                return (
                  <Box
                    key={item.id}
                    onClick={() => setSelectedCase(item)}
                    sx={{
                      display: 'grid',
                      gridTemplateColumns: '105px 125px 1fr 105px 120px 88px 140px',
                      alignItems: 'center',
                      py: 1.65,
                      px: 1,
                      gap: 1.5,
                      borderBottom: `1px solid ${TOKENS.divider}`,
                      cursor: 'pointer',
                      '&:last-child': { borderBottom: 'none' },
                      '&:hover': { backgroundColor: TOKENS.rowHover },
                    }}
                  >
                    <CaseIdChip id={item.id} variant="home" onOpen={() => setSelectedCase(item)} />
                    <Box>
                      <StatusPill status={item.status} variant="home" />
                    </Box>
                    <Typography
                      sx={{
                        fontSize: '13.5px',
                        color: TOKENS.textPrimary,
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                      }}
                    >
                      {item.artifact_display}
                    </Typography>
                    <Box>
                      {item.channel ? (
                        <TypeChip label={item.channel} uppercase={false} />
                      ) : (
                        <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted }}>—</Typography>
                      )}
                    </Box>
                    <Box sx={{ lineHeight: 1.3 }}>
                      <Typography sx={{ fontSize: '12.5px', color: TOKENS.textPrimary, fontWeight: 500 }}>
                        {d.primary}
                      </Typography>
                      {d.secondary && (
                        <Typography
                          sx={{
                            fontSize: '11.5px',
                            color: TOKENS.textMuted,
                            fontVariantNumeric: 'tabular-nums',
                          }}
                        >
                          {d.secondary}
                        </Typography>
                      )}
                    </Box>
                    <Box>
                      <TypeChip label={item.type} />
                    </Box>
                    <Box>
                      <VerdictPill verdict={item.verdict} />
                    </Box>
                  </Box>
                );
              })}
            </Box>
          </Box>
        )}
      </Box>

      <CaseDrawer
        open={Boolean(activeSubmission)}
        submission={activeSubmission}
        onClose={() => setSelectedCase(null)}
        hasPrev={selectedIndex > 0}
        hasNext={selectedIndex >= 0 && selectedIndex < recentSubmissions.length - 1}
        onPrev={() => selectedIndex > 0 && setSelectedCase(recentSubmissions[selectedIndex - 1])}
        onNext={() =>
          selectedIndex >= 0 &&
          selectedIndex < recentSubmissions.length - 1 &&
          setSelectedCase(recentSubmissions[selectedIndex + 1])
        }
        mode="user"
      />
      </Box>
    </Box>
  );
};
