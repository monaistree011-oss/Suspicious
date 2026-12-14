import React, { useEffect, useMemo, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Checkbox,
  Collapse,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Divider,
  Drawer,
  FormControlLabel,
  IconButton,
  LinearProgress,
  Menu,
  MenuItem,
  Select,
  Tab,
  Tabs,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material';
import ContentCopyRoundedIcon from '@mui/icons-material/ContentCopyRounded';
import ChevronLeftRoundedIcon from '@mui/icons-material/ChevronLeftRounded';
import ChevronRightRoundedIcon from '@mui/icons-material/ChevronRightRounded';
import DescriptionOutlinedIcon from '@mui/icons-material/DescriptionOutlined';
import MoreHorizRoundedIcon from '@mui/icons-material/MoreHorizRounded';
import EditOutlinedIcon from '@mui/icons-material/EditOutlined';
import ExpandMoreRoundedIcon from '@mui/icons-material/ExpandMoreRounded';
import ExpandLessRoundedIcon from '@mui/icons-material/ExpandLessRounded';
import RefreshRoundedIcon from '@mui/icons-material/RefreshRounded';
import { AnalysisReport, Submission, SubmissionStatus, Verdict } from '../types';
import { TOKENS } from '../theme';
import { VerdictPill } from './VerdictPill';
import { TypeChip } from './TypeChip';
import { useToast } from '../context/ToastContext';
import { useAuth } from '../context/AuthContext';

interface CaseDrawerProps {
  open: boolean;
  submission: Submission | null;
  onClose: () => void;
  onPrev?: () => void;
  onNext?: () => void;
  hasPrev?: boolean;
  hasNext?: boolean;
  mode?: 'user' | 'analyst';
}

export function formatCaseDate(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleDateString('en-GB', {
    day: 'numeric',
    month: 'short',
    year: 'numeric',
  });
}

export const CaseDrawer: React.FC<CaseDrawerProps> = ({
  open,
  submission,
  onClose,
  onPrev,
  onNext,
  hasPrev = false,
  hasNext = false,
  mode = 'user',
}) => {
  const { showToast } = useToast();
  const { addComment, updateSubmissionMeta, recheckSubmission } = useAuth();

  const [tab, setTab] = useState(0);
  const [loading, setLoading] = useState(false);
  const [rechecking, setRechecking] = useState(false);
  const [showBreakdown, setShowBreakdown] = useState(true);
  const [expandedGroups, setExpandedGroups] = useState<Record<string, boolean>>({});
  const [menuAnchor, setMenuAnchor] = useState<null | HTMLElement>(null);
  const [fullReportOpen, setFullReportOpen] = useState(false);
  const [editOpen, setEditOpen] = useState(false);
  const [editVerdict, setEditVerdict] = useState<Verdict>('DANGEROUS');
  const [editStatus, setEditStatus] = useState<SubmissionStatus>('DONE');
  const [editContext, setEditContext] = useState('');
  const [commentText, setCommentText] = useState('');
  const [commentInternal, setCommentInternal] = useState(false);

  useEffect(() => {
    if (!submission || !open) return;
    setTab(0);
    setLoading(true);
    const timer = setTimeout(() => setLoading(false), 180);
    // Expand first indicator group by default so Analysis tab matches screenshot 04
    const firstReport = submission.reports?.[0];
    if (firstReport) {
      const key = `${firstReport.indicator_kind}::${firstReport.indicator_value}`;
      setExpandedGroups({ [key]: true });
    } else {
      setExpandedGroups({});
    }
    setEditVerdict(submission.verdict);
    setEditStatus(submission.status);
    setEditContext(submission.context || '');
    return () => clearTimeout(timer);
  }, [submission?.id, open]);

  const groupedReports = useMemo(() => {
    const reports = submission?.reports ?? [];
    const map = new Map<string, { kind: string; value: string; items: AnalysisReport[] }>();
    for (const r of reports) {
      const key = `${r.indicator_kind}::${r.indicator_value}`;
      if (!map.has(key)) {
        map.set(key, { kind: r.indicator_kind, value: r.indicator_value, items: [] });
      }
      map.get(key)!.items.push(r);
    }
    return Array.from(map.entries()).map(([key, val]) => ({ key, ...val }));
  }, [submission?.reports]);

  const hashReport = (submission?.reports ?? []).find((r) => r.analyzer_name === 'HashLookup');
  const vtStatus = hashReport?.evidence?.virustotal_status;

  useEffect(() => {
    if (!open || !submission?.id || vtStatus !== 'pending') return;
    const id = submission.id;
    const interval = setInterval(() => {
      recheckSubmission(id).catch(() => {});
    }, 6000);
    return () => clearInterval(interval);
  }, [open, submission?.id, vtStatus, recheckSubmission]);

  if (!submission) return null;

  const topPalette = TOKENS.verdict[submission.verdict] ?? TOKENS.verdict.INCONCLUSIVE;
  const topColor = topPalette.color;
  const barColor = topPalette.color;

  const statusLabel =
    submission.status.charAt(0).toUpperCase() + submission.status.slice(1).toLowerCase();

  const handleCopy = (text: string, label = 'Copied to clipboard') => {
    navigator.clipboard?.writeText(text);
    showToast(label);
  };

  const highestRiskReports = (submission.reports ?? []).filter(
    (r) => r.verdict === 'malicious' || r.verdict === 'suspicious'
  );
  const unavailableChecks = (submission.reports ?? []).filter((r) => r.status === 'ERROR' || r.status === 'UNAVAILABLE');
  const vtDetections = typeof hashReport?.evidence?.detections === 'string'
    ? hashReport.evidence.detections
    : undefined;
  const canRecheckVt = vtStatus === 'pending' || vtStatus === 'not_found' || vtStatus === 'error';

  const fileInconclusiveReason = unavailableChecks.length > 0
    ? `Some checks could not complete: ${unavailableChecks.map((r) => r.analyzer_title).join(', ')}. Open Analysis for details.`
    : vtStatus === 'pending'
      ? 'File submitted to VirusTotal for multi-engine scanning. Analysis is queued and will update automatically shortly.'
      : vtStatus === 'not_found'
        ? 'VirusTotal has no report for this file’s hash yet. Local checks found no malicious indicators.'
        : vtStatus === 'not_configured'
          ? 'VirusTotal hash checking is not configured. The available local checks cannot establish whether the file is safe.'
          : vtStatus === 'error'
            ? 'VirusTotal check encountered an error or rate limit. You can retry checking VirusTotal.'
            : 'The available checks did not provide enough evidence to determine whether this file is safe. Open Analysis for details.';

  const handleRecheckVt = async () => {
    if (rechecking) return;
    setRechecking(true);
    try {
      const updated = await recheckSubmission(submission.id);
      const nextStatus = updated.reports?.find((r) => r.analyzer_name === 'HashLookup')?.evidence?.virustotal_status;
      if (nextStatus === 'checked') {
        showToast('VirusTotal scan completed');
      } else if (nextStatus === 'pending') {
        showToast('VirusTotal analysis is still in progress');
      } else {
        showToast('VirusTotal status refreshed');
      }
    } catch {
      showToast('Failed to refresh VirusTotal scan', 'error');
    } finally {
      setRechecking(false);
    }
  };

  const handleSaveEdit = () => {
    updateSubmissionMeta(submission.id, {
      verdict: editVerdict,
      status: editStatus,
      context: editContext,
    });
    setEditOpen(false);
    showToast(`Updated case #${submission.id}`);
  };

  const handlePostComment = () => {
    if (!commentText.trim()) return;
    addComment(submission.id, commentText, commentInternal);
    setCommentText('');
    showToast('Comment added');
  };

  return (
    <>
      <Drawer
        anchor="right"
        open={open}
        onClose={onClose}
        slotProps={{
          backdrop: {
            sx: {
              backgroundColor: TOKENS.backdrop,
              backdropFilter: 'blur(4px)',
              WebkitBackdropFilter: 'blur(4px)',
            },
          },
        }}
        PaperProps={{
          sx: {
            width: { xs: '100%', sm: 620 },
            maxWidth: '100vw',
            backgroundColor: TOKENS.cardStrong,
            backdropFilter: TOKENS.glassBlurStrong,
            WebkitBackdropFilter: TOKENS.glassBlurStrong,
            borderTop: `3px solid ${topColor}`,
            boxShadow: `${topPalette.glow}, -12px 0 48px rgba(0, 0, 0, 0.55)`,
            display: 'flex',
            flexDirection: 'column',
          },
        }}
      >
        {/* Header */}
        <Box sx={{ px: 3, pt: 2.25, pb: 1.5 }}>
          <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', mb: 1.5 }}>
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75 }}>
              <Typography sx={{ fontSize: '21px', fontWeight: 800, color: TOKENS.textPrimary }}>
                #{submission.id}
              </Typography>
              <Tooltip title="Copy case ID">
                <IconButton
                  size="small"
                  onClick={() => handleCopy(String(submission.id), `Copied #${submission.id}`)}
                  sx={{ color: 'rgba(255,255,255,0.45)' }}
                >
                  <ContentCopyRoundedIcon sx={{ fontSize: 16 }} />
                </IconButton>
              </Tooltip>
              <IconButton size="small" disabled={!hasPrev} onClick={onPrev} sx={{ color: 'rgba(255,255,255,0.45)' }}>
                <ChevronLeftRoundedIcon sx={{ fontSize: 20 }} />
              </IconButton>
              <IconButton size="small" disabled={!hasNext} onClick={onNext} sx={{ color: 'rgba(255,255,255,0.45)' }}>
                <ChevronRightRoundedIcon sx={{ fontSize: 20 }} />
              </IconButton>
            </Box>

            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
              {mode === 'analyst' ? (
                <Button
                  variant="contained"
                  size="small"
                  startIcon={<EditOutlinedIcon sx={{ fontSize: 16 }} />}
                  onClick={() => setEditOpen(true)}
                  sx={{ px: 1.75, py: 0.65, fontSize: '13px' }}
                >
                  Edit
                </Button>
              ) : (
                <Button
                  variant="outlined"
                  size="small"
                  startIcon={<DescriptionOutlinedIcon sx={{ fontSize: 16 }} />}
                  onClick={() => setFullReportOpen(true)}
                  sx={{
                    px: 1.5,
                    py: 0.6,
                    fontSize: '13px',
                    color: TOKENS.primaryLink,
                    borderColor: 'rgba(255,255,255,0.08)',
                  }}
                >
                  Full report
                </Button>
              )}

              <IconButton
                size="small"
                onClick={(e) => setMenuAnchor(e.currentTarget)}
                sx={{ color: 'rgba(255,255,255,0.60)' }}
              >
                <MoreHorizRoundedIcon sx={{ fontSize: 20 }} />
              </IconButton>
              <Menu
                anchorEl={menuAnchor}
                open={Boolean(menuAnchor)}
                onClose={() => setMenuAnchor(null)}
              >
                <MenuItem
                  onClick={() => {
                    setMenuAnchor(null);
                    setFullReportOpen(true);
                  }}
                >
                  View full report
                </MenuItem>
                <MenuItem
                  onClick={() => {
                    setMenuAnchor(null);
                    handleCopy(JSON.stringify(submission, null, 2), 'Copied case JSON');
                  }}
                >
                  Copy case JSON
                </MenuItem>
              </Menu>

              <Button
                variant="text"
                size="small"
                onClick={onClose}
                sx={{ color: TOKENS.primaryLink, fontWeight: 600, fontSize: '13.5px', minWidth: 0, px: 1 }}
              >
                Close
              </Button>
            </Box>
          </Box>

          <Box sx={{ mb: 1.25 }}>
            <VerdictPill verdict={submission.verdict} size="md" />
          </Box>

          {submission.type === 'FILE' && submission.verdict === 'INCONCLUSIVE' && (
            <Alert
              severity="info"
              sx={{ mb: 1.5, alignItems: 'center' }}
              action={
                canRecheckVt ? (
                  <Button
                    color="inherit"
                    size="small"
                    startIcon={<RefreshRoundedIcon sx={{ fontSize: 16 }} />}
                    disabled={rechecking}
                    onClick={handleRecheckVt}
                    sx={{ fontWeight: 600, whiteSpace: 'nowrap' }}
                  >
                    {rechecking ? 'Checking...' : 'Refresh VT'}
                  </Button>
                ) : undefined
              }
            >
              {fileInconclusiveReason}
            </Alert>
          )}
          {submission.type === 'FILE' && submission.verdict === 'SAFE' && (
            <Alert severity="success" sx={{ mb: 1.5 }}>
              {vtStatus === 'checked'
                ? `VirusTotal (${vtDetections || '0 detections'}) and local static/YARA checks found no malicious indicators. While no automated scan guarantees safety, all checks completed cleanly.`
                : 'No indicators were found by the available checks. This result does not guarantee the file is safe.'}
            </Alert>
          )}

          <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted }}>
            {statusLabel} · {submission.type} · {submission.tests_count} tests ·{' '}
            {formatCaseDate(submission.date)}
          </Typography>
        </Box>

        {/* Tabs */}
        <Box sx={{ borderBottom: '1px solid rgba(255,255,255,0.08)', px: 3 }}>
          <Tabs
            value={tab}
            onChange={(_, v) => setTab(v)}
            sx={{
              minHeight: 42,
              '& .MuiTab-root': {
                textTransform: 'none',
                fontWeight: 600,
                fontSize: '13.5px',
                minHeight: 42,
                px: 1.5,
                mr: 1,
                color: 'rgba(255,255,255,0.60)',
              },
              '& .Mui-selected': {
                color: `${TOKENS.primaryLink} !important`,
              },
              '& .MuiTabs-indicator': {
                backgroundColor: TOKENS.primary,
                height: 2.5,
              },
            }}
          >
            <Tab label="Overview" />
            <Tab label={`Analysis (${submission.reports?.length ?? submission.reports_count})`} />
            <Tab
              label={
                mode === 'analyst'
                  ? `Discussion (${submission.comments?.length ?? 0})`
                  : `Comments (${submission.comments?.length ?? 0})`
              }
            />
            {mode === 'analyst' && <Tab label="Raw" />}
          </Tabs>
        </Box>

        {/* Body */}
        <Box sx={{ flex: 1, overflowY: 'auto', px: 3, py: 2.5 }}>
          {loading ? (
            <Box sx={{ py: 6, textAlign: 'center' }}>
              <Typography sx={{ fontSize: '14px', color: TOKENS.textMuted, fontWeight: 500 }}>
                Loading...
              </Typography>
            </Box>
          ) : (
            <>
              {/* TAB 0: OVERVIEW */}
              {tab === 0 && (
                <Box>
                  {mode === 'user' ? (
                    <>
                      {/* Score & Confidence */}
                      {submission.verdict !== 'INCONCLUSIVE' && submission.verdict !== 'SAFE' && <Box sx={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 3, mb: 3 }}>
                        <Box>
                          <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted, mb: 0.4 }}>
                            Score
                          </Typography>
                          <Typography sx={{ fontSize: '20px', fontWeight: 700, mb: 0.8 }}>
                            {submission.score.toFixed(1)}/10
                          </Typography>
                          <LinearProgress
                            variant="determinate"
                            value={Math.min(100, submission.score * 10)}
                            sx={{
                              height: 4,
                              borderRadius: 4,
                              backgroundColor: TOKENS.track,
                              '& .MuiLinearProgress-bar': { backgroundColor: barColor, borderRadius: 4 },
                            }}
                          />
                        </Box>
                        <Box>
                          <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted, mb: 0.4 }}>
                            Confidence
                          </Typography>
                          <Typography sx={{ fontSize: '20px', fontWeight: 700, mb: 0.8 }}>
                            {submission.confidence}%
                          </Typography>
                          <LinearProgress
                            variant="determinate"
                            value={submission.confidence}
                            sx={{
                              height: 4,
                              borderRadius: 4,
                              backgroundColor: TOKENS.track,
                              '& .MuiLinearProgress-bar': { backgroundColor: barColor, borderRadius: 4 },
                            }}
                          />
                        </Box>
                      </Box>}

                      {/* Highest-risk results */}
                      <Typography sx={{ fontSize: '13.5px', fontWeight: 700, mb: 1.5 }}>
                        Highest-risk results
                      </Typography>
                      <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.75, mb: 1.5 }}>
                        {(highestRiskReports.length > 0
                          ? highestRiskReports
                          : submission.reports ?? []
                        )
                          .slice(0, 3)
                          .map((r) => {
                            const isHigh = r.verdict === 'malicious';
                            const isWarn = r.verdict === 'suspicious';
                            return (
                              <Box
                                key={r.id}
                                sx={{
                                  display: 'flex',
                                  alignItems: 'center',
                                  justifyContent: 'space-between',
                                  gap: 1.5,
                                }}
                              >
                                <Box sx={{ minWidth: 0 }}>
                                  <Typography sx={{ fontSize: '13.5px', fontWeight: 700 }}>
                                    {r.analyzer_name}
                                  </Typography>
                                  <Typography
                                    className="font-mono"
                                    sx={{
                                      fontSize: '12.5px',
                                      color: 'rgba(255,255,255,0.80)',
                                      overflow: 'hidden',
                                      textOverflow: 'ellipsis',
                                      whiteSpace: 'nowrap',
                                    }}
                                  >
                                    {r.note}
                                  </Typography>
                                </Box>
                                <Box
                                  sx={{
                                    px: 1.25,
                                    py: 0.35,
                                    borderRadius: '999px',
                                    flexShrink: 0,
                                    border: `1px solid ${
                                      isHigh
                                        ? TOKENS.verdict.DANGEROUS.border
                                        : isWarn
                                          ? TOKENS.verdict.SUSPICIOUS.border
                                          : TOKENS.verdict.INCONCLUSIVE.border
                                    }`,
                                    backgroundColor: isHigh
                                      ? TOKENS.verdict.DANGEROUS.bg
                                      : isWarn
                                        ? TOKENS.verdict.SUSPICIOUS.bg
                                        : TOKENS.verdict.INCONCLUSIVE.bg,
                                  }}
                                >
                                  <Typography
                                    sx={{
                                      fontSize: '11.5px',
                                      fontWeight: 600,
                                      color: isHigh
                                        ? TOKENS.verdict.DANGEROUS.color
                                        : isWarn
                                          ? TOKENS.verdict.SUSPICIOUS.color
                                          : TOKENS.verdict.INCONCLUSIVE.color,
                                    }}
                                  >
                                    {r.risk_label || (isHigh ? 'High risk' : isWarn ? 'Needs attention' : 'Unknown')}
                                  </Typography>
                                </Box>
                              </Box>
                            );
                          })}
                      </Box>

                      <Button
                        variant="text"
                        size="small"
                        onClick={() => setTab(1)}
                        sx={{
                          p: 0,
                          mb: 3,
                          fontSize: '13px',
                          fontWeight: 600,
                          color: TOKENS.primaryLink,
                          '&:hover': { backgroundColor: 'transparent', textDecoration: 'underline' },
                        }}
                      >
                        See all {submission.reports?.length ?? submission.reports_count} in Analysis
                      </Button>

                      {/* Sources */}
                      <Box sx={{ mb: 3 }}>
                        <Typography sx={{ fontSize: '13.5px', fontWeight: 700, mb: 0.75 }}>
                          Sources
                        </Typography>
                        <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted }}>
                          Verdict
                        </Typography>
                        <Typography sx={{ fontSize: '13.5px', fontWeight: 500, color: TOKENS.textPrimary }}>
                          {submission.ai_classifier?.label?.toUpperCase() || submission.verdict}
                        </Typography>
                      </Box>

                      {/* Artifact */}
                      <Box>
                        <Typography sx={{ fontSize: '13.5px', fontWeight: 700, mb: 1 }}>
                          Artifact
                        </Typography>
                        <Box
                          sx={{
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'space-between',
                            px: 1.75,
                            py: 1.25,
                            borderRadius: '10px',
                            backgroundColor: TOKENS.cardSubtle,
                            border: `1px solid ${TOKENS.cardBorder}`,
                          }}
                        >
                          <Typography className="font-mono" sx={{ fontSize: '13px', color: TOKENS.textPrimary }}>
                            {submission.artifact_display}
                          </Typography>
                          <IconButton
                            size="small"
                            onClick={() => handleCopy(submission.artifact_display, 'Copied artifact')}
                          >
                            <ContentCopyRoundedIcon sx={{ fontSize: 16, color: TOKENS.textMuted }} />
                          </IconButton>
                        </Box>
                      </Box>
                    </>
                  ) : (
                    /* ANALYST OVERVIEW (Screenshots 06 & 07) */
                    <>
                      <Box sx={{ mb: 2.75 }}>
                        <Button
                          variant="text"
                          size="small"
                          onClick={() => setShowBreakdown((v) => !v)}
                          sx={{
                            p: 0,
                            mb: 1.25,
                            fontSize: '13px',
                            fontWeight: 600,
                            color: TOKENS.primaryLink,
                            '&:hover': { backgroundColor: 'transparent', textDecoration: 'underline' },
                          }}
                        >
                          {showBreakdown ? 'Hide source breakdown' : 'Show source breakdown'}
                        </Button>

                        <Collapse in={showBreakdown}>
                          <Box
                            sx={{
                              borderTop: `1px solid ${TOKENS.divider}`,
                              borderBottom: `1px solid ${TOKENS.divider}`,
                            }}
                          >
                            <Box
                              sx={{
                                display: 'grid',
                                gridTemplateColumns: '1.35fr 0.45fr 0.85fr 0.65fr 1.6fr',
                                py: 1,
                                borderBottom: '1px solid rgba(255,255,255,0.08)',
                                gap: 1,
                              }}
                            >
                              {['SOURCE', 'TIER', 'VERDICT', 'COUNTED', 'NOTE'].map((col) => (
                                <Typography
                                  key={col}
                                  sx={{
                                    fontSize: '11px',
                                    fontWeight: 700,
                                    color: 'rgba(255,255,255,0.45)',
                                    letterSpacing: '0.04em',
                                  }}
                                >
                                  {col}
                                </Typography>
                              ))}
                            </Box>

                            {(submission.reports ?? []).map((r) => (
                              <Box
                                key={r.id}
                                sx={{
                                  display: 'grid',
                                  gridTemplateColumns: '1.35fr 0.45fr 0.85fr 0.65fr 1.6fr',
                                  py: 1.15,
                                  borderBottom: '1px solid rgba(255,255,255,0.06)',
                                  alignItems: 'center',
                                  gap: 1,
                                  '&:last-child': { borderBottom: 'none' },
                                }}
                              >
                                <Typography sx={{ fontSize: '12.5px', fontWeight: 500 }}>
                                  {r.analyzer_name}
                                </Typography>
                                <Typography sx={{ fontSize: '12.5px', color: 'rgba(255,255,255,0.72)' }}>
                                  {r.tier}
                                </Typography>
                                <Typography sx={{ fontSize: '12.5px', color: 'rgba(255,255,255,0.72)' }}>
                                  {r.verdict}
                                </Typography>
                                <Typography sx={{ fontSize: '12.5px', color: 'rgba(255,255,255,0.72)' }}>
                                  {r.counted ? 'yes' : '—'}
                                </Typography>
                                <Typography sx={{ fontSize: '12.5px', color: 'rgba(255,255,255,0.72)', lineHeight: 1.35 }}>
                                  {r.note}
                                </Typography>
                              </Box>
                            ))}
                          </Box>
                        </Collapse>
                      </Box>

                      {/* AI Classifier */}
                      {submission.ai_classifier && (
                        <Box sx={{ mb: 2.75 }}>
                          <Typography sx={{ fontSize: '13.5px', fontWeight: 700, mb: 1 }}>
                            AI classifier
                          </Typography>
                          <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1 }}>
                            <TypeChip label={submission.ai_classifier.label} uppercase={false} />
                            <TypeChip label={`score ${submission.ai_classifier.score}`} uppercase={false} />
                            <TypeChip label={`conf ${submission.ai_classifier.confidence}%`} uppercase={false} />
                            <TypeChip label={`cat ${submission.ai_classifier.category}`} uppercase={false} />
                          </Box>
                        </Box>
                      )}

                      {/* Reporter's context */}
                      <Box sx={{ mb: 2.75 }}>
                        <Typography sx={{ fontSize: '13.5px', fontWeight: 700, mb: 0.75 }}>
                          Reporter&apos;s context
                        </Typography>
                        <Typography sx={{ fontSize: '13.5px', color: 'rgba(255,255,255,0.90)' }}>
                          {submission.context || 'No context provided.'}
                        </Typography>
                      </Box>

                      {/* Artifact */}
                      <Box sx={{ mb: 2.75 }}>
                        <Typography sx={{ fontSize: '13.5px', fontWeight: 700, mb: 1 }}>
                          Artifact
                        </Typography>
                        <Box
                          sx={{
                            display: 'flex',
                            alignItems: 'center',
                            justifyContent: 'space-between',
                            px: 1.75,
                            py: 1.25,
                            borderRadius: '10px',
                            backgroundColor: TOKENS.cardSubtle,
                            border: `1px solid ${TOKENS.cardBorder}`,
                          }}
                        >
                          <Typography className="font-mono" sx={{ fontSize: '13px', color: TOKENS.textPrimary }}>
                            {submission.artifact_display}
                          </Typography>
                          <IconButton
                            size="small"
                            onClick={() => handleCopy(submission.artifact_display, 'Copied artifact')}
                          >
                            <ContentCopyRoundedIcon sx={{ fontSize: 16, color: TOKENS.textMuted }} />
                          </IconButton>
                        </Box>
                      </Box>

                      {/* Reported by */}
                      <Box>
                        <Typography sx={{ fontSize: '13.5px', fontWeight: 700, mb: 0.75 }}>
                          Reported by
                        </Typography>
                        <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75 }}>
                          <Typography sx={{ fontSize: '13.5px', color: TOKENS.textPrimary }}>
                            {submission.user_email}
                          </Typography>
                          <IconButton
                            size="small"
                            onClick={() => handleCopy(submission.user_email, 'Copied reporter email')}
                          >
                            <ContentCopyRoundedIcon sx={{ fontSize: 15, color: TOKENS.textMuted }} />
                          </IconButton>
                        </Box>
                      </Box>
                    </>
                  )}
                </Box>
              )}

              {/* TAB 1: ANALYSIS (Screenshot 04) */}
              {tab === 1 && (
                <Box>
                  <Box sx={{ display: 'flex', alignItems: 'baseline', gap: 1, mb: 2 }}>
                    <Typography sx={{ fontSize: '16px', fontWeight: 700 }}>Analysis</Typography>
                    <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted }}>
                      {submission.reports?.length ?? 0} reports
                    </Typography>
                  </Box>

                  <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
                    {groupedReports.map((group) => {
                      const isExpanded = Boolean(expandedGroups[group.key]);
                      const worstVerdict = group.items.some((i) => i.verdict === 'malicious')
                        ? 'malicious'
                        : group.items.some((i) => i.verdict === 'suspicious')
                          ? 'suspicious'
                          : group.items.some((i) => i.verdict === 'inconclusive') ? 'inconclusive' : 'clean';
                      const dotColor =
                        worstVerdict === 'malicious'
                          ? TOKENS.verdict.DANGEROUS.color
                          : worstVerdict === 'suspicious'
                            ? TOKENS.verdict.SUSPICIOUS.color
                            : worstVerdict === 'inconclusive' ? TOKENS.verdict.INCONCLUSIVE.color : TOKENS.verdict.SAFE.color;

                      return (
                        <Box
                          key={group.key}
                          sx={{
                            border: `1px solid ${TOKENS.cardBorder}`,
                            borderRadius: '12px',
                            overflow: 'hidden',
                            backgroundColor: TOKENS.cardSubtle,
                          }}
                        >
                          <Box
                            onClick={() =>
                              setExpandedGroups((prev) => ({
                                ...prev,
                                [group.key]: !prev[group.key],
                              }))
                            }
                            sx={{
                              display: 'flex',
                              alignItems: 'center',
                              justifyContent: 'space-between',
                              px: 1.75,
                              py: 1.35,
                              cursor: 'pointer',
                              backgroundColor: isExpanded ? TOKENS.rowHover : 'transparent',
                              '&:hover': { backgroundColor: TOKENS.rowHover },
                            }}
                          >
                            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25, minWidth: 0 }}>
                              <Box
                                sx={{
                                  width: 8,
                                  height: 8,
                                  borderRadius: '50%',
                                  backgroundColor: dotColor,
                                  flexShrink: 0,
                                }}
                              />
                              <TypeChip label={group.kind} uppercase={false} />
                              <Typography
                                className="font-mono"
                                sx={{
                                  fontSize: '13px',
                                  fontWeight: 500,
                                  color: TOKENS.textPrimary,
                                  overflow: 'hidden',
                                  textOverflow: 'ellipsis',
                                  whiteSpace: 'nowrap',
                                }}
                              >
                                {group.value}
                              </Typography>
                            </Box>
                            {isExpanded ? (
                              <ExpandLessRoundedIcon sx={{ fontSize: 18, color: 'rgba(255,255,255,0.45)' }} />
                            ) : (
                              <ExpandMoreRoundedIcon sx={{ fontSize: 18, color: 'rgba(255,255,255,0.45)' }} />
                            )}
                          </Box>

                          <Collapse in={isExpanded}>
                            <Box sx={{ px: 1.75, pb: 1.75, pt: 0.5, display: 'flex', flexDirection: 'column', gap: 1.25 }}>
                              {group.items.map((item) => {
                                const leftBorder =
                                  item.verdict === 'malicious'
                                    ? TOKENS.verdict.DANGEROUS.color
                                    : item.verdict === 'suspicious'
                                      ? TOKENS.verdict.SUSPICIOUS.color
                                      : item.verdict === 'inconclusive' ? TOKENS.verdict.INCONCLUSIVE.color : TOKENS.verdict.SAFE.color;
                                return (
                                  <Box
                                    key={item.id}
                                    sx={{
                                      border: `1px solid ${TOKENS.cardBorder}`,
                                      borderLeft: `3.5px solid ${leftBorder}`,
                                      borderRadius: '10px',
                                      p: 1.5,
                                      backgroundColor: TOKENS.cardSubtle,
                                    }}
                                  >
                                    <Typography sx={{ fontSize: '14px', fontWeight: 700, mb: 0.25 }}>
                                      {item.analyzer_name}
                                    </Typography>
                                    <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted, mb: 0.75 }}>
                                      {item.analyzer_title} · {item.status}
                                    </Typography>
                                    <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted, mb: 0.75 }}>
                                      {item.note}
                                    </Typography>
                                    <Typography
                                      className="font-mono"
                                      sx={{
                                        fontSize: '11.5px',
                                        color: TOKENS.textMuted,
                                        backgroundColor: TOKENS.inputBg,
                                        p: 1,
                                        borderRadius: '6px',
                                        border: `1px solid ${TOKENS.cardBorder}`,
                                        overflowX: 'auto',
                                      }}
                                    >
                                      {JSON.stringify(item.evidence)}
                                    </Typography>
                                  </Box>
                                );
                              })}
                            </Box>
                          </Collapse>
                        </Box>
                      );
                    })}
                  </Box>
                </Box>
              )}

              {/* TAB 2: COMMENTS / DISCUSSION */}
              {tab === 2 && (
                <Box>
                  <Typography sx={{ fontSize: '15px', fontWeight: 700, mb: 2 }}>
                    {mode === 'analyst' ? 'Analyst Discussion' : 'Case Comments'}
                  </Typography>

                  {(submission.comments ?? []).length === 0 ? (
                    <Typography sx={{ fontSize: '13.5px', color: TOKENS.textMuted, mb: 3 }}>
                      No comments yet. Add a note or update below.
                    </Typography>
                  ) : (
                    <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.5, mb: 3 }}>
                      {(submission.comments ?? []).map((c) => (
                        <Box
                          key={c.id}
                          sx={{
                            p: 1.75,
                            borderRadius: '12px',
                            border: `1px solid ${c.is_internal ? TOKENS.primaryBorder : TOKENS.cardBorder}`,
                            backgroundColor: c.is_internal ? TOKENS.primarySoftBg : TOKENS.cardSubtle,
                          }}
                        >
                          <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 0.5 }}>
                            <Typography sx={{ fontSize: '13px', fontWeight: 700 }}>
                              {c.author_name}{' '}
                              {c.is_internal && (
                                <Typography
                                  component="span"
                                  sx={{ fontSize: '11px', color: TOKENS.primaryLink, ml: 0.5 }}
                                >
                                  (Internal CERT)
                                </Typography>
                              )}
                            </Typography>
                            <Typography sx={{ fontSize: '11.5px', color: TOKENS.textMuted }}>
                              {formatCaseDate(c.created_at)}
                            </Typography>
                          </Box>
                          <Typography sx={{ fontSize: '13.5px', color: 'rgba(255,255,255,0.90)' }}>{c.body}</Typography>
                        </Box>
                      ))}
                    </Box>
                  )}

                  <Divider sx={{ my: 2 }} />
                  <TextField
                    label="Add a comment"
                    multiline
                    minRows={3}
                    fullWidth
                    value={commentText}
                    onChange={(e) => setCommentText(e.target.value)}
                    sx={{ mb: 1.5 }}
                  />
                  <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    {mode === 'analyst' ? (
                      <FormControlLabel
                        control={
                          <Checkbox
                            size="small"
                            checked={commentInternal}
                            onChange={(e) => setCommentInternal(e.target.checked)}
                          />
                        }
                        label={<Typography sx={{ fontSize: '13px' }}>Internal CERT note</Typography>}
                      />
                    ) : (
                      <span />
                    )}
                    <Button variant="contained" size="small" onClick={handlePostComment}>
                      Post comment
                    </Button>
                  </Box>
                </Box>
              )}

              {/* TAB 3: RAW (Analyst only) */}
              {tab === 3 && mode === 'analyst' && (
                <Box>
                  <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 1.5 }}>
                    <Typography sx={{ fontSize: '15px', fontWeight: 700 }}>Raw Case JSON</Typography>
                    <Button
                      size="small"
                      variant="outlined"
                      startIcon={<ContentCopyRoundedIcon sx={{ fontSize: 15 }} />}
                      onClick={() =>
                        handleCopy(
                          JSON.stringify(submission.raw_payload ?? submission, null, 2),
                          'Copied raw JSON'
                        )
                      }
                    >
                      Copy JSON
                    </Button>
                  </Box>
                  <Box
                    component="pre"
                    className="font-mono"
                    sx={{
                      m: 0,
                      p: 2,
                      borderRadius: '12px',
                      backgroundColor: '#0f172a',
                      color: '#e2e8f0',
                      fontSize: '12px',
                      overflowX: 'auto',
                      lineHeight: 1.55,
                    }}
                  >
                    {JSON.stringify(submission.raw_payload ?? submission, null, 2)}
                  </Box>
                </Box>
              )}
            </>
          )}
        </Box>
      </Drawer>

      {/* Full report modal */}
      <Dialog open={fullReportOpen} onClose={() => setFullReportOpen(false)} maxWidth="md" fullWidth>
        <DialogTitle sx={{ fontWeight: 700 }}>
          Full Analysis Report — Case #{submission.id}
        </DialogTitle>
        <DialogContent dividers>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5, mb: 2 }}>
            <VerdictPill verdict={submission.verdict} size="md" />
            <Typography sx={{ fontSize: '13.5px', color: TOKENS.textMuted }}>
              Score {submission.score.toFixed(1)}/10 · Confidence {submission.confidence}% ·{' '}
              {formatCaseDate(submission.date)}
            </Typography>
          </Box>
          <Typography sx={{ fontWeight: 700, fontSize: '14px', mb: 1 }}>Artifact</Typography>
          <Typography
            className="font-mono"
            sx={{
              p: 1.5,
              bgcolor: TOKENS.cardSubtle,
              border: `1px solid ${TOKENS.cardBorder}`,
              borderRadius: '8px',
              fontSize: '13px',
              mb: 2,
            }}
          >
            {submission.artifact_display}
          </Typography>
          <Typography sx={{ fontWeight: 700, fontSize: '14px', mb: 1 }}>
            Analyzer Findings ({submission.reports?.length ?? 0})
          </Typography>
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.25 }}>
            {(submission.reports ?? []).map((r) => (
              <Box key={r.id} sx={{ p: 1.5, border: '1px solid rgba(255,255,255,0.08)', borderRadius: '8px' }}>
                <Typography sx={{ fontWeight: 700, fontSize: '13.5px' }}>
                  {r.analyzer_name} (Tier {r.tier}) — {r.verdict.toUpperCase()} ({r.confidence}%)
                </Typography>
                <Typography className="font-mono" sx={{ fontSize: '12px', color: 'rgba(255,255,255,0.60)', my: 0.5 }}>
                  {r.indicator_value}
                </Typography>
                <Typography sx={{ fontSize: '13px' }}>{r.note}</Typography>
              </Box>
            ))}
          </Box>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setFullReportOpen(false)}>Close</Button>
        </DialogActions>
      </Dialog>

      {/* Analyst Edit modal */}
      <Dialog open={editOpen} onClose={() => setEditOpen(false)} maxWidth="xs" fullWidth>
        <DialogTitle sx={{ fontWeight: 700 }}>Edit Case #{submission.id}</DialogTitle>
        <DialogContent sx={{ display: 'flex', flexDirection: 'column', gap: 2, pt: '16px !important' }}>
          <Box>
            <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted, mb: 0.5 }}>Verdict</Typography>
            <Select
              fullWidth
              size="small"
              value={editVerdict}
              onChange={(e) => setEditVerdict(e.target.value as Verdict)}
            >
              <MenuItem value="SAFE">SAFE</MenuItem>
              <MenuItem value="INCONCLUSIVE">INCONCLUSIVE</MenuItem>
              <MenuItem value="SUSPICIOUS">SUSPICIOUS</MenuItem>
              <MenuItem value="DANGEROUS">DANGEROUS</MenuItem>
              <MenuItem value="FAILURE">FAILURE</MenuItem>
            </Select>
          </Box>
          <Box>
            <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted, mb: 0.5 }}>Status</Typography>
            <Select
              fullWidth
              size="small"
              value={editStatus}
              onChange={(e) => setEditStatus(e.target.value as SubmissionStatus)}
            >
              <MenuItem value="PENDING">PENDING</MenuItem>
              <MenuItem value="RUNNING">RUNNING</MenuItem>
              <MenuItem value="DONE">DONE</MenuItem>
              <MenuItem value="FAILURE">FAILURE</MenuItem>
            </Select>
          </Box>
          <TextField
            label="Reporter's context"
            multiline
            minRows={3}
            value={editContext}
            onChange={(e) => setEditContext(e.target.value)}
          />
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setEditOpen(false)}>Cancel</Button>
          <Button variant="contained" onClick={handleSaveEdit}>
            Save changes
          </Button>
        </DialogActions>
      </Dialog>
    </>
  );
};
