import React, { useEffect, useMemo, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import {
  Box,
  Button,
  Checkbox,
  FormControlLabel,
  IconButton,
  InputAdornment,
  Popover,
  TextField,
  Typography,
} from '@mui/material';
import SearchRoundedIcon from '@mui/icons-material/SearchRounded';
import FilterListRoundedIcon from '@mui/icons-material/FilterListRounded';
import RefreshRoundedIcon from '@mui/icons-material/RefreshRounded';
import AssignmentTurnedInOutlinedIcon from '@mui/icons-material/AssignmentTurnedInOutlined';
import ArrowDownwardRoundedIcon from '@mui/icons-material/ArrowDownwardRounded';
import ArrowUpwardRoundedIcon from '@mui/icons-material/ArrowUpwardRounded';
import { useAuth } from '../context/AuthContext';
import { ArtifactType, Submission, Verdict } from '../types';
import { TOKENS } from '../theme';
import { CaseIdChip } from '../components/CaseIdChip';
import { VerdictPill } from '../components/VerdictPill';
import { StatusPill } from '../components/StatusPill';
import { TypeChip } from '../components/TypeChip';
import { CaseDrawer, formatCaseDate } from '../components/CaseDrawer';
import { SkeletonLoader } from '../components/SkeletonLoader';

export const SubmissionsPage: React.FC = () => {
  const { submissions, refreshSubmissions } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  const [search, setSearch] = useState('');
  const [sortDesc, setSortDesc] = useState(true);
  const [verdictFilters, setVerdictFilters] = useState<Verdict[]>([]);
  const [typeFilters, setTypeFilters] = useState<ArtifactType[]>([]);
  const [filterAnchor, setFilterAnchor] = useState<null | HTMLElement>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [selectedCase, setSelectedCase] = useState<Submission | null>(null);

  useEffect(() => {
    const state = location.state as { openCaseId?: number } | null;
    if (state?.openCaseId) {
      const found = submissions.find((s) => s.id === state.openCaseId);
      if (found) {
        setSelectedCase(found);
      }
      window.history.replaceState({}, document.title);
    }
  }, [location.state, submissions]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return submissions
      .filter((s) => {
        if (verdictFilters.length > 0 && !verdictFilters.includes(s.verdict)) return false;
        if (typeFilters.length > 0 && !typeFilters.includes(s.type)) return false;
        if (!q) return true;
        return (
          String(s.id).includes(q) ||
          s.verdict.toLowerCase().includes(q) ||
          s.status.toLowerCase().includes(q) ||
          s.artifact_display.toLowerCase().includes(q) ||
          s.type.toLowerCase().includes(q)
        );
      })
      .sort((a, b) => {
        const diff = new Date(a.date).getTime() - new Date(b.date).getTime();
        if (diff !== 0) return sortDesc ? -diff : diff;
        return sortDesc ? b.id - a.id : a.id - b.id;
      });
  }, [submissions, search, verdictFilters, typeFilters, sortDesc]);

  const isFiltering = Boolean(search.trim()) || verdictFilters.length > 0 || typeFilters.length > 0;

  const handleRefresh = async () => {
    setRefreshing(true);
    try { await refreshSubmissions(); } finally { setRefreshing(false); }
  };

  const toggleVerdict = (v: Verdict) => {
    setVerdictFilters((prev) => (prev.includes(v) ? prev.filter((x) => x !== v) : [...prev, v]));
  };

  const toggleType = (t: ArtifactType) => {
    setTypeFilters((prev) => (prev.includes(t) ? prev.filter((x) => x !== t) : [...prev, t]));
  };

  const selectedIndex = selectedCase ? filtered.findIndex((s) => s.id === selectedCase.id) : -1;

  // Keep drawer synchronized when submissions state changes (e.g. comments)
  const activeSubmission = selectedCase
    ? submissions.find((s) => s.id === selectedCase.id) ?? selectedCase
    : null;

  return (
    <Box>
      {/* Header Row */}
      <Box
        sx={{
          display: 'flex',
          alignItems: 'flex-start',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: 2,
          mb: 2.25,
        }}
      >
        <Box>
          <Typography variant="h4" sx={{ mb: 0.35 }}>
            Submissions
          </Typography>
          <Typography sx={{ fontSize: '14px', color: TOKENS.textMuted, mb: 1.5 }}>
            Track your submissions and their analysis results.
          </Typography>

          <Box
            sx={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: 0.75,
              px: 1.35,
              py: 0.45,
              borderRadius: '999px',
              backgroundColor: TOKENS.primarySoftBg,
              border: `1px solid ${TOKENS.primaryBorder}`,
              color: TOKENS.primary,
            }}
          >
            <AssignmentTurnedInOutlinedIcon sx={{ fontSize: 15 }} />
            <Typography sx={{ fontSize: '12.5px', fontWeight: 700 }}>
              {filtered.length} {isFiltering ? 'match' : 'total'}
            </Typography>
          </Box>
        </Box>

        <Button
          variant="contained"
          onClick={() => navigate('/submit')}
          sx={{ px: 2.25, py: 1, fontSize: '13.5px', borderRadius: '10px' }}
        >
          New submission
        </Button>
      </Box>

      {/* Toolbar Card */}
      <Box
        className="glass-card"
        sx={{
          p: 1.75,
          mb: 2.25,
          display: 'flex',
          alignItems: 'center',
          gap: 1.5,
        }}
      >
        <TextField
          label="Search"
          size="small"
          fullWidth
          placeholder="Search by ID, artifact, verdict, or type..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          InputLabelProps={{ shrink: true }}
          InputProps={{
            startAdornment: (
              <InputAdornment position="start">
                <SearchRoundedIcon sx={{ fontSize: 19, color: TOKENS.textMuted }} />
              </InputAdornment>
            ),
          }}
        />

        <Button
          variant="outlined"
          startIcon={<FilterListRoundedIcon sx={{ fontSize: 18 }} />}
          onClick={(e) => setFilterAnchor(e.currentTarget)}
          sx={{
            height: 40,
            px: 2,
            flexShrink: 0,
            color:
              verdictFilters.length + typeFilters.length > 0
                ? TOKENS.primary
                : TOKENS.textPrimary,
            borderColor:
              verdictFilters.length + typeFilters.length > 0
                ? TOKENS.primary
                : TOKENS.glassBorder,
            backgroundColor:
              verdictFilters.length + typeFilters.length > 0 ? TOKENS.primarySoftBg : 'transparent',
          }}
        >
          Filters
          {verdictFilters.length + typeFilters.length > 0 &&
            ` (${verdictFilters.length + typeFilters.length})`}
        </Button>

        <IconButton
          onClick={handleRefresh}
          aria-label="Refresh submissions"
          sx={{
            width: 40, height: 40, borderRadius: '10px',
            border: `1px solid ${TOKENS.cardBorder}`,
            backgroundColor: TOKENS.cardSubtle,
            color: TOKENS.textMuted,
            flexShrink: 0,
          }}
        >
          <RefreshRoundedIcon sx={{ fontSize: 19 }} />
        </IconButton>
      </Box>

      <Popover
        open={Boolean(filterAnchor)}
        anchorEl={filterAnchor}
        onClose={() => setFilterAnchor(null)}
        anchorOrigin={{ vertical: 'bottom', horizontal: 'right' }}
        transformOrigin={{ vertical: 'top', horizontal: 'right' }}
      >
        <Box sx={{ p: 2.25, width: 280 }}>
          <Typography sx={{ fontSize: '12px', fontWeight: 700, color: TOKENS.textMuted, mb: 1 }}>
            VERDICT
          </Typography>
          <Box sx={{ display: 'grid', gridTemplateColumns: '1fr 1fr', mb: 1.5 }}>
            {(['DANGEROUS', 'SUSPICIOUS', 'SAFE', 'INCONCLUSIVE'] as Verdict[]).map((v) => (
              <FormControlLabel
                key={v}
                control={
                  <Checkbox
                    size="small"
                    checked={verdictFilters.includes(v)}
                    onChange={() => toggleVerdict(v)}
                  />
                }
                label={<Typography sx={{ fontSize: '12.5px' }}>{v}</Typography>}
              />
            ))}
          </Box>
          <Typography sx={{ fontSize: '12px', fontWeight: 700, color: TOKENS.textMuted, mb: 1 }}>
            TYPE
          </Typography>
          <Box sx={{ display: 'grid', gridTemplateColumns: '1fr 1fr', mb: 1 }}>
            {(['IOC', 'MAIL', 'URL', 'FILE', 'IP'] as ArtifactType[]).map((t) => (
              <FormControlLabel
                key={t}
                control={
                  <Checkbox
                    size="small"
                    checked={typeFilters.includes(t)}
                    onChange={() => toggleType(t)}
                  />
                }
                label={<Typography sx={{ fontSize: '12.5px' }}>{t}</Typography>}
              />
            ))}
          </Box>
          {(verdictFilters.length > 0 || typeFilters.length > 0) && (
            <Button
              size="small"
              onClick={() => {
                setVerdictFilters([]);
                setTypeFilters([]);
              }}
            >
              Clear filters
            </Button>
          )}
        </Box>
      </Popover>

      {/* Table Card or Skeleton */}
      {refreshing ? (
        <SkeletonLoader variant="list" />
      ) : (
        <Box
          className="glass-card"
          sx={{ overflowX: 'auto' }}
        >
          <Box sx={{ minWidth: 900 }}>
            {/* Header */}
            <Box
              sx={{
                display: 'grid',
                gridTemplateColumns: '105px 145px 92px 110px 1fr 125px 86px 95px',
                px: 2.5,
                py: 1.5,
                borderBottom: `1px solid ${TOKENS.glassBorder}`,
                alignItems: 'center',
                gap: 1.5,
              }}
            >
              <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted, letterSpacing: '0.05em' }}>
                ID
              </Typography>
              <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted, letterSpacing: '0.05em' }}>
                RESULT
              </Typography>
              <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted, letterSpacing: '0.05em' }}>
                SCORE
              </Typography>
              <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted, letterSpacing: '0.05em' }}>
                STATUS
              </Typography>
              <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted, letterSpacing: '0.05em' }}>
                ARTIFACT
              </Typography>
              <Box
                onClick={() => setSortDesc((s) => !s)}
                sx={{ display: 'inline-flex', alignItems: 'center', gap: 0.4, cursor: 'pointer', userSelect: 'none' }}
              >
                <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textPrimary, letterSpacing: '0.05em' }}>
                  DATE
                </Typography>
                {sortDesc ? (
                  <ArrowDownwardRoundedIcon sx={{ fontSize: 14, color: TOKENS.textPrimary }} />
                ) : (
                  <ArrowUpwardRoundedIcon sx={{ fontSize: 14, color: TOKENS.textPrimary }} />
                )}
              </Box>
              <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted, letterSpacing: '0.05em' }}>
                TYPE
              </Typography>
              <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted, letterSpacing: '0.05em' }}>
                CHANNEL
              </Typography>
            </Box>

            {/* Rows */}
            {filtered.length === 0 ? (
              <Box sx={{ py: 5, textAlign: 'center' }}>
                <Typography sx={{ fontSize: '14px', color: TOKENS.textMuted }}>
                  No submissions match your search or filters.
                </Typography>
              </Box>
            ) : (
              filtered.map((item) => {
                const scoreValue = Number(item.score ?? 0);
                const scoreColor =
                  item.verdict === 'DANGEROUS' || scoreValue >= 7
                    ? TOKENS.verdict.DANGEROUS.color
                    : item.verdict === 'SUSPICIOUS' || scoreValue >= 4
                      ? TOKENS.verdict.SUSPICIOUS.color
                      : item.verdict === 'SAFE'
                        ? TOKENS.verdict.SAFE.color
                        : TOKENS.textMuted;

                return (
                  <Box
                    key={item.id}
                    onClick={() => setSelectedCase(item)}
                    sx={{
                      display: 'grid',
                      gridTemplateColumns: '105px 145px 92px 110px 1fr 125px 86px 95px',
                      alignItems: 'center',
                      gap: 1.5,
                      px: 2.5,
                      py: 1.65,
                      borderBottom: `1px solid ${TOKENS.divider}`,
                      cursor: 'pointer',
                      '&:last-child': { borderBottom: 'none' },
                      '&:hover': { backgroundColor: TOKENS.rowHover },
                    }}
                  >
                    <CaseIdChip id={item.id} onOpen={() => setSelectedCase(item)} />
                    <Box>
                      <VerdictPill verdict={item.verdict} />
                    </Box>
                    <Typography
                      sx={{
                        fontSize: '13px',
                        fontWeight: 700,
                        color: scoreColor,
                        fontVariantNumeric: 'tabular-nums',
                      }}
                    >
                      {scoreValue.toFixed(1)}/10
                    </Typography>
                    <Box>
                      <StatusPill status={item.status} />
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
                    <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted }}>
                      {formatCaseDate(item.date)}
                    </Typography>
                    <Box>
                      <TypeChip label={item.type} />
                    </Box>
                    <Box>
                      {item.channel && <TypeChip label={item.channel} uppercase={false} />}
                    </Box>
                  </Box>
                );
              })
            )}
          </Box>
        </Box>
      )}

      <CaseDrawer
        open={Boolean(activeSubmission)}
        submission={activeSubmission}
        onClose={() => setSelectedCase(null)}
        hasPrev={selectedIndex > 0}
        hasNext={selectedIndex >= 0 && selectedIndex < filtered.length - 1}
        onPrev={() => selectedIndex > 0 && setSelectedCase(filtered[selectedIndex - 1])}
        onNext={() =>
          selectedIndex >= 0 &&
          selectedIndex < filtered.length - 1 &&
          setSelectedCase(filtered[selectedIndex + 1])
        }
        mode="user"
      />
    </Box>
  );
};
