import { useThemeMode } from '../App';
import { ReportEvidence } from '../components/sandbox/ReportEvidence';
import { PanelsTopLeft, Upload, MessageSquare, ChevronDown, Play, Sun, Moon, X } from 'lucide-react';
import '../components/sandbox/report.css';
import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  Alert,
  Box,
  Button,
  Collapse,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Divider,
  Drawer,
  FormControl,
  IconButton,
  InputAdornment,
  InputLabel,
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
import CloudUploadOutlinedIcon from '@mui/icons-material/CloudUploadOutlined';
import PlayArrowRoundedIcon from '@mui/icons-material/PlayArrowRounded';
import DeleteOutlineRoundedIcon from '@mui/icons-material/DeleteOutlineRounded';
import RefreshRoundedIcon from '@mui/icons-material/RefreshRounded';
import SearchRoundedIcon from '@mui/icons-material/SearchRounded';
import ContentCopyRoundedIcon from '@mui/icons-material/ContentCopyRounded';
import DownloadRoundedIcon from '@mui/icons-material/DownloadRounded';
import ScienceOutlinedIcon from '@mui/icons-material/ScienceOutlined';
import AttachFileRoundedIcon from '@mui/icons-material/AttachFileRounded';
import WarningAmberRoundedIcon from '@mui/icons-material/WarningAmberRounded';
import CheckCircleOutlineRoundedIcon from '@mui/icons-material/CheckCircleOutlineRounded';
import ChatBubbleOutlineRoundedIcon from '@mui/icons-material/ChatBubbleOutlineRounded';
import CompareArrowsRoundedIcon from '@mui/icons-material/CompareArrowsRounded';
import ReplayRoundedIcon from '@mui/icons-material/ReplayRounded';
import KeyboardArrowDownRoundedIcon from '@mui/icons-material/KeyboardArrowDownRounded';
import ChevronRightRoundedIcon from '@mui/icons-material/ChevronRightRounded';
import InfoOutlinedIcon from '@mui/icons-material/InfoOutlined';
import CloseRoundedIcon from '@mui/icons-material/CloseRounded';
import SendRoundedIcon from '@mui/icons-material/SendRounded';
import TuneRoundedIcon from '@mui/icons-material/TuneRounded';
import { TOKENS } from '../theme';
import { CallMapPanel } from '../components/sandbox/CallMapPanel';
import { StixGraphPanel } from '../components/sandbox/StixGraphPanel';
import { GeneratedRulesPanel } from '../components/sandbox/GeneratedRulesPanel';
import { RestMappingDialog } from '../components/sandbox/RestMappingDialog';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { VerdictPill } from '../components/VerdictPill';
import { SkeletonLoader } from '../components/SkeletonLoader';
import {
  apiAcceptSandboxReportFormat,
  apiAskSandboxQuestion,
  apiAttachSandboxReport,
  apiDeleteSandboxSample,
  apiExportSandboxRun,
  apiGetSandboxSample,
  apiListSandboxSamples,
  apiRunSandboxAnalysis,
  apiUploadSandboxSample,
  sandboxError,
  type AttachedSandboxReport,
  type ReportFormatProposal,
  type ReportFormatProposalField,
  type SandboxAnalysisRun,
  type SandboxDiscussionEvent,
  type SandboxProfile,
  type SandboxProfileOption,
  type SandboxQuestionAnswer,
  type SandboxSampleDetail,
  type SandboxSampleSummary,
  type SandboxVerdict,
} from '../api/sandboxApi';

const SAMPLES_PER_PAGE = 10;

function questionsFromText(text: string): string[] {
  return text
    .split('\n')
    .map((line) => line.split(/\s+/).filter(Boolean).join(' '))
    .filter(Boolean);
}

function advancedChoicesCount(state: {
  staticProvider: string;
  sandboxProvider: string;
  profileChanged: boolean;
  questions: readonly string[];
  attachedReport: boolean;
}): number {
  return [
    state.staticProvider !== '',
    state.sandboxProvider !== '' && !state.attachedReport,
    state.profileChanged,
    state.questions.length > 0,
    state.attachedReport,
  ].filter(Boolean).length;
}

function isNamedAfterItsHash(filename: string, sha256: string): boolean {
  const base = filename.trim().toLowerCase().replace(/\.[^.]*$/, '');
  return base === sha256.trim().toLowerCase();
}

function shownProposalFields(proposal: ReportFormatProposal): Array<[string, ReportFormatProposalField]> {
  const rank = (name: string) =>
    name === 'detect' ? 0 : name === 'reader' ? 1 : name.startsWith('mapping.') ? 3 : 2;
  return Object.entries(proposal.fields).sort(
    ([a], [b]) => rank(a) - rank(b) || a.localeCompare(b)
  );
}

function parseDeclarationJson(
  text: string
): { ok: true; value: Record<string, unknown> } | { ok: false; error: string } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { ok: false, error: 'The declaration is not valid JSON.' };
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { ok: false, error: 'The declaration must be a JSON object.' };
  }
  if (typeof (parsed as Record<string, unknown>).name !== 'string' || !(parsed as Record<string, unknown>).name) {
    return { ok: false, error: 'The declaration needs a non-empty "name" field.' };
  }
  return { ok: true, value: parsed as Record<string, unknown> };
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatDateShort(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function getSeverityColor(sev: string): string {
  const s = sev.toUpperCase();
  if (s === 'CRITICAL' || s === 'MALICIOUS' || s === 'DANGEROUS') return TOKENS.verdict.DANGEROUS.color;
  if (s === 'HIGH' || s === 'SUSPICIOUS') return TOKENS.verdict.SUSPICIOUS.color;
  if (s === 'MEDIUM') return TOKENS.info.color;
  if (s === 'CLEAN' || s === 'LOW' || s === 'SAFE') return TOKENS.verdict.SAFE.color;
  return TOKENS.textMuted;
}


export const SamplesSandboxPage: React.FC = () => {
  const { user } = useAuth();
  const { showToast } = useToast();
  const [searchParams] = useSearchParams();
  const linkedSampleId = searchParams.get('sample');
  const sampleInputRef = useRef<HTMLInputElement | null>(null);
  const reportInputRef = useRef<HTMLInputElement | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);

  const [samples, setSamples] = useState<SandboxSampleSummary[]>([]);
  const [profiles, setProfiles] = useState<SandboxProfileOption[]>([]);
  const [selectedSampleId, setSelectedSampleId] = useState<string | null>(null);
  const [detail, setDetail] = useState<SandboxSampleDetail | null>(null);
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);

  const [loadingList, setLoadingList] = useState(true);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [dragOver, setDragOver] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [search, setSearch] = useState('');
  const [verdictFilter, setVerdictFilter] = useState<'ALL' | SandboxVerdict>('ALL');
  const [shownCount, setShownCount] = useState(SAMPLES_PER_PAGE);

  const [activeTab,setActiveTab] = useState(0);
  const [vaultOpen,setVaultOpen] = useState(false);
  const { mode, toggle } = useThemeMode();

  // Header popovers / dialogs
  const [allHashesOpen, setAllHashesOpen] = useState(false);
  const [sampleInfoModal, setSampleInfoModal] = useState<SandboxSampleSummary | null>(null);
  const [exportAnchor, setExportAnchor] = useState<HTMLElement | null>(null);
  const [compareOpen, setCompareOpen] = useState(false);
  const [compareRunId, setCompareRunId] = useState<string>('');
  const [restMappingOpen, setRestMappingOpen] = useState(false);

  // Sub-views for Behaviour & Static tabs (matching Multi-Agent-Malware-Analysis)
  const [behaviourView, setBehaviourView] = useState<'all' | 'persistence' | 'defence-evasion'>('all');
  const [structureTab, setStructureTab] = useState<'sections' | 'imports' | 'exports' | 'resources'>('sections');
  const [stringKindFilter, setStringKindFilter] = useState<'all' | 'urls' | 'ips' | 'domains' | 'commands' | 'paths'>('all');
  const [stringSearchQuery, setStringSearchQuery] = useState('');

  // Chat follow-up drawer
  const [chatOpen, setChatOpen] = useState(false);
  const [chatInput, setChatInput] = useState('');
  const [chatLoading, setChatLoading] = useState(false);
  const [chatHistory, setChatHistory] = useState<SandboxQuestionAnswer[]>([]);

  // Submit-to-sandbox dialog state (Multi-Agent Malware Analysis Advanced choices + Format Proposal)
  const [runDialogOpen, setRunDialogOpen] = useState(false);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [staticProvider, setStaticProvider] = useState('');
  const [sandboxProvider, setSandboxProvider] = useState('');
  const [runProfile, setRunProfile] = useState<SandboxProfile>('windows-10-x64');
  const [questionsText, setQuestionsText] = useState('');
  const [attachedReport, setAttachedReport] = useState<AttachedSandboxReport | null>(null);
  const [attachingReport, setAttachingReport] = useState(false);
  const [proposalText, setProposalText] = useState('');
  const [proposalError, setProposalError] = useState<string | null>(null);
  const [acceptingProposal, setAcceptingProposal] = useState(false);
  const [runningAnalysis, setRunningAnalysis] = useState(false);
  const [runError, setRunError] = useState<string | null>(null);
  const requestVersion = useRef(0);
  const currentRun = useRef<string | null>(null);
  const activeDialogSampleRef = useRef<string | null>(null);

  const showRun = useCallback((run?: SandboxAnalysisRun) => {
    const id = run?.id ?? null;
    if (currentRun.current === id) return;
    currentRun.current = id;
    setSelectedRunId(id);
    setChatHistory(run?.qaResults ?? []);
    setChatInput('');
    setCompareRunId('');
    setBehaviourView('all');
    setStructureTab('sections');
    setStringKindFilter('all');
    setStringSearchQuery('');
    setActiveTab(0);
  }, []);

  // Ctrl+K keyboard shortcut to focus search
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k' && !activeDialogSampleRef.current) {
        e.preventDefault();
        setVaultOpen(true);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const loadSampleDetail = useCallback(async (id: string, preferRunId?: string | null, notice?: string) => {
    const version = ++requestVersion.current;
    setLoadingDetail(true);
    setError(null);

    try {
      const data = await apiGetSandboxSample(id);
      if (requestVersion.current !== version) return;
      setDetail(data);
      showRun(data.runs.find((r) => r.id === preferRunId) ?? data.runs[0]);
      if (notice) setError(notice);
    } catch (err) {
      if (requestVersion.current !== version) return;
      setDetail(previous => previous?.id === id ? previous : null);
      setError(sandboxError(err, 'Failed to load sample detail'));
    } finally {
      if (requestVersion.current === version) setLoadingDetail(false);
    }
  }, [showRun]);

  const loadSamples = useCallback(async (focusId?: string) => {
    const version = requestVersion.current;
    setLoadingList(true);
    setError(null);
    try {
      const data = await apiListSandboxSamples();
      if (requestVersion.current !== version) return;
      setSamples(data.samples);
      setProfiles(data.profiles);
      const requested = focusId || selectedSampleId || linkedSampleId;
      const nextId = data.samples.find(s => s.id === requested)?.id ?? data.samples[0]?.id ?? null;
      setSelectedSampleId(nextId);
      if (nextId) {
        const notice = requested && requested !== nextId
          ? 'The selected sample is unavailable. Showing the most recent sample in this vault.'
          : undefined;
        await loadSampleDetail(nextId, undefined, notice);
      } else {
        setDetail(null);
        showRun();
      }
    } catch (err) {
      if (version === requestVersion.current) setError(sandboxError(err, 'Failed to load sandbox samples'));
    } finally {
      setLoadingList(false);
    }
  }, [linkedSampleId, loadSampleDetail, selectedSampleId, showRun]);

  useEffect(() => {
    void loadSamples();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const filteredSamples = useMemo(() => {
    const q = search.trim().toLowerCase();
    return samples.filter((s) => {
      if (verdictFilter !== 'ALL' && s.latestRun?.verdict !== verdictFilter) return false;
      if (!q) return true;
      return (
        s.filename.toLowerCase().includes(q) ||
        s.sha256.toLowerCase().includes(q) ||
        s.magicType.toLowerCase().includes(q) ||
        (s.latestRun?.family || '').toLowerCase().includes(q)
      );
    });
  }, [samples, search, verdictFilter]);

  const activeRun: SandboxAnalysisRun | null = useMemo(() => {
    if (!detail) return null;
    if (selectedRunId) {
      return detail.runs.find((r) => r.id === selectedRunId) || detail.runs[0] || null;
    }
    return detail.runs[0] || null;
  }, [detail, selectedRunId]);

  const stats = useMemo(() => {
    const total = samples.length;
    const flagged = samples.filter(
      (s) => s.latestRun?.verdict === 'DANGEROUS' || s.latestRun?.verdict === 'SUSPICIOUS'
    ).length;
    const totalRuns = samples.reduce((acc, s) => acc + s.runsCount, 0);
    return { total, flagged, totalRuns };
  }, [samples]);

  const openRunDialogForSample = useCallback((targetDetail: SandboxSampleDetail) => {
    setRunError(null);
    activeDialogSampleRef.current = targetDetail.id;
    const latestRun = targetDetail.runs[0] || null;
    setRunProfile(latestRun?.profile || 'windows-10-x64');
    setStaticProvider('');
    setSandboxProvider('');
    setQuestionsText('');
    const latestReport = targetDetail.attachedReports[0] || null;
    setAttachedReport(latestReport);
    setProposalText(
      latestReport?.proposal?.declaration
        ? JSON.stringify(latestReport.proposal.declaration, null, 2)
        : ''
    );
    setProposalError(null);
    setAdvancedOpen(false);
    setRunDialogOpen(true);
  }, []);

  const handleUploadFile = async (file: File | undefined) => {
    if (!file || uploading || runningAnalysis) return;
    setUploading(true);
    setError(null);
    try {
      const res = await apiUploadSandboxSample(file, 'windows-10-x64', true);
      showToast(
        res.deduplicated
          ? `Matched existing sample by SHA-256 (${res.sample.filename})`
          : `Uploaded & triaged ${res.sample.filename}`,
        'success'
      );
      requestVersion.current++;
      setLoadingDetail(false);
      setSamples(previous => [res.sample, ...previous.filter(s => s.id !== res.sample.id)]);
      setSelectedSampleId(res.sample.id);
      setDetail(res.sample);
      showRun(res.latestRun ?? res.sample.runs[0]);
      setVaultOpen(false);
      if (!res.sample.runs.length) openRunDialogForSample(res.sample);
    } catch (err) {
      const msg = sandboxError(err, 'Sample upload failed');
      setError(msg);
      showToast(msg, 'error');
    } finally {
      setUploading(false);
      if (sampleInputRef.current) sampleInputRef.current.value = '';
    }
  };

  const handleSelectSample = (sampleId: string) => {
    setSelectedSampleId(sampleId);

    setVaultOpen(false);
    void loadSampleDetail(sampleId);
  };

  const handleDeleteSample = async (sampleId: string, filename: string) => {
    try {
      await apiDeleteSandboxSample(sampleId);
      showToast(`Removed ${filename} from sandbox vault`, 'info');
      const remaining = samples.filter((s) => s.id !== sampleId);
      setSamples(remaining);
      if (selectedSampleId === sampleId) {
        const next = remaining[0]?.id || null;
        setSelectedSampleId(next);
        if (next) {
          await loadSampleDetail(next);
        } else {
          setDetail(null);
          showRun();
        }
      }
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Failed to delete sample', 'error');
    }
  };

  const openRunDialog = () => {
    if (!detail) return;
    openRunDialogForSample(detail);
  };

  const closeRunDialog = () => {
    if (runningAnalysis) return;
    activeDialogSampleRef.current = null;
    setRunDialogOpen(false);
  };

  const handleAttachReportFile = async (file: File | undefined) => {
    if (!file || !detail) return;
    const reqSampleId = detail.id;
    setAttachingReport(true);
    try {
      const report = await apiAttachSandboxReport(reqSampleId, file);
      if (activeDialogSampleRef.current !== reqSampleId) return;
      setAttachedReport(report);
      setProposalText(
        report.proposal?.declaration ? JSON.stringify(report.proposal.declaration, null, 2) : ''
      );
      setProposalError(null);
      showToast(
        report.format === 'unread'
          ? 'Unrecognized report schema — review proposed format declaration below'
          : report.hashMismatch
            ? `Attached ${report.format.toUpperCase()} report (target SHA-256 mismatch warning)`
            : `Attached ${report.format.toUpperCase()} report (${report.signatureCount} signatures)`,
        'info'
      );
      await loadSampleDetail(reqSampleId, selectedRunId);
    } catch (err) {
      if (activeDialogSampleRef.current !== reqSampleId) return;
      showToast(err instanceof Error ? err.message : 'Invalid JSON sandbox report', 'error');
    } finally {
      if (activeDialogSampleRef.current === reqSampleId) setAttachingReport(false);
      if (reportInputRef.current) reportInputRef.current.value = '';
    }
  };

  const handleAcceptProposal = async () => {
    if (!detail || !attachedReport) return;
    const parsed = parseDeclarationJson(proposalText);
    if (!parsed.ok) {
      setProposalError(parsed.error);
      return;
    }
    setProposalError(null);
    setAcceptingProposal(true);
    try {
      const updated = await apiAcceptSandboxReportFormat(detail.id, attachedReport.id, parsed.value);
      setAttachedReport(updated);
      showToast(
        `Format accepted: parsed ${updated.signatureCount} signature(s) and ${updated.processes.length} process(es)`,
        'success'
      );
      await loadSampleDetail(detail.id, selectedRunId);
    } catch (err) {
      setProposalError(err instanceof Error ? err.message : 'Unable to apply format declaration.');
    } finally {
      setAcceptingProposal(false);
    }
  };

  const handleStartDetonation = async () => {
    if (!detail || runningAnalysis || attachingReport || acceptingProposal) return;
    if (activeDialogSampleRef.current !== detail.id) {
      setRunError('The selected sample changed. Close this dialog and reopen Run Sandbox.');
      return;
    }
    setRunError(null);
    setError(null);
    setRunningAnalysis(true);
    try {
      const questions = questionsFromText(questionsText);
      if (questions.length > 20) {
        setRunError('Enter up to 20 questions per run.');
        return;
      }
      const res = await apiRunSandboxAnalysis(detail.id, {
        profile: runProfile,
        staticProvider: staticProvider || undefined,
        sandboxProvider: attachedReport ? 'upload' : sandboxProvider || undefined,
        questions,
        attachedReportId: attachedReport?.id,
      });
      if (activeDialogSampleRef.current !== detail.id) return;
      requestVersion.current++;
      setLoadingDetail(false);
      setDetail(res.sample);
      showRun(res.run);
      setSamples((prev) =>
        prev.map((s) =>
          s.id === res.sample.id
            ? {
                ...s,
                runsCount: res.sample.runsCount,
                attachedReportsCount: res.sample.attachedReportsCount,
                latestRun: res.sample.latestRun,
              }
            : s
        )
      );
      activeDialogSampleRef.current = null;
      setRunDialogOpen(false);
      showToast(`Sandbox analysis complete: ${res.run.family} (${res.run.verdict})`, 'success');
    } catch (err) {
      setRunError(sandboxError(err, 'Sandbox analysis failed'));
    } finally {
      setRunningAnalysis(false);
    }
  };

  const handleSendChatQuestion = async () => {
    if (!detail || !activeRun || !chatInput.trim()) return;
    const q = chatInput.trim();
    setChatLoading(true);
    try {
      const ans = await apiAskSandboxQuestion(detail.id, q, activeRun.id);
      if (currentRun.current !== activeRun.id) return;
      setChatHistory((prev) => [...prev, ans]);
      setChatInput('');
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Failed to answer question', 'error');
    } finally {
      setChatLoading(false);
    }
  };

  const handleExport = async (format: 'json' | 'md') => {
    setExportAnchor(null);
    if (!detail || !activeRun) return;
    try {
      const blob = await apiExportSandboxRun(detail.id, activeRun.id, format);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${detail.filename}-sandbox.${format === 'md' ? 'md' : 'json'}`;
      a.click();
      URL.revokeObjectURL(url);
      showToast(`Exported ${format.toUpperCase()} sandbox report`, 'success');
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Export failed', 'error');
    }
  };

  const handleCopy = (label: string, value: string) => {
    navigator.clipboard.writeText(value);
    showToast(`${label} copied`, 'info');
  };

  const compareCandidateRuns = useMemo(() => {
    if (!detail || !activeRun) return [];
    return detail.runs.filter((r) => r.id !== activeRun.id);
  }, [detail, activeRun]);

  const comparedRun = useMemo(() => {
    return compareCandidateRuns.find((r) => r.id === compareRunId) ?? compareCandidateRuns[0] ?? null;
  }, [compareRunId, compareCandidateRuns]);

  const filledBars = activeRun ? Math.max(1, Math.min(5, Math.round(activeRun.confidence / 20))) : 0;

  return (

    <Box className="sb-report">
      <Drawer open={vaultOpen} onClose={()=>setVaultOpen(false)} anchor="left" ModalProps={{keepMounted:true}}
        SlideProps={{onEntered:()=>searchInputRef.current?.focus()}}
        PaperProps={{sx:{width:'min(100vw, 540px)',p:2.5,backgroundColor:TOKENS.popoverBg}}}>
        <IconButton aria-label="Close samples" onClick={()=>setVaultOpen(false)} sx={{position:'absolute',top:12,right:12}}><X size={18}/></IconButton>
      {/* Top Bar: Search + Upload Sample + Refresh */}
      <Box
        sx={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: 1.5,
          mb: 2.25,
        }}
      >
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25 }}>
          <ScienceOutlinedIcon sx={{ fontSize: 25, color: TOKENS.primary }} />
          <Box>
            <Typography variant="h4" sx={{ lineHeight: 1.15 }}>
              Samples Sandbox
            </Typography>
            <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted, fontVariantNumeric: 'tabular-nums' }}>
              {stats.total} samples in vault · {stats.flagged} flagged · {stats.totalRuns} analysis runs
            </Typography>
          </Box>
        </Box>

        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25, flexWrap: 'wrap', width:'100%', maxWidth: { xs: '100%', md: 520 }, justifyContent: 'flex-end' }}>
          <TextField
            inputRef={searchInputRef}
            size="small"
            fullWidth
            placeholder="Search for files, hashes, runs, or malware families..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            InputProps={{
              startAdornment: (
                <InputAdornment position="start">
                  <SearchRoundedIcon sx={{ fontSize: 18, color: TOKENS.textMuted }} />
                </InputAdornment>
              ),
              endAdornment: (
                <InputAdornment position="end">
                  <Typography
                    sx={{
                      fontSize: '11px',
                      fontFamily: 'monospace',
                      color: TOKENS.textDim,
                      border: `1px solid ${TOKENS.divider}`,
                      borderRadius: '4px',
                      px: 0.6,
                      py: 0.15,
                      whiteSpace: 'nowrap',
                    }}
                  >
                    Ctrl K
                  </Typography>
                </InputAdornment>
              ),
            }}
          />

          <input
            ref={sampleInputRef}
            type="file"
            style={{ display: 'none' }}
            onChange={(e) => void handleUploadFile(e.target.files?.[0])}
          />
          <Button
            variant="outlined"
            startIcon={<TuneRoundedIcon />}
            onClick={() => setRestMappingOpen(true)}
            sx={{ whiteSpace: 'nowrap', flexShrink: 0 }}
          >
            REST Mapping
          </Button>
          <Button
            variant="contained"
            startIcon={<CloudUploadOutlinedIcon />}
            disabled={uploading}
            onClick={() => sampleInputRef.current?.click()}
            sx={{ whiteSpace: 'nowrap', flexShrink: 0, px: 2 }}
          >
            {uploading ? 'Ingesting…' : 'Upload Sample'}
          </Button>
          <Tooltip title="Refresh vault">
            <IconButton
              onClick={() => void loadSamples()}
              aria-label="Refresh sandbox samples"
              sx={{
                width: 38,
                height: 38,
                borderRadius: '10px',
                border: `1px solid ${TOKENS.cardBorder}`,
                backgroundColor: TOKENS.cardSubtle,
                flexShrink: 0,
              }}
            >
              <RefreshRoundedIcon sx={{ fontSize: 18 }} />
            </IconButton>
          </Tooltip>
        </Box>
      </Box>

      {/* Drag & Drop Sample Upload Bar */}
      <Box
        className="glass-card"
        onDragOver={(e) => {
          e.preventDefault();
          setDragOver(true);
        }}
        onDragLeave={() => setDragOver(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragOver(false);
          void handleUploadFile(e.dataTransfer.files?.[0]);
        }}
        onClick={() => sampleInputRef.current?.click()}
        sx={{
          px: 2,
          py: 1.35,
          mb: 2.25,
          cursor: 'pointer',
          border: dragOver
            ? `1.5px dashed ${TOKENS.primary}`
            : `1px dashed ${TOKENS.cardBorderHover}`,
          backgroundColor: dragOver ? TOKENS.primarySoftBg : TOKENS.cardSubtle,
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: 1.5,
        }}
      >
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25 }}>
          <CloudUploadOutlinedIcon sx={{ fontSize: 20, color: TOKENS.primary }} />
          <Typography sx={{ fontSize: '13px', fontWeight: 600, color: TOKENS.textPrimary }}>
            Drop a file for static analysis ·{' '}
            <span style={{ color: TOKENS.textMuted, fontWeight: 400 }}>
              SHA-256 deduplicated · Files are never executed here
            </span>
          </Typography>
        </Box>
        <Typography sx={{ fontSize: '12px', fontWeight: 600, color: TOKENS.primary, whiteSpace: 'nowrap' }}>
          Select file →
        </Typography>
      </Box>

        {/* Left: Sample Queue */}
        <Box className="glass-card" sx={{ p: 1.75 }}>
          <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap:'wrap', mb: 1.25 }}>
            <Typography sx={{ fontSize: '13px', fontWeight: 700, color: TOKENS.textPrimary }}>
              Samples ({filteredSamples.length})
            </Typography>
            <Box sx={{ display: 'flex', gap: 0.5 }}>
              {(['ALL', 'DANGEROUS', 'SUSPICIOUS', 'SAFE'] as const).map((v) => (
                <Button
                  key={v}
                  size="small"
                  variant={verdictFilter === v ? 'contained' : 'text'}
                  onClick={() => setVerdictFilter(v)}
                  sx={{
                    minWidth: 0,
                    px: 0.9,
                    py: 0.25,
                    fontSize: '11px',
                    whiteSpace: 'nowrap',
                    flexShrink: 0,
                  }}
                >
                  {v === 'ALL' ? 'All' : v === 'DANGEROUS' ? 'Malicious' : v === 'SUSPICIOUS' ? 'Suspicious' : 'Safe'}
                </Button>
              ))}
            </Box>
          </Box>

          <Divider sx={{ mb: 1 }} />

          {loadingList ? (
            <SkeletonLoader variant="list" />
          ) : filteredSamples.length === 0 ? (
            <Box sx={{ py: 4, textAlign: 'center' }}>
              <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted }}>
                No samples match your search or filter.
              </Typography>
            </Box>
          ) : (
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }}>
              {filteredSamples.slice(0, shownCount).map((s) => {
                const selected = s.id === selectedSampleId;
                const hashNamed = isNamedAfterItsHash(s.filename, s.sha256);
                return (
                  <Box
                    key={s.id}
                    onClick={() => handleSelectSample(s.id)}
                    role="button"
                    tabIndex={0}
                    onKeyDown={(e) => e.key === 'Enter' && handleSelectSample(s.id)}
                    sx={{
                      p: 1.25,
                      borderRadius: '10px',
                      cursor: 'pointer',
                      backgroundColor: selected ? TOKENS.primarySoftBg : TOKENS.cardSubtle,
                      border: `1px solid ${selected ? TOKENS.primaryBorder : TOKENS.divider}`,
                      '&:hover': {
                        backgroundColor: selected ? TOKENS.primarySoftBg : TOKENS.rowHover,
                      },
                    }}
                  >
                    <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1, mb: 0.35 }}>
                      <Typography
                        sx={{
                          fontSize: '12.5px',
                          fontWeight: 700,
                          color: TOKENS.textPrimary,
                          overflow: 'hidden',
                          textOverflow: 'ellipsis',
                          whiteSpace: 'nowrap',
                        }}
                      >
                        {s.latestRun?.family || s.filename}
                      </Typography>
                      {s.latestRun && <VerdictPill verdict={s.latestRun.verdict} />}
                    </Box>

                    <Typography
                      sx={{
                        fontSize: '11.5px',
                        color: TOKENS.textMuted,
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                        mb: 0.35,
                      }}
                    >
                      {s.filename}
                    </Typography>

                    <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}>
                      <Typography
                        sx={{
                          fontSize: '11px',
                          color: TOKENS.textDim,
                          fontFamily: hashNamed ? 'inherit' : 'monospace',
                          fontVariantNumeric: 'tabular-nums',
                        }}
                      >
                        {hashNamed ? 'Hash matches filename' : `${s.sha256.slice(0, 12)}…`} · {formatBytes(s.sizeBytes)}
                      </Typography>
                      <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.25 }}>
                        <Tooltip title="Sample details">
                          <IconButton
                            size="small"
                            aria-label={`Details for ${s.filename}`}
                            onClick={(e) => {
                              e.stopPropagation();
                              setSampleInfoModal(s);
                            }}
                            sx={{ p: 0.3 }}
                          >
                            <InfoOutlinedIcon sx={{ fontSize: 15 }} />
                          </IconButton>
                        </Tooltip>
                        <IconButton
                          size="small"
                          aria-label={`Delete ${s.filename}`}
                          onClick={(e) => {
                            e.stopPropagation();
                            void handleDeleteSample(s.id, s.filename);
                          }}
                          sx={{ p: 0.3 }}
                        >
                          <DeleteOutlineRoundedIcon sx={{ fontSize: 15 }} />
                        </IconButton>
                      </Box>
                    </Box>
                  </Box>
                );
              })}

              {filteredSamples.length > shownCount && (
                <Button
                  size="small"
                  variant="outlined"
                  onClick={() => setShownCount((c) => c + SAMPLES_PER_PAGE)}
                  sx={{ mt: 0.5 }}
                >
                  Show more ({filteredSamples.length - shownCount} remaining)
                </Button>
              )}
            </Box>
          )}
        </Box>

      </Drawer>
      <div className="sb-console">
      {error && (
        <Alert severity="error" sx={{ mb: 2 }} onClose={() => setError(null)}>
          {error}
        </Alert>
      )}

          {loadingDetail ? (
            <SkeletonLoader variant="list" />
          ) : !detail ? (

        <div className="sb-empty"><h2>Samples Sandbox</h2>
          <button onClick={()=>setVaultOpen(true)}>Browse samples</button>
          <button onClick={()=>sampleInputRef.current?.click()}>Upload sample</button>
        </div>
          ) : (
            <>

        <header className="sb-header">
          <div className="sb-top">
            <div className="sb-verdict">
              {activeRun ? <>
                <strong className={activeRun.verdict}><i/>{activeRun.verdict==='DANGEROUS'?'Malicious':activeRun.verdict==='SAFE'?'Safe':'Suspicious'}</strong>
                <span className="sb-meter" aria-hidden>{[1,2,3,4,5].map(n=><b key={n} style={{opacity:n<=filledBars?1:.2}}/>)}</span>
                <span>{activeRun.confidence>=80?'High':activeRun.confidence>=50?'Medium':'Low'} confidence, {activeRun.confidence}%</span>
              </> : 'Pending analysis'}
            </div>
            <div className="sb-actions">
              <button onClick={()=>setVaultOpen(true)} title="Browse samples (Ctrl+K)"><PanelsTopLeft size={13}/>Samples</button>
              <button disabled={uploading} onClick={()=>sampleInputRef.current?.click()} title="Upload sample"><Upload size={13}/>{uploading?'Uploading…':'Upload'}</button>
              <button className="sb-run" disabled={uploading || loadingList} onClick={openRunDialog}><Play size={12}/>Run Sandbox</button>
              {activeRun && (<>
                <button onClick={()=>setChatOpen(true)}><MessageSquare size={13}/>Chat</button>
                <button onClick={e=>setExportAnchor(e.currentTarget)}>Export <ChevronDown size={13}/></button>
                        <Menu
                          anchorEl={exportAnchor}
                          open={Boolean(exportAnchor)}
                          onClose={() => setExportAnchor(null)}
                        >
                          <MenuItem onClick={() => void handleExport('md')}>
                            <DownloadRoundedIcon sx={{ fontSize: 16, mr: 1 }} />
                            Markdown Report (.md)
                          </MenuItem>
                          <MenuItem onClick={() => void handleExport('json')}>
                            <DownloadRoundedIcon sx={{ fontSize: 16, mr: 1 }} />
                            Full Analysis (.json)
                          </MenuItem>
                        </Menu>
                      </>
                    )}

              <button className="sb-theme" aria-label="Switch website theme" title="Switch website theme" onClick={toggle}>{mode==='light'?<Moon size={15}/>:<Sun size={15}/>}</button>
            </div>
          </div>
          <h1>{activeRun?.family || detail.filename}</h1>
          <div className="sb-description">{activeRun?.familyDescription || 'Awaiting analysis.'}</div>
          <div className="sb-metadata">
            <span className="sb-filename" title={detail.filename}>{detail.filename}</span>
            {detail.runs.length > 1 && (
              <label className="sb-history">
                Run history
                <select value={activeRun?.id} onChange={event => showRun(detail.runs.find(run => run.id === event.target.value))}>
                  {detail.runs.map((run, index) => (
                    <option key={run.id} value={run.id}>
                      #{detail.runs.length - index}{index === 0 ? ' (latest)' : ''} · {formatDateShort(run.completedAt)} · {run.riskScore}/100
                    </option>
                  ))}
                </select>
              </label>
            )}
            <code title={detail.filename+' · '+detail.sha256}>{detail.sha256.slice(0,10)}…{detail.sha256.slice(-8)}</code>
            <button onClick={()=>handleCopy('SHA-256',detail.sha256)}>copy</button>
            <button className="sb-hashes" onClick={()=>setAllHashesOpen(true)}>All hashes</button>
            <span>{detail.architecture ? detail.architecture+' ' : ''}{detail.magicType}, {formatBytes(detail.sizeBytes)}</span>
            {activeRun && <>
              <span><em>Completed</em> in {activeRun.durationMs<1000?activeRun.durationMs+' ms':activeRun.durationMs<60000?(activeRun.durationMs/1000).toFixed(1)+'s':Math.floor(activeRun.durationMs/60000)+'m '+Math.floor(activeRun.durationMs%60000/1000)+'s'}</span>
              <span>Analyzed {formatDateShort(activeRun.completedAt)}</span>
              <div className="sb-tactics">{activeRun.tactics.slice(0,3).map(t=><span key={t}>{t}</span>)}
                {activeRun.tactics.length>3 && <button onClick={()=>setActiveTab(4)}>{activeRun.tactics.length-3} more</button>}
              </div>
            </>}
          </div>
          {activeRun && <nav aria-label="Report sections">
            {['Overview','Behaviour','Network','Static & code','Indicators & detection','Evidence'].map((name,i)=>{
              const n = [
                null,
                activeRun.processes.length + activeRun.fileOperations.length + activeRun.registryOperations.length + (activeRun.sandboxSignatures?.length ?? 0),
                activeRun.networkIndicators.length,
                activeRun.extractedStrings.totalExtracted,
                activeRun.yaraMatches.length + activeRun.mitreTechniques.length + activeRun.hashLookups.filter(h => h.verdict === 'malicious' || h.verdict === 'suspicious').length,
                activeRun.evidenceLedger.length,
              ][i];
              return <button key={name} aria-pressed={activeTab===i} onClick={()=>setActiveTab(i)}>{name}{n!==null && <span>{n}</span>}</button>
            })}
          </nav>}
        </header>
        <div className="sb-body">
              {!activeRun ? (
                <Box sx={{ py: 5, textAlign: 'center', borderTop: `1px solid ${TOKENS.divider}` }}>
                  <Typography sx={{ fontSize: '14px', color: TOKENS.textMuted, mb: 2 }}>
                    No analysis runs for this sample yet.
                  </Typography>
                  <Button variant="contained" startIcon={<PlayArrowRoundedIcon />} onClick={openRunDialog}>
                    Launch First Sandbox Run
                  </Button>
                </Box>
              ) : (
                <>
                  {/* TAB 0: Overview */}
                  {activeTab === 0 && (
                    <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                      <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr 1fr', md: 'repeat(4, 1fr)' }, gap: 1.5 }}>
                        <Box sx={{ p: 1.5, borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                          <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted, mb: 0.4 }}>RISK SCORE</Typography>
                          <Typography sx={{ fontSize: '22px', fontWeight: 700, color: getSeverityColor(activeRun.severity), fontVariantNumeric: 'tabular-nums', mb: 0.5 }}>
                            {activeRun.riskScore} / 100
                          </Typography>
                          <LinearProgress
                            variant="determinate"
                            value={activeRun.riskScore}
                            sx={{ height: 6, borderRadius: 3, '& .MuiLinearProgress-bar': { backgroundColor: getSeverityColor(activeRun.severity) } }}
                          />
                        </Box>
                        <Box sx={{ p: 1.5, borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                          <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted, mb: 0.4 }}>PROFILE</Typography>
                          <Typography sx={{ fontSize: '14px', fontWeight: 700 }}>{activeRun.profile}</Typography>
                          <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted }}>{activeRun.severity} severity</Typography>
                        </Box>
                        <Box sx={{ p: 1.5, borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                          <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted, mb: 0.4 }}>ENTROPY</Typography>
                          <Typography sx={{ fontSize: '15px', fontWeight: 700, fontVariantNumeric: 'tabular-nums' }}>
                            {activeRun.entropy.value} bits/B
                          </Typography>
                          <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted }}>{activeRun.entropy.classification}</Typography>
                        </Box>
                        <Box sx={{ p: 1.5, borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                          <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted, mb: 0.4 }}>EVIDENCE COVERAGE</Typography>
                          <Typography sx={{ fontSize: '15px', fontWeight: 700, fontVariantNumeric: 'tabular-nums' }}>
                            {activeRun.evidenceLedger.length} items · {activeRun.mitreTechniques.length} ATT&CK
                          </Typography>
                          <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted }}>
                            {activeRun.discussionEvents.length} analyst events
                          </Typography>
                        </Box>
                      </Box>

                      <Box sx={{ p: 1.75, borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                        <Typography sx={{ fontSize: '11.5px', fontWeight: 700, color: TOKENS.textMuted, mb: 0.5 }}>
                          EXECUTIVE ASSESSMENT
                        </Typography>
                        <Typography sx={{ fontSize: '13.5px', color: TOKENS.textPrimary, lineHeight: 1.6 }}>
                          {activeRun.executiveSummary}
                        </Typography>
                      </Box>

                      {activeRun.attachedReportSummary && (
                        <Alert
                          severity={activeRun.attachedReportSummary.hashMismatch ? 'warning' : 'info'}
                          icon={activeRun.attachedReportSummary.hashMismatch ? <WarningAmberRoundedIcon /> : <AttachFileRoundedIcon />}
                        >
                          {activeRun.attachedReportSummary.hashMismatch || activeRun.attachedReportSummary.format === 'unread'
                            ? 'Excluded report' : 'Imported report'}{' '}
                          <strong>{activeRun.attachedReportSummary.filename}</strong> ({activeRun.attachedReportSummary.format.toUpperCase()} · Task {activeRun.attachedReportSummary.taskId || 'unknown'}).
                          {activeRun.attachedReportSummary.hashMismatch && (
                            <> Target SHA-256 mismatch warning (report {activeRun.attachedReportSummary.targetSha256} vs sample {detail.sha256}).</>
                          )}
                        </Alert>
                      )}

                      {activeRun.pipelineStages && activeRun.pipelineStages.length > 0 && (
                        <Box sx={{ p: 1.5, borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                          <Typography sx={{ fontSize: '11.5px', fontWeight: 700, color: TOKENS.textMuted, mb: 1 }}>
                            ANALYSIS STAGES
                          </Typography>
                          <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr 1fr', md: 'repeat(4, 1fr)' }, gap: 1 }}>
                            {activeRun.pipelineStages.map((st, idx) => (
                              <Box key={st.key} sx={{ p: 1.1, borderRadius: '8px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                                <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', mb: 0.35 }}>
                                  <Typography sx={{ fontSize: '12px', fontWeight: 700 }}>
                                    {idx + 1}. {st.label}
                                  </Typography>
                                  <Typography sx={{ fontSize: '11px', fontFamily: 'monospace', color: st.ran ? TOKENS.verdict.SAFE.color : TOKENS.textDim }}>
                                    {st.ran ? `${st.durationMs}ms` : 'skipped'}
                                  </Typography>
                                </Box>
                                <Typography sx={{ fontSize: '11px', color: TOKENS.textMuted }}>
                                  {st.agents.join(', ')}
                                </Typography>
                              </Box>
                            ))}
                          </Box>
                        </Box>
                      )}

                      {activeRun.keyFindings && activeRun.keyFindings.length > 0 && (
                        <Box sx={{ p: 1.5, borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                          <Typography sx={{ fontSize: '12px', fontWeight: 700, color: TOKENS.textMuted, mb: 1 }}>
                            KEY FINDINGS ({activeRun.keyFindings.length})
                          </Typography>
                          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
                            {activeRun.keyFindings.map((kf, idx) => (
                              <Box key={idx} sx={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', flexWrap: 'wrap', gap: 1, pb: 0.85, borderBottom: `1px solid ${TOKENS.divider}`, '&:last-child': { borderBottom: 'none', pb: 0 } }}>
                                <Typography sx={{ fontSize: '13px', color: TOKENS.textPrimary, flex: '1 1 320px' }}>
                                  {kf.text}{' '}
                                  <span style={{ fontFamily: 'monospace', fontSize: '11.5px', color: TOKENS.primary }}>
                                    [{kf.evidenceIds.join(', ')}]
                                  </span>
                                </Typography>
                                <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, flexWrap: 'wrap' }}>
                                  <Box sx={{ px: 0.85, py: 0.2, borderRadius: '5px', border: `1px solid ${TOKENS.divider}`, fontSize: '11px', color: TOKENS.textMuted }}>
                                    {kf.basis}
                                  </Box>
                                  {kf.techniqueIds.map((tid) => (
                                    <Box key={tid} sx={{ px: 0.75, py: 0.2, borderRadius: '5px', fontFamily: 'monospace', fontSize: '11px', backgroundColor: TOKENS.cardStrong, color: TOKENS.textPrimary }}>
                                      {tid}
                                    </Box>
                                  ))}
                                </Box>
                              </Box>
                            ))}
                          </Box>
                        </Box>
                      )}

                      {activeRun.recommendations && activeRun.recommendations.length > 0 && (
                        <Box sx={{ p: 1.5, borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                          <Typography sx={{ fontSize: '12px', fontWeight: 700, color: TOKENS.textMuted, mb: 1 }}>
                            DEFENSIVE RECOMMENDATIONS ({activeRun.recommendations.length})
                          </Typography>
                          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
                            {activeRun.recommendations.map((rec, idx) => (
                              <Box key={idx} sx={{ p: 1.15, borderRadius: '8px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                                <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap', mb: 0.35 }}>
                                  <Typography sx={{ fontSize: '11px', fontWeight: 700, fontFamily: 'monospace', color: rec.priority === 'P0' ? TOKENS.verdict.DANGEROUS.color : rec.priority === 'P1' ? TOKENS.verdict.SUSPICIOUS.color : TOKENS.textMuted }}>
                                    {rec.priority}
                                  </Typography>
                                  <Typography sx={{ fontSize: '11px', textTransform: 'uppercase', color: TOKENS.textDim }}>
                                    {rec.category.replace(/_/g, ' ')}
                                  </Typography>
                                  {rec.techniqueId && (
                                    <Typography sx={{ fontSize: '11px', fontFamily: 'monospace', color: TOKENS.primary }}>
                                      {rec.techniqueId}
                                    </Typography>
                                  )}
                                </Box>
                                <Typography sx={{ fontSize: '13px', fontWeight: 600, color: TOKENS.textPrimary }}>
                                  {rec.action}
                                </Typography>
                                <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted, mt: 0.25 }}>
                                  {rec.rationale}{rec.detection ? ` · Detection: ${rec.detection}` : ''}
                                </Typography>
                              </Box>
                            ))}
                          </Box>
                        </Box>
                      )}

                      {activeRun.qaResults.length > 0 && (
                        <Box>
                          <Typography sx={{ fontSize: '13px', fontWeight: 700, mb: 1 }}>Analyst Questions</Typography>
                          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
                            {activeRun.qaResults.map((qa, i) => (
                              <Box key={i} sx={{ p: 1.5, borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                                <Typography sx={{ fontSize: '13px', fontWeight: 700, mb: 0.35 }}>{qa.question}</Typography>
                                <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted, mb: 0.35 }}>{qa.answer}</Typography>
                                <Typography sx={{ fontSize: '11.5px', fontFamily: 'monospace', color: TOKENS.primary }}>
                                  {qa.assessment} · Cited: {qa.evidenceIds.join(', ')}
                                </Typography>
                              </Box>
                            ))}
                          </Box>
                        </Box>
                      )}
                    </Box>
                  )}

                  {/* TAB 1: Behaviour */}
                  {activeTab === 1 && (() => {
                    const sigs = activeRun.sandboxSignatures ?? [];
                    const filteredSigs = sigs.filter((s) => {
                      if (behaviourView === 'all') return true;
                      if (behaviourView === 'persistence') {
                        return s.name.includes('persist') || s.techniqueIds.some((t) => t.startsWith('T1547'));
                      }
                      return s.name.includes('inject') || s.name.includes('encoded') || s.techniqueIds.some((t) => t.startsWith('T1055') || t.startsWith('T1027'));
                    });
                    return (
                      <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2.25 }}>
                        {/* Behaviour View Pills (All behaviour | Persistence | Defence evasion) */}
                        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
                          {(
                            [
                              { key: 'all', label: 'All behaviour' },
                              { key: 'persistence', label: `Persistence (${activeRun.registryOperations.length})` },
                              { key: 'defence-evasion', label: `Defence evasion (${sigs.filter((s) => s.techniqueIds.some((t) => t.startsWith('T1055') || t.startsWith('T1027'))).length})` },
                            ] as const
                          ).map((v) => (
                            <Button
                              key={v.key}
                              size="small"
                              variant={behaviourView === v.key ? 'contained' : 'outlined'}
                              onClick={() => setBehaviourView(v.key)}
                              sx={{ minWidth: 0, px: 1.35, py: 0.35, fontSize: '12px' }}
                            >
                              {v.label}
                            </Button>
                          ))}
                        </Box>

                        {behaviourView === 'all' && (
                          <Box>
                            <Typography sx={{ fontSize: '13px', fontWeight: 700, mb: 1 }}>
                              Process Tree ({activeRun.processes.length})
                            </Typography>
                            {activeRun.processes.length === 0 ? (
                              <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted }}>
                                {activeRun.sandboxProvider === 'Static only'
                                  ? 'This run used static analysis. Attach a sandbox report to view recorded processes.'
                                  : 'No process events were recorded for this run.'}
                              </Typography>
                            ) : (
                              <Box sx={{ borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, overflowX: 'auto' }}>
                                <Box sx={{ minWidth: 640 }}>
                                  <Box sx={{ display: 'grid', gridTemplateColumns: '95px 150px 1fr 95px 80px', gap: 1.5, px: 1.75, py: 1, borderBottom: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                                    <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>PID / PPID</Typography>
                                    <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>IMAGE</Typography>
                                    <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>COMMAND LINE</Typography>
                                    <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>OUTCOME</Typography>
                                    <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>EVIDENCE</Typography>
                                  </Box>
                                  {activeRun.processes.map((p, idx) => (
                                    <Box key={idx} sx={{ display: 'grid', gridTemplateColumns: '95px 150px 1fr 95px 80px', gap: 1.5, px: 1.75, py: 1.25, alignItems: 'center', borderBottom: `1px solid ${TOKENS.divider}`, '&:last-child': { borderBottom: 'none' } }}>
                                      <Typography sx={{ fontSize: '12px', fontFamily: 'monospace', fontVariantNumeric: 'tabular-nums', color: TOKENS.textMuted }}>{p.pid} / {p.ppid}</Typography>
                                      <Typography sx={{ fontSize: '12.5px', fontWeight: 700, color: p.suspicious ? TOKENS.verdict.DANGEROUS.color : TOKENS.textPrimary }}>{p.image}</Typography>
                                      <Typography sx={{ fontSize: '12px', fontFamily: 'monospace', wordBreak: 'break-all' }}>{p.commandLine}</Typography>
                                      <Typography sx={{ fontSize: '12px', fontWeight: 600, color: p.outcome === 'Blocked' ? TOKENS.verdict.DANGEROUS.color : TOKENS.textMuted }}>{p.outcome}</Typography>
                                      <Typography sx={{ fontSize: '12px', fontFamily: 'monospace', color: TOKENS.primary }}>{p.evidenceId}</Typography>
                                    </Box>
                                  ))}
                                </Box>
                              </Box>
                            )}
                          </Box>
                        )}

                        {filteredSigs.length > 0 && (
                          <Box sx={{ p: 1.5, borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                            <Typography sx={{ fontSize: '12px', fontWeight: 700, color: TOKENS.textMuted, mb: 1 }}>
                              BEHAVIORAL SANDBOX SIGNATURES ({filteredSigs.length})
                            </Typography>
                            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
                              {filteredSigs.map((sig, i) => (
                                <Box key={`${sig.name}-${i}`} sx={{ p: 1.15, borderRadius: '8px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                                  <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 1, mb: 0.35 }}>
                                    <Typography sx={{ fontSize: '12.5px', fontWeight: 700, fontFamily: 'monospace', color: sig.severity >= 8 ? TOKENS.verdict.DANGEROUS.color : TOKENS.verdict.SUSPICIOUS.color }}>
                                      {sig.name} · severity {sig.severity}/10
                                    </Typography>
                                    <Box sx={{ display: 'flex', gap: 0.6, flexWrap: 'wrap' }}>
                                      {sig.techniqueIds.map((t) => (
                                        <Typography key={t} sx={{ fontSize: '11px', fontFamily: 'monospace', px: 0.65, py: 0.15, borderRadius: '4px', backgroundColor: TOKENS.cardStrong }}>
                                          {t}
                                        </Typography>
                                      ))}
                                      <Typography sx={{ fontSize: '11px', fontFamily: 'monospace', color: TOKENS.primary }}>{sig.evidenceId}</Typography>
                                    </Box>
                                  </Box>
                                  <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted }}>{sig.description}</Typography>
                                  {sig.marks.length > 0 && (
                                    <Typography sx={{ fontSize: '11.5px', fontFamily: 'monospace', color: TOKENS.textDim, mt: 0.35 }}>
                                      Marks: {sig.marks.join(' | ')}
                                    </Typography>
                                  )}
                                </Box>
                              ))}
                            </Box>
                          </Box>
                        )}

                        <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', md: '1fr 1fr' }, gap: 1.5 }}>
                          {behaviourView !== 'persistence' && (
                            <Box sx={{ p: 1.5, borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                              <Typography sx={{ fontSize: '12px', fontWeight: 700, color: TOKENS.textMuted, mb: 1 }}>FILESYSTEM ({activeRun.fileOperations.length})</Typography>
                              {activeRun.fileOperations.length === 0 ? (
                                <Typography sx={{ fontSize: '13px', color: TOKENS.textDim }}>No filesystem drops observed.</Typography>
                              ) : (
                                activeRun.fileOperations.map((fo, i) => (
                                  <Box key={i} sx={{ mb: 1, pb: 1, borderBottom: `1px solid ${TOKENS.divider}`, '&:last-child': { borderBottom: 'none', mb: 0, pb: 0 } }}>
                                    <Typography sx={{ fontSize: '12px', fontWeight: 700, color: fo.suspicious ? TOKENS.verdict.SUSPICIOUS.color : TOKENS.textPrimary }}>
                                      {fo.action} · <span style={{ fontFamily: 'monospace' }}>{fo.path}</span>
                                    </Typography>
                                    <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted }}>{fo.details} ({fo.evidenceId})</Typography>
                                  </Box>
                                ))
                              )}
                            </Box>
                          )}

                          <Box sx={{ p: 1.5, borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                            <Typography sx={{ fontSize: '12px', fontWeight: 700, color: TOKENS.textMuted, mb: 1 }}>REGISTRY & PERSISTENCE ({activeRun.registryOperations.length})</Typography>
                            {activeRun.registryOperations.length === 0 ? (
                              <Typography sx={{ fontSize: '13px', color: TOKENS.textDim }}>No registry persistence modifications referenced.</Typography>
                            ) : (
                              activeRun.registryOperations.map((ro, i) => (
                                <Box key={i} sx={{ mb: 1, pb: 1, borderBottom: `1px solid ${TOKENS.divider}`, '&:last-child': { borderBottom: 'none', mb: 0, pb: 0 } }}>
                                  <Typography sx={{ fontSize: '12px', fontWeight: 700, color: TOKENS.verdict.DANGEROUS.color, wordBreak: 'break-all' }}>
                                    {ro.action} · <span style={{ fontFamily: 'monospace' }}>{ro.key}</span>
                                  </Typography>
                                  <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted }}>{ro.value} ({ro.evidenceId})</Typography>
                                </Box>
                              ))
                            )}
                          </Box>
                        </Box>
                      </Box>
                    );
                  })()}

                  {/* TAB 2: Network */}
                  {activeTab === 2 && (() => {
                    const domainsCount = activeRun.networkIndicators.filter((n) => n.kind === 'DOMAIN').length;
                    const ipsCount = activeRun.networkIndicators.filter((n) => n.kind === 'IP').length;
                    const urlsCount = activeRun.networkIndicators.filter((n) => n.kind === 'URL').length;
                    const susCount = activeRun.networkIndicators.filter((n) => n.verdict === 'malicious' || n.verdict === 'suspicious').length;
                    return (
                      <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                        <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr 1fr', sm: 'repeat(4, 1fr)' }, gap: 1.25 }}>
                          {[
                            { label: 'DOMAINS', value: domainsCount },
                            { label: 'IPS', value: ipsCount },
                            { label: 'URLS', value: urlsCount },
                            { label: 'SUSPICIOUS', value: susCount },
                          ].map((k) => (
                            <Box key={k.label} sx={{ p: 1.25, borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                              <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>{k.label}</Typography>
                              <Typography sx={{ fontSize: '20px', fontWeight: 700, fontVariantNumeric: 'tabular-nums' }}>{k.value}</Typography>
                            </Box>
                          ))}
                        </Box>

                        <Box>
                          <Typography sx={{ fontSize: '13px', fontWeight: 700, mb: 1 }}>
                            Extracted Network Indicators ({activeRun.networkIndicators.length})
                          </Typography>
                          {activeRun.networkIndicators.length === 0 ? (
                            <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted }}>
                              No URLs, domains, or external IPv4 callbacks extracted from this sample.
                            </Typography>
                          ) : (
                            <Box sx={{ borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, overflowX: 'auto' }}>
                              <Box sx={{ minWidth: 640 }}>
                                <Box sx={{ display: 'grid', gridTemplateColumns: '1fr 95px 105px 1fr 80px', gap: 1.5, px: 1.75, py: 1, borderBottom: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                                  <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>INDICATOR</Typography>
                                  <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>PROTOCOL</Typography>
                                  <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>REPUTATION</Typography>
                                  <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>NOTE</Typography>
                                  <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>EVIDENCE</Typography>
                                </Box>
                                {activeRun.networkIndicators.map((net, idx) => (
                                  <Box key={idx} sx={{ display: 'grid', gridTemplateColumns: '1fr 95px 105px 1fr 80px', gap: 1.5, px: 1.75, py: 1.25, alignItems: 'center', borderBottom: `1px solid ${TOKENS.divider}`, '&:last-child': { borderBottom: 'none' } }}>
                                    <Typography sx={{ fontSize: '12px', fontFamily: 'monospace', wordBreak: 'break-all' }}>{net.indicator}</Typography>
                                    <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted }}>{net.kind} · {net.protocol}</Typography>
                                    <Typography sx={{ fontSize: '12px', fontWeight: 700, color: getSeverityColor(net.verdict) }}>{net.verdict.toUpperCase()}</Typography>
                                    <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted }}>{net.note}</Typography>
                                    <Typography sx={{ fontSize: '12px', fontFamily: 'monospace', color: TOKENS.primary }}>{net.evidenceId}</Typography>
                                  </Box>
                                ))}
                              </Box>
                            </Box>
                          )}
                        </Box>
                      </Box>
                    );
                  })()}

                  {/* TAB 3: Static & code */}
                  {activeTab === 3 && (() => {
                    const sectionsList = activeRun.staticSections ?? [];
                    const importsList = activeRun.staticImports ?? [];
                    const exportsList = activeRun.staticExports ?? [];
                    const resourcesList = activeRun.embeddedResources ?? [];
                    const capEntries = Object.entries(activeRun.apiCapabilities ?? {}).sort((a, b) => b[1] - a[1]);
                    const decodedList = activeRun.decodedConfig ?? [];
                    const typedStringRows = [
                      ...activeRun.extractedStrings.urls.map((v) => ({ kind: 'urls' as const, label: 'url', value: v })),
                      ...activeRun.extractedStrings.ips.map((v) => ({ kind: 'ips' as const, label: 'ip', value: v })),
                      ...activeRun.extractedStrings.domains.map((v) => ({ kind: 'domains' as const, label: 'domain', value: v })),
                      ...activeRun.extractedStrings.commands.map((v) => ({ kind: 'commands' as const, label: 'command', value: v })),
                      ...activeRun.extractedStrings.pathsAndRegistry.map((v) => ({ kind: 'paths' as const, label: 'path / registry', value: v })),
                    ];
                    const sq = stringSearchQuery.trim().toLowerCase();
                    const filteredTypedStrings = typedStringRows.filter((row) => {
                      if (stringKindFilter !== 'all' && row.kind !== stringKindFilter) return false;
                      if (sq && !row.value.toLowerCase().includes(sq)) return false;
                      return true;
                    });
                    return (
                      <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                        {/* Binary Identity & Packer Summary */}
                        <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', md: 'repeat(3, 1fr)' }, gap: 1.5 }}>
                          <Box sx={{ p: 1.35, borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                            <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>MAGIC HEADER BYTES</Typography>
                            <Typography sx={{ fontSize: '12px', fontFamily: 'monospace', mt: 0.35, wordBreak: 'break-all' }}>
                              {activeRun.magicBytes || detail.magicBytes || '—'}
                            </Typography>
                          </Box>
                          <Box sx={{ p: 1.35, borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                            <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>ARCHITECTURE & PROVIDERS</Typography>
                            <Typography sx={{ fontSize: '12.5px', fontWeight: 600, mt: 0.35 }}>
                              {activeRun.architecture || detail.architecture || 'Platform-neutral'} · {activeRun.staticProvider || 'yara-pe-inspector'}
                            </Typography>
                          </Box>
                          <Box sx={{ p: 1.35, borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                            <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>PACKER SIGNATURE</Typography>
                            <Typography sx={{ fontSize: '12.5px', fontWeight: 700, mt: 0.35, color: activeRun.packerHint ? TOKENS.verdict.SUSPICIOUS.color : TOKENS.textPrimary }}>
                              {activeRun.packerHint ? `${activeRun.packerHint} packer detected` : 'None detected'}
                            </Typography>
                          </Box>
                        </Box>

                        {/* File Structure (Sections | Imports | Exports | Resources) */}
                        <Box sx={{ p: 1.5, borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                          <Typography sx={{ fontSize: '12px', fontWeight: 700, color: TOKENS.textMuted, mb: 1 }}>
                            FILE STRUCTURE & IMPORTS
                          </Typography>
                          <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap', mb: 1.5 }}>
                            {(
                              [
                                { key: 'sections', label: `Sections (${sectionsList.length})` },
                                { key: 'imports', label: `Imports (${importsList.length})` },
                                { key: 'exports', label: `Exports (${exportsList.length})` },
                                { key: 'resources', label: `Resources (${resourcesList.length})` },
                              ] as const
                            ).map((t) => (
                              <Button
                                key={t.key}
                                size="small"
                                variant={structureTab === t.key ? 'contained' : 'outlined'}
                                onClick={() => setStructureTab(t.key)}
                                sx={{ minWidth: 0, px: 1.25, py: 0.3, fontSize: '11.5px' }}
                              >
                                {t.label}
                              </Button>
                            ))}
                          </Box>

                          {structureTab === 'sections' && (
                            sectionsList.length === 0 ? (
                              <Typography sx={{ fontSize: '13px', color: TOKENS.textDim }}>No PE/ELF sections for this file type.</Typography>
                            ) : (
                              <Box sx={{ borderRadius: '8px', border: `1px solid ${TOKENS.divider}`, overflowX: 'auto' }}>
                                <Box sx={{ minWidth: 540 }}>
                                  <Box sx={{ display: 'grid', gridTemplateColumns: '90px 100px 95px 80px 1fr', gap: 1, px: 1.25, py: 0.75, borderBottom: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                                    <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>SECTION</Typography>
                                    <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>VADDR</Typography>
                                    <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>SIZE</Typography>
                                    <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>ENTROPY</Typography>
                                    <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>CHARACTERISTICS</Typography>
                                  </Box>
                                  {sectionsList.map((sec) => (
                                    <Box key={sec.name} sx={{ display: 'grid', gridTemplateColumns: '90px 100px 95px 80px 1fr', gap: 1, px: 1.25, py: 0.85, borderBottom: `1px solid ${TOKENS.divider}`, '&:last-child': { borderBottom: 'none' } }}>
                                      <Typography sx={{ fontSize: '12px', fontFamily: 'monospace', fontWeight: 700, color: sec.suspicious ? TOKENS.verdict.DANGEROUS.color : TOKENS.textPrimary }}>{sec.name}</Typography>
                                      <Typography sx={{ fontSize: '12px', fontFamily: 'monospace', color: TOKENS.textMuted }}>{sec.virtualAddress}</Typography>
                                      <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted }}>{formatBytes(sec.rawSize)}</Typography>
                                      <Typography sx={{ fontSize: '12px', fontFamily: 'monospace', color: sec.entropy >= 7.1 ? TOKENS.verdict.DANGEROUS.color : TOKENS.textPrimary }}>{sec.entropy.toFixed(2)}</Typography>
                                      <Typography sx={{ fontSize: '11.5px', fontFamily: 'monospace', color: TOKENS.textMuted }}>{sec.characteristics}</Typography>
                                    </Box>
                                  ))}
                                </Box>
                              </Box>
                            )
                          )}

                          {structureTab === 'imports' && (
                            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.25 }}>
                              {importsList.length === 0 ? (
                                <Typography sx={{ fontSize: '13px', color: TOKENS.textDim }}>No high-risk PE/script API imports matched.</Typography>
                              ) : (
                                <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', sm: '1fr 1fr' }, gap: 0.85 }}>
                                  {importsList.map((imp, idx) => (
                                    <Box
                                      key={`${imp.dll}-${imp.function}-${idx}`}
                                      sx={{
                                        display: 'flex',
                                        alignItems: 'center',
                                        justifyContent: 'space-between',
                                        px: 1.25,
                                        py: 0.75,
                                        borderRadius: '8px',
                                        border: `1px solid ${TOKENS.divider}`,
                                      }}
                                    >
                                      <Typography sx={{ fontSize: '12px', fontFamily: 'monospace' }}>
                                        {imp.dll}!<strong>{imp.function}</strong>
                                      </Typography>
                                      <Typography sx={{ fontSize: '11px', fontWeight: 700, color: getSeverityColor(imp.risk) }}>
                                        {imp.risk}
                                      </Typography>
                                    </Box>
                                  ))}
                                </Box>
                              )}
                              {capEntries.length > 0 && (
                                <Box>
                                  <Typography sx={{ fontSize: '11.5px', fontWeight: 700, color: TOKENS.textMuted, mb: 0.6 }}>
                                    WHAT THE IMPORTS CAN DO
                                  </Typography>
                                  <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 0.75 }}>
                                    {capEntries.map(([cap, cnt]) => (
                                      <Typography key={cap} sx={{ fontSize: '11.5px', fontFamily: 'monospace', px: 1, py: 0.3, borderRadius: '6px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                                        {cap.replace(/_/g, ' ')} ×{cnt}
                                      </Typography>
                                    ))}
                                  </Box>
                                </Box>
                              )}
                            </Box>
                          )}

                          {structureTab === 'exports' && (
                            exportsList.length === 0 ? (
                              <Typography sx={{ fontSize: '13px', color: TOKENS.textDim }}>No exported symbols found.</Typography>
                            ) : (
                              <Box sx={{ borderRadius: '8px', border: `1px solid ${TOKENS.divider}`, overflowX: 'auto' }}>
                                {exportsList.map((ex) => (
                                  <Box key={`${ex.ordinal}-${ex.name}`} sx={{ display: 'grid', gridTemplateColumns: '1fr 80px 110px', gap: 1, px: 1.25, py: 0.85, borderBottom: `1px solid ${TOKENS.divider}`, '&:last-child': { borderBottom: 'none' } }}>
                                    <Typography sx={{ fontSize: '12px', fontFamily: 'monospace', fontWeight: 600 }}>{ex.name}</Typography>
                                    <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted }}>ord {ex.ordinal}</Typography>
                                    <Typography sx={{ fontSize: '12px', fontFamily: 'monospace', color: TOKENS.textMuted }}>{ex.rva}</Typography>
                                  </Box>
                                ))}
                              </Box>
                            )
                          )}

                          {structureTab === 'resources' && (
                            resourcesList.length === 0 ? (
                              <Typography sx={{ fontSize: '13px', color: TOKENS.textDim }}>No embedded resources extracted.</Typography>
                            ) : (
                              <Box sx={{ borderRadius: '8px', border: `1px solid ${TOKENS.divider}`, overflowX: 'auto' }}>
                                {resourcesList.map((r, i) => (
                                  <Box key={i} sx={{ display: 'grid', gridTemplateColumns: '100px 90px 80px 70px 1fr', gap: 1, px: 1.25, py: 0.85, borderBottom: `1px solid ${TOKENS.divider}`, '&:last-child': { borderBottom: 'none' } }}>
                                    <Typography sx={{ fontSize: '12px', fontFamily: 'monospace', color: r.carved ? TOKENS.verdict.DANGEROUS.color : TOKENS.textPrimary }}>
                                      {r.type}{r.carved ? ' (carved)' : ''}
                                    </Typography>
                                    <Typography sx={{ fontSize: '12px', fontFamily: 'monospace', color: TOKENS.textMuted }}>{r.location}</Typography>
                                    <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted }}>{formatBytes(r.size)}</Typography>
                                    <Typography sx={{ fontSize: '12px', fontFamily: 'monospace' }}>{r.entropy.toFixed(2)}</Typography>
                                    <Typography sx={{ fontSize: '11.5px', fontFamily: 'monospace', color: TOKENS.textDim }}>{r.sha256.slice(0, 20)}…</Typography>
                                  </Box>
                                ))}
                              </Box>
                            )
                          )}
                        </Box>

                        {/* Decoded Strings & Configuration */}
                        {decodedList.length > 0 && (
                          <Box sx={{ p: 1.5, borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                            <Typography sx={{ fontSize: '12px', fontWeight: 700, color: TOKENS.textMuted, mb: 1 }}>
                              DECODED STRINGS & CONFIGURATION ({decodedList.length})
                            </Typography>
                            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.85 }}>
                              {decodedList.map((cfg, idx) => (
                                <Box key={`${cfg.key}-${idx}`} sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', md: '160px 1fr 220px' }, gap: 1, p: 1, borderRadius: '8px', border: `1px solid ${TOKENS.divider}`, alignItems: 'center' }}>
                                  <Typography sx={{ fontSize: '12px', fontWeight: 700, fontFamily: 'monospace' }}>{cfg.key}</Typography>
                                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, minWidth: 0 }}>
                                    <Typography sx={{ fontSize: '12px', fontFamily: 'monospace', color: TOKENS.verdict.SUSPICIOUS.color, wordBreak: 'break-all' }}>{cfg.value}</Typography>
                                    <IconButton size="small" onClick={() => handleCopy(cfg.key, cfg.value)} sx={{ p: 0.25 }}>
                                      <ContentCopyRoundedIcon sx={{ fontSize: 13 }} />
                                    </IconButton>
                                  </Box>
                                  <Typography sx={{ fontSize: '11.5px', color: TOKENS.textMuted }}>
                                    {cfg.howObtained} [{cfg.evidenceIds.join(', ')}]
                                  </Typography>
                                </Box>
                              ))}
                            </Box>
                          </Box>
                        )}

                        {/* Call Map (Tree & List) */}
                        <CallMapPanel callMap={activeRun.callMap} />

                        {/* Searchable & Kind-Filterable Strings */}
                        <Box sx={{ p: 1.5, borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                          <Typography sx={{ fontSize: '12px', fontWeight: 700, color: TOKENS.textMuted, mb: 1 }}>
                            STRINGS BY KIND ({typedStringRows.length} typed · {activeRun.extractedStrings.totalExtracted} printable)
                          </Typography>
                          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap', mb: 1.25 }}>
                            <TextField
                              size="small"
                              placeholder="Search extracted strings..."
                              value={stringSearchQuery}
                              onChange={(e) => setStringSearchQuery(e.target.value)}
                              InputProps={{
                                startAdornment: (
                                  <InputAdornment position="start">
                                    <SearchRoundedIcon sx={{ fontSize: 16, color: TOKENS.textMuted }} />
                                  </InputAdornment>
                                ),
                              }}
                              sx={{ minWidth: 220 }}
                            />
                            {(
                              [
                                { key: 'all', label: `All (${typedStringRows.length})` },
                                { key: 'urls', label: `URLs (${activeRun.extractedStrings.urls.length})` },
                                { key: 'ips', label: `IPs (${activeRun.extractedStrings.ips.length})` },
                                { key: 'domains', label: `Domains (${activeRun.extractedStrings.domains.length})` },
                                { key: 'commands', label: `Commands (${activeRun.extractedStrings.commands.length})` },
                                { key: 'paths', label: `Paths (${activeRun.extractedStrings.pathsAndRegistry.length})` },
                              ] as const
                            ).map((f) => (
                              <Button
                                key={f.key}
                                size="small"
                                variant={stringKindFilter === f.key ? 'contained' : 'outlined'}
                                onClick={() => setStringKindFilter(f.key)}
                                sx={{ minWidth: 0, px: 1, py: 0.25, fontSize: '11px' }}
                              >
                                {f.label}
                              </Button>
                            ))}
                          </Box>
                          {filteredTypedStrings.length > 0 && (
                            <Box sx={{ mb: 1.25, maxHeight: 190, overflowY: 'auto', borderRadius: '8px', border: `1px solid ${TOKENS.divider}` }}>
                              {filteredTypedStrings.map((row, idx) => (
                                <Box key={idx} sx={{ display: 'grid', gridTemplateColumns: '110px 1fr', gap: 1, px: 1.25, py: 0.65, borderBottom: `1px solid ${TOKENS.divider}`, '&:last-child': { borderBottom: 'none' } }}>
                                  <Typography sx={{ fontSize: '11px', fontFamily: 'monospace', color: TOKENS.textMuted }}>{row.label}</Typography>
                                  <Typography sx={{ fontSize: '12px', fontFamily: 'monospace', color: TOKENS.primary, wordBreak: 'break-all' }}>{row.value}</Typography>
                                </Box>
                              ))}
                            </Box>
                          )}
                          <Box component="pre" sx={{ m: 0, p: 1.25, maxHeight: 200, overflow: 'auto', borderRadius: '8px', backgroundColor: TOKENS.cardSubtle, fontSize: '11.5px', fontFamily: 'monospace', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
                            {activeRun.extractedStrings.printableSample
                              .filter((line) => !sq || line.toLowerCase().includes(sq))
                              .join('\n') || '(No printable strings matched)'}
                          </Box>
                        </Box>

                        <Box sx={{ p: 1.5, borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                          <Typography sx={{ fontSize: '12px', fontWeight: 700, color: TOKENS.textMuted, mb: 0.75 }}>
                            HEX / ASCII HEADER PREVIEW (FIRST 256 BYTES)
                          </Typography>
                          <Box component="pre" sx={{ m: 0, p: 1.25, overflowX: 'auto', borderRadius: '8px', backgroundColor: TOKENS.cardSubtle, fontSize: '11.5px', fontFamily: 'monospace' }}>
                            {activeRun.hexPreview.join('\n') || '(Empty)'}
                          </Box>
                        </Box>
                      </Box>
                    );
                  })()}

                  {/* TAB 4: Indicators & detection */}
                  {activeTab === 4 && (
                    <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                      <Box sx={{ p: 1.5, borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                        <Typography sx={{ fontSize: '12px', fontWeight: 700, color: TOKENS.textMuted, mb: 1 }}>
                          HASH REPUTATION ({activeRun.hashLookups.length})
                        </Typography>
                        {activeRun.hashLookups.map((h) => (
                          <Box key={h.algorithm} sx={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 1, pb: 0.75, mb: 0.75, borderBottom: `1px solid ${TOKENS.divider}`, '&:last-child': { borderBottom: 'none', pb: 0, mb: 0 } }}>
                            <Box>
                              <Typography sx={{ fontSize: '12px', fontWeight: 700 }}>{h.algorithm}: <span style={{ fontFamily: 'monospace', fontWeight: 500 }}>{h.hash}</span></Typography>
                              <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted }}>{h.note}</Typography>
                            </Box>
                            <Typography sx={{ fontSize: '12px', fontWeight: 700, color: getSeverityColor(h.verdict) }}>{h.verdict.toUpperCase()}</Typography>
                          </Box>
                        ))}
                      </Box>

                      <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', md: '1fr 1fr' }, gap: 1.5 }}>
                        <Box sx={{ p: 1.5, borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                          <Typography sx={{ fontSize: '12px', fontWeight: 700, color: TOKENS.textMuted, mb: 1 }}>RULES THAT FIRED — YARA ({activeRun.yaraMatches.length})</Typography>
                          {activeRun.yaraMatches.length === 0 ? (
                            <Typography sx={{ fontSize: '13px', color: TOKENS.textDim }}>No local YARA matches.</Typography>
                          ) : (
                            activeRun.yaraMatches.map((m) => (
                              <Box key={m.rule} sx={{ mb: 1, pb: 1, borderBottom: `1px solid ${TOKENS.divider}`, '&:last-child': { borderBottom: 'none', mb: 0, pb: 0 } }}>
                                <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1, flexWrap: 'wrap' }}>
                                  <Typography sx={{ fontSize: '13px', fontWeight: 700, color: getSeverityColor(m.severity) }}>
                                    {m.rule} · {m.severity.toUpperCase()}
                                  </Typography>
                                  {m.matchedBy && (
                                    <Typography sx={{ fontSize: '11px', fontFamily: 'monospace', color: TOKENS.verdict.SAFE.color }}>
                                      {m.matchedBy.map(method => ({
                                        strings: 'String match', sha256: 'SHA-256 match', YARA: 'YARA rule match',
                                      }[method] ?? method)).join(' · ')}
                                    </Typography>
                                  )}
                                </Box>
                                <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted }}>{m.description}</Typography>
                                {m.sampleMatchDetail && (
                                  <Typography sx={{ fontSize: '11.5px', fontFamily: 'monospace', color: TOKENS.textDim, mt: 0.35 }}>
                                    {m.sampleMatchDetail}
                                  </Typography>
                                )}
                              </Box>
                            ))
                          )}
                        </Box>

                        <Box sx={{ p: 1.5, borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                          <Typography sx={{ fontSize: '12px', fontWeight: 700, color: TOKENS.textMuted, mb: 1 }}>MITRE ATT&CK ({activeRun.mitreTechniques.length})</Typography>
                          {activeRun.mitreTechniques.length === 0 ? (
                            <Typography sx={{ fontSize: '13px', color: TOKENS.textDim }}>No ATT&CK techniques mapped.</Typography>
                          ) : (
                            activeRun.mitreTechniques.map((t) => (
                              <Box key={t.id} sx={{ mb: 0.85, pb: 0.85, borderBottom: `1px solid ${TOKENS.divider}`, '&:last-child': { borderBottom: 'none', mb: 0, pb: 0 } }}>
                                <Typography sx={{ fontSize: '13px', fontWeight: 700 }}>{t.id} · {t.name}</Typography>
                                <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted }}>{t.tactic} — {t.reason} [{t.evidenceId}]</Typography>
                              </Box>
                            ))
                          )}
                        </Box>
                      </Box>

                      <GeneratedRulesPanel rules={activeRun.generatedRules} onCopy={handleCopy} />

                      <StixGraphPanel bundle={activeRun.stixBundle} onCopy={handleCopy} />
                    </Box>
                  )}


          {activeTab===5 && <ReportEvidence key={activeRun.id} run={activeRun} canCompare={!!compareCandidateRuns.length}
            onCompare={()=>{setCompareRunId(compareCandidateRuns[0]?.id || '');setCompareOpen(true);}}/>}
                </>
              )}

        </div>
            </>
          )}

      </div>
      {/* All Hashes Dialog */}
      <Dialog open={allHashesOpen} onClose={() => setAllHashesOpen(false)} maxWidth="sm" fullWidth>
        <DialogTitle sx={{ fontWeight: 700 }}>Cryptographic Hashes & Header</DialogTitle>
        <DialogContent dividers sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
          {detail &&
            (
              [
                ['SHA-256', detail.sha256],
                ['SHA-512', detail.sha512 || '—'],
                ['SHA-1', detail.sha1],
                ['MD5', detail.md5],
                ['Magic Bytes', detail.magicBytes || '—'],
              ] as const
            ).map(([alg, val]) => (
              <Box key={alg} sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}>
                <Box sx={{ minWidth: 0 }}>
                  <Typography sx={{ fontSize: '11.5px', fontWeight: 700, color: TOKENS.textMuted }}>{alg}</Typography>
                  <Typography sx={{ fontSize: '12.5px', fontFamily: 'monospace', wordBreak: 'break-all' }}>{val}</Typography>
                </Box>
                <IconButton size="small" onClick={() => handleCopy(alg, val)}>
                  <ContentCopyRoundedIcon sx={{ fontSize: 16 }} />
                </IconButton>
              </Box>
            ))}
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setAllHashesOpen(false)}>Close</Button>
        </DialogActions>
      </Dialog>

      {/* Sample Details Modal */}
      <Dialog open={Boolean(sampleInfoModal)} onClose={() => setSampleInfoModal(null)} maxWidth="sm" fullWidth>
        <DialogTitle sx={{ fontWeight: 700 }}>Sample Details</DialogTitle>
        <DialogContent dividers sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
          {sampleInfoModal && (
            <>
              <Box>
                <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>FILENAME</Typography>
                <Typography sx={{ fontSize: '13.5px', fontWeight: 600 }}>{sampleInfoModal.filename}</Typography>
              </Box>
              <Box>
                <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>SHA-256</Typography>
                <Typography sx={{ fontSize: '12px', fontFamily: 'monospace', wordBreak: 'break-all' }}>{sampleInfoModal.sha256}</Typography>
              </Box>
              {sampleInfoModal.sha512 && (
                <Box>
                  <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>SHA-512</Typography>
                  <Typography sx={{ fontSize: '12px', fontFamily: 'monospace', wordBreak: 'break-all' }}>{sampleInfoModal.sha512}</Typography>
                </Box>
              )}
              <Box>
                <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>MD5</Typography>
                <Typography sx={{ fontSize: '12px', fontFamily: 'monospace', wordBreak: 'break-all' }}>{sampleInfoModal.md5}</Typography>
              </Box>
              <Box sx={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 1.5 }}>
                <Box>
                  <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>SIZE & ENTROPY</Typography>
                  <Typography sx={{ fontSize: '12.5px' }}>{formatBytes(sampleInfoModal.sizeBytes)} · {sampleInfoModal.entropy} bits/B</Typography>
                </Box>
                <Box>
                  <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>MIME TYPE</Typography>
                  <Typography sx={{ fontSize: '12.5px' }}>{sampleInfoModal.mimeType}</Typography>
                </Box>
              </Box>
              <Box sx={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 1.5 }}>
                <Box>
                  <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>FORMAT</Typography>
                  <Typography sx={{ fontSize: '12.5px' }}>{sampleInfoModal.magicType}</Typography>
                </Box>
                <Box>
                  <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>UPLOADED</Typography>
                  <Typography sx={{ fontSize: '12.5px' }}>{formatDateShort(sampleInfoModal.uploadedAt)}</Typography>
                </Box>
              </Box>
            </>
          )}
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setSampleInfoModal(null)}>Close</Button>
          {sampleInfoModal && (
            <Button
              variant="contained"
              onClick={() => {
                const target = sampleInfoModal;
                setSampleInfoModal(null);
                handleSelectSample(target.id);
              }}
            >
              Inspect Sample
            </Button>
          )}
        </DialogActions>
      </Dialog>

      {/* Compare With Another Run Dialog (RunDiffView) */}
      <Dialog open={compareOpen} onClose={() => setCompareOpen(false)} maxWidth="md" fullWidth>
        <DialogTitle sx={{ fontWeight: 700 }}>Compare Sandbox Runs</DialogTitle>
        <DialogContent dividers>
          {activeRun && comparedRun ? (() => {
            const addedMitre = activeRun.mitreTechniques.filter(
              (t) => !comparedRun.mitreTechniques.some((o) => o.id === t.id)
            );
            const removedMitre = comparedRun.mitreTechniques.filter(
              (t) => !activeRun.mitreTechniques.some((o) => o.id === t.id)
            );
            const addedYara = activeRun.yaraMatches.filter(
              (y) => !comparedRun.yaraMatches.some((o) => o.rule === y.rule)
            );
            const scoreDelta = activeRun.riskScore - comparedRun.riskScore;
            return (
              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                <FormControl size="small" fullWidth>
                  <InputLabel>Compare against run</InputLabel>
                  <Select
                    label="Compare against run"
                    value={comparedRun.id}
                    onChange={(e) => setCompareRunId(String(e.target.value))}
                  >
                    {compareCandidateRuns.map((r) => (
                      <MenuItem key={r.id} value={r.id}>
                        {r.profile} · {r.verdict} ({r.riskScore}/100) · {formatDateShort(r.completedAt)}
                      </MenuItem>
                    ))}
                  </Select>
                </FormControl>

                <Box sx={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 2 }}>
                  {[activeRun, comparedRun].map((run, idx) => (
                    <Box key={run.id} sx={{ p: 1.5, borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                      <Typography sx={{ fontSize: '11.5px', fontWeight: 700, color: TOKENS.textMuted, mb: 0.4 }}>
                        {idx === 0 ? 'CURRENT RUN' : 'COMPARISON RUN'} · {run.profile}
                      </Typography>
                      <Typography sx={{ fontSize: '16px', fontWeight: 700, color: getSeverityColor(run.verdict) }}>
                        {run.verdict} ({run.riskScore}/100 · {run.confidence}%)
                      </Typography>
                      <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted, mt: 0.5 }}>
                        {run.yaraMatches.length} YARA · {run.processes.length} processes · {run.networkIndicators.length} network IOCs · {run.evidenceLedger.length} evidence items
                      </Typography>
                    </Box>
                  ))}
                </Box>

                <Box sx={{ p: 1.5, borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                  <Typography sx={{ fontSize: '12px', fontWeight: 700, color: TOKENS.textMuted, mb: 0.75 }}>
                    RUN DIFF SUMMARY
                  </Typography>
                  <Typography sx={{ fontSize: '12.5px', mb: 0.4 }}>
                    Risk score delta: <strong>{scoreDelta >= 0 ? `+${scoreDelta}` : scoreDelta}</strong> pts · Verdict:{' '}
                    {activeRun.verdict === comparedRun.verdict
                      ? `Unchanged (${activeRun.verdict})`
                      : `${comparedRun.verdict} → ${activeRun.verdict}`}
                  </Typography>
                  <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted, mb: 0.4 }}>
                    New MITRE techniques in current run:{' '}
                    {addedMitre.length > 0 ? addedMitre.map((t) => t.id).join(', ') : 'None'}
                  </Typography>
                  <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted, mb: 0.4 }}>
                    MITRE techniques absent vs comparison:{' '}
                    {removedMitre.length > 0 ? removedMitre.map((t) => t.id).join(', ') : 'None'}
                  </Typography>
                  <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted }}>
                    New YARA matches:{' '}
                    {addedYara.length > 0 ? addedYara.map((y) => y.rule).join(', ') : 'None'}
                  </Typography>
                </Box>
              </Box>
            );
          })() : (
            <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted }}>
              Run another sandbox profile on this sample to compare results side-by-side.
            </Typography>
          )}
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setCompareOpen(false)}>Close</Button>
        </DialogActions>
      </Dialog>

      {/* Analyst Follow-Up Chat Drawer */}
      <Drawer
        anchor="right"
        open={chatOpen}
        onClose={() => setChatOpen(false)}
        PaperProps={{ sx: { width: { xs: '100%', sm: 420 }, p: 2.5, display: 'flex', flexDirection: 'column', gap: 2 } }}
      >
        <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <Box>
            <Typography variant="h6">Analyst Follow-Up</Typography>
            <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted }}>
              Ask evidence-backed questions about {activeRun?.family || detail?.filename}
            </Typography>
          </Box>
          <IconButton onClick={() => setChatOpen(false)} aria-label="Close chat">
            <CloseRoundedIcon />
          </IconButton>
        </Box>
        <Divider />

        <Box sx={{ flex: 1, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 1.25 }}>
          {chatHistory.length === 0 ? (
            <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted }}>
              Ask about network C2 callbacks, registry persistence, API imports, or YARA matches.
            </Typography>
          ) : (
            chatHistory.map((item, idx) => (
              <Box key={idx} sx={{ p: 1.35, borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                <Typography sx={{ fontSize: '12.5px', fontWeight: 700, mb: 0.4 }}>{item.question}</Typography>
                <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted, mb: 0.4 }}>{item.answer}</Typography>
                <Typography sx={{ fontSize: '11px', fontFamily: 'monospace', color: TOKENS.primary }}>
                  {item.assessment} · {item.evidenceIds.join(', ')}
                </Typography>
              </Box>
            ))
          )}
        </Box>

        <Box sx={{ display: 'flex', gap: 1 }}>
          <TextField
            size="small"
            fullWidth
            placeholder="Ask about persistence, network, or APIs..."
            value={chatInput}
            onChange={(e) => setChatInput(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && void handleSendChatQuestion()}
          />
          <Button
            variant="contained"
            disabled={chatLoading || !chatInput.trim()}
            onClick={() => void handleSendChatQuestion()}
            sx={{ minWidth: 44, px: 1.5 }}
          >
            <SendRoundedIcon sx={{ fontSize: 18 }} />
          </Button>
        </Box>
      </Drawer>

      {/* Run Sandbox Dialog (Multi-Agent Malware Analysis Advanced workflow + Report Format Proposal) */}
      <Dialog open={runDialogOpen} onClose={closeRunDialog} maxWidth="sm" fullWidth>
        <DialogTitle sx={{ fontWeight: 700 }}>Start Sandbox Analysis</DialogTitle>
        <DialogContent dividers sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
          <Box>
            <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted }}>Target sample</Typography>
            <Typography sx={{ fontSize: '14px', fontWeight: 700 }}>{detail?.filename}</Typography>
            <Typography sx={{ fontSize: '11.5px', fontFamily: 'monospace', color: TOKENS.textDim }}>
              SHA-256: {detail?.sha256}
            </Typography>
          </Box>

          {(() => {
            const advCount = advancedChoicesCount({
              staticProvider,
              sandboxProvider,
              profileChanged: runProfile !== (activeRun?.profile || 'windows-10-x64'),
              questions: questionsFromText(questionsText),
              attachedReport: attachedReport !== null,
            });
            return (
              <>
                <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted }}>
                  {advCount === 0
                    ? 'The Python backend checks file contents, hashes and local rules. It does not execute the sample.'
                    : `The analysis runs with ${advCount === 1 ? '1 custom choice' : `${advCount} custom choices`} configured under Advanced.`}
                </Typography>

                <Box>
                  <Button
                    size="small"
                    variant="text"
                    onClick={() => setAdvancedOpen((v) => !v)}
                    startIcon={
                      <ChevronRightRoundedIcon
                        sx={{
                          fontSize: 18,
                          transform: advancedOpen ? 'rotate(90deg)' : 'rotate(0deg)',
                          transition: 'transform 140ms ease',
                        }}
                      />
                    }
                    sx={{ p: 0, minWidth: 0, fontWeight: 700, color: TOKENS.textPrimary }}
                  >
                    Advanced{advCount > 0 ? ` · ${advCount} set` : ''}
                  </Button>
                  <Typography sx={{ fontSize: '11.5px', color: TOKENS.textMuted, pl: 3 }}>
                    Providers, environment profile, analyst questions, and external sandbox reports.
                  </Typography>
                </Box>
              </>
            );
          })()}

          <Collapse in={advancedOpen}>
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2, pl: 1.5, pt: 0.5 }}>
              <FormControl fullWidth size="small">
                <InputLabel>Static provider</InputLabel>
                <Select
                  label="Static provider"
                  value={staticProvider}
                  onChange={(e) => setStaticProvider(String(e.target.value))}
                >
                  <MenuItem value="">Inherit from settings</MenuItem>
                  <MenuItem value="yara-pe-inspector">YARA + PE Import Inspector</MenuItem>
                  <MenuItem value="entropy-string-scanner">Entropy & String Extractor</MenuItem>
                </Select>
              </FormControl>

              <Box>
                <FormControl fullWidth size="small" disabled={Boolean(attachedReport)}>
                  <InputLabel>Sandbox provider</InputLabel>
                  <Select
                    label="Sandbox provider"
                    value={sandboxProvider}
                    onChange={(e) => setSandboxProvider(String(e.target.value))}
                  >
                    <MenuItem value="">Inherit from settings</MenuItem>
                    <MenuItem value="isolated-win10">Isolated Windows 10 VM</MenuItem>
                    <MenuItem value="isolated-ubuntu22">Isolated Ubuntu 22.04 VM</MenuItem>
                    <MenuItem value="script-detonation">Script & HTML Detonation Engine</MenuItem>
                  </Select>
                </FormControl>
                {attachedReport && (
                  <Typography sx={{ fontSize: '11.5px', color: TOKENS.textMuted, mt: 0.5 }}>
                    Sandbox: upload (from the attached report)
                  </Typography>
                )}
              </Box>

              <FormControl fullWidth size="small">
                <InputLabel>Sandbox Environment Profile</InputLabel>
                <Select
                  label="Sandbox Environment Profile"
                  value={runProfile}
                  onChange={(e) => setRunProfile(e.target.value as SandboxProfile)}
                >
                  {(profiles.length
                    ? profiles
                    : [
                        { id: 'windows-10-x64', label: 'Windows 10 x64 Sandbox', description: '' },
                        { id: 'ubuntu-22-lts', label: 'Ubuntu 22.04 LTS Sandbox', description: '' },
                        { id: 'script-detonation', label: 'Script & HTML Detonation', description: '' },
                        { id: 'static-triage', label: 'Static Triage Only', description: '' },
                      ]
                  ).map((p) => (
                    <MenuItem key={p.id} value={p.id}>
                      {p.label}
                    </MenuItem>
                  ))}
                </Select>
              </FormControl>

              <Box>
                <TextField
                  label="Questions for this run"
                  multiline
                  minRows={3}
                  fullWidth
                  placeholder="One question per line, e.g. What is the C2 address?"
                  value={questionsText}
                  onChange={(e) => setQuestionsText(e.target.value)}
                />
                <Typography sx={{ fontSize: '11.5px', color: TOKENS.textMuted, mt: 0.5 }}>
                  Each line is answered deterministically from run evidence (CONFIRMED, SUSPECTED, or NOT_OBSERVED).
                </Typography>
              </Box>

              <Divider />

              <Box>
                <Typography sx={{ fontSize: '12.5px', fontWeight: 700, mb: 0.5 }}>
                  Attach sandbox report (.json or .json.gz)
                </Typography>
                <input
                  ref={reportInputRef}
                  type="file"
                  accept=".json,.json.gz,application/json,application/gzip"
                  style={{ display: 'none' }}
                  onChange={(e) => void handleAttachReportFile(e.target.files?.[0])}
                />
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
                  <Button
                    variant="outlined"
                    size="small"
                    startIcon={<AttachFileRoundedIcon />}
                    disabled={attachingReport}
                    onClick={() => reportInputRef.current?.click()}
                  >
                    {attachingReport ? 'Uploading…' : 'Choose a report file'}
                  </Button>
                  {attachedReport && (
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.6 }}>
                      {attachedReport.hashMismatch || attachedReport.format === 'unread'
                        ? <WarningAmberRoundedIcon sx={{ fontSize: 16, color: TOKENS.verdict.SUSPICIOUS.color }} />
                        : <CheckCircleOutlineRoundedIcon sx={{ fontSize: 16, color: TOKENS.verdict.SAFE.color }} />}
                      <Typography sx={{ fontSize: '12px' }}>
                        {attachedReport.format} · task {attachedReport.taskId} ({attachedReport.signatureCount} sigs)
                      </Typography>
                    </Box>
                  )}
                </Box>

                {attachedReport && attachedReport.format === 'unread' && (
                  <Alert severity="warning" sx={{ mt: 1.25 }}>
                    {attachedReport.warning || 'Map the report fields before running analysis to include this report.'}
                  </Alert>
                )}

                {attachedReport &&
                  attachedReport.format !== 'unread' &&
                  attachedReport.hashMismatch &&
                  attachedReport.warning && (
                    <Alert severity="error" sx={{ mt: 1.25 }}>
                      {attachedReport.warning}
                    </Alert>
                  )}

                {attachedReport?.proposal && (
                  <Box
                    sx={{
                      mt: 1.5,
                      p: 1.5,
                      borderRadius: '10px',
                      border: `1px solid ${TOKENS.divider}`,
                      backgroundColor: TOKENS.cardSubtle,
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 1,
                    }}
                  >
                    <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted }}>
                      Proposed format declaration read from the report shape. Nothing is applied until an analyst accepts it.
                    </Typography>
                    {shownProposalFields(attachedReport.proposal).map(([name, field]) => (
                      <Box key={name}>
                        <Typography sx={{ fontSize: '12px', fontFamily: 'monospace' }}>
                          <strong>{name}</strong>: {typeof field.value === 'string' ? field.value : JSON.stringify(field.value)}
                        </Typography>
                        <Typography sx={{ fontSize: '11px', color: TOKENS.textDim }}>
                          {field.confidence} confidence · {field.evidence.join('; ')}
                        </Typography>
                      </Box>
                    ))}
                    {attachedReport.proposal.notes?.map((n) => (
                      <Typography key={n} sx={{ fontSize: '11.5px', color: TOKENS.textMuted }}>
                        {n}
                      </Typography>
                    ))}
                    {attachedReport.proposal.declaration && (user?.is_cert || user?.is_admin) ? (
                      <>
                        <TextField
                          label="Format declaration JSON (editable before accepting)"
                          multiline
                          minRows={6}
                          fullWidth
                          value={proposalText}
                          onChange={(e) => setProposalText(e.target.value)}
                          InputProps={{ sx: { fontFamily: 'monospace', fontSize: '11.5px' } }}
                        />
                        {proposalError && <Alert severity="error">{proposalError}</Alert>}
                        <Button
                          size="small"
                          variant="outlined"
                          disabled={acceptingProposal}
                          onClick={() => void handleAcceptProposal()}
                          sx={{ alignSelf: 'flex-start' }}
                        >
                          {acceptingProposal ? 'Applying…' : 'Accept this declaration'}
                        </Button>
                      </>
                    ) : (
                      <Typography sx={{ fontSize: '11.5px', color: TOKENS.textMuted }}>
                        CERT / Admin role required to accept format declarations.
                      </Typography>
                    )}
                  </Box>
                )}
              </Box>
            </Box>
          </Collapse>
        </DialogContent>
        {runError && <Alert severity="error" sx={{ mx: 3, mt: 1.5 }}>{runError}</Alert>}
        <DialogActions sx={{ px: 3, py: 2 }}>
          <Button onClick={closeRunDialog} disabled={runningAnalysis}>Cancel</Button>
          <Button
            variant="contained"
            startIcon={<PlayArrowRoundedIcon />}
            disabled={!detail || runningAnalysis || attachingReport || acceptingProposal || loadingDetail}
            onClick={() => void handleStartDetonation()}
          >
            {runningAnalysis ? 'Running Sandbox…' : 'Start Analysis'}
          </Button>
        </DialogActions>
      </Dialog>

      <RestMappingDialog open={restMappingOpen} onClose={() => setRestMappingOpen(false)} />
    </Box>
  );
};
