import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import {
  Alert,
  Box,
  Button,
  CircularProgress,
  IconButton,
  LinearProgress,
  Tab,
  Tabs,
  TextField,
  Tooltip,
  Typography,
  useTheme,
} from '@mui/material';
import ShieldOutlinedIcon from '@mui/icons-material/ShieldOutlined';
import AutoAwesomeOutlinedIcon from '@mui/icons-material/AutoAwesomeOutlined';
import TuneOutlinedIcon from '@mui/icons-material/TuneOutlined';
import CloseIcon from '@mui/icons-material/Close';
import ImageOutlinedIcon from '@mui/icons-material/ImageOutlined';
import EmailOutlinedIcon from '@mui/icons-material/EmailOutlined';
import LinkRoundedIcon from '@mui/icons-material/LinkRounded';
import DescriptionOutlinedIcon from '@mui/icons-material/DescriptionOutlined';
import SmsOutlinedIcon from '@mui/icons-material/SmsOutlined';
import CodeRoundedIcon from '@mui/icons-material/CodeRounded';
import ChatOutlinedIcon from '@mui/icons-material/ChatOutlined';
import BoltRoundedIcon from '@mui/icons-material/BoltRounded';
import StorageOutlinedIcon from '@mui/icons-material/StorageOutlined';
import LayersOutlinedIcon from '@mui/icons-material/LayersOutlined';
import MemoryOutlinedIcon from '@mui/icons-material/MemoryOutlined';
import AccessTimeRoundedIcon from '@mui/icons-material/AccessTimeRounded';
import AttachFileRoundedIcon from '@mui/icons-material/AttachFileRounded';
import WarningAmberRoundedIcon from '@mui/icons-material/WarningAmberRounded';
import CheckCircleOutlineRoundedIcon from '@mui/icons-material/CheckCircleOutlineRounded';
import HelpOutlineRoundedIcon from '@mui/icons-material/HelpOutlineRounded';
import ExpandMoreRoundedIcon from '@mui/icons-material/ExpandMoreRounded';
import ContentCopyRoundedIcon from '@mui/icons-material/ContentCopyRounded';
import CheckRoundedIcon from '@mui/icons-material/CheckRounded';
import { api } from '../api/client';
import {
  chatMultipart,
  extractApiError,
  imageCheckFile,
  multimodalCheck,
  optimizeImageForUpload,
  parseRateLimitError,
  postMultipartResilient,
  textCheck,
  urlCheck,
} from '../api/multimodalApi';
import { EngineSettingsDialog } from '../components/EngineSettingsDialog';
import { SendMatrixIcon } from '../components/SendMatrixIcon';
import { getThreatSummary, type ThreatAnalyticsData, ThreatAnalyticsChart } from '../components/ThreatAnalyticsChart';
import { useAuth } from '../context/AuthContext';
import type { Verdict } from '../types';

type Mode = 'emails' | 'urls' | 'text' | 'sms' | 'script' | 'images' | 'chat';

interface Provider {
  id: string;
  label: string;
  configured: boolean;
  byoConfigured?: boolean;
  serverConfigured?: boolean;
  keySource?: 'byo' | 'server' | 'none';
  apiKeyHint?: string;
  baseUrl?: string;
  defaultModel: string;
  models: string[];
  supportsImages: boolean;
  visionModels?: string[];
  external: boolean;
  reason?: string;
}

interface FusionMetrics {
  fused_prob: number;
  label: 0 | 1;
  text: number | null;
  url: number | null;
  img: number | null;
  ocr: number | null;
}

interface DetectionResult {
  provider: string;
  model: string;
  mode: string;
  verdict: Verdict;
  label?: 0 | 1 | 'phishing' | 'benign' | 'malware' | 'inconclusive';
  reports?: ThreatAnalyticsData['reports'];
  score?: number;
  confidence?: number;
  phishing_score?: number;
  probs?: {
    safe?: number;
    benign?: number;
    suspicious?: number;
    phishing?: number;
    malware?: number;
  };
  model_contributions?: ThreatAnalyticsData['model_contributions'];
  latency_ms?: number;
  explanation?: string;
  explanation_source?: string;
  explanation_warning?: string;
  summary: string;
  signals: string[];
  recommendations: string[];
  limitations: string[];
  fusion?: FusionMetrics;
  ocr?: { text: string | null; duration_ms: number | null; error?: string };
  ocr_text?: string | null;
  ocr_duration_ms?: number | null;
  url?: string | null;
  extracted_url?: string | null;
  dataset_match?: {
    matched: boolean;
    id?: string;
    type?: string;
    ground_truth?: 'phishing' | 'benign';
    split?: string;
    source: string | null;
    category: string | null;
  };
}

const MODES: { id: Mode; label: string; placeholder: string; title: string; subtitle: string }[] = [
  {
    id: 'text',
    label: 'Text',
    title: 'Text Analysis',
    subtitle: 'Evaluate pasted messages for social engineering tactics and extracted links.',
    placeholder: 'Enter any suspicious message or text...',
  },
  {
    id: 'sms',
    label: 'SMS',
    title: 'SMS / Smishing Analysis',
    subtitle: 'Check short text alerts for urgent delivery, banking, or account-lock lures.',
    placeholder: 'Enter any SMS message or verification text...',
  },
  {
    id: 'emails',
    label: 'Emails',
    title: 'Email Analysis',
    subtitle: 'Analyze sender domain, subject line, body content, and embedded URLs for phishing lures.',
    placeholder: 'Paste email body or headers to analyze...',
  },
  {
    id: 'urls',
    label: 'URLs',
    title: 'URL Analysis',
    subtitle: 'Inspect links for domain spoofing, suspicious patterns, and reputation intelligence.',
    placeholder: 'Enter any suspicious URL to check for phishing...',
  },
  {
    id: 'script',
    label: 'Script',
    title: 'Script Inspection',
    subtitle: 'Inspect scripts statically for obfuscation, encoded PowerShell, or downloader chains.',
    placeholder: 'Paste any script or code snippet to analyze statically (never executed)...',
  },
  {
    id: 'images',
    label: 'Images',
    title: 'Screenshot & Image OCR',
    subtitle: 'Extract text with Tesseract OCR, detect embedded URLs, and inspect screenshots.',
    placeholder: 'Add optional context for this screenshot or image...',
  },
  {
    id: 'chat',
    label: 'Chat',
    title: 'Multimodal Triage',
    subtitle: 'Combine message text or questions with an optional screenshot for fused analysis.',
    placeholder: 'Ask anything about phishing, suspicious content, or upload a screenshot...',
  },
];

const LOCAL_PROVIDER: Provider = {
  id: 'local',
  label: 'Local Multimodal Fusion',
  configured: true,
  defaultModel: 'OCR + URL + Heuristics',
  models: ['OCR + URL + Heuristics'],
  supportsImages: true,
  visionModels: ['OCR + URL + Heuristics'],
  external: false,
};

const IMAGE_TYPES = ['image/png', 'image/jpeg', 'image/webp', 'image/gif'];
const MAX_IMAGE_BYTES = 24 * 1024 * 1024;

const PROVIDER_META: Record<string, { badge: string; icon: React.ReactNode }> = {
  local: { badge: 'OCR + Fusion', icon: <ShieldOutlinedIcon /> },
  gemini: { badge: 'Server AI', icon: <AutoAwesomeOutlinedIcon /> },
  openai: { badge: 'Server AI', icon: <MemoryOutlinedIcon /> },
  groq: { badge: 'Server AI', icon: <BoltRoundedIcon /> },
  openrouter: { badge: 'Catalog', icon: <LayersOutlinedIcon /> },
  ollama: { badge: 'Self-hosted', icon: <StorageOutlinedIcon /> },
};

export function explanationPreview(raw: unknown) {
  // Some older provider responses contain a long Markdown tutorial or a cut-off list.
  // Preserve the original response in the raw view, and render only plain text here.
  if (typeof raw !== 'string') return { text: '', shortened: false };
  const text = raw
    .replace(/<think>[\s\S]*?(?:<\/think>|$)/gi, '')
    .replace(/^\s*#{1,6}\s+/gm, '')
    .replace(/\*\*(.*?)\*\*|__(.*?)__|`([^`]+)`/g, '$1$2$3')
    .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
    .replace(/^\s*[-*]\s*$/gm, '')
    .replace(/^\s*[-*]\s+/gm, '• ')
    .trim();
  if (text.length <= 600 && !/\n\s*[-*•]\s*$/.test(raw)) return { text, shortened: false };
  const sentences = text.split(/(?<=[.!?])\s+/);
  const preview: string[] = [];
  for (const sentence of sentences) {
    if (/\b(?:since you asked|embedded instructions|your prompt|the system prompt)\b/i.test(sentence)) break;
    if (preview.length === 3 || preview.join(' ').length + sentence.length > 600) break;
    if (/[.!?]$/.test(sentence)) preview.push(sentence);
  }
  return { text: preview.join(' '), shortened: true };
}

function buildConfidenceBars(res: DetectionResult): Array<{ label: string; pct: number; color: string }> {
  const { score } = getThreatSummary(res);
  if (score === null) return [];
  const malware = res.probs?.malware ?? 0;
  const phishingRaw = res.probs?.phishing ?? Math.max(0, score / 100 - malware);
  const benignRaw =
    typeof res.probs?.benign === 'number'
      ? res.probs.benign
      : typeof res.probs?.safe === 'number'
        ? res.probs.safe
        : Math.max(0, 1 - phishingRaw - malware);

  const rows: Array<{ label: string; pct: number; color: string }> = [
    {
      label: 'Benign',
      pct: Math.round(Math.max(0, Math.min(1, benignRaw)) * 1000) / 10,
      color: '#10b981',
    },
    {
      label: 'Phishing',
      pct: Math.round(Math.max(0, Math.min(1, phishingRaw)) * 1000) / 10,
      color: '#ef4444',
    },
  ];

  if (typeof res.probs?.malware === 'number') {
    rows.push({
      label: 'Malware',
      pct: Math.round(Math.max(0, Math.min(1, res.probs.malware)) * 1000) / 10,
      color: '#a855f7',
    });
  }

  return rows;
}

export const DetectionPage: React.FC = () => {
  const theme = useTheme();
  const isDark = theme.palette.mode === 'dark';
  const location = useLocation();
  const navigate = useNavigate();
  const { refreshSubmissions } = useAuth();
  const [mode, setMode] = useState<Mode>('emails');
  const [inputs, setInputs] = useState<Record<Mode, string>>({
    emails: '',
    urls: '',
    text: '',
    sms: '',
    script: '',
    images: '',
    chat: '',
  });
  const [emailSender, setEmailSender] = useState('');
  const [emailSubject, setEmailSubject] = useState('');
  const [legitimateDomain, setLegitimateDomain] = useState('');
  const [legitimateUrl, setLegitimateUrl] = useState('');
  const [showDomainCompare, setShowDomainCompare] = useState(false);

  const [providers, setProviders] = useState<Provider[]>([LOCAL_PROVIDER]);
  const [ocrEnabled, setOcrEnabled] = useState(true);
  const [providerId, setProviderId] = useState(() => localStorage.getItem('detection_provider') || 'local');
  const [model, setModel] = useState(
    () => localStorage.getItem('detection_model') || LOCAL_PROVIDER.defaultModel
  );

  const [engineOpen, setEngineOpen] = useState(false);
  const [providerError, setProviderError] = useState('');
  const [verification, setVerification] = useState<{
    key: string;
    message: string;
    success: boolean;
  } | null>(null);

  const [filesByMode, setFilesByMode] = useState<Record<Mode, File | null>>({
    emails: null,
    urls: null,
    text: null,
    sms: null,
    script: null,
    images: null,
    chat: null,
  });
  const [preview, setPreview] = useState('');
  const [loading, setLoading] = useState(false);
  const [cooldownSeconds, setCooldownSeconds] = useState(0);
  const [error, setError] = useState('');
  const [resultsByMode, setResultsByMode] = useState<Record<Mode, DetectionResult | null>>({
    emails: null,
    urls: null,
    text: null,
    sms: null,
    script: null,
    images: null,
    chat: null,
  });
  const [copied, setCopied] = useState(false);
  const [ocrCopied, setOcrCopied] = useState(false);
  const [rawJsonOpen, setRawJsonOpen] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const chatFileInputRef = useRef<HTMLInputElement>(null);
  const handledPrefillRef = useRef<string | null>(null);

  const file = filesByMode[mode];
  const setFile = useCallback(
    (next: File | null) => {
      setFilesByMode((prev) => ({ ...prev, [mode]: next }));
    },
    [mode]
  );

  const result = resultsByMode[mode];
  const setResult = useCallback(
    (next: DetectionResult | null) => {
      setResultsByMode((prev) => ({ ...prev, [mode]: next }));
    },
    [mode]
  );

  useEffect(() => {
    if (cooldownSeconds <= 0) return;
    const timer = setInterval(() => {
      setCooldownSeconds((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => clearInterval(timer);
  }, [cooldownSeconds]);

  const provider =
    providers.find((p) => p.id === providerId) || {
      ...LOCAL_PROVIDER,
      id: providerId,
      label: providerId,
      configured: false,
      external: true,
      supportsImages: false,
    };

  const text = inputs[mode];
  const needsImage = mode === 'images';
  const withImage = (mode === 'images' || mode === 'chat') && Boolean(file);
  const canUseImage =
    provider.id === 'local'
      ? ocrEnabled
      : provider.supportsImages &&
        (!provider.visionModels?.length || provider.visionModels.includes(model) || provider.keySource === 'byo');
  const hasEmailMeta = mode === 'emails' && Boolean(emailSender.trim() || emailSubject.trim());
  const canAnalyze =
    !loading &&
    cooldownSeconds <= 0 &&
    provider.configured &&
    (needsImage ? Boolean(file) : Boolean(text.trim()) || hasEmailMeta || withImage) &&
    (!withImage || canUseImage);

  const loadProviders = async () => {
    try {
      const { data } = await api.get<{
        providers: Provider[];
        ocr_enabled?: boolean;
      }>('/multimodal/providers');
      const nextList = [LOCAL_PROVIDER, ...data.providers.filter((p) => p.id !== 'local')];
      setProviders(nextList);
      setOcrEnabled(data.ocr_enabled ?? true);

      // Clean up legacy preset model IDs stored from earlier sessions
      const storedProvider = localStorage.getItem('detection_provider');
      const storedModel = localStorage.getItem('detection_model');
      const matched = nextList.find((p) => p.id === storedProvider);
      if (!matched || !matched.configured) {
        const firstReady = nextList.find((p) => p.id !== 'local' && p.configured) || LOCAL_PROVIDER;
        setProviderId(firstReady.id);
        setModel(firstReady.defaultModel);
        localStorage.setItem('detection_provider', firstReady.id);
        localStorage.setItem('detection_model', firstReady.defaultModel);
      } else if (storedModel === 'gemini-2.5-flash' || storedModel === 'gemini-3.5-flash-lite') {
        setModel(matched.defaultModel);
        localStorage.setItem('detection_model', matched.defaultModel);
      }
      setProviderError('');
    } catch {
      setProviders([LOCAL_PROVIDER]);
      setProviderError('Server AI engine status unavailable. Local Multimodal Fusion remains active.');
    }
  };

  useEffect(() => {
    void loadProviders();
  }, []);

  useEffect(() => {
    if (!file) {
      setPreview('');
      return;
    }
    const url = URL.createObjectURL(file);
    setPreview(url);
    return () => URL.revokeObjectURL(url);
  }, [file]);

  const activeMode = useMemo(() => MODES.find((item) => item.id === mode)!, [mode]);

  const chooseFile = (candidate?: File) => {
    if (!candidate) return;
    if (!IMAGE_TYPES.includes(candidate.type)) {
      setError('Choose a PNG, JPEG, WebP, or GIF image.');
      return;
    }
    if (candidate.size > MAX_IMAGE_BYTES) {
      setError('Image must be 24 MB or smaller.');
      return;
    }
    setError('');
    setFile(candidate);
  };

  const runAnalysisFor = useCallback(
    async (targetMode: Mode, targetText: string, targetFile: File | null) => {
      setLoading(true);
      setError('');
      setResultsByMode((prev) => ({ ...prev, [targetMode]: null }));
      setCopied(false);
      setOcrCopied(false);

      try {
        const usePreparedFile =
          (targetMode === 'images' || targetMode === 'chat') && Boolean(targetFile)
            ? await optimizeImageForUpload(targetFile!)
            : null;

        if (providerId === 'local') {
          if (targetMode === 'urls') {
            const { data } = await urlCheck<DetectionResult>(targetText.trim(), {
              legitimateDomain: legitimateDomain.trim(),
              legitimateUrl: legitimateUrl.trim(),
            });
            setResultsByMode((prev) => ({ ...prev, [targetMode]: data }));
          } else if (targetMode === 'images' && usePreparedFile) {
            if (targetText.trim()) {
              const { data } = await multimodalCheck<DetectionResult>({
                text: targetText.trim(),
                file: usePreparedFile,
              });
              setResultsByMode((prev) => ({ ...prev, [targetMode]: data }));
            } else {
              const { data } = await imageCheckFile<DetectionResult>(usePreparedFile);
              setResultsByMode((prev) => ({ ...prev, [targetMode]: data }));
            }
          } else if (targetMode === 'chat') {
            const { data } = await chatMultipart<DetectionResult>(targetText, usePreparedFile);
            setResultsByMode((prev) => ({ ...prev, [targetMode]: data }));
          } else {
            const { data } = await textCheck<DetectionResult>(
              targetText,
              targetMode,
              targetMode === 'emails'
                ? {
                    senderAddress: emailSender.trim(),
                    subject: emailSubject.trim(),
                  }
                : undefined
            );
            setResultsByMode((prev) => ({ ...prev, [targetMode]: data }));
          }
          void refreshSubmissions();
        } else {
          const submit = (engine: string) => postMultipartResilient<DetectionResult>(
            '/multimodal/analyze',
            () => {
              const form = new FormData();
              form.append('provider', engine);
              form.append('model', model);
              form.append('mode', targetMode);
              form.append('query', targetText);
              if (targetMode === 'emails') {
                if (emailSender.trim()) form.append('senderAddress', emailSender.trim());
                if (emailSubject.trim()) form.append('subject', emailSubject.trim());
              }
              if (legitimateDomain.trim()) form.append('legitimateDomain', legitimateDomain.trim());
              if (legitimateUrl.trim()) form.append('legitimateUrl', legitimateUrl.trim());
              if (usePreparedFile) form.append('file', usePreparedFile);
              return form;
            },
            'api'
          );
          const { data } = await submit(providerId).catch(async (err: unknown) => {
            // Older Python servers fail the whole request if the explanation fails.
            const warning = extractApiError(err);
            if (!warning.startsWith('Provider request failed.')) throw err;
            const local = await submit('local');
            local.data.explanation_warning = warning;
            return local;
          });
          setVerification(data.explanation_warning || !data.explanation ? null : {
            key: `${providerId}:${model}`,
            message: 'Engine verified during this session.',
            success: true,
          });
          setResultsByMode((prev) => ({ ...prev, [targetMode]: data }));
          void refreshSubmissions();
        }
      } catch (err: unknown) {
        const rateLimit = parseRateLimitError(err);
        if (rateLimit) {
          setCooldownSeconds(rateLimit.cooldownSeconds);
          setError(`${rateLimit.detail} Retry in ${rateLimit.cooldownSeconds}s.`);
        } else {
          setError(extractApiError(err));
        }
      } finally {
        setLoading(false);
      }
    },
    [emailSender, emailSubject, legitimateDomain, legitimateUrl, model, providerId, refreshSubmissions]
  );

  // Support prefill + auto-run handoff from Dataset Explorer ("Test in Scanner")
  useEffect(() => {
    const navState = location.state as {
      prefillMode?: Mode;
      prefillQuery?: string;
      autoRun?: boolean;
    } | null;
    if (!navState?.prefillQuery) return;
    const key = `${navState.prefillMode || 'text'}:${navState.prefillQuery}`;
    if (handledPrefillRef.current === key) return;
    handledPrefillRef.current = key;

    const targetMode: Mode = MODES.some((m) => m.id === navState.prefillMode)
      ? (navState.prefillMode as Mode)
      : 'text';
    setMode(targetMode);
    setInputs((prev) => ({ ...prev, [targetMode]: navState.prefillQuery || '' }));
    setFilesByMode((prev) => ({ ...prev, [targetMode]: null }));

    if (navState.autoRun && cooldownSeconds <= 0) {
      void runAnalysisFor(targetMode, navState.prefillQuery, null);
    }
    navigate(location.pathname, { replace: true, state: null });
  }, [location.pathname, location.state, navigate, cooldownSeconds, runAnalysisFor]);

  const analyze = async () => {
    if (!canAnalyze) return;
    await runAnalysisFor(mode, text, file);
  };

  const clear = () => {
    setInputs((prev) => ({ ...prev, [mode]: '' }));
    if (mode === 'emails') {
      setEmailSender('');
      setEmailSubject('');
    }
    if (mode === 'urls') {
      setLegitimateDomain('');
      setLegitimateUrl('');
    }
    setFile(null);
    setResult(null);
    setError('');
    if (fileInputRef.current) fileInputRef.current.value = '';
    if (chatFileInputRef.current) chatFileInputRef.current.value = '';
  };

  const handleInputKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (e.key !== 'Enter') return;
    if ((e.ctrlKey || e.metaKey) && canAnalyze) {
      e.preventDefault();
      void analyze();
      return;
    }
    const isSingleLineEnter = mode === 'urls' || mode === 'sms' || mode === 'text' || mode === 'chat';
    if (isSingleLineEnter && !e.shiftKey) {
      e.preventDefault();
      if (canAnalyze) void analyze();
    }
  };

  const openEngine = () => {
    setEngineOpen(true);
    void loadProviders();
  };

  const handleActivateEngine = (nextId: string, nextModel: string, verifiedMessage?: string) => {
    setProviderId(nextId);
    setModel(nextModel);
    localStorage.setItem('detection_provider', nextId);
    localStorage.setItem('detection_model', nextModel);
    if (verifiedMessage) {
      setVerification({
        key: `${nextId}:${nextModel}`,
        message: verifiedMessage,
        success: true,
      });
    } else if (nextId === 'local') {
      setVerification(null);
    }
    setResult(null);
    setError('');
  };

  return (
    <Box sx={{ maxWidth: 1120, mx: 'auto', display: 'grid', gap: 3 }}>
      <Box
        sx={{
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          gap: 2,
          flexWrap: 'wrap',
        }}
      >
        <Box sx={{ display: 'flex', gap: 2, alignItems: 'center' }}>
          <ShieldOutlinedIcon sx={{ color: 'primary.main', fontSize: 36 }} />
          <Box>
            <Typography variant="h4" sx={{ fontWeight: 750 }}>
              Multimodal Threat Detection
            </Typography>
            <Typography color="text.secondary">
              Inspect emails, URLs, SMS, scripts, and screenshots using OCR extraction and multimodal fusion.
            </Typography>
          </Box>
        </Box>
        <Box sx={{ display: 'flex', gap: 1.5, alignItems: 'center', flexWrap: 'wrap' }}>
          <Button
            variant="outlined"
            startIcon={<CodeRoundedIcon />}
            onClick={() => navigate('/docs')}
            sx={{ whiteSpace: 'nowrap', flexShrink: 0 }}
          >
            API Docs
          </Button>
        </Box>
      </Box>

      {cooldownSeconds > 0 && (
        <Alert severity="warning">
          Provider rate limit cooldown active. Analysis will resume in {cooldownSeconds}s.
        </Alert>
      )}

      {providerError && <Alert severity="warning">{providerError}</Alert>}

      <Box className="glass-card" sx={{ p: { xs: 2, md: 3 }, borderRadius: 4 }}>
        <Box
          sx={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: 1.5,
            p: 1.5,
            border: '1px solid var(--g-accent-border)',
            borderRadius: 2.5,
            background: 'var(--g-accent-soft)',
          }}
        >
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
            <AutoAwesomeOutlinedIcon color="primary" fontSize="small" />
            <Typography variant="body2" fontWeight={700}>
              {provider.label}
            </Typography>
            <Typography variant="body2" color="text.secondary" aria-hidden="true">
              ·
            </Typography>
            <Typography variant="body2" color="text.secondary">
              {model}
            </Typography>
            <Typography variant="body2" color="text.secondary" aria-hidden="true">
              ·
            </Typography>
            <Typography
              variant="body2"
              color={provider.configured ? 'success.main' : 'text.secondary'}
              fontWeight={600}
            >
              {providerId === 'local'
                ? 'OCR + Fusion Ready'
                : provider.configured
                  ? provider.keySource === 'byo'
                    ? `BYO Key (${provider.apiKeyHint || 'Saved'})`
                    : verification?.key === `${providerId}:${model}`
                      ? verification.success
                        ? 'Verified'
                        : 'Check failed'
                      : 'Server Configured'
                  : 'Not configured'}
            </Typography>
          </Box>
          <Button
            variant="outlined"
            size="small"
            startIcon={<TuneOutlinedIcon />}
            onClick={openEngine}
            sx={{ whiteSpace: 'nowrap' }}
          >
            Switch Engine
          </Button>
        </Box>

        <Tabs
          value={mode}
          onChange={(_, value: Mode) => {
            setMode(value);
            setError('');
          }}
          variant="scrollable"
          scrollButtons="auto"
          aria-label="Detection mode"
          sx={{ mt: 2, mb: 2.5, borderBottom: '1px solid var(--g-divider)' }}
        >
          {MODES.map((item) => {
            const tabIcon =
              item.id === 'emails' ? (
                <EmailOutlinedIcon fontSize="small" />
              ) : item.id === 'urls' ? (
                <LinkRoundedIcon fontSize="small" />
              ) : item.id === 'text' ? (
                <DescriptionOutlinedIcon fontSize="small" />
              ) : item.id === 'sms' ? (
                <SmsOutlinedIcon fontSize="small" />
              ) : item.id === 'script' ? (
                <CodeRoundedIcon fontSize="small" />
              ) : item.id === 'images' ? (
                <ImageOutlinedIcon fontSize="small" />
              ) : (
                <ChatOutlinedIcon fontSize="small" />
              );
            return (
              <Tab
                key={item.id}
                value={item.id}
                icon={tabIcon}
                iconPosition="start"
                label={item.label}
                sx={{ whiteSpace: 'nowrap', minHeight: 44 }}
              />
            );
          })}
        </Tabs>

        {provider.external && (
          <Alert severity="info" sx={{ mb: 2 }}>
            Analyzing sends the entered content{withImage ? ' and selected image' : ''} to{' '}
            {provider.label} on the server alongside local OCR and URL fusion.
          </Alert>
        )}
        {withImage && !canUseImage && (
          <Alert severity="warning" sx={{ mb: 2 }}>
            The selected model does not support images. Choose Local Multimodal Fusion or a vision-capable AI model.
          </Alert>
        )}

        <Box sx={{ display: 'grid', gap: 2 }}>
          <Box
            sx={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'flex-start',
              gap: 2,
              flexWrap: 'wrap',
            }}
          >
            <Box>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                {mode === 'emails' && <EmailOutlinedIcon color="primary" />}
                {mode === 'urls' && <LinkRoundedIcon color="primary" />}
                {mode === 'text' && <DescriptionOutlinedIcon color="primary" />}
                {mode === 'sms' && <SmsOutlinedIcon color="primary" />}
                {mode === 'script' && <CodeRoundedIcon color="primary" />}
                {mode === 'images' && <ImageOutlinedIcon color="primary" />}
                {mode === 'chat' && <ChatOutlinedIcon color="primary" />}
                <Typography variant="h6" fontWeight={700}>
                  {activeMode.title}
                </Typography>
              </Box>
              <Typography variant="body2" color="text.secondary">
                {activeMode.subtitle}
              </Typography>
            </Box>
          </Box>

          {mode === 'chat' && file && preview && (
            <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1.5 }}>
              <Box sx={{ position: 'relative', display: 'inline-block' }}>
                <Box
                  component="img"
                  src={preview}
                  alt={file.name}
                  sx={{
                    width: 76,
                    height: 76,
                    objectFit: 'cover',
                    borderRadius: 2.5,
                    border: '1px solid var(--g-card-border)',
                  }}
                />
                <IconButton
                  size="small"
                  aria-label="Remove attached screenshot"
                  onClick={() => setFile(null)}
                  sx={{
                    position: 'absolute',
                    top: -8,
                    right: -8,
                    width: 22,
                    height: 22,
                    bgcolor: 'background.paper',
                    border: '1px solid var(--g-card-border)',
                    '&:hover': { bgcolor: 'error.main', color: '#fff' },
                  }}
                >
                  <CloseIcon sx={{ fontSize: 13 }} />
                </IconButton>
              </Box>
            </Box>
          )}

          {mode !== 'images' ? (
            <Box sx={{ display: 'grid', gap: 1.5 }}>
              {mode === 'emails' && (
                <Box
                  sx={{
                    display: 'grid',
                    gridTemplateColumns: { xs: '1fr', sm: '1fr 1fr' },
                    gap: 1.5,
                  }}
                >
                  <TextField
                    size="small"
                    fullWidth
                    label="Sender Address"
                    placeholder="security@company-support.com"
                    value={emailSender}
                    onChange={(e) => setEmailSender(e.target.value)}
                    onKeyDown={handleInputKeyDown}
                    inputProps={{ 'aria-label': 'Sender Address' }}
                  />
                  <TextField
                    size="small"
                    fullWidth
                    label="Subject"
                    placeholder="Action Required: Verify your account"
                    value={emailSubject}
                    onChange={(e) => setEmailSubject(e.target.value)}
                    onKeyDown={handleInputKeyDown}
                    inputProps={{ 'aria-label': 'Email Subject' }}
                  />
                </Box>
              )}
              <Box
                sx={{
                  display: 'flex',
                  alignItems: 'flex-start',
                  gap: 1.5,
                  px: { xs: 1.5, sm: 2 },
                  py: { xs: 1.25, sm: 1.5 },
                  borderRadius: 3.5,
                  border: '1px solid var(--g-input-border)',
                  background: 'var(--g-input-bg)',
                  transition: 'border-color 150ms ease, box-shadow 150ms ease',
                  '&:focus-within': {
                    borderColor: 'var(--g-accent)',
                    boxShadow: '0 0 0 2px var(--g-input-focus)',
                  },
                }}
              >
                <Box
                  aria-hidden="true"
                  sx={{
                    width: 34,
                    height: 34,
                    borderRadius: '50%',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    flexShrink: 0,
                    mt: 0.25,
                    background: 'var(--g-card-subtle)',
                    border: '1px solid var(--g-card-border)',
                    color: 'primary.main',
                  }}
                >
                  {mode === 'emails' && <EmailOutlinedIcon fontSize="small" />}
                  {mode === 'urls' && <LinkRoundedIcon fontSize="small" />}
                  {mode === 'text' && <DescriptionOutlinedIcon fontSize="small" />}
                  {mode === 'sms' && <SmsOutlinedIcon fontSize="small" />}
                  {mode === 'script' && <CodeRoundedIcon fontSize="small" />}
                  {mode === 'chat' && <ChatOutlinedIcon fontSize="small" />}
                </Box>

                <TextField
                  variant="standard"
                  multiline={mode !== 'urls'}
                  minRows={mode === 'urls' ? 1 : mode === 'emails' || mode === 'script' ? 3 : 2}
                  maxRows={9}
                  fullWidth
                  placeholder={activeMode.placeholder}
                  value={text}
                  onChange={(e) => {
                    setInputs((prev) => ({ ...prev, [mode]: e.target.value }));
                  }}
                  onKeyDown={handleInputKeyDown}
                  inputProps={{
                    'aria-label': `${activeMode.label} input`,
                  }}
                  InputProps={{
                    disableUnderline: true,
                    sx: {
                      fontSize: '0.96rem',
                      lineHeight: 1.6,
                      py: 0.5,
                    },
                  }}
                />

                <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexShrink: 0, alignSelf: 'flex-end', pb: 0.25 }}>
                  {(text.trim() || hasEmailMeta || file || result) && (
                    <Tooltip title="Clear input & results">
                      <span>
                        <IconButton
                          size="small"
                          onClick={clear}
                          disabled={loading}
                          aria-label="Clear"
                          sx={{
                            width: 34,
                            height: 34,
                            border: '1px solid var(--g-card-border)',
                            background: 'var(--g-card-subtle)',
                          }}
                        >
                          <CloseIcon fontSize="small" />
                        </IconButton>
                      </span>
                    </Tooltip>
                  )}

                  {mode === 'chat' && (
                    <Tooltip title="Attach screenshot (max 24 MB)">
                      <span>
                        <input
                          ref={chatFileInputRef}
                          type="file"
                          hidden
                          accept="image/png,image/jpeg,image/webp,image/gif"
                          onChange={(e) => {
                            chooseFile(e.target.files?.[0]);
                            e.target.value = '';
                          }}
                        />
                        <IconButton
                          size="small"
                          onClick={() => chatFileInputRef.current?.click()}
                          aria-label="Attach screenshot"
                          sx={{
                            width: 34,
                            height: 34,
                            border: '1px solid var(--g-card-border)',
                            background: 'var(--g-card-subtle)',
                          }}
                        >
                          <AttachFileRoundedIcon fontSize="small" />
                        </IconButton>
                      </span>
                    </Tooltip>
                  )}

                  {cooldownSeconds > 0 ? (
                    <Button
                      variant="outlined"
                      color="warning"
                      size="small"
                      disabled
                      startIcon={<AccessTimeRoundedIcon />}
                      sx={{
                        height: 36,
                        minWidth: 74,
                        whiteSpace: 'nowrap',
                        fontVariantNumeric: 'tabular-nums',
                      }}
                    >
                      {cooldownSeconds}s
                    </Button>
                  ) : (
                    <Tooltip title={canAnalyze ? 'Analyze (Enter)' : 'Enter content to analyze'}>
                      <span>
                        <Button
                          variant="contained"
                          onClick={analyze}
                          disabled={!canAnalyze}
                          aria-label="Analyze"
                          sx={{
                            minWidth: 40,
                            width: 40,
                            height: 36,
                            p: 0,
                            borderRadius: 2,
                          }}
                        >
                          {loading ? (
                            <CircularProgress size={16} color="inherit" />
                          ) : (
                            <SendMatrixIcon size={18} />
                          )}
                        </Button>
                      </span>
                    </Tooltip>
                  )}
                </Box>
              </Box>

              <Box
                sx={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  flexWrap: 'wrap',
                  gap: 1,
                }}
              >
                <Typography variant="caption" color="text.secondary">
                  {mode === 'emails' || mode === 'script'
                    ? 'Press Ctrl+Enter (or Cmd+Enter) to analyze'
                    : 'Press Enter to analyze · Shift+Enter for newline'}
                </Typography>
                {mode === 'urls' && (
                  <Button
                    size="small"
                    variant="text"
                    onClick={() => setShowDomainCompare((prev) => !prev)}
                    sx={{ whiteSpace: 'nowrap', fontSize: '0.78rem' }}
                  >
                    {showDomainCompare || legitimateDomain || legitimateUrl
                      ? 'Hide Domain Comparison'
                      : 'Compare Against Trusted Domain'}
                  </Button>
                )}
              </Box>

              {mode === 'urls' && (showDomainCompare || Boolean(legitimateDomain || legitimateUrl)) && (
                <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', sm: '1fr 1fr' }, gap: 2, pt: 0.5 }}>
                  <TextField
                    size="small"
                    fullWidth
                    label="Legitimate Domain (Optional)"
                    placeholder="example.com"
                    helperText="Compare target host against a trusted domain"
                    value={legitimateDomain}
                    onChange={(e) => setLegitimateDomain(e.target.value)}
                  />
                  <TextField
                    size="small"
                    fullWidth
                    label="Reference URL (Optional)"
                    placeholder="https://legitimate-example.com"
                    helperText="Trusted URL for host comparison"
                    value={legitimateUrl}
                    onChange={(e) => setLegitimateUrl(e.target.value)}
                  />
                </Box>
              )}
            </Box>
          ) : (
            <Box sx={{ display: 'grid', gap: 1.75 }}>
              <Box
                onDragOver={(e) => e.preventDefault()}
                onDrop={(e) => {
                  e.preventDefault();
                  chooseFile(e.dataTransfer.files[0]);
                }}
              >
                <input
                  ref={fileInputRef}
                  type="file"
                  hidden
                  accept="image/png,image/jpeg,image/webp,image/gif"
                  onChange={(e) => {
                    chooseFile(e.target.files?.[0]);
                    e.target.value = '';
                  }}
                />
                <Box
                  onClick={() => fileInputRef.current?.click()}
                  role="button"
                  tabIndex={0}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      fileInputRef.current?.click();
                    }
                  }}
                  sx={{
                    minHeight: 176,
                    p: 3,
                    border: '2px dashed var(--g-card-border)',
                    borderRadius: 3.5,
                    background: 'var(--g-input-bg)',
                    display: 'flex',
                    flexDirection: 'column',
                    alignItems: 'center',
                    justifyContent: 'center',
                    textAlign: 'center',
                    gap: 1,
                    cursor: 'pointer',
                    transition: 'border-color 150ms ease, background 150ms ease',
                    '&:hover': {
                      borderColor: 'var(--g-accent)',
                      background: 'var(--g-card-subtle)',
                    },
                  }}
                >
                  {file && preview ? (
                    <Box
                      component="img"
                      src={preview}
                      alt={file.name}
                      sx={{
                        maxHeight: 148,
                        maxWidth: '100%',
                        objectFit: 'contain',
                        borderRadius: 2,
                      }}
                    />
                  ) : (
                    <>
                      <Box
                        sx={{
                          width: 44,
                          height: 44,
                          borderRadius: '50%',
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'center',
                          border: '1px solid var(--g-card-border)',
                          background: 'var(--g-card-subtle)',
                          color: 'primary.main',
                          mb: 0.5,
                        }}
                      >
                        <AttachFileRoundedIcon />
                      </Box>
                      <Typography fontWeight={700}>Drop your screenshot here</Typography>
                      <Typography variant="caption" color="text.secondary">
                        PNG, JPG, WEBP, or GIF · max 24 MB · auto-optimized &amp; scanned with Tesseract OCR
                      </Typography>
                      <Button variant="outlined" size="small" sx={{ mt: 1, whiteSpace: 'nowrap' }}>
                        Select image
                      </Button>
                    </>
                  )}
                </Box>
              </Box>

              {file && (
                <Box
                  sx={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 1.5,
                    p: 1.5,
                    borderRadius: 3,
                    border: '1px solid var(--g-card-border)',
                    background: 'var(--g-card-subtle)',
                  }}
                >
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5, minWidth: 0 }}>
                    {preview && (
                      <Box
                        component="img"
                        src={preview}
                        alt={file.name}
                        sx={{
                          width: 48,
                          height: 48,
                          objectFit: 'cover',
                          borderRadius: 1.5,
                          border: '1px solid var(--g-card-border)',
                          flexShrink: 0,
                        }}
                      />
                    )}
                    <Box sx={{ minWidth: 0 }}>
                      <Typography variant="body2" fontWeight={600} noWrap sx={{ maxWidth: 260 }}>
                        {file.name}
                      </Typography>
                      <Typography variant="caption" color="text.secondary" sx={{ fontVariantNumeric: 'tabular-nums' }}>
                        {(file.size / (1024 * 1024)).toFixed(2)} MB
                      </Typography>
                    </Box>
                  </Box>

                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexShrink: 0 }}>
                    <Tooltip title="Remove image">
                      <IconButton size="small" onClick={() => setFile(null)} aria-label="Remove image">
                        <CloseIcon fontSize="small" />
                      </IconButton>
                    </Tooltip>
                    {cooldownSeconds > 0 ? (
                      <Button
                        variant="outlined"
                        color="warning"
                        size="small"
                        disabled
                        startIcon={<AccessTimeRoundedIcon />}
                        sx={{ height: 36, fontVariantNumeric: 'tabular-nums' }}
                      >
                        {cooldownSeconds}s
                      </Button>
                    ) : (
                      <Button
                        variant="contained"
                        onClick={analyze}
                        disabled={!canAnalyze}
                        startIcon={
                          loading ? <CircularProgress size={16} color="inherit" /> : <SendMatrixIcon size={17} />
                        }
                        sx={{ height: 36, whiteSpace: 'nowrap' }}
                      >
                        {loading ? 'Analyzing...' : 'Analyze'}
                      </Button>
                    )}
                  </Box>
                </Box>
              )}

              <TextField
                size="small"
                fullWidth
                label="Optional Context"
                placeholder={activeMode.placeholder}
                value={text}
                onChange={(e) => setInputs((prev) => ({ ...prev, images: e.target.value }))}
                onKeyDown={handleInputKeyDown}
              />
            </Box>
          )}
        </Box>
      </Box>

      {error && (
        <Alert
          severity="error"
          action={
            <Button color="inherit" onClick={analyze} disabled={!canAnalyze}>
              Retry
            </Button>
          }
        >
          {error}
        </Alert>
      )}

      <Box className="glass-card" sx={{ p: { xs: 2, md: 3 }, borderRadius: 4 }} aria-live="polite">
        <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1.5, flexWrap: 'wrap' }}>
          <Typography variant="h6" sx={{ display: 'flex', alignItems: 'center', gap: 1, fontWeight: 700 }}>
            <AutoAwesomeOutlinedIcon color="primary" /> Detection Results
          </Typography>
          {result && (
            <Button size="small" onClick={() => setResult(null)} sx={{ whiteSpace: 'nowrap' }}>
              Clear Results
            </Button>
          )}
        </Box>

        {!result && !loading && (
          <Typography color="text.secondary" sx={{ mt: 2 }}>
            Submit content or upload a screenshot above to view fused modality scores, extracted OCR text, and threat indicators.
          </Typography>
        )}

        {loading && (
          <Box sx={{ mt: 2, display: 'grid', gap: 1.5 }}>
            <Typography color="text.secondary">
              Running multimodal analysis{withImage ? ' and Tesseract OCR extraction' : ''}...
            </Typography>
            <LinearProgress />
          </Box>
        )}

        {result && (() => {
          const { tier } = getThreatSummary(result);
          const localScore = Boolean(result.model_contributions?.sources ||
            result.reports?.some(r => r.analyzer_name === 'LocalRules'));
          const bannerTheme = tier === 'high' || tier === 'malware'
            ? {
                label: tier === 'malware' ? 'Malware Detected' : 'Phishing Detected',
                pillBg: '#ef4444',
                pillText: '#ffffff',
                border: 'rgba(239, 68, 68, 0.35)',
                bg: isDark ? 'rgba(239, 68, 68, 0.1)' : 'rgba(239, 68, 68, 0.06)',
                iconBg: isDark ? 'rgba(239, 68, 68, 0.2)' : 'rgba(239, 68, 68, 0.14)',
                iconColor: '#ef4444',
                icon: <WarningAmberRoundedIcon sx={{ fontSize: 18 }} />,
              }
            : tier === 'moderate'
              ? {
                  label: 'Suspicious Indicators',
                  pillBg: '#f59e0b',
                  pillText: '#ffffff',
                  border: 'rgba(245, 158, 11, 0.38)',
                  bg: isDark ? 'rgba(245, 158, 11, 0.1)' : 'rgba(245, 158, 11, 0.07)',
                  iconBg: isDark ? 'rgba(245, 158, 11, 0.2)' : 'rgba(245, 158, 11, 0.15)',
                  iconColor: '#f59e0b',
                  icon: <WarningAmberRoundedIcon sx={{ fontSize: 18 }} />,
                }
              : tier === 'low'
                ? {
                    label: 'Safe / Benign',
                    pillBg: '#10b981',
                    pillText: '#ffffff',
                    border: 'rgba(16, 185, 129, 0.35)',
                    bg: isDark ? 'rgba(16, 185, 129, 0.1)' : 'rgba(16, 185, 129, 0.06)',
                    iconBg: isDark ? 'rgba(16, 185, 129, 0.2)' : 'rgba(16, 185, 129, 0.14)',
                    iconColor: '#10b981',
                    icon: <CheckCircleOutlineRoundedIcon sx={{ fontSize: 18 }} />,
                  }
                : {
                    label: 'Inconclusive',
                    pillBg: '#64748b',
                    pillText: '#ffffff',
                    border: 'var(--g-card-border)',
                    bg: 'var(--g-card-subtle)',
                    iconBg: 'var(--g-track)',
                    iconColor: 'var(--g-text-muted)',
                    icon: <HelpOutlineRoundedIcon sx={{ fontSize: 18 }} />,
                  };

          const confidenceRows = localScore ? [] : buildConfidenceBars(result);
          const preview = explanationPreview(result.explanation || '');
          const providerReply = ['provider', 'llm'].includes(result.explanation_source || '');
          const hasProviderText = providerReply && Boolean(preview.text);
          const aiText = hasProviderText ? preview.text : result.summary || preview.text;
          const providerWarning = result.explanation_warning || (providerReply && !preview.text
            ? 'The provider returned no complete explanation.' : '');
          const sanitizedResult = { ...result };
          delete sanitizedResult.dataset_match;
          const rawJsonString = JSON.stringify(sanitizedResult, null, 2);

          return (
            <Box sx={{ display: 'grid', gap: 2.25, mt: 2.25 }}>
              {/* 1. Top Verdict Banner */}
              <Box
                sx={{
                  px: 2.25,
                  py: 1.75,
                  borderRadius: 3,
                  border: `1px solid ${bannerTheme.border}`,
                  background: bannerTheme.bg,
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  flexWrap: 'wrap',
                  gap: 1.5,
                }}
              >
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
                  <Box
                    sx={{
                      width: 34,
                      height: 34,
                      borderRadius: '50%',
                      background: bannerTheme.iconBg,
                      color: bannerTheme.iconColor,
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      flexShrink: 0,
                    }}
                  >
                    {bannerTheme.icon}
                  </Box>
                  <Box
                    sx={{
                      px: 2,
                      py: 0.65,
                      borderRadius: 999,
                      background: bannerTheme.pillBg,
                      color: bannerTheme.pillText,
                      fontWeight: 700,
                      fontSize: '0.84rem',
                      lineHeight: 1.2,
                      whiteSpace: 'nowrap',
                    }}
                  >
                    {bannerTheme.label}
                  </Box>
                </Box>

                <Typography variant="caption" color="text.secondary" sx={{ fontVariantNumeric: 'tabular-nums' }}>
                  {result.provider} · {result.model}
                  {typeof result.latency_ms === 'number' ? ` · ${result.latency_ms} ms` : ''}
                </Typography>
              </Box>

              {/* 2. Confidence Analysis */}
              <Box
                sx={{
                  p: { xs: 2, sm: 2.5 },
                  borderRadius: 3,
                  border: '1px solid var(--g-card-border)',
                  background: 'var(--g-card)',
                  display: 'grid',
                  gap: 2,
                }}
              >
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                  <AutoAwesomeOutlinedIcon sx={{ color: '#ea580c', fontSize: 19 }} />
                  <Typography variant="subtitle1" fontWeight={700}>
                    {localScore ? 'Scan findings' : 'Confidence Analysis'}
                  </Typography>
                </Box>

                <Box sx={{ display: 'grid', gap: 1.75 }}>
                  {localScore && (
                    <Typography variant="body2" sx={{ overflowWrap: 'anywhere' }}>
                      {result.summary}
                      {result.verdict === 'INCONCLUSIVE' && result.signals?.length > 0 &&
                        ' The available evidence is insufficient for a verdict.'}
                    </Typography>
                  )}
                  {confidenceRows.map((row) => (
                    <Box key={row.label} sx={{ display: 'grid', gap: 0.75 }}>
                      <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}>
                        <Typography variant="body2" fontWeight={600}>
                          {row.label}
                        </Typography>
                        <Typography
                          variant="body2"
                          fontWeight={700}
                          sx={{ fontVariantNumeric: 'tabular-nums' }}
                        >
                          {row.pct.toFixed(1)}%
                        </Typography>
                      </Box>
                      <Box
                        sx={{
                          width: '100%',
                          height: 8,
                          borderRadius: 999,
                          background: 'var(--g-track)',
                          overflow: 'hidden',
                        }}
                      >
                        <Box
                          sx={{
                            width: `${Math.max(1.2, Math.min(100, row.pct))}%`,
                            height: '100%',
                            borderRadius: 999,
                            background: row.color,
                            transition: 'width 260ms ease',
                          }}
                        />
                      </Box>
                    </Box>
                  ))}
                </Box>
              </Box>

              {/* 3. Threat Score & Model Contribution */}
              <ThreatAnalyticsChart data={result} />

              {/* 4. AI Analysis Callout */}
              {aiText && (
                <Box
                  sx={{
                    p: { xs: 2, sm: 2.5 },
                    borderRadius: 3,
                    border: isDark ? '1px solid rgba(59, 130, 246, 0.35)' : '1px solid rgba(37, 99, 235, 0.25)',
                    background: isDark ? 'rgba(37, 99, 235, 0.1)' : 'rgba(239, 246, 255, 0.9)',
                    display: 'grid',
                    gap: 1.25,
                  }}
                >
                  <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1, flexWrap: 'wrap' }}>
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                      <AutoAwesomeOutlinedIcon sx={{ color: isDark ? '#60a5fa' : '#2563eb', fontSize: 19 }} />
                      <Typography
                        variant="subtitle1"
                        fontWeight={700}
                        sx={{ color: isDark ? '#93c5fd' : '#1d4ed8' }}
                      >
                        {hasProviderText ? 'AI Analysis' : 'Local Analysis'}
                      </Typography>
                    </Box>
                    {result.explanation_source && (
                      <Typography
                        variant="caption"
                        sx={{ color: isDark ? 'rgba(147, 197, 253, 0.8)' : 'rgba(29, 78, 216, 0.75)' }}
                      >
                        {hasProviderText ? `${result.provider} · ${result.model}` : 'Local checks'}
                      </Typography>
                    )}
                  </Box>
                  <Typography
                    variant="body2"
                    sx={{
                      color: isDark ? '#bfdbfe' : '#1e40af',
                      whiteSpace: 'pre-line',
                      overflowWrap: 'anywhere',
                      lineHeight: 1.7,
                      fontSize: '0.94rem',
                    }}
                  >
                    {hasProviderText || !localScore ? aiText :
                      result.mode === 'urls' || result.mode === 'url'
                        ? 'Check the hostname against a trusted source before opening the link.'
                        : result.recommendations?.[0] || aiText}
                  </Typography>
                  {providerWarning && (
                    <Typography variant="caption" role="status">{providerWarning} Showing local findings.</Typography>
                  )}
                  {preview.shortened && (
                    <Typography variant="caption">The original provider reply is available in View Raw Response.</Typography>
                  )}
                  {localScore && (result.mode === 'urls' || result.mode === 'url') && (
                    <Typography variant="caption">Only the submitted URL was checked. The page was not opened.</Typography>
                  )}
                </Box>
              )}

              {/* 5. Extracted OCR & Analyzed URL */}
              {result.ocr_text && (
                <Box
                  sx={{
                    p: 2,
                    borderRadius: 3,
                    border: '1px solid var(--g-card-border)',
                    background: 'var(--g-card-subtle)',
                    display: 'grid',
                    gap: 1,
                  }}
                >
                  <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}>
                    <Typography variant="caption" fontWeight={700} color="text.secondary">
                      Extracted Text (OCR) · {result.ocr_text.length} chars
                      {typeof result.ocr_duration_ms === 'number' ? ` · ${result.ocr_duration_ms} ms` : ''}
                    </Typography>
                    <Button
                      size="small"
                      variant="outlined"
                      startIcon={ocrCopied ? <CheckRoundedIcon /> : <ContentCopyRoundedIcon />}
                      onClick={() => {
                        void navigator.clipboard
                          .writeText(result.ocr_text || '')
                          .then(() => setOcrCopied(true))
                          .catch(() => setError('Unable to copy OCR text.'));
                      }}
                    >
                      {ocrCopied ? 'Copied' : 'Copy OCR'}
                    </Button>
                  </Box>
                  <Typography
                    className="font-mono"
                    variant="body2"
                    sx={{ whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}
                  >
                    {result.ocr_text}
                  </Typography>
                </Box>
              )}

              {result.extracted_url && (
                <Box
                  sx={{
                    p: 2,
                    borderRadius: 3,
                    border: '1px solid var(--g-card-border)',
                    background: 'var(--g-card-subtle)',
                  }}
                >
                  <Typography variant="caption" fontWeight={700} color="text.secondary" display="block" sx={{ mb: 0.5 }}>
                    Analyzed URL
                  </Typography>
                  <Typography className="font-mono" variant="body2" sx={{ wordBreak: 'break-all' }}>
                    {result.extracted_url}
                  </Typography>
                </Box>
              )}

              {/* 6. View Raw Response Accordion */}
              <Box sx={{ display: 'grid', gap: 1.25 }}>
                <Box
                  component="button"
                  type="button"
                  aria-expanded={rawJsonOpen}
                  onClick={() => setRawJsonOpen((prev) => !prev)}
                  sx={{
                    width: '100%',
                    px: 2.25,
                    py: 1.5,
                    borderRadius: 2.5,
                    border: '1px solid var(--g-card-border)',
                    background: 'var(--g-card)',
                    color: 'var(--g-text)',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    cursor: 'pointer',
                    fontFamily: 'inherit',
                    transition: 'border-color 150ms ease, background 150ms ease',
                    '&:hover': {
                      background: 'var(--g-card-hover)',
                      borderColor: 'var(--g-card-border-hover)',
                    },
                  }}
                >
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25 }}>
                    <DescriptionOutlinedIcon fontSize="small" sx={{ color: 'text.secondary' }} />
                    <Typography variant="body2" fontWeight={700}>
                      View Raw Response
                    </Typography>
                  </Box>
                  <ExpandMoreRoundedIcon
                    sx={{
                      color: 'text.secondary',
                      transform: rawJsonOpen ? 'rotate(180deg)' : 'rotate(0deg)',
                      transition: 'transform 180ms ease',
                    }}
                  />
                </Box>

                {rawJsonOpen && (
                  <Box
                    sx={{
                      position: 'relative',
                      borderRadius: 2.5,
                      border: '1px solid var(--g-card-border)',
                      background: 'var(--g-card-subtle)',
                      overflow: 'hidden',
                    }}
                  >
                    <Button
                      size="small"
                      variant="outlined"
                      startIcon={copied ? <CheckRoundedIcon /> : <ContentCopyRoundedIcon />}
                      onClick={() => {
                        void navigator.clipboard
                          .writeText(rawJsonString)
                          .then(() => setCopied(true))
                          .catch(() => setError('Unable to copy raw JSON.'));
                      }}
                      sx={{
                        position: 'absolute',
                        top: 12,
                        right: 14,
                        zIndex: 2,
                        background: 'var(--g-card-fallback)',
                      }}
                    >
                      {copied ? 'Copied' : 'Copy'}
                    </Button>
                    <Box
                      component="pre"
                      className="font-mono"
                      sx={{
                        m: 0,
                        p: 2.25,
                        pr: 12,
                        maxHeight: 360,
                        overflow: 'auto',
                        fontSize: '0.82rem',
                        lineHeight: 1.6,
                        color: 'var(--g-text)',
                      }}
                    >
                      {rawJsonString}
                    </Box>
                  </Box>
                )}
              </Box>
            </Box>
          );
        })()}
      </Box>

      <EngineSettingsDialog
        open={engineOpen}
        onClose={() => setEngineOpen(false)}
        providers={providers}
        providerMeta={PROVIDER_META}
        activeProvider={provider}
        activeModel={model}
        localProviderDefault={LOCAL_PROVIDER}
        onActivate={handleActivateEngine}
        onProvidersRefresh={loadProviders}
      />
    </Box>
  );
};
