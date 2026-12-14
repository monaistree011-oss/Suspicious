import React, { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Alert,
  Box,
  Button,
  CircularProgress,
  Tab,
  Tabs,
  Typography,
} from '@mui/material';
import ArrowBackRoundedIcon from '@mui/icons-material/ArrowBackRounded';
import CodeRoundedIcon from '@mui/icons-material/CodeRounded';
import ContentCopyRoundedIcon from '@mui/icons-material/ContentCopyRounded';
import CheckRoundedIcon from '@mui/icons-material/CheckRounded';
import PlayArrowRoundedIcon from '@mui/icons-material/PlayArrowRounded';
import { api } from '../api/client';
import { extractApiError } from '../api/multimodalApi';

type SnippetLang = 'curl' | 'javascript' | 'python';

interface EndpointParam {
  name: string;
  type: string;
  required: boolean;
  description: string;
}

interface EndpointSpec {
  id: string;
  group: 'v1' | 'legacy';
  method: 'GET' | 'POST';
  path: string;
  title: string;
  description: string;
  contentType: string;
  parameters: EndpointParam[];
  samplePayload?: Record<string, unknown>;
  sampleResponse: Record<string, unknown>;
  snippets: Record<SnippetLang, (origin: string) => string>;
}

const ENDPOINTS: EndpointSpec[] = [
  {
    id: 'analyze-text',
    group: 'v1',
    method: 'POST',
    path: '/api/v1/analyze/text',
    title: 'Text, Email, SMS & Script Analysis',
    description:
      'Evaluates emails, SMS smishing messages, social-engineering lures, or code/scripts with heuristic pattern analysis, YARA rules, multi-URL extraction (up to 3 links), and server AI reasoning.',
    contentType: 'application/json',
    parameters: [
      {
        name: 'text',
        type: 'string',
        required: true,
        description: 'Raw email body, SMS message, text snippet, or script content (up to 20,000 characters).',
      },
    ],
    samplePayload: {
      text: 'URGENT: Verify your corporate account within 2 hours at https://meridian-sso-login.verify-account-check.com/auth/reset',
    },
    sampleResponse: {
      mode: 'text',
      verdict: 'DANGEROUS',
      label: 1,
      phishing_score: 0.94,
      probs: { safe: 0.06, benign: 0.06, suspicious: 0.47, phishing: 0.94 },
      extracted_url: 'https://meridian-sso-login.verify-account-check.com/auth/reset',
      model_contributions: { text: 0.92, url: 0.88, image: null, ocr: null, heuristics: 0.92, llm: null },
      explanation_source: 'local-multimodal-fusion',
      latency_ms: 14,
    },
    snippets: {
      curl: (origin) => `curl -X POST "${origin}/api/v1/analyze/text" \\
  -H "Content-Type: application/json" \\
  -d '{"text":"URGENT: Verify your account at https://meridian-sso-login.verify-account-check.com/auth/reset"}'`,
      javascript: (origin) => `const res = await fetch("${origin}/api/v1/analyze/text", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  credentials: "include",
  body: JSON.stringify({
    text: "URGENT: Verify your account at https://meridian-sso-login.verify-account-check.com/auth/reset"
  })
});
const data = await res.json();
console.log(data.verdict, data.phishing_score);`,
      python: (origin) => `import requests

resp = requests.post(
    "${origin}/api/v1/analyze/text",
    json={"text": "URGENT: Verify your account at https://meridian-sso-login.verify-account-check.com/auth/reset"}
)
data = resp.json()
print(data["verdict"], data["phishing_score"])`,
    },
  },
  {
    id: 'analyze-url',
    group: 'v1',
    method: 'POST',
    path: '/api/v1/analyze/url',
    title: 'URL Spoofing & Reputation Check',
    description:
      'Inspects target URLs for brand homoglyphs, punycode spoofing, abused free-hosting subdomains, payload file extensions, open-redirect parameters, VirusTotal intelligence, and optional trusted-domain comparison.',
    contentType: 'application/json',
    parameters: [
      {
        name: 'url',
        type: 'string',
        required: true,
        description: 'Full URL or domain to analyze.',
      },
      {
        name: 'legitimateDomain',
        type: 'string',
        required: false,
        description: 'Optional trusted reference domain (e.g. paypal.com) for hostname mismatch checks.',
      },
      {
        name: 'legitimateUrl',
        type: 'string',
        required: false,
        description: 'Optional canonical reference URL for comparison.',
      },
    ],
    samplePayload: {
      url: 'https://paypa1-security-verify.com/login',
      legitimateDomain: 'paypal.com',
    },
    sampleResponse: {
      mode: 'url',
      url: 'https://paypa1-security-verify.com/login',
      verdict: 'DANGEROUS',
      label: 1,
      phishing_score: 0.92,
      probs: { safe: 0.08, benign: 0.08, suspicious: 0.46, phishing: 0.92 },
      model_contributions: { text: null, url: 0.92, image: null, ocr: null, heuristics: 0.85, llm: null },
      latency_ms: 9,
    },
    snippets: {
      curl: (origin) => `curl -X POST "${origin}/api/v1/analyze/url" \\
  -H "Content-Type: application/json" \\
  -d '{"url":"https://paypa1-security-verify.com/login","legitimateDomain":"paypal.com"}'`,
      javascript: (origin) => `const res = await fetch("${origin}/api/v1/analyze/url", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  credentials: "include",
  body: JSON.stringify({
    url: "https://paypa1-security-verify.com/login",
    legitimateDomain: "paypal.com"
  })
});
const data = await res.json();
console.log(data.verdict, data.phishing_score);`,
      python: (origin) => `import requests

resp = requests.post(
    "${origin}/api/v1/analyze/url",
    json={"url": "https://paypa1-security-verify.com/login", "legitimateDomain": "paypal.com"}
)
print(resp.json())`,
    },
  },
  {
    id: 'analyze-image',
    group: 'v1',
    method: 'POST',
    path: '/api/v1/analyze/image',
    title: 'Screenshot OCR & Vision Inspection',
    description:
      'Accepts PNG, JPEG, WebP, GIF, or BMP images (up to 25 MB), extracts embedded text via Tesseract OCR, scans extracted URLs, and fuses visual cues with server-side Vision AI when configured.',
    contentType: 'multipart/form-data',
    parameters: [
      {
        name: 'file',
        type: 'File (image)',
        required: true,
        description: 'Screenshot or image upload (field name "file" or "image_file").',
      },
      {
        name: 'text',
        type: 'string',
        required: false,
        description: 'Optional surrounding context accompanying the screenshot.',
      },
    ],
    sampleResponse: {
      mode: 'image',
      verdict: 'SUSPICIOUS',
      label: 1,
      phishing_score: 0.78,
      ocr_text: 'Your Microsoft 365 password expires today. Sign in at login-ms-verify.example',
      ocr_duration_ms: 412,
      extracted_url: 'https://login-ms-verify.example',
      latency_ms: 438,
    },
    snippets: {
      curl: (origin) => `curl -X POST "${origin}/api/v1/analyze/image" \\
  -F "file=@./screenshot.png" \\
  -F "text=Received in suspicious email"`,
      javascript: (origin) => `const form = new FormData();
form.append("file", fileInput.files[0]);
const res = await fetch("${origin}/api/v1/analyze/image", {
  method: "POST",
  credentials: "include",
  body: form
});
console.log(await res.json());`,
      python: (origin) => `import requests

with open("screenshot.png", "rb") as f:
    resp = requests.post(
        "${origin}/api/v1/analyze/image",
        files={"file": ("screenshot.png", f, "image/png")}
    )
print(resp.json())`,
    },
  },
  {
    id: 'analyze-multimodal',
    group: 'v1',
    method: 'POST',
    path: '/api/v1/analyze/multimodal',
    title: 'Fused Multimodal Analysis',
    description:
      'Combines optional message text, URL, and screenshot in a single fused pipeline (fuseAll with alpha weighting across text heuristics, URL intel, Tesseract OCR, and vision AI).',
    contentType: 'multipart/form-data',
    parameters: [
      { name: 'text', type: 'string', required: false, description: 'Message or email content.' },
      { name: 'url', type: 'string', required: false, description: 'Target URL.' },
      { name: 'file', type: 'File (image)', required: false, description: 'Optional screenshot attachment.' },
    ],
    sampleResponse: {
      mode: 'fusion',
      verdict: 'DANGEROUS',
      label: 1,
      phishing_score: 0.89,
      fusion: { fused_prob: 0.89, label: 1, text: 0.9, url: 0.85, img: null, ocr: null },
      latency_ms: 21,
    },
    snippets: {
      curl: (origin) => `curl -X POST "${origin}/api/v1/analyze/multimodal" \\
  -F "text=Urgent payroll update required" \\
  -F "url=https://paypa1-security-verify.com/login"`,
      javascript: (origin) => `const form = new FormData();
form.append("text", "Urgent payroll update required");
form.append("url", "https://paypa1-security-verify.com/login");
const res = await fetch("${origin}/api/v1/analyze/multimodal", {
  method: "POST",
  credentials: "include",
  body: form
});
console.log(await res.json());`,
      python: (origin) => `import requests

resp = requests.post(
    "${origin}/api/v1/analyze/multimodal",
    data={"text": "Urgent payroll update required", "url": "https://paypa1-security-verify.com/login"}
)
print(resp.json())`,
    },
  },
  {
    id: 'chat',
    group: 'v1',
    method: 'POST',
    path: '/api/v1/chat',
    title: 'Multimodal Triage Chat',
    description:
      'Routes natural-language queries, links, emails, scripts, or screenshots automatically using heuristic intent detection (chat, url_check, text_message, or image_check).',
    contentType: 'multipart/form-data or application/json',
    parameters: [
      { name: 'query', type: 'string', required: false, description: 'User message, URL, or question.' },
      { name: 'file', type: 'File (image)', required: false, description: 'Optional screenshot attachment.' },
    ],
    samplePayload: { query: 'is this site safe https://paypa1-security-verify.com/login' },
    sampleResponse: {
      mode: 'chat',
      intent: 'url_check',
      verdict: 'SUSPICIOUS',
      phishing_score: 0.723,
      reply: 'Suspicious / Caution: Moderate risk indicators matched local detection rules...',
      latency_ms: 11,
    },
    snippets: {
      curl: (origin) => `curl -X POST "${origin}/api/v1/chat" \\
  -H "Content-Type: application/json" \\
  -d '{"query":"is this site safe https://paypa1-security-verify.com/login"}'`,
      javascript: (origin) => `const res = await fetch("${origin}/api/v1/chat", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  credentials: "include",
  body: JSON.stringify({ query: "is this site safe https://paypa1-security-verify.com/login" })
});
console.log(await res.json());`,
      python: (origin) => `import requests

resp = requests.post(
    "${origin}/api/v1/chat",
    json={"query": "is this site safe https://paypa1-security-verify.com/login"}
)
print(resp.json())`,
    },
  },
  {
    id: 'sandbox-samples',
    group: 'v1',
    method: 'GET',
    path: '/api/sandbox/samples',
    title: 'Samples Sandbox Vault',
    description:
      'Lists all quarantined sandbox samples, SHA-256 hashes, file triage metadata, and latest detonation verdicts.',
    contentType: 'application/json',
    parameters: [],
    sampleResponse: {
      samples: [
        {
          id: 'smp_seed_ps1',
          filename: 'dropper_stage1.ps1',
          sha256: 'e3b0c44298fc1c149afbf4c8996fb924...',
          sizeBytes: 612,
          magicType: 'PowerShell Script',
          latestRun: {
            verdict: 'DANGEROUS',
            riskScore: 90,
            severity: 'CRITICAL',
          },
        },
      ],
    },
    snippets: {
      curl: (origin) => `curl "${origin}/api/sandbox/samples"`,
      javascript: (origin) => `const res = await fetch("${origin}/api/sandbox/samples", { credentials: "include" });
console.log(await res.json());`,
      python: (origin) => `import requests
print(requests.get("${origin}/api/sandbox/samples").json())`,
    },
  },
  {
    id: 'sandbox-analyze',
    group: 'v1',
    method: 'POST',
    path: '/api/sandbox/samples/:id/analyze',
    title: 'Run Sample Sandbox Detonation',
    description:
      'Executes static triage, YARA rule scanning, behavioral process/network trace, MITRE ATT&CK mapping, and evidence-ledger generation for a sample.',
    contentType: 'application/json',
    parameters: [
      { name: 'profile', type: 'string', required: false, description: 'windows-10-x64, ubuntu-22-lts, script-detonation, or static-triage.' },
      { name: 'staticProvider', type: 'string', required: false, description: 'Static triage provider: internal (built-in) or disabled.' },
      { name: 'sandboxProvider', type: 'string', required: false, description: 'Sandbox provider: internal, cape, upload, or disabled.' },
      { name: 'questions', type: 'string[]', required: false, description: 'Optional analyst focus questions answered with evidence IDs.' },
      { name: 'attachedReportId', type: 'string', required: false, description: 'Optional attached external JSON or .json.gz sandbox report ID.' },
    ],
    samplePayload: {
      profile: 'windows-10-x64',
      staticProvider: 'internal',
      sandboxProvider: 'internal',
      questions: ['Does this sample contact external infrastructure?'],
    },
    sampleResponse: {
      run: {
        id: 'run_a1b2c3d4',
        profile: 'windows-10-x64',
        verdict: 'DANGEROUS',
        riskScore: 90,
        severity: 'CRITICAL',
      },
    },
    snippets: {
      curl: (origin) => `curl -X POST "${origin}/api/sandbox/samples/smp_seed_ps1/analyze" \\
  -H "Content-Type: application/json" \\
  -d '{"profile":"windows-10-x64","questions":["Does this sample contact external infrastructure?"]}'`,
      javascript: (origin) => `const res = await fetch("${origin}/api/sandbox/samples/smp_seed_ps1/analyze", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  credentials: "include",
  body: JSON.stringify({ profile: "windows-10-x64" })
});
console.log(await res.json());`,
      python: (origin) => `import requests
print(requests.post("${origin}/api/sandbox/samples/smp_seed_ps1/analyze", json={"profile": "windows-10-x64"}).json())`,
    },
  },
  {
    id: 'sandbox-accept-format',
    group: 'v1',
    method: 'POST',
    path: '/api/sandbox/samples/:id/reports/:reportId/accept-format',
    title: 'Accept Sandbox Report Schema Proposal',
    description:
      'Accepts or customizes a schema mapping proposal for an unread external sandbox report (.json or .json.gz) and re-parses signatures, processes, network hosts, and SHA-256.',
    contentType: 'application/json',
    parameters: [
      { name: 'declaration', type: 'object', required: true, description: 'Format declaration containing format, mapping (signatures, processes, network, sha256), and optional detect/reader.' },
    ],
    samplePayload: {
      declaration: {
        format: 'custom-sandbox',
        mapping: { signatures: 'alerts', processes: 'procs', network: 'custom_hosts', sha256: 'sha256' },
      },
    },
    sampleResponse: {
      report: {
        id: 'rep_a1b2c3d4',
        format: 'generic-sandbox',
        signatures: ['CustomAlert'],
      },
    },
    snippets: {
      curl: (origin) => `curl -X POST "${origin}/api/sandbox/samples/smp_seed_ps1/reports/rep_1234/accept-format" \\
  -H "Content-Type: application/json" \\
  -d '{"declaration":{"format":"custom-sandbox","mapping":{"signatures":"alerts"}}}'`,
      javascript: (origin) => `const res = await fetch("${origin}/api/sandbox/samples/smp_seed_ps1/reports/rep_1234/accept-format", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  credentials: "include",
  body: JSON.stringify({ declaration: { format: "custom-sandbox", mapping: { signatures: "alerts" } } })
});
console.log(await res.json());`,
      python: (origin) => `import requests
print(requests.post("${origin}/api/sandbox/samples/smp_seed_ps1/reports/rep_1234/accept-format", json={"declaration": {"format": "custom-sandbox", "mapping": {"signatures": "alerts"}}}).json())`,
    },
  },
  {
    id: 'system-status',
    group: 'v1',
    method: 'GET',
    path: '/api/v1/status',
    title: 'Pipeline & Engine Status',
    description:
      'Reports OCR availability, server LLM provider status, VirusTotal configuration, and rate-limit thresholds.',
    contentType: 'application/json',
    parameters: [],
    sampleResponse: {
      status: 'ok',
      version: '2.0.0',
      ocr_enabled: true,
      fusion_enabled: true,
      virustotal_configured: false,
      llm: { provider: 'local', model: 'Local Multimodal Fusion', configured: false },
    },
    snippets: {
      curl: (origin) => `curl "${origin}/api/v1/status"`,
      javascript: (origin) => `const res = await fetch("${origin}/api/v1/status");
console.log(await res.json());`,
      python: (origin) => `import requests
print(requests.get("${origin}/api/v1/status").json())`,
    },
  },
  {
    id: 'legacy-routes',
    group: 'legacy',
    method: 'POST',
    path: '/api/text_check · /api/url_check · /api/fusion',
    title: 'Legacy /api/* Compatibility Routes',
    description:
      'Maintains drop-in compatibility with legacy PH5 clients via GET /api/status, POST /api/text_check, POST /api/url_check, POST /api/image_check, POST /api/chat_multipart, POST /api/chat, and POST /api/fusion.',
    contentType: 'application/json or multipart/form-data',
    parameters: [
      { name: 'text / url / file', type: 'mixed', required: false, description: 'Same fields supported by /api/v1/analyze/* endpoints.' },
    ],
    sampleResponse: {
      mode: 'text',
      label: 'PHISHING',
      phishing_score: 0.71,
      explanation_source: 'local-multimodal-fusion',
    },
    snippets: {
      curl: (origin) => `curl "${origin}/api/status" && \\
curl -X POST "${origin}/api/url_check" -H "Content-Type: application/json" -d '{"url":"https://paypa1-security-verify.com/login"}'`,
      javascript: (origin) => `const res = await fetch("${origin}/api/url_check", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ url: "https://paypa1-security-verify.com/login" })
});
console.log(await res.json());`,
      python: (origin) => `import requests
print(requests.post("${origin}/api/url_check", json={"url": "https://paypa1-security-verify.com/login"}).json())`,
    },
  },
];

export const DocsPage: React.FC = () => {
  const navigate = useNavigate();
  const [selectedId, setSelectedId] = useState<string>(ENDPOINTS[0].id);
  const [snippetLang, setSnippetLang] = useState<SnippetLang>('curl');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [testing, setTesting] = useState(false);
  const [liveError, setLiveError] = useState('');
  const [liveResponse, setLiveResponse] = useState<unknown>(null);

  const origin = typeof window !== 'undefined' ? window.location.origin : 'http://localhost:3000';
  const activeEndpoint = useMemo(
    () => ENDPOINTS.find((e) => e.id === selectedId) || ENDPOINTS[0],
    [selectedId]
  );

  const copyText = (key: string, text: string) => {
    void navigator.clipboard.writeText(text).then(() => {
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1600);
    });
  };

  const canLiveTest =
    activeEndpoint.method === 'GET' || Boolean(activeEndpoint.samplePayload);

  const runLiveTest = async () => {
    if (!canLiveTest) return;
    setTesting(true);
    setLiveError('');
    setLiveResponse(null);
    try {
      const targetPath = activeEndpoint.path.replace(/^\/api/, '').replace(':id', 'smp_seed_ps1');
      if (activeEndpoint.method === 'GET') {
        const { data } = await api.get(targetPath);
        setLiveResponse(data);
      } else if (activeEndpoint.samplePayload) {
        const { data } = await api.post(targetPath, activeEndpoint.samplePayload);
        setLiveResponse(data);
      }
    } catch (err) {
      setLiveError(extractApiError(err));
    } finally {
      setTesting(false);
    }
  };

  const codeSnippet = activeEndpoint.snippets[snippetLang](origin);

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
          <CodeRoundedIcon sx={{ color: 'primary.main', fontSize: 34 }} />
          <Box>
            <Typography variant="h4" sx={{ fontWeight: 750 }}>
              Multimodal API Reference
            </Typography>
            <Typography color="text.secondary" variant="body2">
              REST endpoints for text, URL, screenshot OCR, and multimodal fusion.
            </Typography>
          </Box>
        </Box>
        <Box sx={{ display: 'flex', gap: 1.5, alignItems: 'center', flexWrap: 'wrap' }}>
          <Button
            variant="outlined"
            startIcon={<ArrowBackRoundedIcon />}
            onClick={() => navigate('/detection')}
            sx={{ whiteSpace: 'nowrap' }}
          >
            Back to Scanner
          </Button>
        </Box>
      </Box>

      <Box
        sx={{
          display: 'grid',
          gridTemplateColumns: { xs: '1fr', md: '300px 1fr' },
          gap: 2.5,
          alignItems: 'start',
        }}
      >
        {/* Endpoint Sidebar List */}
        <Box
          className="glass-card"
          sx={{
            p: 1.5,
            borderRadius: 3,
            display: 'grid',
            gap: 0.75,
          }}
        >
          <Typography
            variant="overline"
            color="text.secondary"
            fontWeight={700}
            sx={{ px: 1, pt: 0.5 }}
          >
            Endpoints ({ENDPOINTS.length})
          </Typography>
          {ENDPOINTS.map((ep) => {
            const active = ep.id === activeEndpoint.id;
            return (
              <Button
                key={ep.id}
                onClick={() => {
                  setSelectedId(ep.id);
                  setLiveResponse(null);
                  setLiveError('');
                }}
                sx={{
                  justifyContent: 'flex-start',
                  textAlign: 'left',
                  px: 1.25,
                  py: 1,
                  borderRadius: 2,
                  border: active ? '1px solid var(--g-accent-border)' : '1px solid transparent',
                  background: active ? 'var(--g-accent-soft)' : 'transparent',
                  color: 'text.primary',
                  textTransform: 'none',
                  display: 'grid',
                  gap: 0.25,
                }}
              >
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, minWidth: 0 }}>
                  <Typography
                    className="font-mono"
                    variant="caption"
                    fontWeight={800}
                    sx={{
                      color: ep.method === 'GET' ? '#38bdf8' : 'primary.main',
                      flexShrink: 0,
                    }}
                  >
                    {ep.method}
                  </Typography>
                  <Typography variant="body2" fontWeight={active ? 700 : 600} noWrap>
                    {ep.title}
                  </Typography>
                </Box>
                <Typography className="font-mono" variant="caption" color="text.secondary" noWrap>
                  {ep.path}
                </Typography>
              </Button>
            );
          })}
        </Box>

        {/* Endpoint Detail & Interactive Code Explorer */}
        <Box className="glass-card" sx={{ p: { xs: 2, md: 3 }, borderRadius: 3, display: 'grid', gap: 2.5 }}>
          <Box
            sx={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'flex-start',
              gap: 2,
              flexWrap: 'wrap',
              pb: 2,
              borderBottom: '1px solid var(--g-divider)',
            }}
          >
            <Box>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25, flexWrap: 'wrap' }}>
                <Typography
                  className="font-mono"
                  variant="subtitle2"
                  fontWeight={800}
                  sx={{ color: activeEndpoint.method === 'GET' ? '#38bdf8' : 'primary.main' }}
                >
                  {activeEndpoint.method}
                </Typography>
                <Typography className="font-mono" variant="subtitle1" fontWeight={700}>
                  {activeEndpoint.path}
                </Typography>
              </Box>
              <Typography variant="h6" fontWeight={750} sx={{ mt: 0.75 }}>
                {activeEndpoint.title}
              </Typography>
              <Typography variant="body2" color="text.secondary" sx={{ mt: 0.5 }}>
                {activeEndpoint.description}
              </Typography>
            </Box>

            {canLiveTest && (
              <Button
                variant="contained"
                size="small"
                disabled={testing}
                onClick={() => void runLiveTest()}
                startIcon={testing ? <CircularProgress size={14} color="inherit" /> : <PlayArrowRoundedIcon />}
                sx={{ whiteSpace: 'nowrap', flexShrink: 0 }}
              >
                {testing ? 'Testing...' : 'Test Endpoint'}
              </Button>
            )}
          </Box>

          {/* Content Type & Parameters */}
          <Box sx={{ display: 'grid', gap: 1.25 }}>
            <Typography variant="caption" color="text.secondary">
              Content-Type: <span className="font-mono">{activeEndpoint.contentType}</span> · Auth: Session cookie or Bearer token
            </Typography>
            {activeEndpoint.parameters.length > 0 && (
              <Box
                sx={{
                  borderRadius: 2,
                  border: '1px solid var(--g-card-border)',
                  background: 'var(--g-card-subtle)',
                  overflow: 'hidden',
                }}
              >
                {activeEndpoint.parameters.map((param, idx) => (
                  <Box
                    key={param.name}
                    sx={{
                      p: 1.5,
                      display: 'grid',
                      gap: 0.25,
                      borderTop: idx > 0 ? '1px solid var(--g-divider)' : 'none',
                    }}
                  >
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
                      <Typography className="font-mono" variant="body2" fontWeight={700}>
                        {param.name}
                      </Typography>
                      <Typography className="font-mono" variant="caption" color="text.secondary">
                        {param.type}
                      </Typography>
                      <Typography
                        variant="caption"
                        fontWeight={700}
                        color={param.required ? 'warning.main' : 'text.secondary'}
                      >
                        {param.required ? 'Required' : 'Optional'}
                      </Typography>
                    </Box>
                    <Typography variant="caption" color="text.secondary">
                      {param.description}
                    </Typography>
                  </Box>
                ))}
              </Box>
            )}
          </Box>

          {/* Code Examples */}
          <Box sx={{ display: 'grid', gap: 1 }}>
            <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 1 }}>
              <Tabs
                value={snippetLang}
                onChange={(_, val: SnippetLang) => setSnippetLang(val)}
                aria-label="Snippet language"
                sx={{ minHeight: 36 }}
              >
                <Tab value="curl" label="cURL" sx={{ minHeight: 36, py: 0.5 }} />
                <Tab value="javascript" label="JavaScript" sx={{ minHeight: 36, py: 0.5 }} />
                <Tab value="python" label="Python" sx={{ minHeight: 36, py: 0.5 }} />
              </Tabs>
              <Button
                size="small"
                variant="outlined"
                startIcon={
                  copiedKey === 'code' ? <CheckRoundedIcon fontSize="small" /> : <ContentCopyRoundedIcon fontSize="small" />
                }
                onClick={() => copyText('code', codeSnippet)}
                sx={{ whiteSpace: 'nowrap' }}
              >
                {copiedKey === 'code' ? 'Copied' : 'Copy Snippet'}
              </Button>
            </Box>

            <Box
              component="pre"
              className="font-mono"
              sx={{
                m: 0,
                p: 2,
                borderRadius: 2,
                border: '1px solid var(--g-card-border)',
                background: 'var(--g-card)',
                fontSize: '0.78rem',
                lineHeight: 1.55,
                overflowX: 'auto',
              }}
            >
              <code>{codeSnippet}</code>
            </Box>
          </Box>

          {/* Live Response or Example JSON */}
          <Box sx={{ display: 'grid', gap: 1 }}>
            <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <Typography variant="subtitle2" fontWeight={700}>
                {liveResponse ? 'Live Server Response (200 OK)' : 'Example JSON Response'}
              </Typography>
              <Button
                size="small"
                variant="text"
                startIcon={
                  copiedKey === 'json' ? <CheckRoundedIcon fontSize="small" /> : <ContentCopyRoundedIcon fontSize="small" />
                }
                onClick={() => copyText('json', JSON.stringify(liveResponse || activeEndpoint.sampleResponse, null, 2))}
              >
                {copiedKey === 'json' ? 'Copied' : 'Copy JSON'}
              </Button>
            </Box>

            {liveError && <Alert severity="error">{liveError}</Alert>}

            <Box
              component="pre"
              className="font-mono"
              sx={{
                m: 0,
                p: 2,
                maxHeight: 320,
                borderRadius: 2,
                border: '1px solid var(--g-card-border)',
                background: 'var(--g-card)',
                fontSize: '0.78rem',
                lineHeight: 1.55,
                overflow: 'auto',
              }}
            >
              <code>{JSON.stringify(liveResponse || activeEndpoint.sampleResponse, null, 2)}</code>
            </Box>
          </Box>
        </Box>
      </Box>
    </Box>
  );
};
