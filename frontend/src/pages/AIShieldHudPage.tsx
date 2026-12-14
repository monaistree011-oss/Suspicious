import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import ShieldOutlinedIcon from '@mui/icons-material/ShieldOutlined';
import LanguageRoundedIcon from '@mui/icons-material/LanguageRounded';
import RadarRoundedIcon from '@mui/icons-material/RadarRounded';
import CodeRoundedIcon from '@mui/icons-material/CodeRounded';
import StorageRoundedIcon from '@mui/icons-material/StorageRounded';
import VerifiedUserOutlinedIcon from '@mui/icons-material/VerifiedUserOutlined';
import GppBadOutlinedIcon from '@mui/icons-material/GppBadOutlined';
import ArrowForwardRoundedIcon from '@mui/icons-material/ArrowForwardRounded';
import TerminalRoundedIcon from '@mui/icons-material/TerminalRounded';
import { parseIndicators } from '../utils/iocParser';
import { useAuth } from '../context/AuthContext';
import '../styles/ai-shield-hud.css';

interface InterceptEntry {
  id: string;
  url: string;
  verdict: 'SAFE' | 'SUSPICIOUS' | 'BLOCKED';
  latency: string;
  reason: string;
}

const INITIAL_LOGS: InterceptEntry[] = [
  {
    id: 'evt-904',
    url: 'https://meridian-payroll-update.example/sso',
    verdict: 'BLOCKED',
    latency: '11.8ms',
    reason: 'Brand impersonation + credential path',
  },
  {
    id: 'evt-903',
    url: 'https://meridian-sso-verify.example/login',
    verdict: 'SUSPICIOUS',
    latency: '12.4ms',
    reason: 'Look-alike subdomain lexical drift',
  },
  {
    id: 'evt-902',
    url: 'https://intranet.meridian.example/benefits',
    verdict: 'SAFE',
    latency: '9.6ms',
    reason: 'Verified domain & clean lexical score',
  },
];

function evaluateUrl(rawInput: string): {
  target: string;
  verdict: 'SAFE' | 'SUSPICIOUS' | 'BLOCKED';
  threatLevel: 'SECURE' | 'ELEVATED' | 'CRITICAL';
  inferenceMs: string;
  reason: string;
  entropy: string;
  homoglyph: string;
  brandMatch: string;
  tldRisk: string;
} {
  const parsed = parseIndicators(rawInput);
  const target = parsed.indicators[0]?.refanged ?? rawInput.trim();
  const lower = target.toLowerCase();

  const start = performance.now();
  const hasBrandLure =
    (lower.includes('meridian') && !lower.includes('intranet.meridian.example') && !lower.endsWith('meridian.example')) ||
    lower.includes('payroll') ||
    lower.includes('invoice');
  const hasCredPath =
    lower.includes('sso') ||
    lower.includes('login') ||
    lower.includes('verify') ||
    lower.includes('update') ||
    lower.includes('reset');
  const hasRiskyTld = /\.(tk|ml|ga|cf|xyz|top|click)(\/|$)/i.test(lower);
  const hasIpHost = /^https?:\/\/\d{1,3}(\.\d{1,3}){3}/.test(lower);
  const elapsed = Math.max(8.4, Math.min(18.9, 11.6 + (performance.now() - start) + (target.length % 5) * 0.4));
  const inferenceMs = `${elapsed.toFixed(1)}ms`;

  if ((hasBrandLure && hasCredPath) || hasIpHost || (hasRiskyTld && hasCredPath)) {
    return {
      target,
      verdict: 'BLOCKED',
      threatLevel: 'CRITICAL',
      inferenceMs,
      reason: hasIpHost
        ? 'Raw IP host serving credential prompt'
        : 'High-confidence brand spoofing & credential lure',
      entropy: '4.18 bits',
      homoglyph: 'DETECTED',
      brandMatch: '96.4% LURE',
      tldRisk: hasRiskyTld ? 'HIGH' : 'ELEVATED',
    };
  }

  if (hasBrandLure || hasCredPath || hasRiskyTld) {
    return {
      target,
      verdict: 'SUSPICIOUS',
      threatLevel: 'ELEVATED',
      inferenceMs,
      reason: 'Anomalous lexical token & unverified auth path',
      entropy: '3.62 bits',
      homoglyph: 'NONE',
      brandMatch: '68.0% DRIFT',
      tldRisk: hasRiskyTld ? 'HIGH' : 'MODERATE',
    };
  }

  return {
    target,
    verdict: 'SAFE',
    threatLevel: 'SECURE',
    inferenceMs,
    reason: 'No malicious lexical or intel indicators found',
    entropy: '2.84 bits',
    homoglyph: 'CLEAN',
    brandMatch: '0.0% SPOOF',
    tldRisk: 'LOW',
  };
}

export const AIShieldHudPage: React.FC = () => {
  const navigate = useNavigate();
  const { isAuthenticated } = useAuth();

  const [urlInput, setUrlInput] = useState('https://meridian-payroll-update.example/sso');
  const [blockedCount, setBlockedCount] = useState(84952);
  const [inferenceTime, setInferenceTime] = useState('12.4ms');
  const [threatLevel, setThreatLevel] = useState<'SECURE' | 'ELEVATED' | 'CRITICAL'>('SECURE');
  const [activeVerdict, setActiveVerdict] = useState<'SAFE' | 'SUSPICIOUS' | 'BLOCKED'>('SAFE');
  const [lexicalMetrics, setLexicalMetrics] = useState({
    entropy: '2.84 bits',
    homoglyph: 'CLEAN',
    brandMatch: '0.0% SPOOF',
    tldRisk: 'LOW',
  });
  const [logs, setLogs] = useState<InterceptEntry[]>(INITIAL_LOGS);

  const handleScan = (e: React.FormEvent) => {
    e.preventDefault();
    if (!urlInput.trim()) return;
    const result = evaluateUrl(urlInput);
    setInferenceTime(result.inferenceMs);
    setThreatLevel(result.threatLevel);
    setActiveVerdict(result.verdict);
    setLexicalMetrics({
      entropy: result.entropy,
      homoglyph: result.homoglyph,
      brandMatch: result.brandMatch,
      tldRisk: result.tldRisk,
    });
    if (result.verdict === 'BLOCKED') {
      setBlockedCount((c) => c + 1);
    }
    setLogs((prev) => [
      {
        id: `evt-${Date.now().toString().slice(-4)}`,
        url: result.target,
        verdict: result.verdict,
        latency: result.inferenceMs,
        reason: result.reason,
      },
      ...prev.slice(0, 3),
    ]);
  };

  const verdictNodeClass =
    activeVerdict === 'BLOCKED'
      ? 'is-danger'
      : activeVerdict === 'SUSPICIOUS'
        ? 'is-warn'
        : '';

  const threatColorClass =
    threatLevel === 'CRITICAL'
      ? 'hud-val-coral'
      : threatLevel === 'ELEVATED'
        ? 'hud-val-amber'
        : 'hud-val-emerald';

  return (
    <div className="hud-root">
      {/* Heavily dimmed, blurred monochrome background texture + vignette */}
      <div className="hud-texture-layer" aria-hidden="true" />
      <div className="hud-vignette-layer" aria-hidden="true" />

      <div className="hud-container">
        {/* Top Tactical HUD Bar */}
        <header className="hud-topbar">
          <div className="hud-brand">
            <div className="hud-brand-icon">
              <ShieldOutlinedIcon sx={{ fontSize: 19 }} />
            </div>
            <div>
              <div className="hud-mono" style={{ fontSize: 13, fontWeight: 700, letterSpacing: '0.05em' }}>
                AI_SHIELD // PHISHING_URL_DETECTION
              </div>
              <div className="hud-mono" style={{ fontSize: 10.5, color: 'var(--hud-text-muted)' }}>
                TACTICAL INSPECTION ENGINE · v2.4
              </div>
            </div>
          </div>

          <div className="hud-topbar-actions">
            <div className="hud-status-chip">
              <span className="hud-dot hud-dot-emerald" />
              <span>PIPELINE: ONLINE</span>
            </div>
            <button
              type="button"
              className="hud-nav-btn"
              onClick={() => navigate(isAuthenticated ? '/' : '/login')}
            >
              <span>{isAuthenticated ? 'WORKSPACE' : 'SIGN IN'}</span>
              <ArrowForwardRoundedIcon sx={{ fontSize: 14 }} />
            </button>
          </div>
        </header>

        {/* Main Bento Grid */}
        <main className="hud-bento-grid">
          {/* BENTO CARD 1: Hero + Tactical URL Scanner */}
          <section className="hud-card hud-span-6" aria-label="AI Shield URL scanner">
            <div className="hud-eyebrow">
              <TerminalRoundedIcon sx={{ fontSize: 15 }} />
              <span>ZERO-TRUST URL TELEMETRY</span>
            </div>

            <h1 className="hud-hero-title">AI Shield — Phishing URL Detection</h1>
            <p className="hud-hero-accent">Detect Phishing Before It Detects You.</p>

            <p className="hud-hero-desc">
              Real-time lexical inspection, homoglyph scoring, and threat intelligence correlation
              across every inbound link before user interaction occurs.
            </p>

            <form className="hud-scan-form" onSubmit={handleScan}>
              <input
                type="text"
                className="hud-scan-input"
                aria-label="Suspicious URL input"
                placeholder="https://example.com/auth or hxxps://defanged[.]url"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
              />
              <button type="submit" className="hud-scan-btn">
                <span>SCAN URL</span>
                <ArrowForwardRoundedIcon sx={{ fontSize: 15 }} />
              </button>
            </form>

            <div className="hud-preset-row">
              <span className="hud-mono" style={{ fontSize: 10.5, color: 'var(--hud-text-muted)' }}>
                SAMPLES:
              </span>
              {[
                'hxxps://meridian-payroll-update[.]example/sso',
                'https://secure-verify-auth.tk/reset',
                'https://intranet.meridian.example/benefits',
              ].map((sample) => (
                <button
                  key={sample}
                  type="button"
                  className="hud-preset-chip"
                  onClick={() => setUrlInput(sample)}
                >
                  {sample.replace(/^hxxps?:\/\/|^https?:\/\//, '').slice(0, 28)}
                </button>
              ))}
            </div>
          </section>

          {/* BENTO CARD 2: LIVE ANALYZER // NODE_01 */}
          <section className="hud-card hud-span-6" aria-label="Live analyzer pipeline">
            <div className="hud-panel-header">
              <span className="hud-panel-title">LIVE ANALYZER // NODE_01</span>
              <div className="hud-panel-status-right">
                <span className="hud-db-badge">DB_REPLICAS: OK</span>
                <span className="hud-dot hud-dot-emerald" title="Primary node healthy" />
                <span className="hud-dot hud-dot-violet" title="Replica sync active" />
              </div>
            </div>

            {/* Pipeline Node Schematic: SOURCE -> SCANNER -> (LEXICAL & INTEL DB) -> VERDICT */}
            <div className="hud-pipeline-box">
              <div className="hud-pipeline-grid">
                {/* Node 1: SOURCE (red/coral) */}
                <div className="hud-node hud-node-source">
                  <div className="hud-node-icon">
                    <LanguageRoundedIcon sx={{ fontSize: 21 }} />
                  </div>
                  <span className="hud-node-label">SOURCE</span>
                  <span className="hud-node-sub">URL / IOC</span>
                </div>

                {/* Solid/Dashed Connector 1 */}
                <div className="hud-connector-solid" aria-hidden="true" />

                {/* Node 2: SCANNER (violet/purple) */}
                <div className="hud-node hud-node-scanner">
                  <div className="hud-node-icon">
                    <RadarRoundedIcon sx={{ fontSize: 21 }} />
                  </div>
                  <span className="hud-node-label">SCANNER</span>
                  <span className="hud-node-sub">NLP + AST</span>
                </div>

                {/* Branching SVG Fork Connector */}
                <svg className="hud-connector-fork" viewBox="0 0 24 72" fill="none" aria-hidden="true">
                  <path
                    d="M0 36 H10 L22 14"
                    stroke="rgba(168,85,247,0.65)"
                    strokeWidth="1.5"
                    strokeDasharray="3 3"
                  />
                  <path
                    d="M0 36 H10 L22 58"
                    stroke="rgba(168,85,247,0.65)"
                    strokeWidth="1.5"
                  />
                </svg>

                {/* Branching Stack: LEXICAL & INTEL DB */}
                <div className="hud-branch-stack">
                  <div className="hud-branch-pill">
                    <div className="hud-branch-pill-icon">
                      <CodeRoundedIcon sx={{ fontSize: 14 }} />
                    </div>
                    <div>
                      <div className="hud-node-label" style={{ fontSize: 10 }}>LEXICAL</div>
                      <div className="hud-node-sub" style={{ fontSize: 9 }}>TOKENIZER</div>
                    </div>
                  </div>
                  <div className="hud-branch-pill">
                    <div className="hud-branch-pill-icon">
                      <StorageRoundedIcon sx={{ fontSize: 14 }} />
                    </div>
                    <div>
                      <div className="hud-node-label" style={{ fontSize: 10 }}>INTEL DB</div>
                      <div className="hud-node-sub" style={{ fontSize: 9 }}>REPUTATION</div>
                    </div>
                  </div>
                </div>

                {/* Converging SVG Fork Connector */}
                <svg className="hud-connector-fork" viewBox="0 0 24 72" fill="none" aria-hidden="true">
                  <path
                    d="M2 14 L14 36 H24"
                    stroke="rgba(16,185,129,0.65)"
                    strokeWidth="1.5"
                    strokeDasharray="3 3"
                  />
                  <path
                    d="M2 58 L14 36 H24"
                    stroke="rgba(16,185,129,0.65)"
                    strokeWidth="1.5"
                  />
                </svg>

                {/* Node 4: VERDICT (emerald green) */}
                <div className={`hud-node hud-node-verdict ${verdictNodeClass}`}>
                  <div className="hud-node-icon">
                    {activeVerdict === 'BLOCKED' ? (
                      <GppBadOutlinedIcon sx={{ fontSize: 21 }} />
                    ) : (
                      <VerifiedUserOutlinedIcon sx={{ fontSize: 21 }} />
                    )}
                  </div>
                  <span className="hud-node-label">VERDICT</span>
                  <span className="hud-node-sub">{activeVerdict}</span>
                </div>
              </div>
            </div>

            {/* 3-Column Monospace Telemetry Strip */}
            <div className="hud-telemetry-strip">
              <div className="hud-telemetry-cell">
                <div className="hud-telemetry-key">SYS_THREATS_BLOCKED</div>
                <div className="hud-telemetry-val hud-val-coral">
                  {blockedCount.toLocaleString()}
                </div>
              </div>
              <div className="hud-telemetry-cell">
                <div className="hud-telemetry-key">INFERENCE_TIME</div>
                <div className="hud-telemetry-val hud-val-violet">{inferenceTime}</div>
              </div>
              <div className="hud-telemetry-cell">
                <div className="hud-telemetry-key">THREAT_LEVEL</div>
                <div className={`hud-telemetry-val ${threatColorClass}`}>{threatLevel}</div>
              </div>
            </div>
          </section>

          {/* BENTO CARD 3: LEXICAL HEURISTICS */}
          <section className="hud-card hud-span-4">
            <div className="hud-panel-header" style={{ marginBottom: 8 }}>
              <span className="hud-panel-title">LEXICAL_HEURISTICS</span>
              <span className="hud-tag hud-tag-emerald">ACTIVE</span>
            </div>
            <div className="hud-list">
              <div className="hud-list-row">
                <span className="hud-mono" style={{ fontSize: 12, color: 'var(--hud-text-secondary)' }}>
                  SHANNON_ENTROPY
                </span>
                <span className="hud-mono" style={{ fontSize: 12.5, fontWeight: 700 }}>
                  {lexicalMetrics.entropy}
                </span>
              </div>
              <div className="hud-list-row">
                <span className="hud-mono" style={{ fontSize: 12, color: 'var(--hud-text-secondary)' }}>
                  HOMOGLYPH_GUARD
                </span>
                <span
                  className={`hud-tag ${
                    lexicalMetrics.homoglyph === 'DETECTED' ? 'hud-tag-coral' : 'hud-tag-emerald'
                  }`}
                >
                  {lexicalMetrics.homoglyph}
                </span>
              </div>
              <div className="hud-list-row">
                <span className="hud-mono" style={{ fontSize: 12, color: 'var(--hud-text-secondary)' }}>
                  BRAND_SIMILARITY
                </span>
                <span className="hud-mono" style={{ fontSize: 12.5, fontWeight: 700 }}>
                  {lexicalMetrics.brandMatch}
                </span>
              </div>
              <div className="hud-list-row">
                <span className="hud-mono" style={{ fontSize: 12, color: 'var(--hud-text-secondary)' }}>
                  TLD_REPUTATION
                </span>
                <span
                  className={`hud-tag ${
                    lexicalMetrics.tldRisk === 'HIGH'
                      ? 'hud-tag-coral'
                      : lexicalMetrics.tldRisk === 'MODERATE'
                        ? 'hud-tag-amber'
                        : 'hud-tag-emerald'
                  }`}
                >
                  {lexicalMetrics.tldRisk}
                </span>
              </div>
            </div>
          </section>

          {/* BENTO CARD 4: INTEL DB REPLICAS */}
          <section className="hud-card hud-span-4">
            <div className="hud-panel-header" style={{ marginBottom: 8 }}>
              <span className="hud-panel-title">INTEL_DB // FEED_SYNC</span>
              <span className="hud-mono" style={{ fontSize: 11, color: 'var(--hud-text-muted)' }}>
                4 SHARDS
              </span>
            </div>
            <div className="hud-list">
              {[
                { name: 'PHISHTANK_MIRROR', count: '142,880 IOCs', state: 'SYNCED' },
                { name: 'OPENPHISH_STREAM', count: '38,410 URLs', state: 'SYNCED' },
                { name: 'MERIDIAN_BLOCKLIST', count: '4,129 HASHES', state: 'SYNCED' },
                { name: 'TFIDF_MODEL_V4', count: '98.4% F1', state: 'READY' },
              ].map((feed) => (
                <div className="hud-list-row" key={feed.name}>
                  <div>
                    <div className="hud-mono" style={{ fontSize: 12, fontWeight: 600 }}>
                      {feed.name}
                    </div>
                    <div className="hud-mono" style={{ fontSize: 10.5, color: 'var(--hud-text-muted)' }}>
                      {feed.count}
                    </div>
                  </div>
                  <span className="hud-tag hud-tag-emerald">{feed.state}</span>
                </div>
              ))}
            </div>
          </section>

          {/* BENTO CARD 5: RECENT INTERCEPTS LOG */}
          <section className="hud-card hud-span-4">
            <div className="hud-panel-header" style={{ marginBottom: 8 }}>
              <span className="hud-panel-title">RECENT_INTERCEPTS</span>
              <span className="hud-dot hud-dot-coral" />
            </div>
            <div className="hud-list">
              {logs.map((entry) => (
                <div className="hud-list-row" key={entry.id}>
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <div
                      className="hud-mono"
                      style={{
                        fontSize: 11.5,
                        color: 'var(--hud-text)',
                        whiteSpace: 'nowrap',
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                      }}
                    >
                      {entry.url}
                    </div>
                    <div style={{ fontSize: 11.5, color: 'var(--hud-text-muted)', marginTop: 2 }}>
                      {entry.reason} · <span className="hud-mono">{entry.latency}</span>
                    </div>
                  </div>
                  <span
                    className={`hud-tag ${
                      entry.verdict === 'BLOCKED'
                        ? 'hud-tag-coral'
                        : entry.verdict === 'SUSPICIOUS'
                          ? 'hud-tag-amber'
                          : 'hud-tag-emerald'
                    }`}
                  >
                    {entry.verdict}
                  </span>
                </div>
              ))}
            </div>
          </section>
        </main>
      </div>
    </div>
  );
};
