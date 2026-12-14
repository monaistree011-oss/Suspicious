import React from 'react';
import { motion } from 'framer-motion';
import { Box, Typography } from '@mui/material';
import ShowChartRoundedIcon from '@mui/icons-material/ShowChartRounded';
import MemoryOutlinedIcon from '@mui/icons-material/MemoryOutlined';
import WorkspacePremiumOutlinedIcon from '@mui/icons-material/WorkspacePremiumOutlined';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  LabelList,
  PolarAngleAxis,
  RadialBar,
  RadialBarChart,
  ResponsiveContainer,
  Tooltip as RechartsTooltip,
  XAxis,
  YAxis,
} from 'recharts';

export interface PipelineModelMetric {
  active: boolean;
  contribution: number;
  risk_score: number | null;
  detail: string;
}

export interface ThreatAnalyticsData {
  reports?: Array<{ analyzer_name?: string; evidence?: { matched_rules?: string[]; matched_signals?: string[] } }>;
  explanation_source?: string;
  mode?: string;
  verdict?: string;
  label?: 0 | 1 | string;
  phishing_score?: number;
  score?: number;
  probs?: {
    safe?: number;
    benign?: number;
    suspicious?: number;
    phishing?: number;
    malware?: number;
  };
  fusion?: {
    fused_prob: number;
    label: 0 | 1;
    text: number | null;
    url: number | null;
    img: number | null;
    ocr: number | null;
  };
  model_contributions?: {
    bert?: PipelineModelMetric;
    resnet?: PipelineModelMetric;
    ocr?: PipelineModelMetric | number | null;
    top_contributor?: string | null;
    sources?: Record<'rules' | 'yara' | 'reputation', { points: number; contribution: number }>;
    text?: number | null;
    url?: number | null;
    image?: number | null;
    ocr_score?: number | null;
    heuristics?: number | null;
    llm?: number | null;
  };
  ocr_text?: string | null;
  ocr?: { text?: string | null } | string | null;
  signals?: string[] | Record<string, number | null | undefined>;
}

const MODEL_NAMES = {
  bert: 'BERT', resnet: 'ResNet', ocr: 'OCR',
  rules: 'Rules', yara: 'YARA', reputation: 'Reputation',
};

interface ContributionItem {
  key: keyof typeof MODEL_NAMES;
  name: string;
  points?: number;
  active: boolean;
  contribution: number;
  risk_score: number | null;
  color: string;
  detail: string;
}

const MODEL_COLORS: Record<ContributionItem['key'], string> = {
  rules: '#ea580c',
  yara: '#2563eb',
  reputation: '#0d9488',
  bert: '#ea580c',
  resnet: '#2563eb',
  ocr: '#0d9488',
};

const SOURCE_KEYS = ['rules', 'yara', 'reputation'] as const;

function scorePercent(data: ThreatAnalyticsData): number | null {
  const probability = (value?: number) =>
    typeof value === 'number' && Number.isFinite(value) && value >= 0 && value <= 1 ? value : null;
  const phishing = probability(data.probs?.phishing);
  const malware = probability(data.probs?.malware);
  const combined = phishing === null && malware === null ? null : Math.min(1, (phishing ?? 0) + (malware ?? 0));
  const risk = probability(data.phishing_score) ?? combined ?? probability(data.fusion?.fused_prob);
  if (risk !== null) return Math.round(risk * 1000) / 10;
  // Both detection APIs report the stand-alone score on a 0–10 scale.
  if (typeof data.score === 'number' && data.score >= 0 && data.score <= 10) {
    return Math.round(data.score * 100) / 10;
  }
  const sources = data.model_contributions?.sources;
  if (!sources || !SOURCE_KEYS.every(key => Number.isFinite(sources[key]?.points) && sources[key].points >= 0)) return null;
  const total = SOURCE_KEYS.reduce((sum, key) => sum + sources[key].points, 0);
  return total <= 100 ? total : null;
}

export function getThreatSummary(data: ThreatAnalyticsData) {
  const score = scorePercent(data);
  const verdict = data.verdict?.toUpperCase();
  const label = typeof data.label === 'string' ? data.label.toLowerCase() : data.label;
  let tier: 'malware' | 'high' | 'moderate' | 'low' | 'inconclusive';
  if (verdict === 'MALWARE' || label === 'malware') tier = 'malware';
  else if (verdict === 'DANGEROUS' || verdict === 'PHISHING') tier = 'high';
  else if (verdict === 'SUSPICIOUS') tier = 'moderate';
  else if (verdict === 'INCONCLUSIVE') tier = 'inconclusive';
  else if (verdict === 'SAFE') tier = 'low';
  else if (label === 'phishing' || label === 1 || (score !== null && score >= 72)) tier = 'high';
  else if (score !== null && score >= 45) tier = 'moderate';
  else tier = label === 'benign' || label === 0 ? 'low' : 'inconclusive';
  return { score, tier };
}

function getThreatTier(tier: ReturnType<typeof getThreatSummary>['tier']) {
  if (tier === 'malware') {
    return {
      label: 'Malware Threat',
      color: '#9333ea',
      bg: 'rgba(147, 51, 234, 0.1)',
      border: 'rgba(147, 51, 234, 0.35)',
    };
  }
  if (tier === 'high') {
    return {
      label: 'High Threat',
      color: '#ef4444',
      bg: 'rgba(239, 68, 68, 0.1)',
      border: 'rgba(239, 68, 68, 0.35)',
    };
  }
  if (tier === 'moderate') {
    return {
      label: 'Moderate Risk',
      color: '#f59e0b',
      bg: 'rgba(245, 158, 11, 0.1)',
      border: 'rgba(245, 158, 11, 0.35)',
    };
  }
  if (tier === 'inconclusive') {
    return {
      label: 'Inconclusive',
      color: '#94a3b8',
      bg: 'rgba(148, 163, 184, 0.12)',
      border: 'rgba(148, 163, 184, 0.3)',
    };
  }
  return {
    label: 'Low Risk',
    color: '#10b981',
    bg: 'rgba(16, 185, 129, 0.1)',
    border: 'rgba(16, 185, 129, 0.35)',
  };
}

function isPipelineMetric(val: unknown): val is PipelineModelMetric {
  return (
    typeof val === 'object' &&
    val !== null &&
    'active' in val &&
    'contribution' in val &&
    typeof (val as PipelineModelMetric).active === 'boolean' &&
    Number.isFinite((val as PipelineModelMetric).contribution)
  );
}

function formatPct(value: number): string {
  const rounded = Math.round(value * 10) / 10;
  return Number.isInteger(rounded) ? String(rounded) : rounded.toFixed(1);
}

// Older Python sessions expose the matched signals and the final score, but
// not the individual score increments. Only split a score when unambiguous.
function legacyPoints(data: ThreatAnalyticsData, score: number) {
  const evidence = data.reports?.find(r => r.analyzer_name === 'LocalRules')?.evidence;
  const flags = evidence?.matched_signals;
  if (!flags || !Array.isArray(flags) || !score) return;
  const signatures = new Set(evidence?.matched_rules);
  const reputation = flags.some(f => f === 'Training set match' || f === 'Local threat feed match');
  const weights = new Map([
    ['Urgency or account pressure', 18], ['Request for credentials', 26],
    ['Verification or payment request', 20], ['Suspicious script operations', 48],
    ['Unusual URL structure', 32], ['Link with risk indicators', 15],
  ]);
  const rules = flags.filter(f => !signatures.has(f) && f !== 'Training set match' && f !== 'Local threat feed match');
  if (rules.some(f => !weights.has(f)) || (signatures.size && reputation)) return;
  const points = Math.min(100, rules.reduce((sum, flag) => sum + (weights.get(flag) ?? 0), 0));
  if (points > score || (!signatures.size && !reputation && points !== score)) return;
  const share = Math.round(100 * points / score);
  return {
    rules: { points, contribution: share },
    yara: { points: signatures.size ? score - points : 0, contribution: signatures.size ? 100 - share : 0 },
    reputation: { points: reputation ? score - points : 0, contribution: reputation ? 100 - share : 0 },
  };
}

export function deriveEngineContributions(data: ThreatAnalyticsData, score: number | null) {
  const mc = data.model_contributions;
  const items: ContributionItem[] = [];
  const sources = mc?.sources ?? (score !== null && score > 0 ? legacyPoints(data, score) : undefined);
  const local = Boolean(sources || data.reports?.some(r => r.analyzer_name === 'LocalRules'));
  if (sources) {
    const descriptions = {
      rules: 'Patterns in the submitted content, links and extracted text',
      yara: 'Additional points from matching YARA signatures',
      reputation: 'Additional points from local dataset and threat feed matches',
    };
    for (const key of SOURCE_KEYS) {
      const source = sources[key];
      if (!source || !Number.isFinite(source.points) || source.points < 0) continue;
      items.push({
        key, name: MODEL_NAMES[key], color: MODEL_COLORS[key],
        active: true, contribution: 0, points: source.points,
        risk_score: null, detail: descriptions[key],
      });
    }
    // A partial breakdown must not claim 100% of the score.
    const total = items.reduce((sum, item) => sum + (item.points ?? 0), 0);
    if (total !== score) items.length = 0;
    else if (total > 0) {
      // Round shares together so they sum to exactly 100%, like the Python API.
      const remainder = (item: ContributionItem) => (item.points! * 100) % total;
      for (const item of items) item.contribution = Math.floor(item.points! * 100 / total);
      const left = 100 - items.reduce((sum, item) => sum + item.contribution, 0);
      for (const item of [...items].sort((a, b) => remainder(b) - remainder(a)).slice(0, left)) {
        item.contribution++;
      }
    }
  } else if (local && score !== null) {
    // Older Python sessions provide only the aggregate LocalRules report.
    items.push({
      key: 'rules', name: 'Local checks', color: MODEL_COLORS.rules,
      active: true, contribution: score > 0 ? 100 : 0, points: score,
      risk_score: null, detail: 'Combined rules, YARA and reputation score',
    });
  } else if (isPipelineMetric(mc?.bert) || isPipelineMetric(mc?.resnet) || isPipelineMetric(mc?.ocr)) {
    for (const key of ['bert', 'resnet', 'ocr'] as const) {
      const metric = mc?.[key];
      if (isPipelineMetric(metric) && metric.contribution >= 0 && metric.contribution <= 100) {
        items.push({ ...metric, contribution: metric.active ? metric.contribution : 0,
          key, name: MODEL_NAMES[key], color: MODEL_COLORS[key] });
      }
    }
  }

  const activeItems = items.filter(i => i.contribution > 0);
  const topContributor =
    [...activeItems].sort((a, b) => b.contribution - a.contribution || (b.points ?? 0) - (a.points ?? 0))[0];
  const note = local ? [
    !items.length ? 'The server did not return a matching point breakdown.' :
      score === 0 ? 'No risk points were added. This alone does not confirm safety.' :
      sources ? `Each percentage shows a share of the ${score} risk points.` : 'This server reports a combined local score.',
    data.ocr_text?.trim() && 'OCR extracted the image text.',
    data.explanation_source === 'provider' && 'The AI provider supplied the explanation only.',
  ].filter(Boolean).join(' ') : '';
  return { items, topContributor, note };
}

function metricLabel(item: ContributionItem) {
  if (item.points != null) return `${item.points} risk ${item.points === 1 ? 'point' : 'points'}`;
  if (!item.active) return 'Not invoked';
  return typeof item.risk_score === 'number' ? `Risk: ${item.risk_score.toFixed(1)}%` : 'Active';
}

interface CustomTooltipProps {
  active?: boolean;
  payload?: Array<{ payload?: Record<string, unknown> }>;
}

const GaugeTooltip: React.FC<CustomTooltipProps> = ({ active, payload }) => {
  if (!active || !payload?.length) return null;
  const entry = payload[0]?.payload as { tier?: string; value?: number } | undefined;
  if (!entry) return null;
  return (
    <Box
      sx={{
        px: 1.5,
        py: 1,
        borderRadius: 2,
        border: '1px solid var(--g-card-border)',
        background: 'var(--g-popover-bg)',
        boxShadow: 'var(--g-card-shadow)',
      }}
    >
      <Typography variant="caption" fontWeight={700} display="block">
        Risk score
      </Typography>
      <Typography variant="caption" color="text.secondary" sx={{ fontVariantNumeric: 'tabular-nums' }}>
        {entry.tier}: <strong>{Number(entry.value ?? 0).toFixed(1)}%</strong>
      </Typography>
    </Box>
  );
};

const ContributionTooltip: React.FC<CustomTooltipProps> = ({ active, payload }) => {
  if (!active || !payload?.length) return null;
  const item = payload[0]?.payload as ContributionItem | undefined;
  if (!item) return null;
  return (
    <Box
      sx={{
        px: 1.5,
        py: 1,
        maxWidth: 230,
        borderRadius: 2,
        border: '1px solid var(--g-card-border)',
        background: 'var(--g-popover-bg)',
        boxShadow: 'var(--g-card-shadow)',
      }}
    >
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
        <Box
          sx={{
            width: 8,
            height: 8,
            borderRadius: '50%',
            bgcolor: item.color,
            flexShrink: 0,
          }}
        />
        <Typography variant="caption" fontWeight={700}>
          {item.name}
        </Typography>
      </Box>
      <Typography variant="caption" color="text.secondary" display="block" sx={{ mt: 0.25 }}>
        {item.detail}
      </Typography>
      <Box
        sx={{
          mt: 1,
          pt: 0.75,
          borderTop: '1px solid var(--g-divider)',
          display: 'grid',
          gap: 0.35,
          fontVariantNumeric: 'tabular-nums',
        }}
      >
        <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 2 }}>
          <Typography variant="caption" color="text.secondary">
            Contribution:
          </Typography>
          <Typography variant="caption" fontWeight={700}>
            {formatPct(item.contribution)}%
          </Typography>
        </Box>
        <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 2 }}>
          <Typography variant="caption" color="text.secondary">
            {item.points != null ? 'Risk points:' : 'Model Risk:'}
          </Typography>
          <Typography variant="caption" fontWeight={700}>
            {item.points != null
              ? `${item.points} ${item.points === 1 ? 'pt' : 'pts'}`
              : item.active && typeof item.risk_score === 'number'
                ? `${item.risk_score.toFixed(1)}%`
                : 'Inactive'}
          </Typography>
        </Box>
      </Box>
    </Box>
  );
};

export const ThreatAnalyticsChart: React.FC<{ data: ThreatAnalyticsData }> = ({ data }) => {
  const { score: threatScore, tier: level } = getThreatSummary(data);
  const tier = getThreatTier(level);
  const gaugeData = [{ name: 'Threat', value: threatScore, tier: tier.label, fill: tier.color }];
  const { items: modelItems, topContributor, note } = deriveEngineContributions(data, threatScore);

  return (
    <motion.div
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.2 }}
    >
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
      <Box
        sx={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: 1,
        }}
      >
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
          <ShowChartRoundedIcon sx={{ color: '#ea580c', fontSize: 20 }} />
          <Typography variant="subtitle1" fontWeight={700}>
            Threat Score &amp; Model Contribution
          </Typography>
        </Box>
        <Box
          sx={{
            display: 'inline-flex',
            alignItems: 'center',
            gap: 0.75,
            px: 1.5,
            py: 0.5,
            borderRadius: 2,
            border: '1px solid rgba(234, 88, 12, 0.35)',
            background: 'rgba(234, 88, 12, 0.08)',
            color: '#ea580c',
          }}
        >
          {topContributor && <WorkspacePremiumOutlinedIcon sx={{ fontSize: 15 }} />}
          <Typography variant="caption" fontWeight={700} sx={{ fontVariantNumeric: 'tabular-nums' }}>
            {topContributor
              ? <>Top Driver: <strong>{topContributor.name}</strong> ({topContributor.points != null
                ? `${topContributor.points} of ${threatScore} points`
                : `${formatPct(topContributor.contribution)}%`})</>
              : threatScore === 0 ? 'No risk points' : 'Breakdown unavailable'}
          </Typography>
        </Box>
      </Box>

      <Box
        sx={{
          display: 'grid',
          gridTemplateColumns: { xs: 'minmax(0, 1fr)', md: 'minmax(0, 5fr) minmax(0, 7fr)' },
          gap: 2,
          alignItems: 'stretch',
        }}
      >
        {/* Left: Threat Probability Radial Gauge */}
        <Box
          sx={{
            p: 2.25,
            borderRadius: 2.5,
            border: '1px solid var(--g-card-border)',
            background: 'var(--g-card-subtle)',
            display: 'flex',
            flexDirection: 'column',
            alignItems: 'center',
            justifyContent: 'space-between',
          }}
        >
          <Box
            sx={{
              width: '100%',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 1,
            }}
          >
            <Typography variant="body2" fontWeight={700}>
              Risk score
            </Typography>
            <Box
              sx={{
                px: 1.25,
                py: 0.25,
                borderRadius: 999,
                border: `1px solid ${tier.border}`,
                background: tier.bg,
              }}
            >
              <Typography variant="caption" fontWeight={700} sx={{ color: tier.color }}>
                {tier.label}
              </Typography>
            </Box>
          </Box>

          <Box sx={{ position: 'relative', width: '100%', maxWidth: 220, height: 170 }}>
            {threatScore !== null && <ResponsiveContainer width="100%" height="100%">
              <RadialBarChart
                cx="50%"
                cy="55%"
                innerRadius="70%"
                outerRadius="95%"
                barSize={14}
                data={gaugeData}
                startAngle={220}
                endAngle={-40}
              >
                <PolarAngleAxis type="number" domain={[0, 100]} angleAxisId={0} tick={false} />
                <RadialBar
                  background={{ fill: 'var(--g-track)' }}
                  dataKey="value"
                  cornerRadius={10}
                  isAnimationActive={false}
                />
                <RechartsTooltip content={<GaugeTooltip />} />
              </RadialBarChart>
            </ResponsiveContainer>}
            <Box
              sx={{
                pointerEvents: 'none',
                position: 'absolute',
                inset: 0,
                display: 'flex',
                flexDirection: 'column',
                alignItems: 'center',
                justifyContent: 'center',
                pt: 1.5,
              }}
            >
              <Typography
                variant="h4"
                fontWeight={800}
                sx={{ fontVariantNumeric: 'tabular-nums', lineHeight: 1.1, fontSize: '1.65rem' }}
              >
                {threatScore === null ? 'Unavailable' : `${threatScore.toFixed(1)}%`}
              </Typography>
              <Typography
                variant="caption"
                color="text.secondary"
                sx={{ fontSize: '0.68rem', letterSpacing: '0.06em', mt: 0.4 }}
              >
                {threatScore === null ? 'No score reported' : '0–100% SCALE'}
              </Typography>
            </Box>
          </Box>

          <Box
            sx={{
              width: '100%',
              display: 'flex',
              justifyContent: 'space-between',
              px: 1,
              fontSize: '0.72rem',
              color: 'text.secondary',
              fontVariantNumeric: 'tabular-nums',
            }}
          >
            <span>0% No signal</span>
            <span>50%</span>
            <span>100% Critical</span>
          </Box>
        </Box>

        {/* Right: Pipeline Model Contribution Breakdown */}
        <Box
          sx={{
            p: 2.25,
            borderRadius: 2.5,
            border: '1px solid var(--g-card-border)',
            background: 'var(--g-card-subtle)',
            display: 'flex',
            flexDirection: 'column',
            justifyContent: 'space-between',
            gap: 1.5,
          }}
        >
          <Box
            sx={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 1,
            }}
          >
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75 }}>
              <MemoryOutlinedIcon sx={{ fontSize: 16, color: 'text.secondary' }} />
              <Typography variant="body2" fontWeight={700}>
                Pipeline Model Contribution
              </Typography>
            </Box>
            <Typography variant="caption" color="text.secondary" sx={{ fontVariantNumeric: 'tabular-nums' }}>
              {modelItems.length > 0 && (note ? 'Share of risk score' : 'Share of Decision (%)')}
            </Typography>
          </Box>

          {modelItems.length > 0 ? (
            <Box sx={{ width: '100%', minWidth: 0, height: 62 + modelItems.length * 32 }}>
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={modelItems}
                  layout="vertical"
                  margin={{ top: 4, right: 52, left: 0, bottom: 4 }}
                  barCategoryGap="24%"
                >
                  <CartesianGrid strokeDasharray="3 3" horizontal={false} stroke="var(--g-chart-grid)" />
                  <XAxis
                    type="number"
                    domain={[0, 100]}
                    ticks={[0, 25, 50, 75, 100]}
                    tickFormatter={(v) => `${v}%`}
                    tick={{ fontSize: 11, fill: 'var(--g-chart-axis)' }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <YAxis
                    type="category"
                    dataKey="name"
                    width={88}
                    tick={{ fontSize: 12, fontWeight: 600, fill: 'var(--g-text)' }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <RechartsTooltip
                    cursor={{ fill: 'var(--g-row-hover)' }}
                    content={<ContributionTooltip />}
                  />
                  <Bar dataKey="contribution" background={{ fill: 'var(--g-track)', radius: 6 }}
                    radius={[0, 6, 6, 0]} maxBarSize={22} isAnimationActive={false}>
                    {modelItems.map((entry) => (
                      <Cell key={entry.key} fill={entry.active ? entry.color : 'var(--g-track)'} />
                    ))}
                    <LabelList
                      dataKey="contribution"
                      position="right"
                      formatter={(val: unknown) => `${formatPct(Number(val ?? 0))}%`}
                      style={{ fontSize: 12, fontWeight: 700, fill: 'var(--g-text)' }}
                    />
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </Box>
          ) : (
            <Typography variant="body2" color="text.secondary">
              {threatScore === 0 ? 'No top contributor for this scan.' : 'This result has no contribution data.'}
            </Typography>
          )}
          {note && <Typography variant="caption" color="text.secondary">{note}</Typography>}
          {modelItems.length > 0 && (
            <Box
              sx={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 155px), 1fr))',
                gap: 1.25,
                pt: 1.25,
                borderTop: '1px solid var(--g-divider)',
              }}
            >
              {modelItems.map((m) => (
                <Box
                  key={m.key}
                  sx={{
                    px: 1.5,
                    py: 1,
                    borderRadius: 2,
                    border: '1px solid var(--g-card-border)',
                    background: 'var(--g-card)',
                    opacity: m.active ? 1 : 0.6,
                  }}
                >
                  <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 0.5 }}>
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, minWidth: 0 }}>
                      <Box
                        sx={{
                          width: 8,
                          height: 8,
                          borderRadius: '50%',
                          bgcolor: m.active ? m.color : 'var(--g-text-dim)',
                          flexShrink: 0,
                        }}
                      />
                      <Typography variant="caption" fontWeight={700} noWrap>
                        {m.name}
                      </Typography>
                    </Box>
                    <Typography variant="caption" fontWeight={700} sx={{ fontVariantNumeric: 'tabular-nums' }}>
                      {formatPct(m.contribution)}%
                    </Typography>
                  </Box>
                  <Typography
                    variant="caption"
                    color="text.secondary"
                    display="block"
                    noWrap
                    sx={{ fontSize: '0.72rem', mt: 0.35, fontVariantNumeric: 'tabular-nums' }}
                  >
                    {metricLabel(m)}
                  </Typography>
                </Box>
              ))}
            </Box>
          )}
        </Box>
      </Box>
    </Box>
    </motion.div>
  );
};
