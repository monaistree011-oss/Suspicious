import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Alert, Box, Button, Slider, Typography } from '@mui/material';
import { motion } from 'framer-motion';
import {
  Activity,
  CheckCircle2,
  Gauge,
  RefreshCw,
  RotateCcw,
  ShieldCheck,
  SlidersHorizontal,
  Zap,
  type LucideIcon,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Line,
  LineChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip as RechartsTooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../api/client';
import { SkeletonLoader } from '../components/SkeletonLoader';
import { TOKENS } from '../theme';
import type {
  FeatureImportanceItem,
  ModelMetricsModality,
  ModelMetricsPayload,
  ThresholdSweepPoint,
} from '../types';

type MetricTone = 'green' | 'blue' | 'purple' | 'amber';

const MODALITY_OPTIONS: { id: ModelMetricsModality; label: string }[] = [
  { id: 'all', label: 'All Modalities' },
  { id: 'url', label: 'URLs' },
  { id: 'email', label: 'Emails' },
  { id: 'sms', label: 'SMS' },
  { id: 'script', label: 'Scripts' },
];

const CATEGORY_COLORS: Record<FeatureImportanceItem['category'], string> = {
  URL: '#38bdf8',
  NLP: '#00bc7d',
  Script: '#a855f7',
  Fusion: '#f59e0b',
};

function formatNumber(value?: number | null): string {
  return Number(value || 0).toLocaleString('en-US');
}

function formatPercent(value?: number | null): string {
  if (value === undefined || value === null || Number.isNaN(Number(value))) {
    return 'Not available';
  }
  return `${Number(value).toFixed(2)}%`;
}

interface MetricCardProps {
  label: string;
  value: string;
  detail: string;
  tone: MetricTone;
  icon: LucideIcon;
}

const MetricCard: React.FC<MetricCardProps> = ({ label, value, detail, tone, icon: CardIcon }) => (
  <motion.article
    className={`stat-card ${tone} metric-card`}
    initial={{ opacity: 0, y: 8 }}
    animate={{ opacity: 1, y: 0 }}
    transition={{ duration: 0.2 }}
    whileHover={{ y: -2 }}
  >
    <span className={`icon-badge ${tone}`}>
      <CardIcon />
    </span>
    <div className="stat-copy">
      <strong style={{ fontVariantNumeric: 'tabular-nums' }}>{value}</strong>
      <span>{label}</span>
      <small>{detail}</small>
    </div>
  </motion.article>
);

const FeatureImportanceChart: React.FC<{ data: FeatureImportanceItem[] }> = ({ data }) => {
  const chartData = data.slice(0, 8).map((item) => ({
    ...item,
    shortName: item.label || item.feature.replace(/_/g, ' '),
  }));

  if (!chartData.length || !chartData.some((item) => Number(item.importance) > 0)) {
    return (
      <Box sx={{ height: 260, display: 'flex', alignItems: 'center', justifyContent: 'center' }}>
        <Typography variant="body2" color="text.secondary">
          Model signal importance data is currently unavailable.
        </Typography>
      </Box>
    );
  }

  return (
    <Box sx={{ width: '100%', height: 270 }}>
      <ResponsiveContainer width="100%" height="100%">
        <BarChart
          data={chartData}
          layout="vertical"
          margin={{ top: 6, right: 20, bottom: 4, left: 10 }}
        >
          <CartesianGrid horizontal={false} stroke="var(--g-chart-grid)" />
          <XAxis
            type="number"
            stroke="var(--g-chart-axis)"
            axisLine={false}
            tickLine={false}
            tick={{ fontSize: 11, fill: 'var(--g-chart-axis)' }}
            tickFormatter={(value) => `${value}%`}
          />
          <YAxis
            type="category"
            dataKey="shortName"
            width={138}
            stroke="var(--g-chart-axis)"
            axisLine={false}
            tickLine={false}
            tick={{ fontSize: 11.5, fill: 'var(--g-text)' }}
          />
          <RechartsTooltip
            cursor={{ fill: 'var(--g-row-hover)' }}
            content={({ active, payload }) => {
              if (!active || !payload?.length) return null;
              const item = payload[0].payload as FeatureImportanceItem & { shortName: string };
              return (
                <Box
                  sx={{
                    px: 1.5,
                    py: 1,
                    borderRadius: '10px',
                    backgroundColor: 'var(--g-popover-bg)',
                    border: '1px solid var(--g-card-border)',
                    boxShadow: 'var(--g-card-shadow)',
                  }}
                >
                  <Typography sx={{ fontSize: '12.5px', fontWeight: 700, color: 'var(--g-text)' }}>
                    {item.shortName}
                  </Typography>
                  <Typography sx={{ fontSize: '12px', color: 'var(--g-text-muted)', fontVariantNumeric: 'tabular-nums' }}>
                    {item.category} · {Number(item.importance).toFixed(2)}%
                  </Typography>
                </Box>
              );
            }}
          />
          <Bar dataKey="importance" radius={[0, 6, 6, 0]} maxBarSize={20}>
            {chartData.map((entry) => (
              <Cell key={entry.feature} fill={CATEGORY_COLORS[entry.category] || '#38bdf8'} />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </Box>
  );
};

const THRESHOLD_PRESETS = [
  { label: 'Lenient 0.35', value: 0.35 },
  { label: 'Balanced 0.50', value: 0.5 },
  { label: 'Strict 0.65', value: 0.65 },
];

export const ModelPerformancePage: React.FC = () => {
  const [modality, setModality] = useState<ModelMetricsModality>('all');
  const [metricsData, setMetricsData] = useState<ModelMetricsPayload | null>(null);
  const [simThreshold, setSimThreshold] = useState<number>(0.5);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');

  const fetchMetrics = useCallback(
    async (selectedModality: ModelMetricsModality, forceRefresh = false) => {
      if (forceRefresh) setRefreshing(true);
      else setLoading(true);
      setError('');
      try {
        const res = await api.get<ModelMetricsPayload>('/model/metrics', {
          params: {
            modality: selectedModality,
            ...(forceRefresh ? { refresh: '1' } : {}),
          },
        });
        setMetricsData(res.data);
      } catch {
        setError('Could not load model performance metrics. Check your session or try refreshing.');
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    []
  );

  useEffect(() => {
    void fetchMetrics(modality, false);
  }, [modality, fetchMetrics]);

  const defaultThreshold = metricsData?.model?.decisionThreshold ?? 0.5;
  const thresholdSweep = metricsData?.thresholdSweep || [];

  const activePoint: ThresholdSweepPoint | null = useMemo(() => {
    if (!thresholdSweep.length) return null;
    let closest = thresholdSweep[0];
    let minDiff = Math.abs(closest.threshold - simThreshold);
    for (const pt of thresholdSweep) {
      const diff = Math.abs(pt.threshold - simThreshold);
      if (diff < minDiff) {
        closest = pt;
        minDiff = diff;
      }
    }
    return closest;
  }, [thresholdSweep, simThreshold]);

  const activeAccuracy = activePoint ? activePoint.accuracy : metricsData?.accuracy;
  const activeBalancedAccuracy = activePoint
    ? activePoint.balancedAccuracy
    : metricsData?.balancedAccuracy;
  const activePrecision = activePoint ? activePoint.precision : metricsData?.precision;
  const activeRecall = activePoint ? activePoint.recall : metricsData?.recall;
  const activeF1 = activePoint ? activePoint.f1Score : metricsData?.f1Score;
  const matrix = activePoint?.confusionMatrix ||
    metricsData?.confusionMatrix || {
      trueNegative: 0,
      falsePositive: 0,
      falseNegative: 0,
      truePositive: 0,
    };

  const totalNegatives = matrix.trueNegative + matrix.falsePositive;
  const totalPositives = matrix.truePositive + matrix.falseNegative;
  const activeFpr =
    activePoint?.fpr ??
    (totalNegatives > 0 ? Number(((matrix.falsePositive / totalNegatives) * 100).toFixed(2)) : 0);
  const activeFnr =
    activePoint?.fnr ??
    (totalPositives > 0 ? Number(((matrix.falseNegative / totalPositives) * 100).toFixed(2)) : 0);

  const isSimulated = Math.abs(simThreshold - defaultThreshold) >= 0.005;
  const operatingProfile =
    simThreshold < 0.45
      ? 'High Sensitivity (catches more lures)'
      : simThreshold > 0.58
        ? 'Low False-Alarm Mode'
        : 'Balanced Operating Point';

  const evaluated = formatNumber(metricsData?.evaluatedSamples || 0);
  const training = metricsData?.training;

  const cards: MetricCardProps[] = [
    {
      label: 'Accuracy',
      value: formatPercent(activeAccuracy),
      detail: isSimulated
        ? `Simulated @ ${simThreshold.toFixed(2)}`
        : training?.policy
          ? 'Guarded evaluation active'
          : `${evaluated} evaluated checks`,
      tone: 'green',
      icon: Gauge,
    },
    {
      label: 'Precision',
      value: formatPercent(activePrecision),
      detail: `Balanced accuracy ${formatPercent(activeBalancedAccuracy)}`,
      tone: 'blue',
      icon: ShieldCheck,
    },
    {
      label: 'Recall',
      value: formatPercent(activeRecall),
      detail: `Threshold ${simThreshold.toFixed(2)}`,
      tone: 'purple',
      icon: Activity,
    },
    {
      label: 'F1 Score',
      value: formatPercent(activeF1),
      detail: `${evaluated} validation checks`,
      tone: 'amber',
      icon: Zap,
    },
  ];

  return (
    <Box sx={{ display: 'grid', gap: 2.5 }}>
      {/* Header Row */}
      <Box
        sx={{
          display: 'flex',
          alignItems: 'center',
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
            <Activity size={21} />
          </Box>
          <Typography variant="h4" sx={{ lineHeight: 1.15 }}>
            Model Performance
          </Typography>
        </Box>

        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25, flexWrap: 'wrap' }}>
          <Box
            role="tablist"
            aria-label="Filter metrics by modality"
            sx={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: 0.5,
              p: 0.5,
              borderRadius: '10px',
              backgroundColor: TOKENS.cardSubtle,
              border: `1px solid ${TOKENS.cardBorder}`,
              flexWrap: 'wrap',
            }}
          >
            {MODALITY_OPTIONS.map((opt) => {
              const selected = modality === opt.id;
              return (
                <Button
                  key={opt.id}
                  role="tab"
                  aria-selected={selected}
                  size="small"
                  onClick={() => setModality(opt.id)}
                  sx={{
                    minHeight: 32,
                    px: 1.4,
                    py: 0.4,
                    borderRadius: '7px',
                    fontSize: '12.5px',
                    fontWeight: selected ? 700 : 500,
                    whiteSpace: 'nowrap',
                    flexShrink: 0,
                    color: selected ? TOKENS.primary : TOKENS.textMuted,
                    backgroundColor: selected ? TOKENS.primarySoftBg : 'transparent',
                    border: selected
                      ? `1px solid ${TOKENS.primaryBorder}`
                      : '1px solid transparent',
                    '&:hover': {
                      backgroundColor: selected ? TOKENS.primarySoftBg : TOKENS.rowHover,
                      color: selected ? TOKENS.primary : TOKENS.textPrimary,
                    },
                  }}
                >
                  {opt.label}
                </Button>
              );
            })}
          </Box>

          <Button
            variant="outlined"
            size="small"
            disabled={refreshing || loading}
            onClick={() => void fetchMetrics(modality, true)}
            startIcon={
              <RefreshCw
                size={15}
                style={
                  refreshing
                    ? { animation: 'spin 0.8s linear infinite' }
                    : undefined
                }
              />
            }
            sx={{ whiteSpace: 'nowrap', flexShrink: 0, minHeight: 40 }}
          >
            {refreshing ? 'Evaluating…' : 'Re-evaluate'}
          </Button>
        </Box>
      </Box>

      {error && (
        <Alert
          severity="error"
          action={
            <Button color="inherit" size="small" onClick={() => void fetchMetrics(modality, true)}>
              Retry
            </Button>
          }
        >
          {error}
        </Alert>
      )}

      {loading ? (
        <SkeletonLoader variant="dashboard" />
      ) : (
        <>
          {/* 4-Card KPI Grid */}
          <section className="metric-grid">
            {cards.map((card) => (
              <MetricCard key={card.label} {...card} />
            ))}
          </section>

          {/* Interactive Threshold Simulator */}
          <Box className="glass-card" sx={{ p: 2.75, minWidth: 0 }}>
            <Box
              sx={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'flex-start',
                flexWrap: 'wrap',
                gap: 2,
                mb: 2,
              }}
            >
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25 }}>
                <Box
                  sx={{
                    width: 36,
                    height: 36,
                    borderRadius: '9px',
                    backgroundColor: TOKENS.primarySoftBg,
                    border: `1px solid ${TOKENS.primaryBorder}`,
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    color: TOKENS.primary,
                    flexShrink: 0,
                  }}
                >
                  <SlidersHorizontal size={18} />
                </Box>
                <Box>
                  <Typography sx={{ fontSize: '16px', fontWeight: 700 }}>
                    Interactive Threshold Simulator
                  </Typography>
                  <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted }}>
                    Adjust the risk cutoff to inspect Precision, Recall, and Confusion Matrix trade-offs
                  </Typography>
                </Box>
              </Box>

              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
                {THRESHOLD_PRESETS.map((preset) => {
                  const active = Math.abs(simThreshold - preset.value) < 0.005;
                  return (
                    <Button
                      key={preset.label}
                      size="small"
                      variant={active ? 'contained' : 'outlined'}
                      onClick={() => setSimThreshold(preset.value)}
                      sx={{
                        minHeight: 32,
                        px: 1.4,
                        fontSize: '12px',
                        whiteSpace: 'nowrap',
                        flexShrink: 0,
                      }}
                    >
                      {preset.label}
                    </Button>
                  );
                })}
                {isSimulated && (
                  <Button
                    size="small"
                    variant="text"
                    startIcon={<RotateCcw size={14} />}
                    onClick={() => setSimThreshold(defaultThreshold)}
                    sx={{ minHeight: 32, whiteSpace: 'nowrap', flexShrink: 0 }}
                  >
                    Reset
                  </Button>
                )}
              </Box>
            </Box>

            <Box
              sx={{
                display: 'grid',
                gridTemplateColumns: { xs: '1fr', lg: '1fr 1.35fr' },
                gap: 3,
                alignItems: 'center',
              }}
            >
              <Box sx={{ display: 'grid', gap: 2 }}>
                <Box>
                  <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'baseline', mb: 0.75 }}>
                    <Typography sx={{ fontSize: '13px', fontWeight: 600, color: TOKENS.textMuted }}>
                      Decision Cutoff
                    </Typography>
                    <Typography
                      sx={{
                        fontSize: '24px',
                        fontWeight: 750,
                        color: TOKENS.primary,
                        fontVariantNumeric: 'tabular-nums',
                      }}
                    >
                      {simThreshold.toFixed(2)}
                    </Typography>
                  </Box>
                  <Slider
                    value={simThreshold}
                    min={0.2}
                    max={0.8}
                    step={0.01}
                    aria-label="Decision Threshold"
                    onChange={(_e, val) => setSimThreshold(Number(val))}
                    marks={[
                      { value: 0.2, label: '0.20' },
                      { value: 0.35, label: '0.35' },
                      { value: 0.5, label: '0.50' },
                      { value: 0.65, label: '0.65' },
                      { value: 0.8, label: '0.80' },
                    ]}
                    sx={{
                      color: TOKENS.primary,
                      '& .MuiSlider-markLabel': {
                        fontSize: '11px',
                        color: 'var(--g-text-muted)',
                        fontVariantNumeric: 'tabular-nums',
                      },
                    }}
                  />
                </Box>

                <Box
                  sx={{
                    display: 'grid',
                    gridTemplateColumns: 'repeat(2, minmax(0, 1fr))',
                    gap: 1.5,
                    pt: 1.5,
                    borderTop: `1px solid ${TOKENS.divider}`,
                  }}
                >
                  <Box>
                    <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted }}>
                      False Positive Rate (FPR)
                    </Typography>
                    <Typography
                      sx={{
                        fontSize: '17px',
                        fontWeight: 700,
                        fontVariantNumeric: 'tabular-nums',
                        color: activeFpr > 5 ? TOKENS.verdict.SUSPICIOUS.color : TOKENS.verdict.SAFE.color,
                      }}
                    >
                      {activeFpr.toFixed(2)}% ({matrix.falsePositive} false alarms)
                    </Typography>
                  </Box>
                  <Box>
                    <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted }}>
                      Missed Threat Rate (FNR)
                    </Typography>
                    <Typography
                      sx={{
                        fontSize: '17px',
                        fontWeight: 700,
                        fontVariantNumeric: 'tabular-nums',
                        color: activeFnr > 15 ? TOKENS.verdict.DANGEROUS.color : TOKENS.textPrimary,
                      }}
                    >
                      {activeFnr.toFixed(2)}% ({matrix.falseNegative} missed)
                    </Typography>
                  </Box>
                  <Box sx={{ gridColumn: '1 / -1' }}>
                    <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted }}>
                      Operating Profile
                    </Typography>
                    <Typography sx={{ fontSize: '13.5px', fontWeight: 600 }}>
                      {operatingProfile}
                    </Typography>
                  </Box>
                </Box>
              </Box>

              <Box sx={{ minWidth: 0 }}>
                <Box
                  sx={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    flexWrap: 'wrap',
                    gap: 1,
                    mb: 1,
                  }}
                >
                  <Typography sx={{ fontSize: '13px', fontWeight: 600, color: TOKENS.textMuted }}>
                    Precision / Recall / F1 Sensitivity Curve
                  </Typography>
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
                    {[
                      { label: 'Precision', color: '#38bdf8' },
                      { label: 'Recall', color: '#a855f7' },
                      { label: 'F1 Score', color: '#00bc7d' },
                    ].map((item) => (
                      <Box key={item.label} sx={{ display: 'flex', alignItems: 'center', gap: 0.6 }}>
                        <Box sx={{ width: 8, height: 8, borderRadius: '50%', backgroundColor: item.color }} />
                        <Typography sx={{ fontSize: '11.5px', color: TOKENS.textMuted }}>
                          {item.label}
                        </Typography>
                      </Box>
                    ))}
                  </Box>
                </Box>
                <Box sx={{ width: '100%', height: 210 }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <LineChart data={thresholdSweep} margin={{ top: 8, right: 14, left: -14, bottom: 0 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="var(--g-chart-grid)" vertical={false} />
                      <XAxis
                        dataKey="threshold"
                        type="number"
                        domain={[0.2, 0.8]}
                        ticks={[0.2, 0.35, 0.5, 0.65, 0.8]}
                        tickFormatter={(v) => Number(v).toFixed(2)}
                        tick={{ fontSize: 11, fill: 'var(--g-chart-axis)' }}
                        axisLine={{ stroke: 'var(--g-divider)' }}
                        tickLine={false}
                      />
                      <YAxis
                        domain={[0, 100]}
                        tickFormatter={(v) => `${v}%`}
                        tick={{ fontSize: 11, fill: 'var(--g-chart-axis)' }}
                        axisLine={false}
                        tickLine={false}
                      />
                      <RechartsTooltip
                        content={({ active, payload }) => {
                          if (!active || !payload?.length) return null;
                          const pt = payload[0].payload as ThresholdSweepPoint;
                          return (
                            <Box
                              sx={{
                                px: 1.5,
                                py: 1,
                                borderRadius: '10px',
                                backgroundColor: 'var(--g-popover-bg)',
                                border: '1px solid var(--g-card-border)',
                                boxShadow: 'var(--g-card-shadow)',
                              }}
                            >
                              <Typography sx={{ fontSize: '12.5px', fontWeight: 700, mb: 0.35, fontVariantNumeric: 'tabular-nums' }}>
                                Threshold {pt.threshold.toFixed(2)}
                              </Typography>
                              <Typography sx={{ fontSize: '12px', color: '#38bdf8', fontVariantNumeric: 'tabular-nums' }}>
                                Precision: {pt.precision.toFixed(1)}%
                              </Typography>
                              <Typography sx={{ fontSize: '12px', color: '#a855f7', fontVariantNumeric: 'tabular-nums' }}>
                                Recall: {pt.recall.toFixed(1)}%
                              </Typography>
                              <Typography sx={{ fontSize: '12px', color: '#00bc7d', fontVariantNumeric: 'tabular-nums' }}>
                                F1 Score: {pt.f1Score.toFixed(1)}%
                              </Typography>
                            </Box>
                          );
                        }}
                      />
                      <ReferenceLine
                        x={Number(simThreshold.toFixed(2))}
                        stroke={TOKENS.primary}
                        strokeDasharray="4 4"
                        strokeWidth={2}
                      />
                      <Line type="monotone" dataKey="precision" stroke="#38bdf8" strokeWidth={2} dot={false} isAnimationActive={false} />
                      <Line type="monotone" dataKey="recall" stroke="#a855f7" strokeWidth={2} dot={false} isAnimationActive={false} />
                      <Line type="monotone" dataKey="f1Score" stroke="#00bc7d" strokeWidth={2.5} dot={false} isAnimationActive={false} />
                    </LineChart>
                  </ResponsiveContainer>
                </Box>
              </Box>
            </Box>
          </Box>

          {/* 2-Column Analytical Grid */}
          <section className="model-grid">
            {/* Feature & Signal Importance */}
            <Box className="glass-card" sx={{ p: 2.75, minWidth: 0 }}>
              <Box
                sx={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'flex-start',
                  gap: 1.5,
                  mb: 1.75,
                  flexWrap: 'wrap',
                }}
              >
                <Box>
                  <Typography sx={{ fontSize: '16px', fontWeight: 700 }}>
                    Feature &amp; Signal Importance
                  </Typography>
                  <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted }}>
                    Relative discriminative contribution across active security analyzers
                  </Typography>
                </Box>
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5, flexWrap: 'wrap' }}>
                  {(['URL', 'NLP', 'Script', 'Fusion'] as const).map((cat) => (
                    <Box key={cat} sx={{ display: 'flex', alignItems: 'center', gap: 0.6 }}>
                      <Box
                        sx={{
                          width: 8,
                          height: 8,
                          borderRadius: '2px',
                          backgroundColor: CATEGORY_COLORS[cat],
                        }}
                      />
                      <Typography sx={{ fontSize: '11.5px', color: TOKENS.textMuted }}>
                        {cat}
                      </Typography>
                    </Box>
                  ))}
                </Box>
              </Box>
              <FeatureImportanceChart data={metricsData?.featureImportances || []} />
            </Box>

            {/* Confusion Matrix */}
            <Box className="glass-card" sx={{ p: 2.75, minWidth: 0 }}>
              <Box sx={{ mb: 2 }}>
                <Typography sx={{ fontSize: '16px', fontWeight: 700 }}>
                  Confusion Matrix
                </Typography>
                <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted }}>
                  Predicted outcomes vs ground-truth validation checks ({evaluated} total
                  {isSimulated ? ` · Threshold ${simThreshold.toFixed(2)}` : ''})
                </Typography>
              </Box>

              <div className="confusion-matrix">
                <div className="matrix-label" />
                <div className="matrix-label">Predicted Safe</div>
                <div className="matrix-label">Predicted Phishing</div>

                <div className="matrix-label">Actual Safe</div>
                <div className="matrix-cell correct">
                  <strong>{formatNumber(matrix.trueNegative)}</strong>
                  <span>True Negative</span>
                </div>
                <div className="matrix-cell incorrect">
                  <strong>{formatNumber(matrix.falsePositive)}</strong>
                  <span>False Positive</span>
                </div>

                <div className="matrix-label">Actual Phishing</div>
                <div className="matrix-cell incorrect">
                  <strong>{formatNumber(matrix.falseNegative)}</strong>
                  <span>False Negative</span>
                </div>
                <div className="matrix-cell correct">
                  <strong>{formatNumber(matrix.truePositive)}</strong>
                  <span>True Positive</span>
                </div>
              </div>
            </Box>

            {/* Modality Performance Breakdown */}
            <Box className="glass-card" sx={{ p: 2.75, minWidth: 0 }}>
              <Box sx={{ mb: 2 }}>
                <Typography sx={{ fontSize: '16px', fontWeight: 700 }}>
                  Modality Breakdown
                </Typography>
                <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted }}>
                  Accuracy, F1 score, and inference latency per threat channel
                </Typography>
              </Box>

              {metricsData?.modalityBreakdown?.length ? (
                <Box sx={{ display: 'grid', gap: 1.5 }}>
                  {metricsData.modalityBreakdown.map((item) => (
                    <Box
                      key={item.modality}
                      sx={{
                        pb: 1.35,
                        borderBottom: `1px solid ${TOKENS.divider}`,
                        '&:last-child': { pb: 0, borderBottom: 'none' },
                      }}
                    >
                      <Box
                        sx={{
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'baseline',
                          gap: 1.5,
                          mb: 0.65,
                        }}
                      >
                        <Typography sx={{ fontSize: '13.5px', fontWeight: 600 }}>
                          {item.label}
                        </Typography>
                        <Typography
                          sx={{
                            fontSize: '12.5px',
                            color: TOKENS.textMuted,
                            fontVariantNumeric: 'tabular-nums',
                          }}
                        >
                          Acc {item.accuracy.toFixed(1)}% · F1 {item.f1Score.toFixed(1)}% · {item.avgLatencyMs.toFixed(1)} ms
                        </Typography>
                      </Box>
                      <Box
                        sx={{
                          height: 6,
                          borderRadius: '999px',
                          backgroundColor: TOKENS.track,
                          overflow: 'hidden',
                        }}
                      >
                        <Box
                          sx={{
                            height: '100%',
                            width: `${Math.min(100, Math.max(4, item.f1Score))}%`,
                            backgroundColor:
                              item.f1Score >= 90
                                ? TOKENS.verdict.SAFE.color
                                : item.f1Score >= 75
                                  ? TOKENS.primary
                                  : TOKENS.verdict.SUSPICIOUS.color,
                            borderRadius: '999px',
                          }}
                        />
                      </Box>
                    </Box>
                  ))}
                </Box>
              ) : (
                <Typography variant="body2" color="text.secondary">
                  No modality breakdown metrics available.
                </Typography>
              )}
            </Box>

            {/* Learning Guard & Policy */}
            <Box className="glass-card" sx={{ p: 2.75, minWidth: 0 }}>
              <Box
                sx={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  gap: 1.5,
                  mb: 1.5,
                }}
              >
                <Box>
                  <Typography sx={{ fontSize: '16px', fontWeight: 700 }}>
                    Learning Guard
                  </Typography>
                  <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted }}>
                    Threshold validation and active engine configuration
                  </Typography>
                </Box>
                <Box
                  sx={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: 0.6,
                    color: training?.promoted ? TOKENS.verdict.SAFE.color : TOKENS.verdict.SUSPICIOUS.color,
                    fontSize: '12.5px',
                    fontWeight: 700,
                    whiteSpace: 'nowrap',
                  }}
                >
                  <CheckCircle2 size={15} />
                  <span>{training?.promoted ? 'Promoted' : 'Guarded'}</span>
                </Box>
              </Box>

              <div className="learning-guard">
                <div>
                  <span>Promotion Policy</span>
                  <strong>
                    {training?.policy || 'Active detection rules are evaluated against baseline F1 thresholds.'}
                  </strong>
                </div>
                <div>
                  <span>Candidate F1</span>
                  <strong style={{ fontVariantNumeric: 'tabular-nums' }}>
                    {formatPercent(training?.candidateMetrics?.f1Score)} (Baseline ≥{' '}
                    {formatPercent(training?.baselineF1)})
                  </strong>
                </div>
                <div>
                  <span>Decision Threshold</span>
                  <strong style={{ fontVariantNumeric: 'tabular-nums' }}>
                    {training?.decisionThreshold ?? defaultThreshold} (Fusion alpha{' '}
                    {metricsData?.model?.fusionAlpha ?? 0.8})
                  </strong>
                </div>
                <div>
                  <span>Active Analyzers</span>
                  <strong>
                    {(metricsData?.model?.activeAnalyzers || []).join(' · ') || 'Multilayer Fusion'}
                  </strong>
                </div>
                <div>
                  <span>Avg Inference Latency</span>
                  <strong style={{ fontVariantNumeric: 'tabular-nums' }}>
                    {metricsData ? `${metricsData.avgLatencyMs.toFixed(2)} ms / check` : 'Not available'}
                  </strong>
                </div>
              </div>
            </Box>
          </section>
        </>
      )}
    </Box>
  );
};
