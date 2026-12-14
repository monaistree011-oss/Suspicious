import React from 'react';
import { Box, Button, Typography } from '@mui/material';
import SearchRoundedIcon from '@mui/icons-material/SearchRounded';
import OpenInNewRoundedIcon from '@mui/icons-material/OpenInNewRounded';
import type { ScanModuleResult } from '../api/client';

export function resultClass(result?: string | null): string {
  const normalized = String(result || 'Safe').toLowerCase();
  return `sd-tone-${normalized}`;
}

export function getRiskTone(score: number): 'danger' | 'warning' | 'safe' {
  if (score >= 80) return 'danger';
  if (score >= 40) return 'warning';
  return 'safe';
}

export function getThreatLevel(score: number): 'High Risk' | 'Medium Risk' | 'Low Risk' {
  if (score >= 80) return 'High Risk';
  if (score >= 40) return 'Medium Risk';
  return 'Low Risk';
}

export function resultModuleTitle(result?: ScanModuleResult | null): string {
  const moduleName = result?.module;
  if (moduleName === 'credential_security') return 'Credential Security Card';
  if (moduleName === 'file_security') return 'File Security Card';
  if (moduleName === 'sms_security') return 'SMS Security Card';
  if (moduleName === 'transfer_security') return 'Transfer Security Card';
  if (moduleName === 'email_security') return 'Email Security Card';
  return 'Module Evidence Card';
}

interface RiskMeterProps {
  value: number;
  label: string;
}

export const RiskMeter: React.FC<RiskMeterProps> = ({ value, label }) => {
  const clamped = Math.max(0, Math.min(100, Number.isFinite(value) ? value : 0));
  const tone = getRiskTone(clamped);

  return (
    <div className={`sd-risk-meter ${tone}`}>
      <div
        className="sd-risk-ring"
        style={{
          background: `conic-gradient(var(--meter-color) ${clamped * 3.6}deg, var(--g-track) 0deg)`,
        }}
      >
        <div className="sd-risk-core">
          <strong>{clamped}%</strong>
          <span>Risk Score</span>
        </div>
      </div>
      <b>{label}</b>
    </div>
  );
};

interface PanelProps {
  title: string;
  action?: React.ReactNode;
  className?: string;
  children: React.ReactNode;
}

const ScanPanel: React.FC<PanelProps> = ({ title, action, className = '', children }) => (
  <section className={`sd-panel ${className}`.trim()}>
    <Box
      sx={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        gap: 1.5,
        flexWrap: 'wrap',
        mb: 1.5,
      }}
    >
      <h3 className="sd-panel-title">{title}</h3>
      {action}
    </Box>
    {children}
  </section>
);

const MONO_KEYS = new Set(['SHA-256', 'SHA256', 'MD5', 'SHA-1']);

export const DetectionDetails: React.FC<{
  result: ScanModuleResult | null;
  onOpenCase?: (caseId: number) => void;
}> = ({ result, onOpenCase }) => {
  if (!result) {
    return (
      <ScanPanel title="Detection Details">
        <div className="sd-analysis-empty">
          <div className="sd-analysis-empty-icon">
            <SearchRoundedIcon sx={{ fontSize: 20 }} />
          </div>
          <div>
            <strong>No analysis selected</strong>
            <span>Upload a file or .eml email above to view measured risk indicators.</span>
          </div>
        </div>
      </ScanPanel>
    );
  }

  const risk = Number(result.risk_score || 0);
  const detailEntries = Object.entries(result.layer1 || {});
  const priorityKeys = ['Detected Logo Brands', 'Suspicious Logo Signals'];
  const visibleRows = [
    ...detailEntries.filter(([key]) => priorityKeys.includes(key)),
    ...detailEntries.filter(([key]) => !priorityKeys.includes(key)),
  ].slice(0, 9);

  return (
    <ScanPanel
      title="Detection Details"
      action={
        result.scan?.id && onOpenCase ? (
          <Button
            size="small"
            variant="outlined"
            endIcon={<OpenInNewRoundedIcon sx={{ fontSize: 14 }} />}
            onClick={() => onOpenCase(result.scan!.id)}
            sx={{ whiteSpace: 'nowrap' }}
          >
            Case #{result.scan.id}
          </Button>
        ) : undefined
      }
    >
      <div className="sd-scan-target">
        <span title={result.url}>{result.url}</span>
        <b className={resultClass(result.prediction)}>{result.prediction}</b>
      </div>
      <div className="sd-details-body">
        <RiskMeter value={risk} label={getThreatLevel(risk)} />
        <div className="sd-detail-rows">
          {visibleRows.map(([key, value]) => (
            <div className="sd-detail-row" key={key}>
              <span>{key}</span>
              <strong className={MONO_KEYS.has(key) ? 'sd-mono' : undefined}>{String(value)}</strong>
            </div>
          ))}
        </div>
      </div>
    </ScanPanel>
  );
};

export const ModuleEvidenceCard: React.FC<{ result: ScanModuleResult | null }> = ({ result }) => {
  if (!result || !result.module || result.module === 'web_security') {
    return null;
  }

  const rows = Object.entries(result.layer1 || {});
  const score = Number(result.risk_score || 0);
  const explanations = result.layer3?.explanations || [];

  return (
    <ScanPanel title={resultModuleTitle(result)}>
      <div className="sd-module-evidence-head">
        <RiskMeter value={score} label={result.overall_prediction || getThreatLevel(score)} />
        <div>
          <strong className={resultClass(result.prediction)}>{result.prediction}</strong>
          <span>{result.layer3?.threat_type || 'Security Analysis'}</span>
          {explanations.length > 0 && (
            <Box component="ul" sx={{ m: '8px 0 0 0', pl: 2.25, display: 'grid', gap: 0.4 }}>
              {explanations.slice(0, 4).map((item, idx) => (
                <Typography
                  component="li"
                  key={idx}
                  variant="caption"
                  color="text.secondary"
                  sx={{ lineHeight: 1.4 }}
                >
                  {item}
                </Typography>
              ))}
            </Box>
          )}
        </div>
      </div>
      <div className="sd-module-detail-grid">
        {rows.map(([key, value]) => (
          <div className="sd-module-detail-row" key={key}>
            <span>{key}</span>
            <strong className={MONO_KEYS.has(key) ? 'sd-mono' : undefined}>{String(value)}</strong>
          </div>
        ))}
      </div>
    </ScanPanel>
  );
};
