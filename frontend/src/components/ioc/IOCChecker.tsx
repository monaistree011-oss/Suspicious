import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Checkbox,
  Chip,
  CircularProgress,
  Divider,
  FormControlLabel,
  MenuItem,
  TextField,
  Typography,
} from '@mui/material';
import SearchRoundedIcon from '@mui/icons-material/SearchRounded';
import WarningAmberRoundedIcon from '@mui/icons-material/WarningAmberRounded';
import CheckCircleOutlineRoundedIcon from '@mui/icons-material/CheckCircleOutlineRounded';
import GppMaybeOutlinedIcon from '@mui/icons-material/GppMaybeOutlined';
import VerifiedUserOutlinedIcon from '@mui/icons-material/VerifiedUserOutlined';
import InfoOutlinedIcon from '@mui/icons-material/InfoOutlined';
import AddCircleOutlineRoundedIcon from '@mui/icons-material/AddCircleOutlineRounded';
import BlockRoundedIcon from '@mui/icons-material/BlockRounded';
import {
  blockIOC,
  checkIOC,
  reportIOC,
  type IOCCheckRequest,
  type IOCCheckResponse,
  type IOCSeverity,
  type IOCType,
} from '../../api/ioc';
import { useToast } from '../../context/ToastContext';
import { refangValue } from './input';
import { TOKENS } from '../../theme';

interface IOCCheckerProps {
  initialType?: IOCType;
  initialValue?: string;
  onDatabaseUpdated?: () => void;
}

const IOC_TYPE_OPTIONS: Array<{ value: IOCType; label: string }> = [
  { value: 'domain', label: 'Domain' },
  { value: 'url', label: 'URL' },
  { value: 'ip', label: 'IP Address' },
  { value: 'email', label: 'Email' },
  { value: 'hash_md5', label: 'MD5 Hash' },
  { value: 'hash_sha1', label: 'SHA1 Hash' },
  { value: 'hash_sha256', label: 'SHA256 Hash' },
  { value: 'filename', label: 'Filename' },
];

const SAMPLE_IOCS: Array<{ label: string; type: IOCType; value: string }> = [
  { label: 'paypa1-security-verify.com', type: 'domain', value: 'paypa1-security-verify.com' },
  {
    label: 'login-office365-mfa.click URL',
    type: 'url',
    value: 'https://login-office365-mfa.click/auth',
  },
  { label: 'github.com', type: 'domain', value: 'github.com' },
  { label: 'evil-verify-login.xyz', type: 'domain', value: 'evil-verify-login.xyz' },
  { label: 'paypal-verify@gmail.com', type: 'email', value: 'paypal-verify@gmail.com' },
  { label: '185.220.101.47', type: 'ip', value: '185.220.101.47' },
  { label: 'invoice.pdf.exe (Masquerade)', type: 'filename', value: 'invoice.pdf.exe' },
];

function getPlaceholder(iocType: IOCType): string {
  switch (iocType) {
    case 'domain':
      return 'paypa1-security-verify.com';
    case 'url':
      return 'https://login-office365-mfa.click/auth';
    case 'ip':
      return '185.220.101.47';
    case 'email':
      return 'hr-benefits-update@amaz0n-portal.top';
    case 'hash_md5':
      return '5d41402abc4b2a76b9719d911017c592';
    case 'hash_sha1':
      return 'aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d';
    case 'hash_sha256':
      return '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f';
    case 'filename':
      return 'Q4_Payroll_Adjustment_Form.html';
    default:
      return 'Enter IOC value';
  }
}

export const IOCChecker: React.FC<IOCCheckerProps> = ({
  initialType,
  initialValue,
  onDatabaseUpdated,
}) => {
  const [iocType, setIocType] = useState<IOCType>(initialType || 'domain');
  const [iocValue, setIocValue] = useState(initialValue || '');
  const [enrich, setEnrich] = useState(false);
  const requestId = useRef(0);
  const [result, setResult] = useState<IOCCheckResponse | null>(null);
  const [lastChecked, setLastChecked] = useState<IOCCheckRequest & { enrich: boolean } | null>(null);
  const [loading, setLoading] = useState(false);
  const [mutating, setMutating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const { showToast } = useToast();

  const runCheck = useCallback(
    async (data: { iocType: IOCType; iocValue: string; enrich: boolean }) => {
      const id = ++requestId.current;
      setResult(null);
      setLastChecked(null);
      const trimmed = refangValue(data.iocValue);
      if (!trimmed) {
        setError('IOC value is required');
        return;
      }
      try {
        setLoading(true);
        setError(null);
        const response = await checkIOC(
          { iocType: data.iocType, iocValue: trimmed },
          data.enrich && data.iocType !== 'email' && data.iocType !== 'filename'
        );
        if (id !== requestId.current) return;
        setResult(response);
        setLastChecked({ iocType: data.iocType, iocValue: trimmed, enrich: data.enrich });
      } catch (err: unknown) {
        if (id !== requestId.current) return;
        const msg = err instanceof Error ? err.message : 'Failed to check IOC';
        setError(msg);
        setResult(null);
      } finally {
        if (id === requestId.current) setLoading(false);
      }
    },
    []
  );

  useEffect(() => {
    if (initialType) setIocType(initialType);
    if (initialValue) {
      setIocValue(initialValue);
      void runCheck({
        iocType: initialType || 'domain',
        iocValue: initialValue,
        enrich: false,
      });
    }
    return () => { requestId.current++; };
  }, [initialType, initialValue, runCheck]);

  const resetResult = () => {
    setResult(null);
    setLastChecked(null);
    setError(null);
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void runCheck({ iocType, iocValue, enrich });
  };

  const handleSampleClick = (sample: { type: IOCType; value: string }) => {
    setIocType(sample.type);
    setIocValue(sample.value);
    void runCheck({ iocType: sample.type, iocValue: sample.value, enrich });
  };

  const handleAddToDatabase = async () => {
    if (!lastChecked || mutating) return;
    setMutating(true);
    try {
      const verdict = result?.assessment?.verdict;
      const risk = result?.assessment?.riskScore ?? 75;
      const severity: IOCSeverity =
        risk >= 85 ? 'critical' : verdict === 'malicious' || risk >= 65 ? 'high' : 'medium';

      await reportIOC({
        iocType: lastChecked.iocType,
        iocValue: lastChecked.iocValue,
        threatType:
          verdict === 'malicious' || verdict === 'suspicious'
            ? 'Detected Phishing / Heuristic Match'
            : 'Analyst Submitted Indicator',
        severity,
        confidence: Math.max(50, Math.min(99, risk)),
        metadata: {
          pattern: result?.assessment?.indicators?.join(', ') || 'Manual IOC Submission',
        },
      });
      showToast(`${lastChecked.iocValue} added to IOC Management database.`, 'success');
      onDatabaseUpdated?.();
      await runCheck(lastChecked);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Unable to report IOC';
      showToast(msg, 'error');
    } finally {
      setMutating(false);
    }
  };

  const handleBlockIndicator = async () => {
    if (!lastChecked || mutating) return;
    const targetValue = result?.ioc?.iocValue || lastChecked.iocValue;
    setMutating(true);
    try {
      await blockIOC(
        targetValue,
        (result?.ioc?.iocType as IOCType) || lastChecked.iocType,
        result?.ioc?.threatType || 'SOC Blocklist Enforcement'
      );
      showToast(`${targetValue} blocked and recorded in IOC database.`, 'success');
      onDatabaseUpdated?.();
      await runCheck(lastChecked);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Unable to block indicator';
      showToast(msg, 'error');
    } finally {
      setMutating(false);
    }
  };

  const assessment = result?.assessment;
  const verdictToken =
    assessment?.verdict === 'malicious' || result?.found
      ? TOKENS.verdict.DANGEROUS
      : assessment?.verdict === 'suspicious'
        ? TOKENS.verdict.SUSPICIOUS
        : assessment?.verdict === 'clean'
          ? TOKENS.verdict.SAFE
          : TOKENS.info;

  const vtData = result?.enrichment?.virustotal;

  return (
    <Box sx={{ display: 'grid', gap: 2.5 }}>
      <Box className="glass-card" sx={{ p: 3 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 0.5 }}>
          <SearchRoundedIcon sx={{ color: TOKENS.primary }} />
          <Typography variant="h6">Check IOC</Typography>
        </Box>
        <Typography variant="body2" sx={{ color: TOKENS.textMuted, mb: 2.5 }}>
          Check an indicator against local reports and detection rules. Defanged values such as example[.]org are supported.
        </Typography>

        <Box component="form" onSubmit={handleSubmit} sx={{ display: 'grid', gap: 2 }}>
          <Box
            sx={{
              display: 'grid',
              gridTemplateColumns: { xs: '1fr', md: '240px 1fr' },
              gap: 2,
            }}
          >
            <TextField
              select
              label="IOC Type"
              value={iocType}
              disabled={loading || mutating}
              onChange={(e) => { resetResult(); setIocType(e.target.value as IOCType); }}
              fullWidth
            >
              {IOC_TYPE_OPTIONS.map((opt) => (
                <MenuItem key={opt.value} value={opt.value}>
                  {opt.label}
                </MenuItem>
              ))}
            </TextField>

            <TextField
              label="IOC Value"
              value={iocValue}
              disabled={loading || mutating}
              onChange={(e) => { resetResult(); setIocValue(e.target.value); }}
              placeholder={getPlaceholder(iocType)}
              fullWidth
              InputProps={{
                sx: { fontFamily: 'monospace', fontSize: 13.5 },
              }}
            />
          </Box>

          <Box
            sx={{
              display: 'flex',
              flexWrap: 'wrap',
              alignItems: 'center',
              justifyContent: 'space-between',
              gap: 1.5,
            }}
          >
            <FormControlLabel
              control={
                <Checkbox
                  size="small"
                  disabled={loading || mutating || iocType === 'email' || iocType === 'filename'}
                  checked={enrich && iocType !== 'email' && iocType !== 'filename'}
                  onChange={(e) => setEnrich(e.target.checked)}
                />
              }
              label="Also send this indicator to VirusTotal for lookup"
            />

            <Box sx={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 0.75 }}>
              <Typography variant="caption" sx={{ color: TOKENS.textMuted, mr: 0.5 }}>
                Examples:
              </Typography>
              {SAMPLE_IOCS.map((sample) => (
                <Chip
                  key={sample.label}
                  label={sample.label}
                  size="small"
                  variant="outlined"
                  disabled={loading || mutating}
                  onClick={() => handleSampleClick(sample)}
                  sx={{
                    fontFamily: 'monospace',
                    fontSize: 11,
                    cursor: 'pointer',
                    borderColor: TOKENS.cardBorder,
                    backgroundColor: TOKENS.cardSubtle,
                    '&:hover': { backgroundColor: TOKENS.cardHover },
                  }}
                />
              ))}
            </Box>
          </Box>

          {error && <Alert severity="error">{error}</Alert>}

          <Button
            type="submit"
            variant="contained"
            disabled={loading || mutating || !iocValue.trim()}
            startIcon={
              loading ? (
                <CircularProgress size={16} color="inherit" />
              ) : (
                <SearchRoundedIcon sx={{ fontSize: 18 }} />
              )
            }
            fullWidth
            sx={{ py: 1.15 }}
          >
            {loading ? 'Checking...' : 'Check IOC'}
          </Button>
        </Box>
      </Box>

      {result && (
        <Box className="glass-card" sx={{ p: 3, display: 'grid', gap: 2.25 }}>
          <Box
            sx={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'space-between',
              flexWrap: 'wrap',
              gap: 1.5,
            }}
          >
            <Box sx={{ minWidth: 0 }}>
              <Typography variant="h6">Check Result</Typography>
              <Typography sx={{ fontFamily: 'monospace', overflowWrap: 'anywhere', color: TOKENS.textMuted }}>
                {result.value || lastChecked?.iocValue}
              </Typography>
            </Box>
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
              {result.blocked && (
                <Chip
                  size="small"
                  icon={<BlockRoundedIcon sx={{ fontSize: 14 }} />}
                  label="Blocked"
                  sx={{
                    backgroundColor: TOKENS.verdict.DANGEROUS.bg,
                    color: TOKENS.verdict.DANGEROUS.color,
                    border: `1px solid ${TOKENS.verdict.DANGEROUS.border}`,
                    fontWeight: 700,
                  }}
                />
              )}
              {assessment && (
                <Chip
                  size="small"
                  label={`${assessment.verdict.toUpperCase()} · ${assessment.riskScore}/100`}
                  sx={{
                    backgroundColor: verdictToken.bg,
                    color: verdictToken.color,
                    border: `1px solid ${verdictToken.border}`,
                    fontWeight: 700,
                  }}
                />
              )}
            </Box>
          </Box>

          <Box
            sx={{
              p: 2,
              borderRadius: '12px',
              backgroundColor: verdictToken.bg,
              border: `1px solid ${verdictToken.border}`,
              display: 'flex',
              alignItems: 'flex-start',
              gap: 1.5,
            }}
          >
            {result.found || assessment?.verdict === 'malicious' ? (
              <WarningAmberRoundedIcon sx={{ color: verdictToken.color, mt: 0.25 }} />
            ) : assessment?.verdict === 'suspicious' ? (
              <GppMaybeOutlinedIcon sx={{ color: verdictToken.color, mt: 0.25 }} />
            ) : assessment?.verdict === 'clean' ? (
              <VerifiedUserOutlinedIcon sx={{ color: verdictToken.color, mt: 0.25 }} />
            ) : (
              <InfoOutlinedIcon sx={{ color: verdictToken.color, mt: 0.25 }} />
            )}

            <Box sx={{ flex: 1 }}>
              <Typography sx={{ fontWeight: 700, color: TOKENS.textPrimary, fontSize: 14.5 }}>
                {result.found
                  ? (result.matchedBy === 'host' ? 'URL host found in the IOC database' : 'IOC Found in Database')
                  : assessment?.verdict === 'malicious'
                    ? 'High-risk signals detected'
                    : assessment?.verdict === 'suspicious'
                      ? 'Suspicious signals detected'
                      : assessment?.verdict === 'clean'
                        ? 'Low risk in the local assessment'
                        : 'Unlisted indicator · Risk undetermined'}
              </Typography>
              <Typography variant="body2" sx={{ color: TOKENS.textMuted, mt: 0.35 }}>
                {assessment?.summary ||
                  (result.found
                    ? 'This indicator has been flagged in our threat intelligence database.'
                    : 'This indicator has no active threat feed match.')}
              </Typography>
            </Box>
          </Box>

          {result.found && result.ioc && (
            <Box sx={{ display: 'grid', gap: 2 }}>
              <Box
                sx={{
                  display: 'grid',
                  gridTemplateColumns: { xs: '1fr', sm: 'repeat(2, 1fr)', lg: 'repeat(4, 1fr)' },
                  gap: 2,
                  p: 2,
                  borderRadius: '10px',
                  border: `1px solid ${TOKENS.cardBorder}`,
                  backgroundColor: TOKENS.cardSubtle,
                }}
              >
                <Box>
                  <Typography variant="caption" sx={{ color: TOKENS.textMuted, textTransform: 'uppercase' }}>
                    Matched Value
                  </Typography>
                  <Typography sx={{ fontFamily: 'monospace', fontWeight: 600, mt: 0.5, overflowWrap: 'anywhere' }}>
                    {result.ioc.iocValue}
                  </Typography>
                </Box>
                <Box>
                  <Typography variant="caption" sx={{ color: TOKENS.textMuted, textTransform: 'uppercase' }}>
                    Type
                  </Typography>
                  <Typography sx={{ fontWeight: 600, mt: 0.5, textTransform: 'capitalize' }}>
                    {result.ioc.iocType.replace('_', ' ')}
                  </Typography>
                </Box>
                <Box>
                  <Typography variant="caption" sx={{ color: TOKENS.textMuted, textTransform: 'uppercase' }}>
                    Severity
                  </Typography>
                  <Box sx={{ mt: 0.5 }}>
                    <Chip
                      size="small"
                      label={result.ioc.severity}
                      variant="outlined"
                      sx={{ textTransform: 'capitalize' }}
                    />
                  </Box>
                </Box>
                <Box>
                  <Typography variant="caption" sx={{ color: TOKENS.textMuted, textTransform: 'uppercase' }}>
                    Confidence
                  </Typography>
                  <Typography sx={{ fontWeight: 600, mt: 0.5 }}>
                    {result.ioc.confidence == null ? '—' : `${result.ioc.confidence}%`}
                  </Typography>
                </Box>
              </Box>

              {result.ioc.threatType && (
                <Box
                  sx={{
                    display: 'flex',
                    flexWrap: 'wrap',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 1.5,
                    p: 2,
                    borderRadius: '10px',
                    border: `1px solid ${TOKENS.cardBorder}`,
                  }}
                >
                  <Box>
                    <Typography variant="caption" sx={{ color: TOKENS.textMuted, textTransform: 'uppercase' }}>
                      Threat Type
                    </Typography>
                    <Typography sx={{ fontWeight: 600, mt: 0.25 }}>
                      {result.ioc.threatType}
                    </Typography>
                  </Box>
                  {!result.blocked && (
                    <Button
                      variant="contained"
                      color="error"
                      size="small"
                      startIcon={<BlockRoundedIcon sx={{ fontSize: 16 }} />}
                      onClick={() => void handleBlockIndicator()}
                      disabled={mutating}
                    >
                      {result.matchedBy === 'host' ? 'Block matched host' : 'Block Indicator'}
                    </Button>
                  )}
                </Box>
              )}
            </Box>
          )}

          {!result.found && (
            <Box
              sx={{
                display: 'grid',
                gap: 1.75,
                p: 2,
                borderRadius: '10px',
                border: `1px solid ${TOKENS.cardBorder}`,
                backgroundColor: TOKENS.cardSubtle,
              }}
            >
              {assessment?.normalizedDomain && (
                <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 1 }}>
                  <Typography variant="body2" sx={{ color: TOKENS.textMuted }}>
                    Evaluated Domain / Host:
                  </Typography>
                  <Typography sx={{ fontFamily: 'monospace', fontWeight: 600, fontSize: 13 }}>
                    {assessment.normalizedDomain}
                  </Typography>
                </Box>
              )}

              {assessment && assessment.indicators.length > 0 && (
                <Box sx={{ display: 'grid', gap: 0.75 }}>
                  <Typography
                    variant="caption"
                    sx={{ color: TOKENS.textMuted, textTransform: 'uppercase', fontWeight: 600 }}
                  >
                    Detected Heuristic Signals
                  </Typography>
                  <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 0.75 }}>
                    {assessment.indicators.map((ind) => (
                      <Chip
                        key={ind}
                        label={ind}
                        size="small"
                        sx={{ fontFamily: 'monospace', fontSize: 11.5 }}
                      />
                    ))}
                  </Box>
                </Box>
              )}

              <Divider />

              {assessment?.officialBrand && (
                <Alert severity="warning">This host is on the local list of known brands. Use the Report tab to review it before adding it.</Alert>
              )}
              <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1 }}>
                <Button
                  variant="outlined"
                  size="small"
                  startIcon={<AddCircleOutlineRoundedIcon sx={{ fontSize: 16 }} />}
                  onClick={() => void handleAddToDatabase()}
                  disabled={mutating || assessment?.officialBrand}
                >
                  Add to IOC Database
                </Button>
                {!assessment?.officialBrand && assessment?.verdict !== 'clean' && !result.blocked && (
                  <Button
                    variant="contained"
                    color="error"
                    size="small"
                    startIcon={<BlockRoundedIcon sx={{ fontSize: 16 }} />}
                    onClick={() => void handleBlockIndicator()}
                    disabled={mutating}
                  >
                    Block Indicator
                  </Button>
                )}
              </Box>
            </Box>
          )}

          {vtData && (
            <Box
              sx={{
                p: 1.75,
                borderRadius: '10px',
                border: `1px solid ${TOKENS.cardBorder}`,
                backgroundColor: TOKENS.cardSubtle,
              }}
            >
              <Typography variant="caption" sx={{ color: TOKENS.textMuted, textTransform: 'uppercase', fontWeight: 700 }}>
                VirusTotal Telemetry
              </Typography>
              <Typography variant="body2" sx={{ mt: 0.5, color: TOKENS.textPrimary }}>
                {vtData.note}
                {typeof vtData.malicious === 'number'
                  ? ` (${vtData.malicious} malicious, ${vtData.suspicious ?? 0} suspicious, ${vtData.harmless ?? 0} harmless, ${vtData.undetected ?? 0} undetected)`
                  : ''}
              </Typography>
            </Box>
          )}

          {result.enrichment && (
            <Box sx={{ pt: 1 }}>
              <Divider sx={{ mb: 1.5 }} />
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, mb: 1 }}>
                <CheckCircleOutlineRoundedIcon sx={{ fontSize: 17, color: TOKENS.primary }} />
                <Typography variant="subtitle2" sx={{ fontWeight: 700 }}>
                  Enrichment & Domain Metadata
                </Typography>
              </Box>
              <Box
                component="pre"
                sx={{
                  m: 0,
                  p: 1.75,
                  borderRadius: '10px',
                  backgroundColor: TOKENS.inputBg,
                  border: `1px solid ${TOKENS.cardBorder}`,
                  fontSize: 12,
                  fontFamily: 'monospace',
                  overflowX: 'auto',
                  color: TOKENS.textPrimary,
                }}
              >
                {JSON.stringify(result.enrichment, null, 2)}
              </Box>
            </Box>
          )}
        </Box>
      )}
    </Box>
  );
};
