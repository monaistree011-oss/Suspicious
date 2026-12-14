import React, { useMemo, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  TextField,
  Typography,
} from '@mui/material';
import UploadFileRoundedIcon from '@mui/icons-material/UploadFileRounded';
import DescriptionOutlinedIcon from '@mui/icons-material/DescriptionOutlined';
import WarningAmberRoundedIcon from '@mui/icons-material/WarningAmberRounded';
import GppMaybeOutlinedIcon from '@mui/icons-material/GppMaybeOutlined';
import VerifiedUserOutlinedIcon from '@mui/icons-material/VerifiedUserOutlined';
import InfoOutlinedIcon from '@mui/icons-material/InfoOutlined';
import {
  bulkCheckIOC,
  type IOCBulkCheckResponse,
} from '../../api/ioc';
import { parseIOCs } from './input';
import { TOKENS } from '../../theme';

const SAMPLE_BULK_LIST = [
  'paypa1-security-verify.com',
  'hxxps://evil-apple-verify[.]xyz/signin',
  'github.com',
  '185.220.101.47',
  'paypal-security-verify@gmail.com',
  'alice.smith@gmail.com',
  'invoice_2026.pdf.exe',
  'index.html',
].join('\n');

export const IOCBulkChecker: React.FC = () => {
  const [iocList, setIocList] = useState('');
  const [result, setResult] = useState<IOCBulkCheckResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const detectedIOCs = useMemo(() => parseIOCs(iocList), [iocList]);

  const handleSubmit = async () => {
    if (!iocList.trim()) {
      setError('Please enter at least one IOC');
      return;
    }
    if (detectedIOCs.length === 0) {
      setError('No valid IOCs found');
      return;
    }
    if (detectedIOCs.length > 100) {
      setError('Maximum 100 IOCs allowed per request');
      return;
    }

    try {
      setLoading(true);
      setResult(null);
      setError(null);
      const response = await bulkCheckIOC({ iocs: detectedIOCs });
      setResult(response);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed to check IOCs';
      setError(msg);
      setResult(null);
    } finally {
      setLoading(false);
    }
  };

  return (
    <Box sx={{ display: 'grid', minWidth: 0, gap: 2.5 }}>
      <Box className="glass-card" sx={{ p: 3 }}>
        <Box
          sx={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: 1.5,
            mb: 0.75,
          }}
        >
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
            <UploadFileRoundedIcon sx={{ color: TOKENS.primary }} />
            <Typography variant="h6">Bulk IOC Check</Typography>
          </Box>
          <Button
            variant="outlined"
            size="small"
            disabled={loading}
            onClick={() => {
              setResult(null);
              setIocList(SAMPLE_BULK_LIST);
              setError(null);
            }}
          >
            Load Sample Mix
          </Button>
        </Box>
        <Typography variant="body2" sx={{ color: TOKENS.textMuted, mb: 2 }}>
          Check up to 100 domains, URLs, IPs, emails, filenames, or hashes (supports defanged IOCs
          like hxxps:// and [.])
        </Typography>

        <Box sx={{ display: 'grid', gap: 2 }}>
          <Box>
            <TextField
              label="IOC List"
              multiline
              minRows={7}
              value={iocList}
              disabled={loading}
              onChange={(e) => {
                setResult(null);
                setError(null);
                setIocList(e.target.value);
              }}
              placeholder={
                'Enter IOCs one per line\npaypa1-security-verify.tk\nhxxps://evil-login[.]xyz/auth\ngithub.com\n185.220.101.47\ninvoice_2026.pdf.exe'
              }
              fullWidth
              InputProps={{ sx: { fontFamily: 'monospace', fontSize: 13 } }}
            />
            <Typography variant="caption" sx={{ color: TOKENS.textMuted, mt: 0.75, display: 'block' }}>
              {detectedIOCs.length} unique IOC{detectedIOCs.length === 1 ? '' : 's'} detected
            </Typography>
          </Box>

          {error && <Alert severity="error">{error}</Alert>}

          <Button
            variant="contained"
            onClick={() => void handleSubmit()}
            disabled={loading || !iocList.trim()}
            startIcon={
              loading ? (
                <CircularProgress size={16} color="inherit" />
              ) : (
                <DescriptionOutlinedIcon sx={{ fontSize: 18 }} />
              )
            }
            fullWidth
            sx={{ py: 1.15 }}
          >
            {loading ? 'Checking...' : 'Check All IOCs'}
          </Button>
        </Box>
      </Box>

      {result && (
        <Box className="glass-card" sx={{ p: { xs: 2, sm: 3 }, display: 'grid', gridTemplateColumns: 'minmax(0, 1fr)', gap: 2.25 }}>
          <Typography variant="h6">Bulk Check Results</Typography>

          <Box sx={{ display: 'grid', gridTemplateColumns: { xs: 'repeat(2, 1fr)', md: 'repeat(5, 1fr)' }, gap: 1.5 }}>
            {[
              { label: 'Total checked', count: result.results.length, color: TOKENS.textPrimary },
              ...(['malicious', 'suspicious', 'clean', 'unknown'] as const).map((verdict) => ({
                label: verdict,
                count: result.results.filter(row => (row.assessment?.verdict ?? 'unknown') === verdict).length,
                color: {
                  malicious: TOKENS.verdict.DANGEROUS.color,
                  suspicious: TOKENS.verdict.SUSPICIOUS.color,
                  clean: TOKENS.verdict.SAFE.color,
                  unknown: TOKENS.info.color,
                }[verdict],
              })),
            ].map(({ label, count, color }) => (
              <Box key={label} sx={{ p: 1.5, borderRadius: '10px', bgcolor: TOKENS.cardSubtle, border: `1px solid ${TOKENS.cardBorder}`, textAlign: 'center' }}>
                <Typography sx={{ fontSize: '1.5rem', fontWeight: 700, color }}>{count}</Typography>
                <Typography variant="caption" sx={{ color: TOKENS.textMuted, textTransform: 'capitalize' }}>{label}</Typography>
              </Box>
            ))}
          </Box>

          <TableContainer
            sx={{
              border: `1px solid ${TOKENS.cardBorder}`,
              borderRadius: '10px',
              backgroundColor: TOKENS.cardSubtle,
            }}
          >
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>IOC Value</TableCell>
                  <TableCell>Type</TableCell>
                  <TableCell>Database Match</TableCell>
                  <TableCell>Verdict & Risk</TableCell>
                  <TableCell>Severity</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {result.results.map((item, idx) => {
                  const verdict = item.assessment?.verdict ?? 'unknown';
                  const risk = item.assessment?.riskScore;
                  const score = risk == null ? '' : ` (${risk}/100)`;

                  return (
                    <TableRow key={idx} hover>
                      <TableCell
                        sx={{ fontFamily: 'monospace', fontSize: 13, overflowWrap: 'anywhere' }}
                      >
                        {item.value || detectedIOCs[idx]?.iocValue || item.ioc?.iocValue}
                      </TableCell>
                      <TableCell sx={{ textTransform: 'capitalize', whiteSpace: 'nowrap' }}>
                        {(item.kind || detectedIOCs[idx]?.iocType || item.ioc?.iocType || 'Unknown').replace('_', ' ')}
                      </TableCell>
                      <TableCell>
                        {item.found ? (
                          <Chip
                            size="small"
                            icon={<WarningAmberRoundedIcon sx={{ fontSize: 14 }} />}
                            label={item.blocked ? 'Blocked' : item.matchedBy === 'host' ? 'Host match' : 'Found in DB'}
                            sx={{
                              backgroundColor: TOKENS.verdict.DANGEROUS.bg,
                              color: TOKENS.verdict.DANGEROUS.color,
                              border: `1px solid ${TOKENS.verdict.DANGEROUS.border}`,
                              fontWeight: 600,
                            }}
                          />
                        ) : (
                          <Chip size="small" label="Unlisted" variant="outlined" />
                        )}
                      </TableCell>
                      <TableCell>
                        {verdict === 'malicious' ? (
                          <Chip
                            size="small"
                            icon={<WarningAmberRoundedIcon sx={{ fontSize: 14 }} />}
                            label={`Malicious${score}`}
                            sx={{
                              backgroundColor: TOKENS.verdict.DANGEROUS.bg,
                              color: TOKENS.verdict.DANGEROUS.color,
                              border: `1px solid ${TOKENS.verdict.DANGEROUS.border}`,
                              fontWeight: 600,
                            }}
                          />
                        ) : verdict === 'suspicious' ? (
                          <Chip
                            size="small"
                            icon={<GppMaybeOutlinedIcon sx={{ fontSize: 14 }} />}
                            label={`Suspicious${score}`}
                            sx={{
                              backgroundColor: TOKENS.verdict.SUSPICIOUS.bg,
                              color: TOKENS.verdict.SUSPICIOUS.color,
                              border: `1px solid ${TOKENS.verdict.SUSPICIOUS.border}`,
                              fontWeight: 600,
                            }}
                          />
                        ) : verdict === 'clean' ? (
                          <Chip
                            size="small"
                            icon={<VerifiedUserOutlinedIcon sx={{ fontSize: 14 }} />}
                            label={`Clean${score}`}
                            sx={{
                              backgroundColor: TOKENS.verdict.SAFE.bg,
                              color: TOKENS.verdict.SAFE.color,
                              border: `1px solid ${TOKENS.verdict.SAFE.border}`,
                              fontWeight: 600,
                            }}
                          />
                        ) : (
                          <Chip
                            size="small"
                            icon={<InfoOutlinedIcon sx={{ fontSize: 14 }} />}
                            label={`Unknown${score}`}
                            variant="outlined"
                          />
                        )}
                      </TableCell>
                      <TableCell>
                        {item.ioc?.severity ? (
                          <Chip
                            size="small"
                            label={item.ioc.severity}
                            variant="outlined"
                            sx={{ textTransform: 'capitalize' }}
                          />
                        ) : (
                          <Typography variant="body2" sx={{ color: TOKENS.textMuted }}>
                            -
                          </Typography>
                        )}
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </TableContainer>
        </Box>
      )}
    </Box>
  );
};
