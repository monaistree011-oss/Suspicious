import React, { useEffect, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  MenuItem,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  TextField,
  Typography,
} from '@mui/material';
import SearchRoundedIcon from '@mui/icons-material/SearchRounded';
import RefreshRoundedIcon from '@mui/icons-material/RefreshRounded';
import VisibilityOutlinedIcon from '@mui/icons-material/VisibilityOutlined';
import BlockRoundedIcon from '@mui/icons-material/BlockRounded';
import {
  blockIOC,
  searchIOCs,
  type IOCSearchResponse,
  type IOCSeverity,
  type IOCType,
} from '../../api/ioc';
import { useToast } from '../../context/ToastContext';
import { refangValue } from './input';
import { TOKENS } from '../../theme';

interface IOCSearchProps {
  refreshKey?: number;
  onInspectIOC?: (type: IOCType, value: string) => void;
  onDatabaseUpdated?: () => void;
}

function formatRelativeTime(iso?: string): string {
  if (!iso) return '-';
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return '-';
  const diffSec = Math.max(0, Math.round((Date.now() - ts) / 1000));
  if (diffSec < 60) return 'just now';
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  const diffDay = Math.floor(diffHr / 24);
  if (diffDay < 30) return `${diffDay}d ago`;
  return new Date(ts).toLocaleDateString();
}

export const IOCSearch: React.FC<IOCSearchProps> = ({
  refreshKey = 0,
  onInspectIOC,
  onDatabaseUpdated,
}) => {
  const [searchTerm, setSearchTerm] = useState('');
  const [iocType, setIocType] = useState<string>('all');
  const [severity, setSeverity] = useState<string>('all');
  const [results, setResults] = useState<IOCSearchResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [blockingValue, setBlockingValue] = useState<string | null>(null);
  const [page, setPage] = useState(0);
  const { showToast } = useToast();

  const [request, setRequest] = useState(0);
  const handleSearch = () => setRequest(n => n + 1);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    setResults(null);
    const timer = window.setTimeout(async () => {
      try {
        const response = await searchIOCs({
          search: refangValue(searchTerm) || undefined,
          iocType: iocType === 'all' ? undefined : iocType,
          severity: severity === 'all' ? undefined : severity as IOCSeverity,
          limit: 20,
          offset: page * 20,
        });
        if (active) setResults(response);
      } catch (err) {
        if (active) setError(err instanceof Error ? err.message : 'Unable to search IOCs');
      } finally {
        if (active) setLoading(false);
      }
    }, searchTerm ? 250 : 0);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [searchTerm, iocType, severity, page, request, refreshKey]);

  const handleBlock = async (iocValue: string, type: IOCType, threatType?: string) => {
    try {
      setBlockingValue(iocValue);
      await blockIOC(iocValue, type, threatType);
      showToast(`${iocValue} is now marked as blocked in the local database.`, 'success');
      onDatabaseUpdated?.();
      if (!onDatabaseUpdated) handleSearch();
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Unable to block IOC';
      showToast(msg, 'error');
    } finally {
      setBlockingValue(null);
    }
  };

  return (
    <Box className="glass-card" sx={{ p: 3, display: 'grid', gridTemplateColumns: 'minmax(0, 1fr)', gap: 2.25 }}>
      <Box>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 0.5 }}>
          <SearchRoundedIcon sx={{ color: TOKENS.primary }} />
          <Typography variant="h6">Search IOCs</Typography>
        </Box>
        <Typography variant="body2" sx={{ color: TOKENS.textMuted }}>
          Search the local feed and analyst reports by value or threat type.
        </Typography>
      </Box>

      <Box
        sx={{
          display: 'grid',
          gridTemplateColumns: { xs: '1fr', md: '2fr 1fr 1fr' },
          gap: 2,
        }}
      >
        <TextField
          label="Search"
          value={searchTerm}
          onChange={(e) => {
            setPage(0);
            setSearchTerm(e.target.value);
          }}
          onKeyDown={(e) => {
            if (e.key === 'Enter') void handleSearch();
          }}
          placeholder="Search by value or threat type"
          fullWidth
        />

        <TextField
          select
          label="Type"
          value={iocType}
          onChange={(e) => {
            setPage(0);
            setIocType(e.target.value);
          }}
          fullWidth
        >
          <MenuItem value="all">All types</MenuItem>
          <MenuItem value="domain">Domain</MenuItem>
          <MenuItem value="url">URL</MenuItem>
          <MenuItem value="ip">IP Address</MenuItem>
          <MenuItem value="email">Email</MenuItem>
          <MenuItem value="hash_md5">MD5 Hash</MenuItem>
          <MenuItem value="hash_sha1">SHA1 Hash</MenuItem>
          <MenuItem value="hash_sha256">SHA256 Hash</MenuItem>
          <MenuItem value="filename">Filename</MenuItem>
        </TextField>

        <TextField
          select
          label="Severity"
          value={severity}
          onChange={(e) => {
            setPage(0);
            setSeverity(e.target.value);
          }}
          fullWidth
        >
          <MenuItem value="all">All severities</MenuItem>
          <MenuItem value="critical">Critical</MenuItem>
          <MenuItem value="high">High</MenuItem>
          <MenuItem value="medium">Medium</MenuItem>
          <MenuItem value="low">Low</MenuItem>
        </TextField>
      </Box>

      <Button
        variant="contained"
        onClick={() => void handleSearch()}
        disabled={loading}
        startIcon={
          loading ? <CircularProgress size={16} color="inherit" /> : <SearchRoundedIcon sx={{ fontSize: 18 }} />
        }
        fullWidth
        sx={{ py: 1.05 }}
      >
        {loading ? 'Searching...' : 'Search'}
      </Button>

      {error && (
        <Alert
          severity="error"
          action={
            <Button
              size="small"
              variant="outlined"
              startIcon={<RefreshRoundedIcon sx={{ fontSize: 16 }} />}
              onClick={() => void handleSearch()}
            >
              Retry
            </Button>
          }
        >
          {error}
        </Alert>
      )}

      {loading && !results && (
        <Box sx={{ display: 'flex', justifyContent: 'center', py: 4 }}>
          <CircularProgress size={26} />
        </Box>
      )}

      {results && (
        <Box sx={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1fr)', gap: 1.75 }}>
          <Typography variant="body2" sx={{ color: TOKENS.textMuted }}>
            Found {results.total} IOC{results.total === 1 ? '' : 's'}
          </Typography>

          {results.iocs.length === 0 ? (
            <Typography
              variant="body2"
              sx={{ color: TOKENS.textMuted, textAlign: 'center', py: 4 }}
            >
              No IOCs found matching your criteria
            </Typography>
          ) : (
            <>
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
                      <TableCell>Value</TableCell>
                      <TableCell>Type</TableCell>
                      <TableCell>Severity</TableCell>
                      <TableCell>Threat Type</TableCell>
                      <TableCell>Confidence</TableCell>
                      <TableCell>First Seen</TableCell>
                      <TableCell align="right">Actions</TableCell>
                    </TableRow>
                  </TableHead>
                  <TableBody>
                    {results.iocs.map((ioc, index) => (
                      <TableRow key={`${ioc.iocValue}-${index}`} hover>
                        <TableCell
                          sx={{ fontFamily: 'monospace', fontSize: 13, overflowWrap: 'anywhere' }}
                        >
                          {ioc.iocValue}
                        </TableCell>
                        <TableCell sx={{ textTransform: 'capitalize', whiteSpace: 'nowrap' }}>
                          {ioc.iocType.replace('_', ' ')}
                        </TableCell>
                        <TableCell>
                          <Chip
                            size="small"
                            label={ioc.severity}
                            variant="outlined"
                            sx={{ textTransform: 'capitalize' }}
                          />
                        </TableCell>
                        <TableCell><Box sx={{ overflowWrap: 'anywhere', minWidth: 80 }}>{ioc.threatType || '-'}</Box></TableCell>
                        <TableCell>{ioc.confidence != null ? `${ioc.confidence}%` : '-'}</TableCell>
                        <TableCell sx={{ color: TOKENS.textMuted, whiteSpace: 'nowrap' }}>
                          {formatRelativeTime(ioc.firstSeenAt)}
                        </TableCell>
                        <TableCell align="right">
                          <Box sx={{ display: 'inline-flex', alignItems: 'center', gap: 0.75 }}>
                            {onInspectIOC && (
                              <Button
                                size="small"
                                variant="outlined"
                                startIcon={<VisibilityOutlinedIcon sx={{ fontSize: 14 }} />}
                                onClick={() =>
                                  onInspectIOC(ioc.iocType as IOCType, ioc.iocValue)
                                }
                                sx={{ py: 0.35, px: 1, fontSize: 12 }}
                              >
                                Inspect
                              </Button>
                            )}
                            {ioc.blocked ? (
                              <Chip
                                size="small"
                                label="Blocked"
                                sx={{
                                  backgroundColor: TOKENS.verdict.DANGEROUS.bg,
                                  color: TOKENS.verdict.DANGEROUS.color,
                                  border: `1px solid ${TOKENS.verdict.DANGEROUS.border}`,
                                  fontWeight: 700,
                                  fontSize: 11,
                                }}
                              />
                            ) : (
                              <Button
                                size="small"
                                variant="contained"
                                color="error"
                                disabled={blockingValue !== null}
                                startIcon={<BlockRoundedIcon sx={{ fontSize: 14 }} />}
                                onClick={() =>
                                  void handleBlock(
                                    ioc.iocValue,
                                    ioc.iocType as IOCType,
                                    ioc.threatType
                                  )
                                }
                                sx={{ py: 0.35, px: 1, fontSize: 12 }}
                              >
                                Block
                              </Button>
                            )}
                          </Box>
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </TableContainer>

              {results.total > 20 && (
                <Box
                  sx={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                  }}
                >
                  <Button
                    variant="outlined"
                    size="small"
                    onClick={() => setPage((p) => Math.max(0, p - 1))}
                    disabled={page === 0}
                  >
                    Previous
                  </Button>
                  <Typography variant="body2" sx={{ color: TOKENS.textMuted }}>
                    Page {page + 1} of {Math.ceil(results.total / 20)}
                  </Typography>
                  <Button
                    variant="outlined"
                    size="small"
                    onClick={() => setPage((p) => p + 1)}
                    disabled={(page + 1) * 20 >= results.total}
                  >
                    Next
                  </Button>
                </Box>
              )}
            </>
          )}
        </Box>
      )}
    </Box>
  );
};
