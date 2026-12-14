import React, { useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  TextField,
  Typography,
} from '@mui/material';
import { TOKENS } from '../../theme';
import {
  apiPreviewRestSandboxMapping,
  type RestMappingPreview,
} from '../../api/sandboxApi';

const DEFAULT_MAPPING: Record<string, string> = {
  target_sha256: '$.target.file.sha256',
  processes: '$.behavior.processes[*]',
  signatures: '$.signatures[*]',
  dropped_files: '$.dropped[*]',
  hosts: '$.network.hosts[*]',
  domains: '$.network.domains[*]',
  dns: '$.network.dns[*]',
  http: '$.network.http[*]',
  tcp: '$.network.tcp[*]',
  udp: '$.network.udp[*]',
  registry: '$.behavior.summary.keys[*]',
  calls: '$.behavior.processes[*].calls[*]',
  places: '$.behavior.summary.files[*]',
  channels: '$.network.protocols[*]',
};

const SAMPLE_CAPE_JSON = {
  info: { id: 4812 },
  target: {
    file: {
      name: 'invoice_scan.exe',
      sha256: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
    },
  },
  signatures: [
    { name: 'process_injection', severity: 8, description: 'Writes into explorer.exe address space' },
    { name: 'persistence_autorun', severity: 7, description: 'Creates HKCU Run key' },
  ],
  behavior: {
    processes: [
      { pid: 1024, ppid: 640, process_name: 'invoice_scan.exe', calls: [{ api: 'VirtualAllocEx' }] },
      { pid: 1180, ppid: 1024, process_name: 'cmd.exe', calls: [{ api: 'CreateProcessW' }] },
    ],
    summary: {
      keys: ['HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\UpdateSvc'],
      files: ['C:\\Users\\Public\\svc.exe'],
    },
  },
  dropped: [{ name: 'svc.exe', path: 'C:\\Users\\Public\\svc.exe' }],
  network: {
    domains: [{ domain: 'cdn.example-update.net', ip: '185.199.110.153' }],
    hosts: ['185.199.110.153'],
    dns: [{ request: 'cdn.example-update.net', type: 'A' }],
    http: [{ host: 'cdn.example-update.net', uri: '/gate.php', method: 'POST' }],
    tcp: [{ dst: '185.199.110.153', dport: 443 }],
    udp: [],
    protocols: ['http', 'dns', 'tls'],
  },
};

const CHANNELS = [
  'target_sha256',
  'processes',
  'signatures',
  'dropped_files',
  'hosts',
  'domains',
  'dns',
  'http',
  'tcp',
  'udp',
  'registry',
  'calls',
  'places',
  'channels',
];

export const RestMappingDialog: React.FC<{
  open: boolean;
  onClose: () => void;
}> = ({ open, onClose }) => {
  const [mapping, setMapping] = useState<Record<string, string>>({ ...DEFAULT_MAPPING });
  const [sampleText, setSampleText] = useState('');
  const [preview, setPreview] = useState<RestMappingPreview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [running, setRunning] = useState(false);

  const handleRunPreview = async () => {
    if (!sampleText.trim()) {
      setPreview(null);
      setError('Paste a sample REST sandbox JSON response first.');
      return;
    }
    setRunning(true);
    setError(null);
    try {
      const parsed = JSON.parse(sampleText);
      const res = await apiPreviewRestSandboxMapping(parsed, mapping);
      setPreview(res);
    } catch (err) {
      setPreview(null);
      setError(
        err instanceof SyntaxError
          ? 'The pasted text is not valid JSON.'
          : err instanceof Error
            ? err.message
            : 'Mapping preview failed.'
      );
    } finally {
      setRunning(false);
    }
  };

  return (
    <Dialog open={open} onClose={onClose} maxWidth="md" fullWidth>
      <DialogTitle sx={{ fontWeight: 700 }}>REST Sandbox Report Mapping</DialogTitle>
      <DialogContent dividers sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
        <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted }}>
          Configure JSONPath selectors per Malspark report channel and preview matched / kept / dropped counts against a pasted sandbox response before running a detonation.
        </Typography>

        <Box sx={{ borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, overflowX: 'auto' }}>
          <Box sx={{ minWidth: 580 }}>
            <Box sx={{ display: 'grid', gridTemplateColumns: '140px 1fr 170px', gap: 1.5, px: 1.5, py: 0.9, borderBottom: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
              <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>CHANNEL</Typography>
              <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>JSONPATH</Typography>
              <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>MATCHED / KEPT / DROPPED</Typography>
            </Box>
            {CHANNELS.map((ch) => {
              const isTarget = ch === 'target_sha256';
              const stats = preview?.channels[ch];
              return (
                <Box key={ch} sx={{ display: 'grid', gridTemplateColumns: '140px 1fr 170px', gap: 1.5, px: 1.5, py: 0.75, alignItems: 'center', borderBottom: `1px solid ${TOKENS.divider}`, '&:last-child': { borderBottom: 'none' } }}>
                  <Typography sx={{ fontSize: '12px', fontFamily: 'monospace', color: TOKENS.textPrimary }}>{ch}</Typography>
                  <TextField
                    size="small"
                    fullWidth
                    value={mapping[ch] ?? ''}
                    onChange={(e) => setMapping((prev) => ({ ...prev, [ch]: e.target.value }))}
                    InputProps={{ sx: { fontFamily: 'monospace', fontSize: '12px' } }}
                  />
                  <Typography sx={{ fontSize: '11.5px', fontFamily: 'monospace', color: stats?.error ? TOKENS.verdict.DANGEROUS.color : TOKENS.textMuted }}>
                    {isTarget
                      ? preview
                        ? preview.target_sha256
                          ? `${preview.target_sha256.slice(0, 14)}…`
                          : 'not matched'
                        : '—'
                      : stats
                        ? stats.error
                          ? stats.error
                          : `${stats.matched} / ${stats.kept} / ${stats.dropped}${stats.truncated ? ' (cut)' : ''}`
                        : '—'}
                  </Typography>
                </Box>
              );
            })}
          </Box>
        </Box>

        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
          <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 1 }}>
            <Typography sx={{ fontSize: '12.5px', fontWeight: 700 }}>
              Test with a sample response
            </Typography>
            <Button
              size="small"
              variant="text"
              onClick={() => setSampleText(JSON.stringify(SAMPLE_CAPE_JSON, null, 2))}
              sx={{ fontSize: '11.5px' }}
            >
              Load sample CAPE/Cuckoo JSON
            </Button>
          </Box>
          <TextField
            multiline
            minRows={5}
            maxRows={10}
            fullWidth
            placeholder="Paste a REST sandbox JSON response..."
            value={sampleText}
            onChange={(e) => setSampleText(e.target.value)}
            InputProps={{ sx: { fontFamily: 'monospace', fontSize: '11.5px' } }}
          />
          {error && <Alert severity="error">{error}</Alert>}
          {preview && (
            <Typography sx={{ fontSize: '12px', color: TOKENS.verdict.SAFE.color, fontFamily: 'monospace' }}>
              Sample SHA-256: {preview.target_sha256 || 'not matched'}
            </Typography>
          )}
        </Box>
      </DialogContent>
      <DialogActions sx={{ px: 3, py: 2 }}>
        <Button onClick={() => setMapping({ ...DEFAULT_MAPPING })}>Reset defaults</Button>
        <Button variant="outlined" onClick={onClose}>Close</Button>
        <Button variant="contained" disabled={running} onClick={() => void handleRunPreview()}>
          {running ? 'Previewing…' : 'Preview mapping'}
        </Button>
      </DialogActions>
    </Dialog>
  );
};
