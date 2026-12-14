import React, { useMemo, useState } from 'react';
import {
  Box,
  Button,
  IconButton,
  InputAdornment,
  TextField,
  Typography,
} from '@mui/material';
import ChevronRightRoundedIcon from '@mui/icons-material/ChevronRightRounded';
import KeyboardArrowDownRoundedIcon from '@mui/icons-material/KeyboardArrowDownRounded';
import SearchRoundedIcon from '@mui/icons-material/SearchRounded';
import SubdirectoryArrowLeftRoundedIcon from '@mui/icons-material/SubdirectoryArrowLeftRounded';
import { TOKENS } from '../../theme';
import type { SandboxCallMap, SandboxCallMapFunction } from '../../api/sandboxApi';

const PATH_SEP = '>';

type TreeRow =
  | {
      kind: 'function';
      key: string;
      level: number;
      fn: SandboxCallMapFunction;
      callees: number;
      open: boolean;
    }
  | {
      kind: 'back';
      key: string;
      level: number;
      address: string;
      fn: SandboxCallMapFunction | undefined;
    };

function ReadGlyph({ read }: { read: boolean }) {
  return (
    <Box
      component="span"
      aria-hidden="true"
      sx={{
        display: 'inline-block',
        width: 8,
        height: 8,
        borderRadius: '2px',
        border: `1.5px solid ${read ? TOKENS.textPrimary : TOKENS.textMuted}`,
        backgroundColor: read ? TOKENS.textPrimary : 'transparent',
        flexShrink: 0,
      }}
    />
  );
}

function functionLabel(fn: SandboxCallMapFunction): string {
  return fn.names.length > 0 ? fn.names.join(', ') : fn.address;
}

export const CallMapPanel: React.FC<{ callMap?: SandboxCallMap }> = ({ callMap }) => {
  const [view, setView] = useState<'tree' | 'list'>('tree');
  const [openPaths, setOpenPaths] = useState<Set<string>>(() => {
    const initial = new Set<string>();
    if (callMap?.roots?.[0]) initial.add(callMap.roots[0]);
    return initial;
  });
  const [readFilter, setReadFilter] = useState<'all' | 'read' | 'named'>('all');
  const [query, setQuery] = useState('');

  const functions = callMap?.functions ?? [];
  const byAddress = useMemo(() => {
    const map = new Map<string, SandboxCallMapFunction>();
    for (const fn of functions) map.set(fn.address, fn);
    return map;
  }, [functions]);

  const counts = useMemo(() => {
    const read = functions.filter((f) => f.read).length;
    return { read, named: functions.length - read };
  }, [functions]);

  const treeRows = useMemo(() => {
    const rows: TreeRow[] = [];
    const walk = (addresses: string[], level: number, path: string[], parent: string) => {
      for (const address of addresses) {
        const key = parent ? `${parent}${PATH_SEP}${address}` : address;
        const fn = byAddress.get(address);
        if (path.includes(address)) {
          rows.push({ kind: 'back', key, level, address, fn });
          continue;
        }
        if (!fn) continue;
        const open = openPaths.has(key) && fn.calls.length > 0;
        rows.push({ kind: 'function', key, level, fn, callees: fn.calls.length, open });
        if (open) {
          walk(fn.calls, level + 1, [...path, address], key);
        }
      }
    };
    walk(callMap?.roots ?? [], 1, [], '');
    return rows;
  }, [callMap?.roots, byAddress, openPaths]);

  const filteredList = useMemo(() => {
    const q = query.trim().toLowerCase().replace(/^0x/, '');
    return functions.filter((fn) => {
      if (readFilter === 'read' && !fn.read) return false;
      if (readFilter === 'named' && fn.read) return false;
      if (!q) return true;
      const hay = [fn.address, fn.offset, ...fn.names].map((s) => s.toLowerCase().replace(/^0x/, ''));
      return hay.some((s) => s.includes(q));
    });
  }, [functions, readFilter, query]);

  const togglePath = (key: string) => {
    setOpenPaths((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  return (
    <Box sx={{ p: 1.5, borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
      <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 1, mb: 1 }}>
        <Box>
          <Typography sx={{ fontSize: '12px', fontWeight: 700, color: TOKENS.textMuted }}>
            CALL MAP ({functions.length})
          </Typography>
          {functions.length > 0 && (
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 2, flexWrap: 'wrap', mt: 0.4 }}>
              <Box sx={{ display: 'inline-flex', alignItems: 'center', gap: 0.75 }}>
                <ReadGlyph read />
                <Typography sx={{ fontSize: '11.5px', color: TOKENS.textMuted }}>{counts.read} read</Typography>
              </Box>
              <Box sx={{ display: 'inline-flex', alignItems: 'center', gap: 0.75 }}>
                <ReadGlyph read={false} />
                <Typography sx={{ fontSize: '11.5px', color: TOKENS.textMuted }}>{counts.named} named in a call, not read</Typography>
              </Box>
              {callMap?.imageBase && (
                <Typography sx={{ fontSize: '11.5px', color: TOKENS.textDim, fontFamily: 'monospace' }}>
                  Image base {callMap.imageBase}
                </Typography>
              )}
            </Box>
          )}
        </Box>

        {functions.length > 0 && (
          <Box sx={{ display: 'inline-flex', borderRadius: '8px', border: `1px solid ${TOKENS.divider}`, overflow: 'hidden' }}>
            {(['tree', 'list'] as const).map((v) => (
              <Button
                key={v}
                size="small"
                variant={view === v ? 'contained' : 'text'}
                onClick={() => setView(v)}
                sx={{ minWidth: 56, px: 1.5, py: 0.35, fontSize: '11.5px', borderRadius: 0 }}
              >
                {v === 'tree' ? 'Tree' : 'List'}
              </Button>
            ))}
          </Box>
        )}
      </Box>

      {functions.length === 0 ? (
        <Typography sx={{ fontSize: '13px', color: TOKENS.textDim }}>
          No disassembled call graph available for this file format.
        </Typography>
      ) : view === 'tree' ? (
        <Box sx={{ borderRadius: '8px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle, maxHeight: 340, overflow: 'auto', py: 0.5 }}>
          {treeRows.map((row) => {
            if (row.kind === 'back') {
              return (
                <Box
                  key={row.key}
                  sx={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: 0.75,
                    py: 0.55,
                    pr: 1.5,
                    pl: `${(row.level - 1) * 18 + 26}px`,
                    fontSize: '12px',
                    color: TOKENS.textDim,
                  }}
                >
                  <SubdirectoryArrowLeftRoundedIcon sx={{ fontSize: 14 }} />
                  <Typography sx={{ fontSize: '12px', fontFamily: 'monospace', color: TOKENS.textMuted }}>
                    back to {row.fn ? functionLabel(row.fn) : row.address} ({row.address})
                  </Typography>
                </Box>
              );
            }

            return (
              <Box
                key={row.key}
                onClick={() => row.callees > 0 && togglePath(row.key)}
                sx={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 1,
                  py: 0.6,
                  pr: 1.5,
                  pl: `${(row.level - 1) * 18 + 8}px`,
                  cursor: row.callees > 0 ? 'pointer' : 'default',
                  '&:hover': { backgroundColor: TOKENS.rowHover },
                }}
              >
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, minWidth: 0 }}>
                  {row.callees > 0 ? (
                    <IconButton size="small" sx={{ p: 0.15 }} aria-label={row.open ? 'Collapse callees' : 'Expand callees'}>
                      {row.open ? <KeyboardArrowDownRoundedIcon sx={{ fontSize: 16 }} /> : <ChevronRightRoundedIcon sx={{ fontSize: 16 }} />}
                    </IconButton>
                  ) : (
                    <Box sx={{ width: 20, flexShrink: 0 }} />
                  )}
                  <ReadGlyph read={row.fn.read} />
                  <Typography sx={{ fontSize: '12.5px', fontWeight: 600, fontFamily: 'monospace', color: TOKENS.textPrimary }}>
                    {functionLabel(row.fn)}
                  </Typography>
                  <Typography sx={{ fontSize: '11.5px', fontFamily: 'monospace', color: TOKENS.textDim }}>
                    {row.fn.address} ({row.fn.offset})
                  </Typography>
                </Box>
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25, flexShrink: 0 }}>
                  {row.callees > 0 && (
                    <Typography sx={{ fontSize: '11px', color: TOKENS.textMuted }}>
                      {row.callees} call{row.callees === 1 ? '' : 's'}
                    </Typography>
                  )}
                  {row.fn.listedIn.length > 0 && (
                    <Typography sx={{ fontSize: '11px', fontFamily: 'monospace', color: TOKENS.primary }}>
                      {row.fn.listedIn.join(', ')}
                    </Typography>
                  )}
                </Box>
              </Box>
            );
          })}
        </Box>
      ) : (
        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
            <TextField
              size="small"
              placeholder="Search address, offset, or name..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              InputProps={{
                startAdornment: (
                  <InputAdornment position="start">
                    <SearchRoundedIcon sx={{ fontSize: 16, color: TOKENS.textMuted }} />
                  </InputAdornment>
                ),
              }}
              sx={{ minWidth: 240 }}
            />
            {(['all', 'read', 'named'] as const).map((f) => (
              <Button
                key={f}
                size="small"
                variant={readFilter === f ? 'contained' : 'outlined'}
                onClick={() => setReadFilter(f)}
                sx={{ minWidth: 0, px: 1.25, fontSize: '11.5px', textTransform: 'capitalize' }}
              >
                {f === 'named' ? 'Named only' : f}
              </Button>
            ))}
          </Box>

          <Box sx={{ borderRadius: '8px', border: `1px solid ${TOKENS.divider}`, overflowX: 'auto' }}>
            <Box sx={{ minWidth: 560 }}>
              <Box sx={{ display: 'grid', gridTemplateColumns: '1.5fr 110px 80px 80px 100px', gap: 1, px: 1.5, py: 0.75, borderBottom: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>FUNCTION</Typography>
                <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>ADDRESS</Typography>
                <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>CALLS</Typography>
                <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>CALLERS</Typography>
                <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>EVIDENCE</Typography>
              </Box>
              {filteredList.map((fn) => (
                <Box key={fn.address} sx={{ display: 'grid', gridTemplateColumns: '1.5fr 110px 80px 80px 100px', gap: 1, px: 1.5, py: 0.9, alignItems: 'center', borderBottom: `1px solid ${TOKENS.divider}`, '&:last-child': { borderBottom: 'none' } }}>
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75 }}>
                    <ReadGlyph read={fn.read} />
                    <Typography sx={{ fontSize: '12px', fontFamily: 'monospace', fontWeight: 600 }}>{functionLabel(fn)}</Typography>
                  </Box>
                  <Typography sx={{ fontSize: '11.5px', fontFamily: 'monospace', color: TOKENS.textMuted }}>{fn.address}</Typography>
                  <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted }}>{fn.calls.length}</Typography>
                  <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted }}>{fn.calledBy.length}</Typography>
                  <Typography sx={{ fontSize: '11.5px', fontFamily: 'monospace', color: TOKENS.primary }}>
                    {fn.listedIn.length > 0 ? fn.listedIn.join(', ') : '—'}
                  </Typography>
                </Box>
              ))}
            </Box>
          </Box>
        </Box>
      )}
    </Box>
  );
};
