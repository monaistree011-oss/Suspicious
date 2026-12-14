import React, { useMemo, useState } from 'react';
import { Box, Button, Typography } from '@mui/material';
import ContentCopyRoundedIcon from '@mui/icons-material/ContentCopyRounded';
import DownloadRoundedIcon from '@mui/icons-material/DownloadRounded';
import { TOKENS } from '../../theme';
import type { SandboxStixBundle } from '../../api/sandboxApi';

interface StixNode {
  id: string;
  type: string;
  label: string;
  evidenceIds: string[];
  raw: Record<string, unknown>;
}

interface StixEdge {
  key: string;
  id: string;
  label: string;
  source: string;
  target: string;
  confidence: number | null;
  evidenceIds: string[];
}

const TYPE_COLORS: Record<string, string> = {
  malware: TOKENS.verdict.DANGEROUS.color,
  file: TOKENS.info.color,
  'domain-name': TOKENS.verdict.SUSPICIOUS.color,
  'ipv4-addr': TOKENS.verdict.SUSPICIOUS.color,
  url: TOKENS.primary,
  'attack-pattern': TOKENS.verdict.SAFE.color,
  indicator: TOKENS.info.color,
};

function stixLabel(obj: Record<string, unknown>): string {
  if (obj.type === 'attack-pattern' && Array.isArray(obj.external_references)) {
    const mitre = obj.external_references.find(
      (r) => r && typeof r === 'object' && (r as Record<string, unknown>).source_name === 'mitre-attack'
    ) as Record<string, unknown> | undefined;
    if (mitre?.external_id && typeof obj.name === 'string') {
      return `${mitre.external_id} ${obj.name}`;
    }
  }
  return String(obj.name || obj.value || obj.pattern || obj.id || 'object');
}

export const StixGraphPanel: React.FC<{
  bundle?: SandboxStixBundle;
  onCopy?: (label: string, text: string) => void;
}> = ({ bundle, onCopy }) => {
  const [view, setView] = useState<'graph' | 'table' | 'json'>('graph');
  const [selected, setSelected] = useState<{ kind: 'node'; id: string } | { kind: 'edge'; key: string } | null>(null);
  const [zoom, setZoom] = useState(1);

  const parsed = useMemo(() => {
    const objs = Array.isArray(bundle?.objects) ? bundle.objects : [];
    const nodes: StixNode[] = [];
    const edges: StixEdge[] = [];
    for (const o of objs) {
      const id = String(o.id || '');
      const type = String(o.type || '');
      const ev = Array.isArray(o.x_malspark_evidence_refs)
        ? o.x_malspark_evidence_refs.map(String)
        : [];
      if (type === 'relationship') {
        edges.push({
          key: id,
          id,
          label: String(o.relationship_type || 'related-to'),
          source: String(o.source_ref || ''),
          target: String(o.target_ref || ''),
          confidence: typeof o.x_malspark_confidence === 'number' ? o.x_malspark_confidence : null,
          evidenceIds: ev,
        });
      } else if (id && type) {
        nodes.push({
          id,
          type,
          label: stixLabel(o),
          evidenceIds: ev,
          raw: o,
        });
      }
    }
    return { nodes, edges };
  }, [bundle]);

  const layout = useMemo(() => {
    const w = 680;
    const h = 340;
    const cx = w / 2;
    const cy = h / 2;
    const coords = new Map<string, { x: number; y: number }>();
    const centerNode = parsed.nodes.find((n) => n.type === 'malware') || parsed.nodes[0];
    const outer = parsed.nodes.filter((n) => n.id !== centerNode?.id);
    if (centerNode) coords.set(centerNode.id, { x: cx, y: cy });
    const rx = 240;
    const ry = 122;
    outer.forEach((n, idx) => {
      const angle = (idx / Math.max(1, outer.length)) * Math.PI * 2 - Math.PI / 2;
      coords.set(n.id, {
        x: Math.round(cx + Math.cos(angle) * rx),
        y: Math.round(cy + Math.sin(angle) * ry),
      });
    });
    return { width: w, height: h, coords };
  }, [parsed.nodes]);

  const nodeById = useMemo(() => new Map(parsed.nodes.map((n) => [n.id, n])), [parsed.nodes]);
  const rawJson = useMemo(() => JSON.stringify(bundle ?? { type: 'bundle', objects: [] }, null, 2), [bundle]);
  const types = useMemo(() => Array.from(new Set(parsed.nodes.map((n) => n.type))).sort(), [parsed.nodes]);

  const downloadStix = () => {
    const blob = new Blob([rawJson], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${bundle?.id || 'stix-bundle'}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  if (!bundle || parsed.nodes.length === 0) {
    return (
      <Box sx={{ p: 1.5, borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
        <Typography sx={{ fontSize: '12px', fontWeight: 700, color: TOKENS.textMuted, mb: 0.5 }}>STIX 2.1 OBJECTS</Typography>
        <Typography sx={{ fontSize: '13px', color: TOKENS.textDim }}>No STIX 2.1 bundle objects generated for this run.</Typography>
      </Box>
    );
  }

  const selNode = selected?.kind === 'node' ? nodeById.get(selected.id) : null;
  const selEdge = selected?.kind === 'edge' ? parsed.edges.find((e) => e.key === selected.key) : null;

  return (
    <Box sx={{ p: 1.5, borderRadius: '10px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
      <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 1, mb: 1.25 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5, flexWrap: 'wrap' }}>
          <Typography sx={{ fontSize: '12px', fontWeight: 700, color: TOKENS.textMuted }}>
            STIX 2.1 OBJECTS ({parsed.nodes.length} nodes · {parsed.edges.length} relationships)
          </Typography>
          <Box sx={{ display: 'inline-flex', borderRadius: '8px', border: `1px solid ${TOKENS.divider}`, overflow: 'hidden' }}>
            {(['graph', 'table', 'json'] as const).map((v) => (
              <Button
                key={v}
                size="small"
                variant={view === v ? 'contained' : 'text'}
                onClick={() => setView(v)}
                sx={{ minWidth: 56, px: 1.5, py: 0.3, fontSize: '11.5px', borderRadius: 0, textTransform: 'capitalize' }}
              >
                {v === 'json' ? 'JSON' : v}
              </Button>
            ))}
          </Box>
        </Box>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
          <Button
            size="small"
            variant="outlined"
            startIcon={<ContentCopyRoundedIcon sx={{ fontSize: 14 }} />}
            onClick={() => {
              if (onCopy) onCopy('STIX 2.1 JSON', rawJson);
              else void navigator.clipboard.writeText(rawJson);
            }}
            sx={{ fontSize: '11.5px', py: 0.3 }}
          >
            Copy JSON
          </Button>
          <Button
            size="small"
            variant="outlined"
            startIcon={<DownloadRoundedIcon sx={{ fontSize: 14 }} />}
            onClick={downloadStix}
            sx={{ fontSize: '11.5px', py: 0.3 }}
          >
            .json
          </Button>
        </Box>
      </Box>

      {view === 'json' ? (
        <Box component="pre" sx={{ m: 0, p: 1.5, maxHeight: 380, overflow: 'auto', borderRadius: '8px', backgroundColor: TOKENS.cardSubtle, fontSize: '11.5px', fontFamily: 'monospace', color: TOKENS.textMuted }}>
          {rawJson}
        </Box>
      ) : view === 'table' ? (
        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
          <Box sx={{ borderRadius: '8px', border: `1px solid ${TOKENS.divider}`, overflowX: 'auto' }}>
            <Box sx={{ minWidth: 520 }}>
              <Box sx={{ display: 'grid', gridTemplateColumns: '1.5fr 120px 100px', gap: 1, px: 1.5, py: 0.75, borderBottom: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>OBJECT</Typography>
                <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>STIX TYPE</Typography>
                <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>EVIDENCE</Typography>
              </Box>
              {parsed.nodes.map((n) => (
                <Box key={n.id} sx={{ display: 'grid', gridTemplateColumns: '1.5fr 120px 100px', gap: 1, px: 1.5, py: 0.85, borderBottom: `1px solid ${TOKENS.divider}`, '&:last-child': { borderBottom: 'none' } }}>
                  <Typography sx={{ fontSize: '12px', fontWeight: 600, wordBreak: 'break-all' }}>{n.label}</Typography>
                  <Typography sx={{ fontSize: '11.5px', fontFamily: 'monospace', color: TYPE_COLORS[n.type] || TOKENS.textMuted }}>{n.type}</Typography>
                  <Typography sx={{ fontSize: '11.5px', fontFamily: 'monospace', color: TOKENS.primary }}>{n.evidenceIds.join(', ') || '—'}</Typography>
                </Box>
              ))}
            </Box>
          </Box>
          <Box sx={{ borderRadius: '8px', border: `1px solid ${TOKENS.divider}`, overflowX: 'auto' }}>
            <Box sx={{ minWidth: 560 }}>
              <Box sx={{ display: 'grid', gridTemplateColumns: '1fr 140px 1fr 80px', gap: 1, px: 1.5, py: 0.75, borderBottom: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle }}>
                <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>SOURCE</Typography>
                <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>RELATIONSHIP</Typography>
                <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>TARGET</Typography>
                <Typography sx={{ fontSize: '11px', fontWeight: 700, color: TOKENS.textMuted }}>CONF.</Typography>
              </Box>
              {parsed.edges.map((e) => (
                <Box key={e.key} sx={{ display: 'grid', gridTemplateColumns: '1fr 140px 1fr 80px', gap: 1, px: 1.5, py: 0.85, borderBottom: `1px solid ${TOKENS.divider}`, '&:last-child': { borderBottom: 'none' } }}>
                  <Typography sx={{ fontSize: '12px' }}>{nodeById.get(e.source)?.label || e.source}</Typography>
                  <Typography sx={{ fontSize: '11.5px', fontFamily: 'monospace', color: TOKENS.primary }}>{e.label}</Typography>
                  <Typography sx={{ fontSize: '12px', wordBreak: 'break-all' }}>{nodeById.get(e.target)?.label || e.target}</Typography>
                  <Typography sx={{ fontSize: '11.5px', color: TOKENS.textMuted }}>{e.confidence !== null ? e.confidence.toFixed(2) : '—'}</Typography>
                </Box>
              ))}
            </Box>
          </Box>
        </Box>
      ) : (
        <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', md: '1fr 260px' }, gap: 1.5 }}>
          <Box sx={{ borderRadius: '8px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle, p: 1, overflow: 'hidden' }}>
            <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 1, mb: 0.75 }}>
              <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1.25 }}>
                {types.map((t) => (
                  <Box key={t} sx={{ display: 'inline-flex', alignItems: 'center', gap: 0.5 }}>
                    <Box sx={{ width: 8, height: 8, borderRadius: '50%', backgroundColor: TYPE_COLORS[t] || TOKENS.primary }} />
                    <Typography sx={{ fontSize: '11px', fontFamily: 'monospace', color: TOKENS.textMuted }}>{t}</Typography>
                  </Box>
                ))}
              </Box>
              <Box sx={{ display: 'flex', gap: 0.5 }}>
                <Button size="small" variant="text" onClick={() => setZoom((z) => Math.max(0.6, +(z - 0.15).toFixed(2)))} sx={{ minWidth: 28, p: 0.25 }}>-</Button>
                <Button size="small" variant="text" onClick={() => setZoom(1)} sx={{ minWidth: 36, p: 0.25, fontSize: '11px' }}>Fit</Button>
                <Button size="small" variant="text" onClick={() => setZoom((z) => Math.min(1.8, +(z + 0.15).toFixed(2)))} sx={{ minWidth: 28, p: 0.25 }}>+</Button>
              </Box>
            </Box>
            <Box sx={{ overflow: 'auto' }}>
              <svg
                viewBox={`0 0 ${layout.width} ${layout.height}`}
                style={{ width: '100%', height: 310, transform: `scale(${zoom})`, transformOrigin: 'center center' }}
              >
                <defs>
                  <marker id="stix-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                    <path d="M 0 1 L 10 5 L 0 9 z" fill={TOKENS.textMuted} />
                  </marker>
                </defs>
                {parsed.edges.map((e) => {
                  const s = layout.coords.get(e.source);
                  const t = layout.coords.get(e.target);
                  if (!s || !t) return null;
                  const isSel = selected?.kind === 'edge' && selected.key === e.key;
                  const mx = (s.x + t.x) / 2;
                  const my = (s.y + t.y) / 2;
                  return (
                    <g
                      key={e.key}
                      style={{ cursor: 'pointer' }}
                      onClick={() => setSelected({ kind: 'edge', key: e.key })}
                    >
                      <line
                        x1={s.x}
                        y1={s.y}
                        x2={t.x}
                        y2={t.y}
                        stroke={isSel ? TOKENS.primary : TOKENS.textDim}
                        strokeWidth={isSel ? 2.2 : 1.25}
                        markerEnd="url(#stix-arrow)"
                      />
                      <text
                        x={mx}
                        y={my - 4}
                        textAnchor="middle"
                        fontSize="10"
                        fill={isSel ? TOKENS.primary : TOKENS.textMuted}
                      >
                        {e.label}
                      </text>
                    </g>
                  );
                })}
                {parsed.nodes.map((n) => {
                  const p = layout.coords.get(n.id);
                  if (!p) return null;
                  const isSel = selected?.kind === 'node' && selected.id === n.id;
                  const color = TYPE_COLORS[n.type] || TOKENS.primary;
                  const short = n.label.length > 26 ? `${n.label.slice(0, 24)}…` : n.label;
                  return (
                    <g
                      key={n.id}
                      style={{ cursor: 'pointer' }}
                      onClick={() => setSelected({ kind: 'node', id: n.id })}
                    >
                      <circle
                        cx={p.x}
                        cy={p.y}
                        r={isSel ? 12 : 9}
                        fill={color}
                        stroke={isSel ? TOKENS.textPrimary : TOKENS.cardBorder}
                        strokeWidth={isSel ? 2 : 1}
                      />
                      <text
                        x={p.x}
                        y={p.y + 21}
                        textAnchor="middle"
                        fontSize="10.5"
                        fontWeight={isSel ? 700 : 500}
                        fill={TOKENS.textPrimary}
                      >
                        {short}
                      </text>
                    </g>
                  );
                })}
              </svg>
            </Box>
          </Box>

          <Box sx={{ borderRadius: '8px', border: `1px solid ${TOKENS.divider}`, backgroundColor: TOKENS.cardSubtle, p: 1.25 }}>
            {selNode ? (
              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }}>
                <Typography sx={{ fontSize: '11px', fontFamily: 'monospace', color: TYPE_COLORS[selNode.type] || TOKENS.primary }}>
                  {selNode.type}
                </Typography>
                <Typography sx={{ fontSize: '13px', fontWeight: 700, wordBreak: 'break-all' }}>{selNode.label}</Typography>
                <Typography sx={{ fontSize: '10.5px', fontFamily: 'monospace', color: TOKENS.textDim, wordBreak: 'break-all' }}>
                  {selNode.id}
                </Typography>
                {selNode.evidenceIds.length > 0 && (
                  <Typography sx={{ fontSize: '11.5px', fontFamily: 'monospace', color: TOKENS.primary }}>
                    Evidence: {selNode.evidenceIds.join(', ')}
                  </Typography>
                )}
                <Box component="pre" sx={{ m: 0, mt: 0.5, p: 1, maxHeight: 170, overflow: 'auto', borderRadius: '6px', backgroundColor: TOKENS.cardSubtle, fontSize: '10.5px', fontFamily: 'monospace', color: TOKENS.textMuted }}>
                  {JSON.stringify(selNode.raw, null, 2)}
                </Box>
              </Box>
            ) : selEdge ? (
              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }}>
                <Typography sx={{ fontSize: '11px', fontFamily: 'monospace', color: TOKENS.primary }}>relationship</Typography>
                <Typography sx={{ fontSize: '12.5px', fontWeight: 700 }}>
                  {nodeById.get(selEdge.source)?.label || selEdge.source} → {selEdge.label} →{' '}
                  {nodeById.get(selEdge.target)?.label || selEdge.target}
                </Typography>
                <Typography sx={{ fontSize: '11.5px', color: TOKENS.textMuted }}>
                  Confidence: {selEdge.confidence !== null ? selEdge.confidence.toFixed(2) : 'not stated'}
                </Typography>
                {selEdge.evidenceIds.length > 0 && (
                  <Typography sx={{ fontSize: '11.5px', fontFamily: 'monospace', color: TOKENS.primary }}>
                    Evidence: {selEdge.evidenceIds.join(', ')}
                  </Typography>
                )}
              </Box>
            ) : (
              <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted }}>
                Click any node or relationship edge in the STIX graph to inspect its object metadata and cited evidence.
              </Typography>
            )}
          </Box>
        </Box>
      )}
    </Box>
  );
};
