import React from 'react';
import { Box, IconButton, Tooltip, Typography } from '@mui/material';
import ContentCopyRoundedIcon from '@mui/icons-material/ContentCopyRounded';
import OpenInNewRoundedIcon from '@mui/icons-material/OpenInNewRounded';
import { TOKENS } from '../theme';
import { useToast } from '../context/ToastContext';

interface CaseIdChipProps {
  id: number;
  variant?: 'table' | 'home';
  onOpen?: () => void;
  showCopy?: boolean;
}

export const CaseIdChip: React.FC<CaseIdChipProps> = ({
  id,
  variant = 'table',
  onOpen,
  showCopy = true,
}) => {
  const { showToast } = useToast();

  const handleCopy = (e: React.MouseEvent) => {
    e.stopPropagation();
    navigator.clipboard?.writeText(String(id));
    showToast(`Copied case ID #${id}`);
  };

  if (variant === 'home') {
    return (
      <Box sx={{ display: 'inline-flex', alignItems: 'center', gap: 1 }}>
        <Box
          onClick={(e) => { e.stopPropagation(); onOpen?.(); }}
          sx={{
            display: 'inline-flex', alignItems: 'center', justifyContent: 'center',
            minWidth: 52, px: 1.75, py: 0.55, borderRadius: '999px',
            backgroundColor: TOKENS.primary, color: TOKENS.primaryText,
            fontWeight: 700, fontSize: '13px', cursor: 'pointer',
            boxShadow: TOKENS.primaryGlow,
            '&:hover': { backgroundColor: TOKENS.primaryHover },
          }}
        >
          {id}
        </Box>
        <Tooltip title={`Open case #${id}`}>
          <IconButton
            size="small"
            onClick={(e) => { e.stopPropagation(); onOpen?.(); }}
            sx={{ color: TOKENS.textMuted, p: 0.4 }}
          >
            <OpenInNewRoundedIcon sx={{ fontSize: 16 }} />
          </IconButton>
        </Tooltip>
      </Box>
    );
  }

  return (
    <Box sx={{ display: 'inline-flex', alignItems: 'center', gap: 0.6 }}>
      <Box
        onClick={(e) => { e.stopPropagation(); onOpen?.(); }}
        sx={{
          display: 'inline-flex', alignItems: 'center', justifyContent: 'center',
          px: 1.2, py: 0.35, borderRadius: '8px',
          backgroundColor: TOKENS.primarySoftBg,
          border: `1px solid ${TOKENS.primaryBorder}`,
          cursor: 'pointer',
          '&:hover': { backgroundColor: TOKENS.primarySoftBg, filter: 'brightness(1.12)' },
        }}
      >
        <Typography sx={{ fontSize: '12.5px', fontWeight: 700, color: TOKENS.primary }}>
          {id}
        </Typography>
      </Box>
      {showCopy && (
        <Tooltip title="Copy case ID">
          <IconButton
            size="small" onClick={handleCopy}
            sx={{
              color: TOKENS.textDim, p: 0.4,
              '&:hover': { color: TOKENS.primary, backgroundColor: TOKENS.primarySoftBg },
            }}
          >
            <ContentCopyRoundedIcon sx={{ fontSize: 15 }} />
          </IconButton>
        </Tooltip>
      )}
    </Box>
  );
};
