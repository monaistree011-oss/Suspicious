import React from 'react';
import { Box, Typography } from '@mui/material';
import ErrorIcon from '@mui/icons-material/Error';
import WarningAmberRoundedIcon from '@mui/icons-material/WarningAmberRounded';
import CheckCircleOutlineRoundedIcon from '@mui/icons-material/CheckCircleOutlineRounded';
import RemoveCircleOutlineRoundedIcon from '@mui/icons-material/RemoveCircleOutlineRounded';
import CancelOutlinedIcon from '@mui/icons-material/CancelOutlined';
import { Verdict } from '../types';
import { TOKENS } from '../theme';

interface VerdictPillProps {
  verdict: Verdict;
  size?: 'sm' | 'md';
}

export const VerdictPill: React.FC<VerdictPillProps> = ({ verdict, size = 'sm' }) => {
  const palette = TOKENS.verdict[verdict] ?? TOKENS.verdict.INCONCLUSIVE;
  const iconSx = { fontSize: size === 'md' ? 16 : 14.5, color: palette.dot, flexShrink: 0 };

  const renderIcon = () => {
    switch (verdict) {
      case 'DANGEROUS':    return <ErrorIcon sx={iconSx} />;
      case 'SUSPICIOUS':   return <WarningAmberRoundedIcon sx={iconSx} />;
      case 'SAFE':         return <CheckCircleOutlineRoundedIcon sx={iconSx} />;
      case 'FAILURE':      return <CancelOutlinedIcon sx={iconSx} />;
      case 'INCONCLUSIVE':
      default:             return <RemoveCircleOutlineRoundedIcon sx={iconSx} />;
    }
  };

  return (
    <Box
      className={verdict === 'FAILURE' ? 'hatched-failure' : undefined}
      sx={{
        display: 'inline-flex', alignItems: 'center', justifyContent: 'center',
        gap: 0.65,
        px: size === 'md' ? 1.5 : 1.35,
        py: size === 'md' ? 0.45 : 0.3,
        minWidth: size === 'md' ? 112 : 104,
        borderRadius: '999px',
        backgroundColor: verdict === 'FAILURE' ? undefined : palette.bg,
        border: `1px solid ${palette.border}`,
        lineHeight: 1,
        boxShadow: palette.glow,
      }}
    >
      {renderIcon()}
      <Typography
        component="span"
        sx={{
          fontSize: size === 'md' ? '12px' : '11px',
          fontWeight: 700, letterSpacing: '0.03em',
          color: palette.color,
          textTransform: 'uppercase', whiteSpace: 'nowrap',
        }}
      >
        {verdict}
      </Typography>
    </Box>
  );
};
