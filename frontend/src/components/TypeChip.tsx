import React from 'react';
import { Box, Typography } from '@mui/material';
import { TOKENS } from '../theme';

interface TypeChipProps {
  label: string;
  uppercase?: boolean;
}

export const TypeChip: React.FC<TypeChipProps> = ({ label, uppercase = true }) => {
  return (
    <Box sx={{
      display: 'inline-flex', alignItems: 'center', justifyContent: 'center',
      px: 1.35, py: 0.32, borderRadius: '999px',
      backgroundColor: TOKENS.primarySoftBg,
      border: `1px solid ${TOKENS.primaryBorder}`,
      lineHeight: 1.2,
    }}>
      <Typography component="span" sx={{
        fontSize: '11px', fontWeight: 700,
        letterSpacing: uppercase ? '0.04em' : '0.01em',
        color: TOKENS.primary,
        textTransform: uppercase ? 'uppercase' : 'none',
        whiteSpace: 'nowrap',
      }}>
        {label}
      </Typography>
    </Box>
  );
};
