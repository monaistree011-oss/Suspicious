import React from 'react';
import { Box, Typography } from '@mui/material';
import CheckCircleOutlineRoundedIcon from '@mui/icons-material/CheckCircleOutlineRounded';
import AutorenewRoundedIcon from '@mui/icons-material/AutorenewRounded';
import ScheduleRoundedIcon from '@mui/icons-material/ScheduleRounded';
import ErrorOutlineRoundedIcon from '@mui/icons-material/ErrorOutlineRounded';
import { SubmissionStatus } from '../types';
import { TOKENS } from '../theme';

interface StatusPillProps {
  status: SubmissionStatus;
  variant?: 'table' | 'home';
}

export const StatusPill: React.FC<StatusPillProps> = ({ status, variant = 'table' }) => {
  if (variant === 'home' && status === 'DONE') {
    return (
      <Box sx={{
        display: 'inline-flex', alignItems: 'center', gap: 0.8,
        px: 1.75, py: 0.45, minWidth: 108, justifyContent: 'center',
        borderRadius: '999px',
        backgroundColor: TOKENS.statusDone.bg,
        border: `1px solid ${TOKENS.statusDone.border}`,
      }}>
        <CheckCircleOutlineRoundedIcon sx={{ fontSize: 15, color: TOKENS.statusDone.color }} />
        <Typography sx={{
          fontSize: '11.5px', fontWeight: 700, letterSpacing: '0.04em',
          color: TOKENS.statusDone.color,
        }}>
          DONE
        </Typography>
      </Box>
    );
  }

  const isRunning = status === 'RUNNING' || status === 'PENDING';
  const isFailure = status === 'FAILURE';

  const bg     = isFailure ? TOKENS.verdict.FAILURE.bg : isRunning ? TOKENS.info.bg : TOKENS.cardSubtle;
  const border = isFailure ? TOKENS.verdict.DANGEROUS.border : isRunning ? TOKENS.info.border : TOKENS.cardBorder;
  const color  = isFailure ? TOKENS.verdict.DANGEROUS.color : isRunning ? TOKENS.info.color : TOKENS.textMuted;

  return (
    <Box sx={{
      display: 'inline-flex', alignItems: 'center', justifyContent: 'center',
      gap: 0.6, px: 1.5, py: 0.35, minWidth: 74,
      borderRadius: '999px', backgroundColor: bg, border: `1px solid ${border}`,
    }}>
      {status === 'RUNNING' && <AutorenewRoundedIcon sx={{ fontSize: 13, color }} />}
      {isFailure           && <ErrorOutlineRoundedIcon sx={{ fontSize: 13, color }} />}
      {status === 'PENDING' && <ScheduleRoundedIcon sx={{ fontSize: 13, color }} />}
      <Typography sx={{
        fontSize: '11px', fontWeight: 600, letterSpacing: '0.04em',
        color, textTransform: 'uppercase',
      }}>
        {status}
      </Typography>
    </Box>
  );
};
