import React from 'react';
import { Box, Link, Typography } from '@mui/material';
import { useAuth } from '../context/AuthContext';
import { TOKENS } from '../theme';
import { Logo } from '../components/Logo';

export const AboutPage: React.FC = () => {
  const { config } = useAuth();

  return (
    <Box sx={{ maxWidth: 720 }}>
      <Typography variant="h4" sx={{ mb: 0.4 }}>
        About
      </Typography>
      <Typography sx={{ fontSize: '14px', color: TOKENS.textMuted, mb: 3 }}>
        Platform metadata, architecture, and open-source attribution.
      </Typography>

      <Box
        className="glass-card"
        sx={{
          p: 3,
          display: 'flex',
          flexDirection: 'column',
          gap: 2,
        }}
      >
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
          <Logo size={40} />
          <Box>
            <Typography sx={{ fontSize: '18px', fontWeight: 700 }}>{config.app_name}</Typography>
            <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted }}>
              Version {config.version} · {config.org_name} Phishing Analysis Platform
            </Typography>
          </Box>
        </Box>

        <Typography sx={{ fontSize: '13.5px', color: TOKENS.textMuted, lineHeight: 1.6 }}>
          Inspired by the open-source{' '}
          <Link
            href="https://github.com/thalesgroup-cert/suspicious"
            target="_blank"
            rel="noopener noreferrer"
            sx={{ color: TOKENS.primaryLink, fontWeight: 600 }}
          >
            thalesgroup-cert/suspicious
          </Link>{' '}
          project (Apache-2.0 Licence). Built to run locally with React, Material UI, FastAPI,
          SQLite, and scikit-learn without container orchestration dependencies.
        </Typography>
      </Box>
    </Box>
  );
};
