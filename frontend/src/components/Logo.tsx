import React from 'react';
import { Box } from '@mui/material';

interface LogoProps {
  size?: number;
}

export const Logo: React.FC<LogoProps> = ({ size = 34 }) => {
  return (
    <Box
      sx={{
        width: size,
        height: size,
        display: 'inline-flex',
        alignItems: 'center',
        justifyContent: 'center',
        flexShrink: 0,
      }}
    >
      <svg
        width={size}
        height={size}
        viewBox="0 0 40 40"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        aria-label="Suspicious logo"
      >
        <defs>
          <linearGradient id="logoGreenGrad" x1="4" y1="4" x2="36" y2="36" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#1fdc9a" />
            <stop offset="100%" stopColor="#00bc7d" />
          </linearGradient>
          <linearGradient id="logoGlowGrad" x1="0" y1="0" x2="40" y2="40" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stopColor="#00bc7d" stopOpacity="0.18" />
            <stop offset="100%" stopColor="#0bc8e6" stopOpacity="0.10" />
          </linearGradient>
        </defs>
        {/* Soft glow disc */}
        <circle cx="20" cy="20" r="18" fill="url(#logoGlowGrad)" />
        {/* Stylized 'S' ribbon */}
        <path
          d="M27.5 11.5C27.5 8.8 24.4 7 20.5 7C16.2 7 13 9.4 13 12.6C13 15.8 16.3 17.3 20.7 18.6C25.2 19.9 28.5 21.5 28.5 25.4C28.5 29.2 24.8 32 19.8 32C15.1 32 11.6 29.6 11 26.2"
          stroke="url(#logoGreenGrad)"
          strokeWidth="4.2"
          strokeLinecap="round"
        />
        {/* Crest accent */}
        <path d="M26 9L32 7L29 12.5" fill="#00bc7d" opacity="0.85" />
        {/* Mail badge */}
        <rect
          x="7.5"
          y="21"
          width="11"
          height="8"
          rx="1.8"
          fill="rgba(255,255,255,0.08)"
          stroke="#00bc7d"
          strokeWidth="1.5"
        />
        <path
          d="M8.3 22L13 25.3L17.7 22"
          stroke="#00bc7d"
          strokeWidth="1.4"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
    </Box>
  );
};
