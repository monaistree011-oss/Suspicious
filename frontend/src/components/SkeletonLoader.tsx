import React from 'react';
import { Box } from '@mui/material';

interface SkeletonLoaderProps {
  variant?: 'dashboard' | 'list';
}

/** Glass-dark skeleton with the dark shimmer animation from glass.css */
export const SkeletonLoader: React.FC<SkeletonLoaderProps> = ({ variant = 'list' }) => {
  const cardBase = {
    backgroundColor: 'var(--g-card)',
    backdropFilter: 'var(--g-blur)',
    WebkitBackdropFilter: 'var(--g-blur)',
    border: '1px solid var(--g-card-border)',
    boxShadow: 'inset 0 1px 0 var(--g-card-border-top), var(--g-card-shadow)',
    borderRadius: 'var(--g-radius)',
  };

  if (variant === 'dashboard') {
    return (
      <Box>
        <Box sx={{ mb: 3 }}>
          <Box className="skeleton-shimmer" sx={{ width: 170, height: 22, borderRadius: '8px', mb: 1 }} />
          <Box className="skeleton-shimmer" sx={{ width: 240, height: 14, borderRadius: '6px' }} />
        </Box>
        <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', md: 'repeat(3, 1fr)' }, gap: 2.25, mb: 2.5 }}>
          {[0, 1, 2].map((i) => (
            <Box key={i} sx={{ ...cardBase, p: 2.75, height: 150 }}>
              <Box className="skeleton-shimmer" sx={{ width: '42%', height: 12, borderRadius: '6px', mb: 1.8 }} />
              <Box className="skeleton-shimmer" sx={{ width: '26%', height: 26, borderRadius: '8px', mb: 1.5 }} />
              <Box className="skeleton-shimmer" sx={{ width: '58%', height: 10, borderRadius: '6px', mb: 2.5 }} />
              <Box className="skeleton-shimmer" sx={{ width: '90%', height: 24, borderRadius: '6px' }} />
            </Box>
          ))}
        </Box>
        <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', md: '1.6fr 1fr' }, gap: 2.25 }}>
          <Box className="skeleton-shimmer" sx={{ borderRadius: '16px', height: 290 }} />
          <Box className="skeleton-shimmer" sx={{ borderRadius: '16px', height: 290 }} />
        </Box>
      </Box>
    );
  }

  return (
    <Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
          <Box className="skeleton-shimmer" sx={{ width: 38, height: 38, borderRadius: '50%' }} />
          <Box>
            <Box className="skeleton-shimmer" sx={{ width: 200, height: 24, borderRadius: '8px', mb: 0.8 }} />
            <Box className="skeleton-shimmer" sx={{ width: 140, height: 12, borderRadius: '6px' }} />
          </Box>
        </Box>
        <Box sx={{ display: 'flex', gap: 1.25 }}>
          <Box className="skeleton-shimmer" sx={{ width: 105, height: 36, borderRadius: '10px' }} />
          <Box className="skeleton-shimmer" sx={{ width: 105, height: 36, borderRadius: '10px' }} />
        </Box>
      </Box>
      {[0, 1, 2].map((idx) => (
        <Box key={idx} sx={{ ...cardBase, p: 2.5, mb: 2 }}>
          <Box className="skeleton-shimmer" sx={{ width: '32%', height: 16, borderRadius: '6px', mb: 1.75 }} />
          <Box className="skeleton-shimmer" sx={{ width: '98%', height: 12, borderRadius: '6px', mb: 1.25 }} />
          <Box className="skeleton-shimmer" sx={{ width: '90%', height: 12, borderRadius: '6px', mb: 1.25 }} />
          <Box className="skeleton-shimmer" sx={{ width: '76%', height: 12, borderRadius: '6px' }} />
        </Box>
      ))}
    </Box>
  );
};
