import React, { useState } from 'react';
import { Box, Button, MenuItem, Select, TextField, Typography } from '@mui/material';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { TOKENS } from '../theme';
import { TypeChip } from '../components/TypeChip';

export const ProfilePage: React.FC = () => {
  const { user, updateProfile } = useAuth();
  const { showToast } = useToast();

  const [name, setName] = useState(user?.name || '');
  const [country, setCountry] = useState(user?.country || '');

  const handleSave = () => {
    updateProfile({
      name: name.trim() || user?.name,
      country: country || null,
    });
    showToast('Profile updated');
  };

  return (
    <Box sx={{ maxWidth: 720 }}>
      <Typography variant="h4" sx={{ mb: 0.4 }}>
        Profile
      </Typography>
      <Typography sx={{ fontSize: '14px', color: TOKENS.textMuted, mb: 3 }}>
        Manage your account details and regional reporting scope.
      </Typography>

      <Box
        className="glass-card"
        sx={{
          p: 3,
          display: 'flex',
          flexDirection: 'column',
          gap: 2.25,
        }}
      >
        <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.75 }}>
            <Box
              sx={{
                width: 48,
                height: 48,
                borderRadius: '50%',
                background: 'var(--g-hero-gradient)',
                color: TOKENS.primaryText,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                fontWeight: 700,
                fontSize: '18px',
              }}
            >
              {(user?.name || 'M').charAt(0).toUpperCase()}
            </Box>
            <Box>
              <Typography sx={{ fontSize: '16px', fontWeight: 700 }}>{user?.name}</Typography>
              <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted }}>{user?.email}</Typography>
            </Box>
          </Box>
          <TypeChip label={user?.is_admin ? 'CERT · Admin' : user?.is_cert ? 'CERT' : 'USER'} />
        </Box>

        <TextField label="Full name" value={name} onChange={(e) => setName(e.target.value)} fullWidth />
        <TextField label="Work email" value={user?.email || ''} disabled fullWidth />

        <Box>
          <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted, mb: 0.6 }}>
            Country / Scope
          </Typography>
          <Select
            fullWidth
            size="small"
            displayEmpty
            value={country}
            onChange={(e) => setCountry(e.target.value)}
          >
            <MenuItem value="">None (Overall only)</MenuItem>
            <MenuItem value="FR">France (FR)</MenuItem>
            <MenuItem value="US">United States (US)</MenuItem>
            <MenuItem value="DE">Germany (DE)</MenuItem>
            <MenuItem value="UK">United Kingdom (UK)</MenuItem>
          </Select>
        </Box>

        <Box sx={{ display: 'flex', justifyContent: 'flex-end' }}>
          <Button variant="contained" onClick={handleSave}>
            Save changes
          </Button>
        </Box>
      </Box>
    </Box>
  );
};
