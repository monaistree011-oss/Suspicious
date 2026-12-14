import React, { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Box,
  Button,
  Divider,
  IconButton,
  InputAdornment,
  TextField,
  Typography,
} from '@mui/material';
import ShieldOutlinedIcon from '@mui/icons-material/ShieldOutlined';
import BoltRoundedIcon from '@mui/icons-material/BoltRounded';
import HubOutlinedIcon from '@mui/icons-material/HubOutlined';
import VerifiedUserOutlinedIcon from '@mui/icons-material/VerifiedUserOutlined';
import VisibilityOutlinedIcon from '@mui/icons-material/VisibilityOutlined';
import VisibilityOffOutlinedIcon from '@mui/icons-material/VisibilityOffOutlined';
import ArrowForwardRoundedIcon from '@mui/icons-material/ArrowForwardRounded';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { Logo } from '../components/Logo';
import { FlowBackground } from '../components/FlowBackground';
import { TOKENS } from '../theme';

export const LoginPage: React.FC = () => {
  const { config, loginWithSSO, loginLocal, isAuthenticated } = useAuth();
  const { showToast } = useToast();
  const navigate = useNavigate();

  const [username,     setUsername]     = useState('');
  const [password,     setPassword]     = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [systemOk,     setSystemOk]     = useState(true);
  const [submitting,   setSubmitting]   = useState(false);

  useEffect(() => {
    if (isAuthenticated) navigate('/', { replace: true });
  }, [isAuthenticated, navigate]);

  useEffect(() => {
    fetch('/api/health')
      .then((res) => setSystemOk(res.ok))
      .catch(() => setSystemOk(false));
  }, []);

  const handleSSO = async () => {
    setSubmitting(true);
    try { await loginWithSSO(); navigate('/'); }
    catch { showToast('Sign in failed. Check that the backend is running and try again.', 'error'); }
    finally { setSubmitting(false); }
  };

  const handleLocalSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!username.trim() || !password.trim()) return;
    setSubmitting(true);
    try {
      await loginLocal(username, password);
      navigate('/');
    } catch (err) {
      showToast(err instanceof Error ? err.message : 'Sign in failed', 'error');
    } finally {
      setSubmitting(false);
    }
  };

  const canSignIn = Boolean(username.trim() && password.trim()) && !submitting;

  const features = [
    {
      icon: <ShieldOutlinedIcon sx={{ fontSize: 20, color: TOKENS.primary }} />,
      title: 'Protected by your IT team',
      desc: 'Trusted by the security group.',
    },
    {
      icon: <BoltRoundedIcon sx={{ fontSize: 20, color: TOKENS.primary }} />,
      title: 'Quick to use',
      desc: 'Forward a suspicious email — we handle the rest.',
    },
    {
      icon: <HubOutlinedIcon sx={{ fontSize: 20, color: TOKENS.primary }} />,
      title: 'Get an answer back',
      desc: "You'll receive a verdict and clear next steps.",
    },
  ];

  return (
    <Box sx={{
      minHeight: '100vh', position: 'relative', overflow: 'hidden',
      display: 'flex', flexDirection: 'column',
    }}>
      <FlowBackground />
      {/* Top Bar */}
      <Box sx={{
        width: '100%',
        backgroundColor: TOKENS.topbarBg,
        borderBottom: `1px solid ${TOKENS.topbarBorder}`,
        backdropFilter: TOKENS.glassBlurSticky,
        WebkitBackdropFilter: TOKENS.glassBlurSticky,
        position: 'relative', zIndex: 2,
      }}>
        <Box sx={{
          width: '100%', maxWidth: 1220, mx: 'auto',
          px: { xs: 2.5, md: 4 }, py: 2,
          display: 'flex', alignItems: 'center', justifyContent: 'space-between',
        }}>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
            <Logo size={40} />
            <Box>
              <Typography sx={{
                fontSize: '19px', fontWeight: 700,
                color: TOKENS.textPrimary, lineHeight: 1.15,
                fontFamily: 'var(--g-font-heading)',
              }}>
                {config.app_name}
              </Typography>
              <Typography sx={{
                fontSize: '10.5px', fontWeight: 600,
                letterSpacing: '0.09em',
                color: TOKENS.textMuted,
                textTransform: 'uppercase',
              }}>
                {config.org_name.toUpperCase()} PHISHING ANALYSIS PLATFORM
              </Typography>
            </Box>
          </Box>

          {/* System status & AI Shield HUD pills */}
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25 }}>
            <Box
              component="button"
              type="button"
              onClick={() => navigate('/shield')}
              className="btn-pill"
              sx={{ gap: 0.75, px: 1.5, py: 0.5, fontSize: '12.5px', fontWeight: 600 }}
            >
              <ShieldOutlinedIcon sx={{ fontSize: 14, color: TOKENS.primary }} />
              <span>AI Shield HUD</span>
              <ArrowForwardRoundedIcon sx={{ fontSize: 13 }} />
            </Box>
            <Box
              className="btn-pill"
              sx={{ gap: 1, px: 1.5, py: 0.5, fontSize: '12.5px', fontWeight: 500 }}
            >
              <Box sx={{
                width: 7, height: 7, borderRadius: '50%',
                backgroundColor: systemOk ? TOKENS.verdict.SAFE.color : TOKENS.verdict.DANGEROUS.color,
                boxShadow: systemOk ? TOKENS.verdict.SAFE.glow : TOKENS.verdict.DANGEROUS.glow,
              }} />
              <Typography sx={{ fontSize: '12.5px', fontWeight: 500, color: TOKENS.textPrimary }}>
                {systemOk ? 'All systems operational' : 'System check unavailable'}
              </Typography>
            </Box>
          </Box>
        </Box>
      </Box>

      {/* Main 2-column layout */}
      <Box sx={{
        flex: 1, width: '100%', maxWidth: 1220, mx: 'auto',
        px: { xs: 2.5, md: 4 }, py: { xs: 3, md: 4 },
        display: 'grid',
        gridTemplateColumns: { xs: '1fr', md: '1.12fr 0.95fr' },
        gap: { xs: 4, md: 7 },
        alignItems: 'center',
        position: 'relative', zIndex: 1,
      }}>
        {/* ── Left Hero ── */}
        <Box sx={{ maxWidth: 530 }}>
          {/* Label bar */}
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25, mb: 1.75 }}>
            <Box sx={{ width: 22, height: 2, backgroundColor: TOKENS.primary, borderRadius: 1 }} />
            <Typography sx={{
              fontSize: '11.5px', fontWeight: 700, letterSpacing: '0.08em',
              color: TOKENS.primary, textTransform: 'uppercase',
            }}>
              PHISHING &amp; THREAT CHECK
            </Typography>
          </Box>

          {/* Hero headline — white */}
          <Typography component="h1" sx={{
            fontSize: { xs: '38px', sm: '48px', lg: '54px' },
            fontWeight: 800, lineHeight: 1.04,
            letterSpacing: '-0.035em',
            color: TOKENS.textPrimary,
            fontFamily: 'var(--g-font-heading)',
            mb: 0.25,
          }}>
            Seen something suspicious?
          </Typography>

          {/* Second line — gradient */}
          <Typography component="div" className="hero-gradient-text" sx={{
            fontSize: { xs: '38px', sm: '48px', lg: '54px' },
            fontWeight: 800, lineHeight: 1.04,
            letterSpacing: '-0.035em',
            fontFamily: 'var(--g-font-heading)',
            mb: 2.25,
          }}>
            Let us check it for you.
          </Typography>

          <Typography sx={{
            fontSize: '15.5px', lineHeight: 1.55,
            color: TOKENS.textMuted, mb: 3.5, maxWidth: 465,
          }}>
            Forward a doubtful email, paste a link you&apos;re not sure about, or drop in a file.
            We&apos;ll analyze it and tell you whether it&apos;s safe.
          </Typography>

          {/* Feature cards */}
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
            {features.map((f) => (
              <Box key={f.title} className="glass-card" sx={{
                display: 'flex', alignItems: 'center', gap: 1.75,
                px: 2, py: 1.5,
              }}>
                <Box sx={{
                  width: 40, height: 40, borderRadius: '10px',
                  backgroundColor: TOKENS.primarySoftBg,
                  border: `1px solid ${TOKENS.primaryBorder}`,
                  display: 'flex', alignItems: 'center', justifyContent: 'center',
                  flexShrink: 0,
                }}>
                  {f.icon}
                </Box>
                <Box>
                  <Typography sx={{ fontSize: '14px', fontWeight: 700, color: TOKENS.textPrimary }}>
                    {f.title}
                  </Typography>
                  <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted }}>
                    {f.desc}
                  </Typography>
                </Box>
              </Box>
            ))}
          </Box>
        </Box>

        {/* ── Right Sign-in Card ── */}
        <Box
          component="form"
          onSubmit={handleLocalSubmit}
          className="glass-surface"
          sx={{
            width: '100%', maxWidth: 445, mx: 'auto',
            borderRadius: '20px',
            p: { xs: 3, sm: 4 },
          }}
        >
          <Typography sx={{
            fontSize: '25px', fontWeight: 800,
            color: TOKENS.textPrimary, mb: 0.5,
            fontFamily: 'var(--g-font-heading)',
          }}>
            Welcome back
          </Typography>
          <Typography sx={{ fontSize: '13.5px', color: TOKENS.textMuted, mb: 3 }}>
            Sign in with your work account to get started.
          </Typography>

          {/* SSO Button — green with glow */}
          <Button
            variant="contained"
            fullWidth
            onClick={handleSSO}
            disabled={submitting}
            startIcon={<VerifiedUserOutlinedIcon sx={{ fontSize: 19 }} />}
            endIcon={<ArrowForwardRoundedIcon sx={{ fontSize: 18 }} />}
            sx={{
              height: 46, fontSize: '14.5px', fontWeight: 700, borderRadius: '10px',
            }}
          >
            Continue with SSO
          </Button>

          <Typography sx={{
            fontSize: '12px', color: TOKENS.textMuted,
            textAlign: 'center', mt: 1.5, mb: 2.5,
          }}>
            Same login you use for other {config.org_name} apps.
          </Typography>

          <Divider sx={{
            mb: 2.5,
            borderColor: TOKENS.divider,
            '&::before, &::after': { borderColor: TOKENS.divider },
          }}>
            <Typography sx={{ fontSize: '11px', fontWeight: 600, color: TOKENS.textDim, px: 1 }}>
              OR
            </Typography>
          </Divider>

          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2, mb: 2.5 }}>
            <TextField
              label="Username"
              required fullWidth
              placeholder="your.email@company.com"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              InputLabelProps={{ shrink: true }}
            />
            <TextField
              label="Password"
              required fullWidth
              type={showPassword ? 'text' : 'password'}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              InputProps={{
                endAdornment: (
                  <InputAdornment position="end">
                    <IconButton
                      size="small"
                      onClick={() => setShowPassword((s) => !s)}
                      edge="end"
                      aria-label="Toggle password visibility"
                    >
                      {showPassword
                        ? <VisibilityOffOutlinedIcon sx={{ fontSize: 19, color: TOKENS.textMuted }} />
                        : <VisibilityOutlinedIcon   sx={{ fontSize: 19, color: TOKENS.textMuted }} />
                      }
                    </IconButton>
                  </InputAdornment>
                ),
              }}
            />
          </Box>

          <Button
            type="submit"
            variant="contained"
            fullWidth
            disabled={!canSignIn}
            endIcon={<ArrowForwardRoundedIcon sx={{ fontSize: 18 }} />}
            sx={{ height: 46, borderRadius: '10px', fontSize: '14px', fontWeight: 700 }}
          >
            Sign in
          </Button>

          <Box sx={{ textAlign: 'center', mt: 2 }}>
            <Button
              variant="text" size="small" onClick={handleSSO}
              sx={{
                fontSize: '12.5px', fontWeight: 500,
                color: TOKENS.textMuted,
                '&:hover': { color: TOKENS.primary, backgroundColor: 'transparent' },
              }}
            >
              ← Back to SSO
            </Button>
          </Box>
        </Box>
      </Box>
    </Box>
  );
};
