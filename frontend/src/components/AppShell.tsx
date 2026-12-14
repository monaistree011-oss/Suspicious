import React, { useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import {
  Box,
  Button,
  Divider,
  Drawer,
  IconButton,
  Tooltip,
  Typography,
  useMediaQuery,
  useTheme,
} from '@mui/material';
import HomeOutlinedIcon from '@mui/icons-material/HomeOutlined';
import NoteAddOutlinedIcon from '@mui/icons-material/NoteAddOutlined';
import AssignmentTurnedInOutlinedIcon from '@mui/icons-material/AssignmentTurnedInOutlined';
import ManageSearchOutlinedIcon from '@mui/icons-material/ManageSearchOutlined';
import SearchOutlinedIcon from '@mui/icons-material/SearchOutlined';
import CodeRoundedIcon from '@mui/icons-material/CodeRounded';
import StorageOutlinedIcon from '@mui/icons-material/StorageOutlined';
import SecurityOutlinedIcon from '@mui/icons-material/SecurityOutlined';
import InsightsOutlinedIcon from '@mui/icons-material/InsightsOutlined';
import ScienceOutlinedIcon from '@mui/icons-material/ScienceOutlined';
import PersonOutlineOutlinedIcon from '@mui/icons-material/PersonOutlineOutlined';
import SettingsOutlinedIcon from '@mui/icons-material/SettingsOutlined';
import InfoOutlinedIcon from '@mui/icons-material/InfoOutlined';
import HelpOutlineRoundedIcon from '@mui/icons-material/HelpOutlineRounded';
import LogoutRoundedIcon from '@mui/icons-material/LogoutRounded';
import PushPinOutlinedIcon from '@mui/icons-material/PushPinOutlined';
import PushPinRoundedIcon from '@mui/icons-material/PushPinRounded';
import MenuRoundedIcon from '@mui/icons-material/MenuRounded';
import { useAuth } from '../context/AuthContext';
import { Logo } from './Logo';
import { TOKENS } from '../theme';

interface NavItem {
  label: string;
  path: string;
  icon: React.ReactNode;
}

const COLLAPSED_WIDTH = 72;
const EXPANDED_WIDTH = 255;

export const AppShell: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user, logout } = useAuth();
  const location = useLocation();
  const sandbox = location.pathname === '/sandbox';
  const railWidth = sandbox ? 44 : COLLAPSED_WIDTH;
  const navigate = useNavigate();
  const theme = useTheme();
  const isMobile = useMediaQuery(theme.breakpoints.down('sm'));

  const [pinned, setPinned] = useState<boolean>(() => {
    try {
      return localStorage.getItem('suspicious_sidebar_pinned') === 'true';
    } catch {
      return false;
    }
  });
  const [hovered, setHovered] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);

  const isExpanded = isMobile ? true : pinned || hovered;

  const togglePin = () =>
    setPinned((prev) => {
      const next = !prev;
      localStorage.setItem('suspicious_sidebar_pinned', String(next));
      return next;
    });

  const primaryItems: NavItem[] = [
    { label: 'Home', path: '/', icon: <HomeOutlinedIcon sx={{ fontSize: 19 }} /> },
    { label: 'Submit', path: '/submit', icon: <NoteAddOutlinedIcon sx={{ fontSize: 19 }} /> },
    { label: 'Detection', path: '/detection', icon: <SearchOutlinedIcon sx={{ fontSize: 19 }} /> },
    { label: 'Samples Sandbox', path: '/sandbox', icon: <ScienceOutlinedIcon sx={{ fontSize: 19 }} /> },
    { label: 'Model Performance', path: '/model-performance', icon: <InsightsOutlinedIcon sx={{ fontSize: 19 }} /> },
    { label: 'API Docs', path: '/docs', icon: <CodeRoundedIcon sx={{ fontSize: 19 }} /> },
    { label: 'My submissions', path: '/submissions', icon: <AssignmentTurnedInOutlinedIcon sx={{ fontSize: 19 }} /> },
  ];

  const workspaceItems: NavItem[] = user?.is_cert
    ? [
        { label: 'Security Dashboard', path: '/security-dashboard', icon: <SecurityOutlinedIcon sx={{ fontSize: 19 }} /> },
        { label: 'IOC Management', path: '/iocs', icon: <StorageOutlinedIcon sx={{ fontSize: 19 }} /> },
        { label: 'Investigation', path: '/investigation', icon: <ManageSearchOutlinedIcon sx={{ fontSize: 19 }} /> },
      ]
    : [];

  const accountItems: NavItem[] = [
    { label: 'Profile', path: '/profile', icon: <PersonOutlineOutlinedIcon sx={{ fontSize: 19 }} /> },
    { label: 'Settings', path: '/settings', icon: <SettingsOutlinedIcon sx={{ fontSize: 19 }} /> },
    { label: 'About', path: '/about', icon: <InfoOutlinedIcon sx={{ fontSize: 19 }} /> },
  ];

  const isActive = (path: string) =>
    path === '/' ? location.pathname === '/' : location.pathname.startsWith(path);

  const handleNav = (path: string) => {
    navigate(path);
    if (isMobile) setMobileOpen(false);
  };

  const initials = (user?.name || 'M').trim().charAt(0).toUpperCase();
  const roleSubtitle = user?.is_cert
    ? user?.is_admin
      ? 'CERT · Admin'
      : 'CERT Analyst'
    : 'Employee';

  const sidebarGlass = {
    backgroundColor: TOKENS.sidebarBg,
    backdropFilter: TOKENS.glassBlur,
    WebkitBackdropFilter: TOKENS.glassBlur,
    borderRight: `1px solid ${TOKENS.cardBorder}`,
    boxShadow: TOKENS.cardShadow,
  };

  const renderNavSection = (title: string, items: NavItem[]) => {
    if (items.length === 0) return null;
    return (
      <Box sx={{ mb: 1.5 }}>
        {isExpanded && (
          <Typography
            sx={{
              px: 1.5,
              pb: 0.75,
              pt: 0.5,
              fontSize: '10.5px',
              fontWeight: 700,
              letterSpacing: '0.07em',
              color: TOKENS.textDim,
              textTransform: 'uppercase',
            }}
          >
            {title}
          </Typography>
        )}
        <Box
          sx={{
            display: 'flex',
            flexDirection: 'column',
            gap: 0.75,
            alignItems: isExpanded ? 'stretch' : 'center',
          }}
        >
          {items.map((item) => {
            const active = isActive(item.path);

            if (!isExpanded) {
              return (
                <Tooltip key={item.path} title={item.label} placement="right">
                  <IconButton
                    onClick={() => handleNav(item.path)}
                    aria-label={item.label}
                    sx={{
                      width: 36,
                      height: 36,
                      borderRadius: '9px',
                      position: 'relative',
                      backgroundColor: active ? TOKENS.primarySoftBg : TOKENS.cardSubtle,
                      border: `1px solid ${active ? TOKENS.primaryBorder : TOKENS.cardBorder}`,
                      color: active ? TOKENS.primary : TOKENS.textMuted,
                      '&:hover': {
                        backgroundColor: active ? TOKENS.primarySoftBg : TOKENS.cardHover,
                        color: active ? TOKENS.primary : TOKENS.textPrimary,
                      },
                    }}
                  >
                    {active && (
                      <Box
                        sx={{
                          position: 'absolute',
                          left: -6,
                          top: '50%',
                          transform: 'translateY(-50%)',
                          width: 3,
                          height: 18,
                          borderRadius: '0 2px 2px 0',
                          backgroundColor: TOKENS.primary,
                          boxShadow: TOKENS.primaryGlow,
                        }}
                      />
                    )}
                    {item.icon}
                  </IconButton>
                </Tooltip>
              );
            }

            return (
              <Box
                key={item.path}
                onClick={() => handleNav(item.path)}
                role="button"
                tabIndex={0}
                onKeyDown={(e) => e.key === 'Enter' && handleNav(item.path)}
                sx={{
                  display: 'flex',
                  alignItems: 'center',
                  gap: 1.4,
                  px: 1.25,
                  py: 0.85,
                  borderRadius: '10px',
                  position: 'relative',
                  cursor: 'pointer',
                  overflow: 'visible',
                  backgroundColor: active ? TOKENS.primarySoftBg : 'transparent',
                  border: active ? `1px solid ${TOKENS.primaryBorder}` : '1px solid transparent',
                  color: active ? TOKENS.primary : TOKENS.textMuted,
                  transition: 'background-color 140ms ease, color 140ms ease',
                  '&:hover': {
                    backgroundColor: active ? TOKENS.primarySoftBg : TOKENS.rowHover,
                    color: active ? TOKENS.primary : TOKENS.textPrimary,
                  },
                }}
              >
                {active && (
                  <Box
                    sx={{
                      position: 'absolute',
                      left: -1,
                      top: '50%',
                      transform: 'translateY(-50%)',
                      width: 3,
                      height: '65%',
                      borderRadius: '0 2px 2px 0',
                      backgroundColor: TOKENS.primary,
                      boxShadow: TOKENS.primaryGlow,
                    }}
                  />
                )}
                <Box
                  sx={{
                    width: 28,
                    height: 28,
                    borderRadius: '8px',
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    backgroundColor: active ? TOKENS.primarySoftBg : TOKENS.cardSubtle,
                    border: `1px solid ${active ? TOKENS.primaryBorder : TOKENS.cardBorder}`,
                    color: active ? TOKENS.primary : TOKENS.textMuted,
                    flexShrink: 0,
                  }}
                >
                  {item.icon}
                </Box>
                <Typography
                  sx={{
                    fontSize: '13.5px',
                    fontWeight: active ? 700 : 500,
                    color: active ? TOKENS.primary : TOKENS.textPrimary,
                    whiteSpace: 'nowrap',
                  }}
                >
                  {item.label}
                </Typography>
              </Box>
            );
          })}
        </Box>
      </Box>
    );
  };

  const sidebarContent = (
    <>
      {/* Brand header */}
      <Box
        sx={{
          height: 64,
          px: isExpanded ? 2 : 0,
          display: 'flex',
          alignItems: 'center',
          justifyContent: isExpanded ? 'space-between' : 'center',
          flexShrink: 0,
          borderBottom: `1px solid ${TOKENS.divider}`,
        }}
      >
        <Box
          onClick={() => handleNav('/')}
          sx={{ display: 'flex', alignItems: 'center', gap: 1.25, cursor: 'pointer' }}
        >
          <Logo size={34} />
          {isExpanded && (
            <Typography
              sx={{
                fontSize: '17px',
                fontWeight: 700,
                color: TOKENS.textPrimary,
                letterSpacing: '-0.02em',
                fontFamily: 'var(--g-font-heading)',
              }}
            >
              Suspicious
            </Typography>
          )}
        </Box>
        {isExpanded && !isMobile && (
          <Tooltip title={pinned ? 'Unpin sidebar' : 'Pin sidebar open'}>
            <IconButton
              size="small"
              onClick={togglePin}
              sx={{
                width: 32,
                height: 32,
                borderRadius: '8px',
                backgroundColor: pinned ? TOKENS.primarySoftBg : TOKENS.cardSubtle,
                border: `1px solid ${pinned ? TOKENS.primaryBorder : TOKENS.cardBorder}`,
                color: pinned ? TOKENS.primary : TOKENS.textMuted,
              }}
            >
              {pinned ? (
                <PushPinRoundedIcon sx={{ fontSize: 16 }} />
              ) : (
                <PushPinOutlinedIcon sx={{ fontSize: 16 }} />
              )}
            </IconButton>
          </Tooltip>
        )}
      </Box>

      {/* Navigation */}
      <Box sx={{ flex: 1, overflowY: 'auto', px: isExpanded ? 1.5 : 1, pt: 1.5 }}>
        {renderNavSection('PRIMARY', primaryItems)}
        {!isExpanded && <Divider sx={{ borderColor: TOKENS.divider, my: 1.25, mx: 1 }} />}
        {renderNavSection('WORKSPACE', workspaceItems)}
        {!isExpanded && workspaceItems.length > 0 && (
          <Divider sx={{ borderColor: TOKENS.divider, my: 1.25, mx: 1 }} />
        )}
        {renderNavSection('ACCOUNT', accountItems)}
      </Box>

      {/* Bottom user & actions */}
      <Box
        sx={{
          p: isExpanded ? 1.5 : 1,
          borderTop: `1px solid ${TOKENS.divider}`,
          display: 'flex',
          flexDirection: 'column',
          gap: 1,
          alignItems: isExpanded ? 'stretch' : 'center',
        }}
      >
        {!isExpanded ? (
          <>
            <Tooltip title={`${user?.name ?? 'User'} (${roleSubtitle})`} placement="right">
              <Box
                onClick={() => handleNav('/profile')}
                sx={{
                  width: 36,
                  height: 36,
                  borderRadius: '9px',
                  background: 'var(--g-hero-gradient)',
                  color: TOKENS.primaryText,
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  fontWeight: 700,
                  fontSize: '14px',
                  cursor: 'pointer',
                }}
              >
                {initials}
              </Box>
            </Tooltip>
            <Tooltip title="Help" placement="right">
              <IconButton
                onClick={() => handleNav('/help')}
                sx={{
                  width: 36,
                  height: 36,
                  borderRadius: '9px',
                  backgroundColor: TOKENS.cardSubtle,
                  border: `1px solid ${TOKENS.cardBorder}`,
                }}
              >
                <HelpOutlineRoundedIcon sx={{ fontSize: 18 }} />
              </IconButton>
            </Tooltip>
            <Tooltip title="Logout" placement="right">
              <IconButton
                onClick={() => {
                  logout();
                  navigate('/login');
                }}
                sx={{
                  width: 36,
                  height: 36,
                  borderRadius: '9px',
                  backgroundColor: TOKENS.cardSubtle,
                  border: `1px solid ${TOKENS.cardBorder}`,
                }}
              >
                <LogoutRoundedIcon sx={{ fontSize: 18 }} />
              </IconButton>
            </Tooltip>
          </>
        ) : (
          <>
            <Box
              onClick={() => handleNav('/profile')}
              sx={{
                display: 'flex',
                alignItems: 'center',
                gap: 1.25,
                p: 1.15,
                borderRadius: '10px',
                backgroundColor: TOKENS.cardSubtle,
                border: `1px solid ${TOKENS.cardBorder}`,
                cursor: 'pointer',
                '&:hover': { backgroundColor: TOKENS.cardHover, borderColor: TOKENS.cardBorderHover },
              }}
            >
              <Box
                sx={{
                  width: 32,
                  height: 32,
                  borderRadius: '50%',
                  background: 'var(--g-hero-gradient)',
                  color: TOKENS.primaryText,
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'center',
                  fontWeight: 700,
                  fontSize: '13.5px',
                  flexShrink: 0,
                }}
              >
                {initials}
              </Box>
              <Box sx={{ minWidth: 0 }}>
                <Typography
                  sx={{
                    fontSize: '13.5px',
                    fontWeight: 700,
                    color: TOKENS.textPrimary,
                    lineHeight: 1.25,
                    whiteSpace: 'nowrap',
                    overflow: 'hidden',
                    textOverflow: 'ellipsis',
                  }}
                >
                  {user?.name}
                </Typography>
                <Typography
                  sx={{
                    fontSize: '11.5px',
                    fontWeight: 600,
                    color: TOKENS.primary,
                    lineHeight: 1.25,
                  }}
                >
                  • {roleSubtitle}
                </Typography>
              </Box>
            </Box>

            <Button
              variant="outlined"
              fullWidth
              startIcon={<HelpOutlineRoundedIcon sx={{ fontSize: 18 }} />}
              onClick={() => handleNav('/help')}
              sx={{
                justifyContent: 'flex-start',
                px: 1.5,
                py: 0.8,
                fontSize: '13.5px',
                fontWeight: 500,
              }}
            >
              Help
            </Button>

            <Button
              variant="outlined"
              fullWidth
              startIcon={<LogoutRoundedIcon sx={{ fontSize: 18 }} />}
              onClick={() => {
                logout();
                navigate('/login');
              }}
              sx={{
                justifyContent: 'flex-start',
                px: 1.5,
                py: 0.8,
                fontSize: '13.5px',
                fontWeight: 500,
                '&:hover': {
                  backgroundColor: TOKENS.verdict.DANGEROUS.bg,
                  borderColor: TOKENS.verdict.DANGEROUS.border,
                  color: TOKENS.verdict.DANGEROUS.color,
                },
              }}
            >
              Logout
            </Button>
          </>
        )}
      </Box>
    </>
  );

  return (
    <Box sx={{ display: 'flex', minHeight: '100vh', flexDirection: { xs: 'column', sm: 'row' } }}>
      {/* Mobile top bar */}
      {isMobile && (
        <Box
          sx={{
            position: 'sticky',
            top: 0,
            zIndex: 1100,
            height: 56,
            px: 2,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            backgroundColor: TOKENS.topbarBg,
            borderBottom: `1px solid ${TOKENS.topbarBorder}`,
            backdropFilter: TOKENS.glassBlurSticky,
            WebkitBackdropFilter: TOKENS.glassBlurSticky,
          }}
        >
          <Box
            onClick={() => handleNav('/')}
            sx={{ display: 'flex', alignItems: 'center', gap: 1.25, cursor: 'pointer' }}
          >
            <Logo size={28} />
            <Typography
              sx={{
                fontSize: '16px',
                fontWeight: 700,
                color: TOKENS.textPrimary,
                fontFamily: 'var(--g-font-heading)',
              }}
            >
              Suspicious
            </Typography>
          </Box>
          <IconButton onClick={() => setMobileOpen(true)} aria-label="Open navigation">
            <MenuRoundedIcon />
          </IconButton>
        </Box>
      )}

      {/* Mobile Drawer */}
      {isMobile ? (
        <Drawer
          anchor="left"
          open={mobileOpen}
          onClose={() => setMobileOpen(false)}
          PaperProps={{
            sx: {
              width: EXPANDED_WIDTH,
              ...sidebarGlass,
              display: 'flex',
              flexDirection: 'column',
            },
          }}
        >
          {sidebarContent}
        </Drawer>
      ) : (
        /* Desktop Sidebar */
        <Box
          component="aside"
          className={sandbox && !isExpanded ? 'sb-rail' : undefined}
          onMouseEnter={() => setHovered(true)}
          onMouseLeave={() => setHovered(false)}
          sx={{
            position: 'fixed',
            top: 0,
            left: 0,
            bottom: 0,
            width: isExpanded ? EXPANDED_WIDTH : railWidth,
            ...sidebarGlass,
            display: 'flex',
            flexDirection: 'column',
            zIndex: 1100,
            transition: 'width 180ms cubic-bezier(0.2,0.8,0.2,1), box-shadow 180ms ease',
            boxShadow: isExpanded && !pinned ? TOKENS.cardShadowHover : TOKENS.cardShadow,
            overflowX: 'hidden',
          }}
        >
          {sidebarContent}
        </Box>
      )}

      {/* Main content */}
      <Box
        component="main"
        sx={{
          flex: 1,
          minWidth: 0,
          ml: { xs: 0, sm: `${pinned ? EXPANDED_WIDTH : railWidth}px` },
          transition: 'margin-left 180ms cubic-bezier(0.2,0.8,0.2,1)',
          px: sandbox ? 0 : { xs: 2, sm: 4, md: 6.5 },
          py: sandbox ? 0 : { xs: 2.5, sm: 3.5 },
        }}
      >
        <Box sx={{ maxWidth: sandbox ? 'none' : 1200, mx: 'auto' }}>{children}</Box>
      </Box>
    </Box>
  );
};
