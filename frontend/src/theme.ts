/**
 * theme.ts — Driven by CSS variables in src/styles/glass.css.
 * Supports dark (default) and light-glass modes without hard-coded component colours.
 */
import { createTheme, Theme } from '@mui/material/styles';

export const TOKENS = {
  /* Accent */
  primary:           'var(--g-accent)',
  primaryHover:      'var(--g-accent-hover)',
  primaryText:       'var(--g-accent-text)',
  primaryGlow:       'var(--g-accent-glow)',
  primaryGlowHover:  'var(--g-accent-glow-hover)',
  primarySoftBg:     'var(--g-accent-soft)',
  primaryChipBg:     'var(--g-accent-soft)',
  primaryBorder:     'var(--g-accent-border)',
  primaryLink:       'var(--g-accent)',

  /* Surfaces */
  bg:                'var(--g-bg)',
  topbarBg:          'var(--g-topbar-bg)',
  topbarBorder:      'var(--g-topbar-border)',
  sidebarBg:         'var(--g-sidebar-bg)',
  stickyBg:          'var(--g-sticky-bg)',
  card:              'var(--g-card)',
  cardBg:            'var(--g-card)',
  cardHover:         'var(--g-card-hover)',
  cardStrong:        'var(--g-card-strong)',
  cardSubtle:        'var(--g-card-subtle)',
  cardBorder:        'var(--g-card-border)',
  cardBorderHover:   'var(--g-card-border-hover)',
  cardBorderTop:     'var(--g-card-border-top)',
  cardShadow:        'var(--g-card-shadow)',
  cardShadowHover:   'var(--g-card-shadow-hover)',
  backdrop:          'var(--g-backdrop)',
  popoverBg:         'var(--g-popover-bg)',

  /* Glass aliases */
  glassBg:           'var(--g-card)',
  glassBgHover:      'var(--g-card-hover)',
  glassBgStrong:     'var(--g-card-strong)',
  glassBorder:       'var(--g-card-border)',
  glassBorderTop:    'var(--g-card-border-top)',
  glassShadow:       'var(--g-card-shadow)',
  glassRadius:       'var(--g-radius)',
  glassRadiusSm:     'var(--g-radius-sm)',
  glassBlur:         'var(--g-blur)',
  glassBlurStrong:   'var(--g-blur-strong)',
  glassBlurSticky:   'var(--g-blur-sticky)',

  /* Borders & Rows */
  border:            'var(--g-card-border)',
  borderLight:       'var(--g-divider)',
  divider:           'var(--g-divider)',
  rowHover:          'var(--g-row-hover)',
  track:             'var(--g-track)',
  inputBg:           'var(--g-input-bg)',
  inputBorder:       'var(--g-input-border)',
  inputFocus:        'var(--g-input-focus)',

  /* Text */
  textPrimary:       'var(--g-text)',
  textMuted:         'var(--g-text-muted)',
  textDim:           'var(--g-text-dim)',

  /* Radius */
  radius:            'var(--g-radius)',
  radiusLg:          'var(--g-radius-lg)',
  radiusSm:          'var(--g-radius-sm)',
  radiusXs:          'var(--g-radius-xs)',

  /* Semantic Verdicts (14% fill + bright text + 1px border + glow) */
  verdict: {
    SAFE: {
      bg:     'var(--g-safe-bg)',
      color:  'var(--g-safe)',
      border: 'var(--g-safe-border)',
      dot:    'var(--g-safe)',
      glow:   'var(--g-safe-glow)',
    },
    INCONCLUSIVE: {
      bg:     'var(--g-inconclusive-bg)',
      color:  'var(--g-inconclusive)',
      border: 'var(--g-inconclusive-border)',
      dot:    'var(--g-inconclusive)',
      glow:   'var(--g-inconclusive-glow)',
    },
    SUSPICIOUS: {
      bg:     'var(--g-suspicious-bg)',
      color:  'var(--g-suspicious)',
      border: 'var(--g-suspicious-border)',
      dot:    'var(--g-suspicious)',
      glow:   'var(--g-suspicious-glow)',
    },
    DANGEROUS: {
      bg:     'var(--g-dangerous-bg)',
      color:  'var(--g-dangerous)',
      border: 'var(--g-dangerous-border)',
      dot:    'var(--g-dangerous)',
      glow:   'var(--g-dangerous-glow)',
    },
    FAILURE: {
      bg:     'transparent',
      color:  'var(--g-inconclusive)',
      border: 'var(--g-fail-border)',
      dot:    'var(--g-inconclusive)',
      glow:   'none',
    },
  },

  statusDone: {
    bg:     'var(--g-safe-bg)',
    color:  'var(--g-safe)',
    border: 'var(--g-safe-border)',
  },

  info: {
    bg:     'var(--g-info-bg)',
    color:  'var(--g-info)',
    border: 'var(--g-info-border)',
  },

  chart: {
    grid:       'var(--g-chart-grid)',
    axis:       'var(--g-chart-axis)',
    safe:       'var(--g-safe)',
    unwanted:   'var(--g-inconclusive)',
    suspicious: 'var(--g-suspicious)',
    dangerous:  'var(--g-dangerous)',
  },
};

export function createAppTheme(mode: 'dark' | 'light'): Theme {
  const isDark = mode === 'dark';

  return createTheme({
    palette: {
      mode,
      primary: {
        main: isDark ? '#00bc7d' : '#00a86b',
        dark: isDark ? '#00a36c' : '#008f5b',
        contrastText: isDark ? '#04110b' : '#ffffff',
      },
      text: {
        primary:   isDark ? 'rgba(255,255,255,0.92)' : '#0a1020',
        secondary: isDark ? 'rgba(255,255,255,0.62)' : '#4b5565',
        disabled:  isDark ? 'rgba(255,255,255,0.35)' : '#8a94a6',
      },
      background: {
        default: isDark ? '#050505' : '#eef1f7',
        paper:   isDark ? 'rgba(255,255,255,0.06)' : 'rgba(255,255,255,0.72)',
      },
      divider: isDark ? 'rgba(255,255,255,0.08)' : 'rgba(15,23,42,0.08)',
      error:   { main: isDark ? '#f87171' : '#c92a2a' },
      warning: { main: isDark ? '#fbbf24' : '#b45309' },
      success: { main: isDark ? '#34d399' : '#0d8a55' },
    },

    typography: {
      fontFamily: `'Plus Jakarta Sans', 'Inter', -apple-system, sans-serif`,
      h1: { fontFamily: `'Space Grotesk', 'Inter', sans-serif`, fontWeight: 700 },
      h2: { fontFamily: `'Space Grotesk', 'Inter', sans-serif`, fontWeight: 700 },
      h3: { fontFamily: `'Space Grotesk', 'Inter', sans-serif`, fontWeight: 700 },
      h4: { fontFamily: `'Space Grotesk', 'Inter', sans-serif`, fontSize: '28px', fontWeight: 700, letterSpacing: '-0.02em', color: TOKENS.textPrimary },
      h5: { fontFamily: `'Space Grotesk', 'Inter', sans-serif`, fontWeight: 700 },
      h6: { fontFamily: `'Space Grotesk', 'Inter', sans-serif`, fontSize: '16px', fontWeight: 700, color: TOKENS.textPrimary },
      button: { textTransform: 'none', fontWeight: 600 },
    },

    shape: { borderRadius: 10 },

    components: {
      MuiCssBaseline: {
        styleOverrides: {
          'body, #root': {
            backgroundColor: 'var(--g-bg)',
            color: 'var(--g-text)',
          },
        },
      },

      MuiPaper: {
        styleOverrides: {
          root: {
            backgroundImage: 'none',
            backgroundColor: 'var(--g-card)',
            backdropFilter: 'var(--g-blur)',
            WebkitBackdropFilter: 'var(--g-blur)',
            border: '1px solid var(--g-card-border)',
            boxShadow: 'inset 0 1px 0 var(--g-card-border-top), var(--g-card-shadow)',
          },
        },
      },

      MuiButton: {
        styleOverrides: {
          root: {
            borderRadius: '10px',
            boxShadow: 'none',
            '&:hover': { boxShadow: 'none' },
          },
          containedPrimary: {
            backgroundColor: 'var(--g-accent)',
            color: 'var(--g-accent-text)',
            fontWeight: 700,
            boxShadow: 'var(--g-accent-glow)',
            '&:hover': {
              backgroundColor: 'var(--g-accent-hover)',
              boxShadow: 'var(--g-accent-glow-hover)',
            },
            '&.Mui-disabled': {
              backgroundColor: 'var(--g-track)',
              color: 'var(--g-text-dim)',
              boxShadow: 'none',
            },
          },
          outlined: {
            borderColor: 'var(--g-card-border)',
            color: 'var(--g-text)',
            backgroundColor: 'var(--g-card-subtle)',
            '&:hover': {
              backgroundColor: 'var(--g-card-hover)',
              borderColor: 'var(--g-card-border-hover)',
            },
          },
          text: {
            color: 'var(--g-text)',
            '&:hover': { backgroundColor: 'var(--g-row-hover)' },
          },
        },
      },

      MuiOutlinedInput: {
        styleOverrides: {
          root: {
            borderRadius: '10px',
            backgroundColor: 'var(--g-input-bg)',
            transition: 'box-shadow 150ms ease, border-color 150ms ease',
            '& .MuiOutlinedInput-notchedOutline': { borderColor: 'var(--g-input-border)' },
            '&:hover .MuiOutlinedInput-notchedOutline': { borderColor: 'var(--g-card-border-hover)' },
            '&.Mui-focused': {
              boxShadow: '0 0 0 2px var(--g-input-focus)',
            },
            '&.Mui-focused .MuiOutlinedInput-notchedOutline': {
              borderColor: 'var(--g-accent)',
              borderWidth: '1px',
            },
            '& input, & textarea': { color: 'var(--g-text)' },
          },
        },
      },

      MuiInputLabel: {
        styleOverrides: {
          root: {
            fontSize: '14px',
            color: 'var(--g-text-muted)',
            '&.Mui-focused': { color: 'var(--g-accent)' },
          },
        },
      },

      MuiSelect: {
        styleOverrides: { icon: { color: 'var(--g-text-muted)' } },
      },

      MuiTabs: {
        styleOverrides: {
          root: { borderBottom: '1px solid var(--g-divider)' },
          indicator: { backgroundColor: 'var(--g-accent)', height: '2px' },
        },
      },

      MuiTab: {
        styleOverrides: {
          root: {
            textTransform: 'none',
            fontWeight: 600,
            fontSize: '13.5px',
            color: 'var(--g-text-muted)',
            '&.Mui-selected': { color: 'var(--g-accent) !important' },
          },
        },
      },

      MuiDrawer: {
        styleOverrides: {
          paper: {
            backgroundImage: 'none',
            backgroundColor: 'var(--g-card-strong)',
            backdropFilter: 'var(--g-blur-strong)',
            WebkitBackdropFilter: 'var(--g-blur-strong)',
            border: 'none',
            borderLeft: '1px solid var(--g-card-border)',
            boxShadow: 'inset 0 1px 0 var(--g-card-border-top), 0 12px 48px rgba(0,0,0,0.60)',
          },
        },
      },

      MuiDialog: {
        styleOverrides: {
          paper: {
            backgroundImage: 'none',
            backgroundColor: 'var(--g-card-strong)',
            backdropFilter: 'var(--g-blur-strong)',
            WebkitBackdropFilter: 'var(--g-blur-strong)',
            border: '1px solid var(--g-card-border)',
            boxShadow: 'inset 0 1px 0 var(--g-card-border-top), 0 24px 64px rgba(0,0,0,0.70)',
          },
        },
      },

      MuiBackdrop: {
        styleOverrides: {
          root: {
            backgroundColor: 'var(--g-backdrop)',
            backdropFilter: 'blur(4px)',
            WebkitBackdropFilter: 'blur(4px)',
          },
        },
      },

      MuiMenu: {
        styleOverrides: {
          paper: {
            backgroundImage: 'none',
            backgroundColor: 'var(--g-popover-bg)',
            border: '1px solid var(--g-card-border)',
            boxShadow: 'var(--g-card-shadow)',
          },
        },
      },

      MuiMenuItem: {
        styleOverrides: {
          root: {
            color: 'var(--g-text)',
            '&:hover': { backgroundColor: 'var(--g-row-hover)' },
            '&.Mui-selected': {
              backgroundColor: 'var(--g-accent-soft)',
              '&:hover': { backgroundColor: 'var(--g-accent-soft)' },
            },
          },
        },
      },

      MuiPopover: {
        styleOverrides: {
          paper: {
            backgroundImage: 'none',
            backgroundColor: 'var(--g-popover-bg)',
            border: '1px solid var(--g-card-border)',
            boxShadow: 'var(--g-card-shadow)',
          },
        },
      },

      MuiTooltip: {
        styleOverrides: {
          tooltip: {
            backgroundColor: 'var(--g-tooltip-bg)',
            border: '1px solid var(--g-card-border)',
            color: '#ffffff',
            fontSize: '12px',
          },
          arrow: { color: 'var(--g-tooltip-bg)' },
        },
      },

      MuiDivider: {
        styleOverrides: { root: { borderColor: 'var(--g-divider)' } },
      },

      MuiCheckbox: {
        styleOverrides: {
          root: {
            color: 'var(--g-text-dim)',
            '&.Mui-checked': { color: 'var(--g-accent)' },
          },
        },
      },

      MuiFormControlLabel: {
        styleOverrides: {
          label: { color: 'var(--g-text)', fontSize: '13.5px' },
        },
      },

      MuiLinearProgress: {
        styleOverrides: {
          root: { backgroundColor: 'var(--g-track)', borderRadius: 4 },
        },
      },

      MuiIconButton: {
        styleOverrides: {
          root: {
            color: 'var(--g-text-muted)',
            '&:hover': { backgroundColor: 'var(--g-row-hover)', color: 'var(--g-text)' },
          },
        },
      },

      MuiSwitch: {
        styleOverrides: {
          track: { backgroundColor: 'var(--g-track)' },
          thumb: { backgroundColor: '#ffffff' },
          switchBase: {
            '&.Mui-checked': {
              color: 'var(--g-accent)',
              '& + .MuiSwitch-track': { backgroundColor: 'var(--g-accent-border)' },
            },
          },
        },
      },
    },
  });
}

export const appTheme = createAppTheme('dark');
