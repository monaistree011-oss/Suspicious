import React, { createContext, useContext, useEffect, useMemo, useState } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { CssBaseline, ThemeProvider } from '@mui/material';
import { createAppTheme } from './theme';
import { AuthProvider, useAuth } from './context/AuthContext';
import { ToastProvider } from './context/ToastContext';
import { AppShell } from './components/AppShell';
import { LoginPage } from './pages/LoginPage';
import { HomePage } from './pages/HomePage';
import { SubmitPage } from './pages/SubmitPage';
import { SubmissionsPage } from './pages/SubmissionsPage';
import { InvestigationPage } from './pages/InvestigationPage';
import { ProfilePage } from './pages/ProfilePage';
import { SettingsPage } from './pages/SettingsPage';
import { AboutPage } from './pages/AboutPage';
import { HelpPage } from './pages/HelpPage';
import { AIShieldHudPage } from './pages/AIShieldHudPage';
import { SecurityDashboardPage } from './pages/SecurityDashboardPage';
import { DetectionPage } from './pages/DetectionPage';
import { DocsPage } from './pages/DocsPage';
import { IOCManagementPage } from './pages/IOCManagementPage';
import { ModelPerformancePage } from './pages/ModelPerformancePage';
import { SamplesSandboxPage } from './pages/SamplesSandboxPage';

interface ThemeModeCtx {
  mode: 'dark' | 'light';
  toggle: () => void;
}
export const ThemeModeContext = createContext<ThemeModeCtx>({ mode: 'dark', toggle: () => {} });
export const useThemeMode = () => useContext(ThemeModeContext);

const ProtectedRoute: React.FC<{ children: React.ReactNode; requireCert?: boolean }> = ({
  children,
  requireCert = false,
}) => {
  const { isAuthenticated, user, authLoading } = useAuth();
  if (authLoading) return <div role="status">Checking your session…</div>;
  if (!isAuthenticated) return <Navigate to="/login" replace />;
  if (requireCert && !user?.is_cert) return <Navigate to="/" replace />;
  return <AppShell>{children}</AppShell>;
};

const AppRoutes: React.FC = () => (
  <Routes>
    <Route path="/login" element={<LoginPage />} />
    <Route path="/shield" element={<AIShieldHudPage />} />
    <Route path="/" element={<ProtectedRoute><HomePage /></ProtectedRoute>} />
    <Route path="/submit" element={<ProtectedRoute><SubmitPage /></ProtectedRoute>} />
    <Route path="/submissions" element={<ProtectedRoute><SubmissionsPage /></ProtectedRoute>} />
    <Route path="/security-dashboard" element={<ProtectedRoute requireCert><SecurityDashboardPage /></ProtectedRoute>} />
    <Route path="/detection" element={<ProtectedRoute><DetectionPage /></ProtectedRoute>} />
    <Route path="/sandbox" element={<ProtectedRoute><SamplesSandboxPage /></ProtectedRoute>} />
    <Route path="/model-performance" element={<ProtectedRoute><ModelPerformancePage /></ProtectedRoute>} />
    <Route path="/docs" element={<ProtectedRoute><DocsPage /></ProtectedRoute>} />
    <Route path="/iocs" element={<ProtectedRoute requireCert><IOCManagementPage /></ProtectedRoute>} />
    <Route path="/investigation" element={<ProtectedRoute requireCert><InvestigationPage /></ProtectedRoute>} />
    <Route path="/profile" element={<ProtectedRoute><ProfilePage /></ProtectedRoute>} />
    <Route path="/settings" element={<ProtectedRoute><SettingsPage /></ProtectedRoute>} />
    <Route path="/about" element={<ProtectedRoute><AboutPage /></ProtectedRoute>} />
    <Route path="/help" element={<ProtectedRoute><HelpPage /></ProtectedRoute>} />
    <Route path="*" element={<Navigate to="/" replace />} />
  </Routes>
);

export function App() {
  const [mode, setMode] = useState<'dark' | 'light'>(() => {
    try {
      return localStorage.getItem('suspicious_theme_mode') === 'light' ? 'light' : 'dark';
    } catch {
      return 'dark';
    }
  });

  useEffect(() => {
    document.documentElement.dataset.theme = mode;
    try {
      localStorage.setItem('suspicious_theme_mode', mode);
    } catch {
      // ignore storage errors
    }
  }, [mode]);

  const toggle = () => setMode((m) => (m === 'dark' ? 'light' : 'dark'));
  const theme = useMemo(() => createAppTheme(mode), [mode]);

  return (
    <ThemeModeContext.Provider value={{ mode, toggle }}>
      <ThemeProvider theme={theme}>
        <CssBaseline />
        {/* SVG turbulence filter for smoky fluid marble background */}
        <svg width="0" height="0" style={{ position: 'absolute', pointerEvents: 'none' }} aria-hidden="true">
          <defs>
            <filter id="smoke-marble-filter" x="-10%" y="-10%" width="120%" height="120%">
              <feTurbulence
                type="fractalNoise"
                baseFrequency="0.008 0.012"
                numOctaves="3"
                seed="7"
                result="noise"
              />
              <feDisplacementMap in="SourceGraphic" in2="noise" scale="55" xChannelSelector="R" yChannelSelector="G" />
            </filter>
          </defs>
        </svg>

        {/* Full-viewport fixed smoky fluid background */}
        <div className="glass-bg-layer" aria-hidden="true">
          <div className="smoke-fluid" />
          <div className="vignette" />
        </div>

        <ToastProvider>
          <AuthProvider>
            <BrowserRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
              <AppRoutes />
            </BrowserRouter>
          </AuthProvider>
        </ToastProvider>
      </ThemeProvider>
    </ThemeModeContext.Provider>
  );
}

export default App;
