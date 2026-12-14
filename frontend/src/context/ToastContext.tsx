import React, { createContext, useCallback, useContext, useState } from 'react';
import { Box, Typography } from '@mui/material';
import CheckCircleIcon from '@mui/icons-material/CheckCircle';
import ErrorIcon from '@mui/icons-material/Error';
import InfoOutlinedIcon from '@mui/icons-material/InfoOutlined';

type ToastSeverity = 'success' | 'error' | 'info';

interface ToastMessage {
  id: number;
  message: string;
  severity: ToastSeverity;
}

interface ToastContextValue {
  showToast: (message: string, severity?: ToastSeverity) => void;
}

const ToastContext = createContext<ToastContextValue | undefined>(undefined);

export const ToastProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [toast, setToast] = useState<ToastMessage | null>(null);

  const showToast = useCallback((message: string, severity: ToastSeverity = 'success') => {
    const id = Date.now();
    setToast({ id, message, severity });
    setTimeout(() => {
      setToast((prev) => (prev?.id === id ? null : prev));
    }, 4000);
  }, []);

  /* Glass styling per severity */
  const styles =
    toast?.severity === 'error'
      ? { bg: 'var(--g-dangerous-bg)', border: 'var(--g-dangerous-border)', color: 'var(--g-dangerous)' }
      : toast?.severity === 'info'
      ? { bg: 'var(--g-info-bg)', border: 'var(--g-info-border)', color: 'var(--g-info)' }
      : { bg: 'var(--g-toast-bg)', border: 'var(--g-toast-border)', color: 'var(--g-safe)' };

  return (
    <ToastContext.Provider value={{ showToast }}>
      {children}
      {toast && (
        <Box
          role="status"
          aria-live="polite"
          sx={{
            position: 'fixed', bottom: 20, left: 20, zIndex: 2000,
            display: 'flex', alignItems: 'center', gap: 1.25,
            backgroundColor: styles.bg,
            backdropFilter: 'var(--g-blur)',
            WebkitBackdropFilter: 'var(--g-blur)',
            border: `1px solid ${styles.border}`,
            color: 'var(--g-text)',
            px: 2, py: 1.35, borderRadius: '12px',
            boxShadow: 'inset 0 1px 0 var(--g-card-border-top), var(--g-card-shadow)',
            minWidth: 260, maxWidth: 420,
          }}
        >
          {toast.severity === 'error' ? (
            <ErrorIcon sx={{ fontSize: 20, color: styles.color, flexShrink: 0 }} />
          ) : toast.severity === 'info' ? (
            <InfoOutlinedIcon sx={{ fontSize: 20, color: styles.color, flexShrink: 0 }} />
          ) : (
            <CheckCircleIcon sx={{ fontSize: 20, color: styles.color, flexShrink: 0 }} />
          )}
          <Typography sx={{ fontSize: 13.5, fontWeight: 500, color: 'var(--g-text)' }}>
            {toast.message}
          </Typography>
        </Box>
      )}
    </ToastContext.Provider>
  );
};

export function useToast(): ToastContextValue {
  const ctx = useContext(ToastContext);
  if (!ctx) throw new Error('useToast must be used within ToastProvider');
  return ctx;
}
