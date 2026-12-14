import React, { useEffect, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  IconButton,
  InputAdornment,
  MenuItem,
  TextField,
  Typography,
} from '@mui/material';
import AutoAwesomeOutlinedIcon from '@mui/icons-material/AutoAwesomeOutlined';
import CheckRoundedIcon from '@mui/icons-material/CheckRounded';
import CloseIcon from '@mui/icons-material/Close';
import DeleteOutlineRoundedIcon from '@mui/icons-material/DeleteOutlineRounded';
import KeyOutlinedIcon from '@mui/icons-material/KeyOutlined';
import RefreshRoundedIcon from '@mui/icons-material/RefreshRounded';
import RestartAltRoundedIcon from '@mui/icons-material/RestartAltRounded';
import ShieldOutlinedIcon from '@mui/icons-material/ShieldOutlined';
import VerifiedUserOutlinedIcon from '@mui/icons-material/VerifiedUserOutlined';
import VisibilityOffOutlinedIcon from '@mui/icons-material/VisibilityOffOutlined';
import VisibilityOutlinedIcon from '@mui/icons-material/VisibilityOutlined';
import {
  type ByoLlmProviderId,
  deleteByoLlmConfig,
  saveByoLlmConfig,
} from '../api/byoLlmApi';
import { fetchProviderModels, verifyProviderKey } from '../api/multimodalApi';

export interface EngineProviderOption {
  id: string;
  label: string;
  configured: boolean;
  byoConfigured?: boolean;
  serverConfigured?: boolean;
  keySource?: 'byo' | 'server' | 'none';
  apiKeyHint?: string;
  baseUrl?: string;
  defaultModel: string;
  models: string[];
  supportsImages: boolean;
  visionModels?: string[];
  external: boolean;
  reason?: string;
}

interface EngineSettingsDialogProps {
  open: boolean;
  onClose: () => void;
  providers: EngineProviderOption[];
  providerMeta: Record<string, { badge: string; icon: React.ReactNode }>;
  activeProvider: EngineProviderOption;
  activeModel: string;
  localProviderDefault: EngineProviderOption;
  onActivate: (providerId: string, model: string, verifiedMessage?: string) => void;
  onProvidersRefresh?: () => Promise<void> | void;
}

export const EngineSettingsDialog: React.FC<EngineSettingsDialogProps> = ({
  open,
  onClose,
  providers,
  providerMeta,
  activeProvider,
  activeModel,
  localProviderDefault,
  onActivate,
  onProvidersRefresh,
}) => {
  const selectableProviders = providers.filter((p) => p.id !== 'local');
  const defaultDraft =
    selectableProviders.find((p) => p.id === activeProvider.id) ||
    selectableProviders.find((p) => p.configured) ||
    selectableProviders[0] ||
    localProviderDefault;

  const [draftId, setDraftId] = useState(defaultDraft.id);
  const [draftModel, setDraftModel] = useState(
    activeProvider.id !== 'local' ? activeModel : defaultDraft.defaultModel
  );
  const [draftApiKey, setDraftApiKey] = useState('');
  const [showApiKey, setShowApiKey] = useState(false);
  const [customModel, setCustomModel] = useState(false);
  const [dynamicModelsByProvider, setDynamicModelsByProvider] = useState<Record<string, string[]>>({});
  const [loadingModels, setLoadingModels] = useState(false);
  const [removingKey, setRemovingKey] = useState(false);
  const [status, setStatus] = useState<{ state: 'idle' | 'ok' | 'fail'; message: string }>({
    state: 'idle',
    message: '',
  });
  const [activating, setActivating] = useState(false);

  useEffect(() => {
    if (!open) return;
    const nextList = providers.filter((p) => p.id !== 'local');
    const initialProvider =
      nextList.find((p) => p.id === activeProvider.id) ||
      nextList.find((p) => p.configured) ||
      nextList[0] ||
      localProviderDefault;
    const initialModel =
      activeProvider.id !== 'local' && activeProvider.id === initialProvider.id
        ? activeModel
        : initialProvider.defaultModel;
    setDraftId(initialProvider.id);
    setDraftModel(initialModel);
    setDraftApiKey('');
    setShowApiKey(false);
    const list = dynamicModelsByProvider[initialProvider.id] || initialProvider.models;
    setCustomModel(!list.includes(initialModel));
    setStatus({ state: 'idle', message: '' });
  }, [open, providers, activeProvider, activeModel, localProviderDefault, dynamicModelsByProvider]);

  const draft = selectableProviders.find((p) => p.id === draftId) || defaultDraft;
  const modelOptions = Array.from(
    new Set([
      ...(dynamicModelsByProvider[draft.id] || draft.models),
      ...(draftModel ? [draftModel] : []),
    ])
  );

  const hasEnteredKey = Boolean(draftApiKey.trim());
  const canVerifyOrSave =
    Boolean(draftModel.trim()) &&
    (draft.id === 'ollama' ? draft.configured : draft.configured || hasEnteredKey);

  const handleSelectProvider = (p: EngineProviderOption) => {
    setDraftId(p.id);
    const nextModels = dynamicModelsByProvider[p.id] || p.models;
    setDraftModel(nextModels[0] || p.defaultModel);
    setDraftApiKey('');
    setShowApiKey(false);
    setCustomModel(false);
    setStatus({ state: 'idle', message: '' });
  };

  const handleLoadModels = async () => {
    if (draft.id === 'local') return;
    setLoadingModels(true);
    setStatus({ state: 'idle', message: '' });
    const res = await fetchProviderModels({
      provider: draft.id,
      apiKey: draftApiKey.trim() || undefined,
    });
    setLoadingModels(false);
    if (res.ok && res.models && res.models.length > 0) {
      setDynamicModelsByProvider((prev) => ({ ...prev, [draft.id]: res.models! }));
      if (!res.models.includes(draftModel)) {
        setDraftModel(res.models[0]);
      }
      setCustomModel(false);
      setStatus({
        state: 'ok',
        message: `Loaded ${res.models.length} models from ${draft.label}.`,
      });
    } else {
      setStatus({
        state: 'fail',
        message: res.reason || `Unable to fetch model catalog for ${draft.label}.`,
      });
    }
  };

  const handleClearSavedKey = async () => {
    setRemovingKey(true);
    setStatus({ state: 'idle', message: '' });
    try {
      await deleteByoLlmConfig();
      setDraftApiKey('');
      await onProvidersRefresh?.();
      setStatus({
        state: 'ok',
        message: `Removed your saved BYO key. Reverted to server/local configuration.`,
      });
    } catch {
      setStatus({
        state: 'fail',
        message: 'Unable to remove saved BYO-LLM configuration.',
      });
    } finally {
      setRemovingKey(false);
    }
  };

  const handleVerifyAndActivate = async () => {
    const cleanModel = draftModel.trim();
    if (!cleanModel) return;

    if (draft.id === 'local') {
      onActivate('local', cleanModel);
      onClose();
      return;
    }

    setActivating(true);
    setStatus({ state: 'idle', message: '' });

    const res = await verifyProviderKey({
      provider: draft.id,
      model: cleanModel,
      apiKey: draftApiKey.trim() || undefined,
    });

    if (!res.ok) {
      setActivating(false);
      setStatus({ state: 'fail', message: res.reason || 'Verification failed for this provider/model.' });
      return;
    }

    const shouldPersistByo = hasEnteredKey || draft.byoConfigured;

    if (shouldPersistByo) {
      try {
        await saveByoLlmConfig({
          enabled: true,
          provider: draft.id as ByoLlmProviderId,
          model: cleanModel,
          ...(hasEnteredKey ? { apiKey: draftApiKey.trim() } : {}),
        });
        await onProvidersRefresh?.();
      } catch (err) {
        setActivating(false);
        setStatus({
          state: 'fail',
          message: err instanceof Error ? err.message : 'Verified connection, but failed to save BYO config.',
        });
        return;
      }
    }

    setActivating(false);
    const verifiedMsg = res.reason || `Verified ${draft.label} (${cleanModel})`;
    setStatus({ state: 'ok', message: verifiedMsg });
    onActivate(draft.id, cleanModel, verifiedMsg);
    onClose();
  };

  const handleResetLocal = () => {
    onActivate(localProviderDefault.id, localProviderDefault.defaultModel);
    onClose();
  };

  return (
    <Dialog
      open={open}
      onClose={onClose}
      fullWidth
      maxWidth="sm"
      aria-labelledby="engine-dialog-title"
      PaperProps={{ sx: { borderRadius: 4 } }}
    >
      <DialogTitle
        id="engine-dialog-title"
        sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', pt: 2.75, pb: 1.5 }}
      >
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.75 }}>
          <Box
            sx={{
              width: 40,
              height: 40,
              borderRadius: 2.5,
              border: '1px solid var(--g-accent-border)',
              background: 'var(--g-accent-soft)',
              color: 'primary.main',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              flexShrink: 0,
            }}
          >
            <AutoAwesomeOutlinedIcon fontSize="small" />
          </Box>
          <Box>
            <Typography variant="h6" fontWeight={750} sx={{ lineHeight: 1.2 }}>
              Detection Engine &amp; Bring Your Own LLM
            </Typography>
            <Typography variant="caption" color="text.secondary">
              Use server-configured models or supply your own API key
            </Typography>
          </Box>
        </Box>
        <IconButton aria-label="Close engine selection" onClick={onClose} size="small">
          <CloseIcon fontSize="small" />
        </IconButton>
      </DialogTitle>

      <DialogContent sx={{ display: 'grid', gap: 2.25, pt: 1 }}>
        {/* Provider Selection Grid */}
        <Box>
          <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 1 }}>
            <Typography variant="overline" color="text.secondary" fontWeight={700}>
              Provider
            </Typography>
            <Typography variant="caption" color="text.secondary">
              Keys stored only on server
            </Typography>
          </Box>

          <Box
            sx={{
              display: 'grid',
              gridTemplateColumns: { xs: '1fr', sm: 'repeat(3, 1fr)' },
              gap: 1.25,
            }}
          >
            {selectableProviders.map((p) => {
              const selected = p.id === draftId;
              const statusText =
                p.keySource === 'byo'
                  ? 'Your Key (BYO)'
                  : p.configured
                    ? 'Server Ready'
                    : 'Needs Key';
              return (
                <Button
                  key={p.id}
                  variant="outlined"
                  onClick={() => handleSelectProvider(p)}
                  sx={{
                    p: 1.5,
                    textAlign: 'left',
                    justifyContent: 'flex-start',
                    alignItems: 'flex-start',
                    borderRadius: 2.5,
                    borderWidth: selected ? 2 : 1,
                    borderColor: selected ? 'primary.main' : 'var(--g-card-border)',
                    background: selected ? 'var(--g-accent-soft)' : 'var(--g-card-subtle)',
                    color: 'text.primary',
                    textTransform: 'none',
                  }}
                >
                  <Box sx={{ width: '100%', display: 'grid', gap: 0.75 }}>
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, color: 'primary.main' }}>
                      {providerMeta[p.id]?.icon || <ShieldOutlinedIcon fontSize="small" />}
                      <Typography variant="body2" fontWeight={700} color="text.primary" noWrap>
                        {p.label}
                      </Typography>
                      {selected && <CheckRoundedIcon sx={{ ml: 'auto', fontSize: 16 }} />}
                    </Box>
                    <Typography
                      variant="caption"
                      color={
                        p.keySource === 'byo'
                          ? 'primary.main'
                          : p.configured
                            ? 'success.main'
                            : 'text.secondary'
                      }
                      fontWeight={600}
                      noWrap
                    >
                      {statusText}
                    </Typography>
                  </Box>
                </Button>
              );
            })}
          </Box>
        </Box>

        {/* Bring Your Own LLM Credentials */}
        {draft.id !== 'ollama' && (
          <Box
            sx={{
              p: 1.75,
              borderRadius: 2.5,
              border: '1px solid var(--g-card-border)',
              background: 'var(--g-card-subtle)',
              display: 'grid',
              gap: 1.5,
            }}
          >
            <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75 }}>
                <KeyOutlinedIcon sx={{ fontSize: 16, color: 'primary.main' }} />
                <Typography variant="caption" fontWeight={700} color="text.primary">
                  Bring Your Own API Key ({draft.label})
                </Typography>
              </Box>
              {draft.byoConfigured && (
                <Button
                  size="small"
                  color="error"
                  startIcon={<DeleteOutlineRoundedIcon sx={{ fontSize: 14 }} />}
                  onClick={() => void handleClearSavedKey()}
                  disabled={removingKey}
                  sx={{ minWidth: 0, px: 0.75, py: 0.25, fontSize: '0.72rem', whiteSpace: 'nowrap' }}
                >
                  {removingKey ? 'Removing...' : 'Remove saved key'}
                </Button>
              )}
            </Box>

            <TextField
              fullWidth
              size="small"
              type={showApiKey ? 'text' : 'password'}
              label={
                draft.byoConfigured
                  ? `API Key (saved: ${draft.apiKeyHint || 'configured'})`
                  : draft.serverConfigured
                    ? 'Your API Key (optional — overrides server key)'
                    : `${draft.label} API Key`
              }
              placeholder={
                draft.byoConfigured
                  ? 'Leave blank to keep your saved key, or paste a new key'
                  : 'Paste your API key'
              }
              value={draftApiKey}
              onChange={(e) => {
                setDraftApiKey(e.target.value);
                setStatus({ state: 'idle', message: '' });
              }}
              InputProps={{
                className: 'font-mono',
                endAdornment: (
                  <InputAdornment position="end">
                    <IconButton
                      size="small"
                      aria-label={showApiKey ? 'Hide API key' : 'Show API key'}
                      onClick={() => setShowApiKey((v) => !v)}
                    >
                      {showApiKey ? (
                        <VisibilityOffOutlinedIcon fontSize="small" />
                      ) : (
                        <VisibilityOutlinedIcon fontSize="small" />
                      )}
                    </IconButton>
                  </InputAdornment>
                ),
              }}
            />
          </Box>
        )}

        {draft.id === 'ollama' && !draft.configured && draft.reason && (
          <Alert severity="info">{draft.reason}</Alert>
        )}

        {/* Model Selection + Load My Models + Custom ID */}
        <Box>
          <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 1, gap: 1 }}>
            <Typography variant="overline" color="text.secondary" fontWeight={700}>
              Model
            </Typography>
            {draft.id !== 'local' && (
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
                <Button
                  size="small"
                  onClick={() => void handleLoadModels()}
                  disabled={
                    loadingModels ||
                    (draft.id === 'ollama'
                      ? !draft.configured
                      : !draft.configured && !hasEnteredKey)
                  }
                  startIcon={
                    loadingModels ? (
                      <CircularProgress size={13} color="inherit" />
                    ) : (
                      <RefreshRoundedIcon sx={{ fontSize: 15 }} />
                    )
                  }
                  sx={{ minWidth: 0, px: 0.75, fontSize: '0.75rem', whiteSpace: 'nowrap' }}
                >
                  {dynamicModelsByProvider[draft.id] ? 'Reload models' : 'Load my models'}
                </Button>
                <Button
                  size="small"
                  onClick={() => setCustomModel((prev) => !prev)}
                  sx={{ minWidth: 0, px: 0.75, fontSize: '0.75rem', whiteSpace: 'nowrap' }}
                >
                  {customModel ? 'Pick from list' : 'Custom ID'}
                </Button>
              </Box>
            )}
          </Box>

          {customModel ? (
            <TextField
              fullWidth
              size="small"
              label="Custom Model ID"
              placeholder={draft.defaultModel}
              value={draftModel}
              onChange={(e) => {
                setDraftModel(e.target.value);
                setStatus({ state: 'idle', message: '' });
              }}
              inputProps={{ className: 'font-mono' }}
            />
          ) : (
            <TextField
              select
              fullWidth
              size="small"
              value={draftModel}
              onChange={(e) => {
                setDraftModel(e.target.value);
                setStatus({ state: 'idle', message: '' });
              }}
            >
              {modelOptions.map((item) => (
                <MenuItem key={item} value={item} className="font-mono">
                  {item}
                </MenuItem>
              ))}
            </TextField>
          )}
        </Box>

        {status.state !== 'idle' && (
          <Alert severity={status.state === 'ok' ? 'success' : 'error'}>{status.message}</Alert>
        )}
      </DialogContent>

      <DialogActions
        sx={{
          px: 3,
          py: 2,
          borderTop: '1px solid var(--g-divider)',
          display: 'flex',
          alignItems: 'center',
          gap: 1,
        }}
      >
        <Button
          size="small"
          startIcon={<RestartAltRoundedIcon />}
          onClick={handleResetLocal}
          sx={{ color: 'text.secondary', whiteSpace: 'nowrap' }}
        >
          Use Local Default
        </Button>
        <Box sx={{ flex: 1 }} />
        <Button onClick={onClose} size="small">
          Cancel
        </Button>
        <Button
          variant="contained"
          size="small"
          disabled={!canVerifyOrSave || activating}
          onClick={() => void handleVerifyAndActivate()}
          startIcon={
            activating ? (
              <CircularProgress size={14} color="inherit" />
            ) : (
              <VerifiedUserOutlinedIcon sx={{ fontSize: 16 }} />
            )
          }
          sx={{ whiteSpace: 'nowrap', px: 2 }}
        >
          {activating
            ? 'Verifying...'
            : hasEnteredKey
              ? 'Verify, Save & Activate'
              : 'Verify & Activate'}
        </Button>
      </DialogActions>
    </Dialog>
  );
};
