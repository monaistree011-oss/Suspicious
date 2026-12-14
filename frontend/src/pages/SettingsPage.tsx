import React, { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  CircularProgress,
  Divider,
  FormControlLabel,
  IconButton,
  InputAdornment,
  MenuItem,
  Switch,
  TextField,
  Typography,
} from '@mui/material';
import AutoAwesomeOutlinedIcon from '@mui/icons-material/AutoAwesomeOutlined';
import CheckRoundedIcon from '@mui/icons-material/CheckRounded';
import DarkModeOutlinedIcon from '@mui/icons-material/DarkModeOutlined';
import DeleteOutlineRoundedIcon from '@mui/icons-material/DeleteOutlineRounded';
import KeyOutlinedIcon from '@mui/icons-material/KeyOutlined';
import LightModeOutlinedIcon from '@mui/icons-material/LightModeOutlined';
import RefreshRoundedIcon from '@mui/icons-material/RefreshRounded';
import VerifiedUserOutlinedIcon from '@mui/icons-material/VerifiedUserOutlined';
import VisibilityOffOutlinedIcon from '@mui/icons-material/VisibilityOffOutlined';
import VisibilityOutlinedIcon from '@mui/icons-material/VisibilityOutlined';
import {
  type ByoLlmCatalogEntry,
  type ByoLlmProviderId,
  deleteByoLlmConfig,
  fetchByoProviderModels,
  getByoLlmConfig,
  saveByoLlmConfig,
  testByoLlmConnection,
} from '../api/byoLlmApi';
import { extractApiError } from '../api/multimodalApi';
import { TOKENS } from '../theme';
import { useToast } from '../context/ToastContext';
import { useThemeMode } from '../App';

export const SettingsPage: React.FC = () => {
  const { showToast } = useToast();
  const { mode, toggle } = useThemeMode();

  const [emailAlerts, setEmailAlerts] = useState(true);
  const [verdictNotifications, setVerdictNotifications] = useState(true);
  const [defangByDefault, setDefangByDefault] = useState(true);
  const [compactTables, setCompactTables] = useState(false);

  const [loadingLlm, setLoadingLlm] = useState(true);
  const [catalog, setCatalog] = useState<ByoLlmCatalogEntry[]>([]);
  const [activeSource, setActiveSource] = useState<'byo' | 'server' | 'local'>('local');
  const [enabled, setEnabled] = useState(true);
  const [provider, setProvider] = useState<ByoLlmProviderId>('gemini');
  const [model, setModel] = useState('gemini-4-hydrogen');
  const [apiKey, setApiKey] = useState('');
  const [showKey, setShowKey] = useState(false);
  const [savedKeyHint, setSavedKeyHint] = useState('');
  const [savedProvider, setSavedProvider] = useState<ByoLlmProviderId | null>(null);
  const [temperature, setTemperature] = useState('0.2');
  const [maxTokens, setMaxTokens] = useState('700');
  const [verifiedAt, setVerifiedAt] = useState<string | null>(null);

  const [customModel, setCustomModel] = useState(false);
  const [dynamicModels, setDynamicModels] = useState<Record<string, string[]>>({});
  const [loadingModels, setLoadingModels] = useState(false);
  const [testing, setTesting] = useState(false);
  const [savingLlm, setSavingLlm] = useState(false);
  const [clearingLlm, setClearingLlm] = useState(false);
  const [llmStatus, setLlmStatus] = useState<{ state: 'idle' | 'ok' | 'fail'; message: string }>({
    state: 'idle',
    message: '',
  });

  const loadConfig = useCallback(async () => {
    setLoadingLlm(true);
    try {
      const data = await getByoLlmConfig();
      setCatalog(data.providers || []);
      setActiveSource(data.activeSource);
      if (data.config) {
        setEnabled(data.config.enabled);
        setProvider(data.config.provider);
        setSavedProvider(data.config.provider);
        setModel(data.config.model);
        setTemperature(String(data.config.temperature ?? 0.2));
        setMaxTokens(String(data.config.maxTokens ?? 700));
        setSavedKeyHint(data.config.hasApiKey ? data.config.apiKeyHint || 'Saved' : '');
        setVerifiedAt(data.config.verifiedAt || null);
      } else {
        setSavedProvider(null);
        setSavedKeyHint('');
        setVerifiedAt(null);
      }
    } catch {
      setLlmStatus({
        state: 'fail',
        message: 'Could not load Bring Your Own LLM settings from the server.',
      });
    } finally {
      setLoadingLlm(false);
    }
  }, []);

  useEffect(() => {
    void loadConfig();
  }, [loadConfig]);

  const currentCatalog = catalog.find((p) => p.id === provider);
  const availableModels = Array.from(
    new Set([
      ...(dynamicModels[provider] || currentCatalog?.models || [model]),
      ...(model ? [model] : []),
    ])
  );
  const hasSavedKeyForCurrent = Boolean(savedKeyHint && savedProvider === provider);

  const handleSelectProvider = (entry: ByoLlmCatalogEntry) => {
    setProvider(entry.id);
    const list = dynamicModels[entry.id] || entry.models;
    setModel(list[0] || entry.defaultModel);
    setCustomModel(false);
    setApiKey('');
    setShowKey(false);
    setLlmStatus({ state: 'idle', message: '' });
  };

  const handleLoadModels = async () => {
    setLoadingModels(true);
    setLlmStatus({ state: 'idle', message: '' });
    const res = await fetchByoProviderModels({
      provider,
      apiKey: apiKey.trim() || undefined,
    });
    setLoadingModels(false);
    if (res.ok && res.models && res.models.length > 0) {
      setDynamicModels((prev) => ({ ...prev, [provider]: res.models! }));
      if (!res.models.includes(model)) {
        setModel(res.models[0]);
      }
      setCustomModel(false);
      setLlmStatus({
        state: 'ok',
        message: `Loaded ${res.models.length} models (${res.source === 'provider_api' ? 'live provider API' : 'curated preset'}).`,
      });
    } else {
      setLlmStatus({
        state: 'fail',
        message: res.reason || 'Unable to load models for this provider.',
      });
    }
  };

  const handleTestConnection = async () => {
    setTesting(true);
    setLlmStatus({ state: 'idle', message: '' });
    const res = await testByoLlmConnection({
      provider,
      model: model.trim(),
      apiKey: apiKey.trim() || undefined,
    });
    setTesting(false);
    setLlmStatus({
      state: res.ok ? 'ok' : 'fail',
      message:
        res.ok && typeof res.latency_ms === 'number'
          ? `${res.reason} (${res.latency_ms} ms)`
          : res.reason,
    });
    if (res.ok && savedProvider === provider) {
      await loadConfig();
    }
  };

  const handleSaveLlm = async () => {
    const cleanModel = model.trim();
    if (!cleanModel) {
      setLlmStatus({ state: 'fail', message: 'Model identifier is required.' });
      return;
    }
    if (provider !== 'ollama' && !apiKey.trim() && !hasSavedKeyForCurrent && !currentCatalog?.serverConfigured) {
      setLlmStatus({ state: 'fail', message: 'Enter an API key for this provider.' });
      return;
    }

    setSavingLlm(true);
    setLlmStatus({ state: 'idle', message: '' });
    try {
      const resp = await saveByoLlmConfig({
        enabled,
        provider,
        model: cleanModel,
        ...(apiKey.trim() ? { apiKey: apiKey.trim() } : {}),
        temperature: Number(temperature) || 0.2,
        maxTokens: Number(maxTokens) || 700,
      });

      if (enabled) {
        localStorage.setItem('detection_provider', provider);
        localStorage.setItem('detection_model', cleanModel);
      }

      setApiKey('');
      await loadConfig();
      setLlmStatus({
        state: 'ok',
        message: resp.config?.enabled
          ? `Saved ${currentCatalog?.label || provider} (${cleanModel}) as your active BYO-LLM.`
          : 'Saved BYO-LLM configuration (currently paused).',
      });
      showToast('Bring Your Own LLM settings saved');
    } catch (err) {
      setLlmStatus({
        state: 'fail',
        message: extractApiError(err),
      });
    } finally {
      setSavingLlm(false);
    }
  };

  const handleClearLlm = async () => {
    setClearingLlm(true);
    setLlmStatus({ state: 'idle', message: '' });
    try {
      await deleteByoLlmConfig();
      setApiKey('');
      setSavedKeyHint('');
      setSavedProvider(null);
      setVerifiedAt(null);
      localStorage.removeItem('detection_provider');
      localStorage.removeItem('detection_model');
      await loadConfig();
      setLlmStatus({
        state: 'ok',
        message: 'Cleared your saved BYO-LLM key and reverted to server/local defaults.',
      });
      showToast('BYO-LLM configuration removed');
    } catch (err) {
      setLlmStatus({ state: 'fail', message: extractApiError(err) });
    } finally {
      setClearingLlm(false);
    }
  };

  return (
    <Box sx={{ maxWidth: 880, display: 'grid', gap: 2.5 }}>
      <Box>
        <Typography variant="h4" sx={{ mb: 0.4 }}>
          Settings
        </Typography>
        <Typography sx={{ fontSize: '14px', color: TOKENS.textMuted }}>
          Configure your Bring Your Own LLM provider, notification alerts, and workspace display preferences.
        </Typography>
      </Box>

      {/* Bring Your Own LLM Card */}
      <Box
        className="glass-card"
        sx={{
          p: 3,
          display: 'flex',
          flexDirection: 'column',
          gap: 2.25,
        }}
      >
        <Box
          sx={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: 1.5,
          }}
        >
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25 }}>
            <Box
              sx={{
                width: 36,
                height: 36,
                borderRadius: '10px',
                backgroundColor: TOKENS.primarySoftBg,
                border: `1px solid ${TOKENS.primaryBorder}`,
                color: TOKENS.primary,
                display: 'grid',
                placeItems: 'center',
              }}
            >
              <AutoAwesomeOutlinedIcon sx={{ fontSize: 19 }} />
            </Box>
            <Box>
              <Typography sx={{ fontSize: '16px', fontWeight: 700 }}>
                Bring Your Own LLM
              </Typography>
              <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted }}>
                Connect Gemini, OpenAI, Groq, OpenRouter, or local Ollama
              </Typography>
            </Box>
          </Box>

          <FormControlLabel
            control={
              <Switch
                checked={enabled}
                onChange={(e) => setEnabled(e.target.checked)}
                disabled={loadingLlm}
              />
            }
            label={
              <Typography sx={{ fontSize: '13px', fontWeight: 600 }}>
                {enabled ? 'Enabled' : 'Paused'}
              </Typography>
            }
          />
        </Box>

        <Box
          sx={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: 1,
            px: 1.75,
            py: 1.15,
            borderRadius: '10px',
            backgroundColor: TOKENS.cardSubtle,
            border: `1px solid ${TOKENS.cardBorder}`,
          }}
        >
          <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted }}>
            Active Pipeline Source:{' '}
            <strong style={{ color: TOKENS.textPrimary }}>
              {activeSource === 'byo'
                ? 'Your Custom BYO-LLM'
                : activeSource === 'server'
                  ? 'Server Environment Key'
                  : 'Local Multimodal Fusion'}
            </strong>
          </Typography>
          <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted }}>
            {verifiedAt
              ? `Last verified ${new Date(verifiedAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`
              : 'Keys stay on server · Never stored in browser storage'}
          </Typography>
        </Box>

        {/* Provider Selection */}
        <Box>
          <Typography
            sx={{
              fontSize: '11.5px',
              fontWeight: 700,
              letterSpacing: '0.06em',
              textTransform: 'uppercase',
              color: TOKENS.textMuted,
              mb: 1,
            }}
          >
            Provider
          </Typography>
          <Box
            sx={{
              display: 'grid',
              gridTemplateColumns: { xs: '1fr', sm: 'repeat(3, minmax(0, 1fr))' },
              gap: 1.25,
            }}
          >
            {catalog.map((entry) => {
              const selected = entry.id === provider;
              const badgeText =
                entry.keySource === 'byo'
                  ? 'Your Key'
                  : entry.serverConfigured
                    ? 'Server Ready'
                    : 'Add Key';

              return (
                <Button
                  key={entry.id}
                  variant="outlined"
                  onClick={() => handleSelectProvider(entry)}
                  sx={{
                    p: 1.5,
                    borderRadius: '10px',
                    justifyContent: 'flex-start',
                    textAlign: 'left',
                    textTransform: 'none',
                    borderWidth: selected ? 2 : 1,
                    borderColor: selected ? TOKENS.primary : TOKENS.cardBorder,
                    backgroundColor: selected ? TOKENS.primarySoftBg : TOKENS.cardSubtle,
                    color: TOKENS.textPrimary,
                  }}
                >
                  <Box sx={{ width: '100%', display: 'grid', gap: 0.4 }}>
                    <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 1 }}>
                      <Typography sx={{ fontSize: '13.5px', fontWeight: 700 }} noWrap>
                        {entry.label}
                      </Typography>
                      {selected && <CheckRoundedIcon sx={{ fontSize: 16, color: TOKENS.primary }} />}
                    </Box>
                    <Typography
                      sx={{
                        fontSize: '12px',
                        fontWeight: 600,
                        color:
                          entry.keySource === 'byo'
                            ? TOKENS.primary
                            : entry.serverConfigured
                              ? TOKENS.verdict.SAFE.color
                              : TOKENS.textMuted,
                      }}
                    >
                      {badgeText}
                    </Typography>
                  </Box>
                </Button>
              );
            })}
          </Box>
        </Box>

        {currentCatalog?.description && (
          <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted }}>
            {currentCatalog.description}
          </Typography>
        )}

        {/* API Key */}
        {provider !== 'ollama' && (
          <TextField
            fullWidth
            size="small"
            type={showKey ? 'text' : 'password'}
            label={
              hasSavedKeyForCurrent
                ? `API Key (saved: ${savedKeyHint})`
                : `${currentCatalog?.label || provider} API Key`
            }
            placeholder={
              hasSavedKeyForCurrent
                ? 'Leave blank to keep saved key, or paste a new key to replace it'
                : 'Paste your private API key'
            }
            value={apiKey}
            onChange={(e) => {
              setApiKey(e.target.value);
              setLlmStatus({ state: 'idle', message: '' });
            }}
            InputProps={{
              className: 'font-mono',
              startAdornment: (
                <InputAdornment position="start">
                  <KeyOutlinedIcon sx={{ fontSize: 17, color: TOKENS.textMuted }} />
                </InputAdornment>
              ),
              endAdornment: (
                <InputAdornment position="end">
                  <IconButton
                    size="small"
                    aria-label={showKey ? 'Hide API key' : 'Show API key'}
                    onClick={() => setShowKey((v) => !v)}
                  >
                    {showKey ? (
                      <VisibilityOffOutlinedIcon fontSize="small" />
                    ) : (
                      <VisibilityOutlinedIcon fontSize="small" />
                    )}
                  </IconButton>
                </InputAdornment>
              ),
            }}
          />
        )}

        {/* Model + Inference Parameters */}
        <Box
          sx={{
            display: 'grid',
            gridTemplateColumns: { xs: '1fr', sm: '2fr 1fr 1fr' },
            gap: 1.5,
            alignItems: 'start',
          }}
        >
          <Box>
            <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 0.75, gap: 1 }}>
              <Typography sx={{ fontSize: '12px', fontWeight: 700, color: TOKENS.textMuted }}>
                Model
              </Typography>
              <Box sx={{ display: 'flex', gap: 1 }}>
                <Button
                  size="small"
                  onClick={() => void handleLoadModels()}
                  disabled={loadingModels}
                  startIcon={
                    loadingModels ? (
                      <CircularProgress size={12} color="inherit" />
                    ) : (
                      <RefreshRoundedIcon sx={{ fontSize: 14 }} />
                    )
                  }
                  sx={{ minWidth: 0, px: 0.75, py: 0.2, fontSize: '12px' }}
                >
                  Load models
                </Button>
                <Button
                  size="small"
                  onClick={() => setCustomModel((v) => !v)}
                  sx={{ minWidth: 0, px: 0.75, py: 0.2, fontSize: '12px' }}
                >
                  {customModel ? 'List' : 'Custom ID'}
                </Button>
              </Box>
            </Box>
            {customModel ? (
              <TextField
                fullWidth
                size="small"
                placeholder={currentCatalog?.defaultModel || 'model-id'}
                value={model}
                onChange={(e) => setModel(e.target.value)}
                inputProps={{ className: 'font-mono' }}
              />
            ) : (
              <TextField
                select
                fullWidth
                size="small"
                value={model}
                onChange={(e) => setModel(e.target.value)}
              >
                {availableModels.map((item) => (
                  <MenuItem key={item} value={item} className="font-mono">
                    {item}
                  </MenuItem>
                ))}
              </TextField>
            )}
          </Box>

          <Box>
            <Typography sx={{ fontSize: '12px', fontWeight: 700, color: TOKENS.textMuted, mb: 0.75 }}>
              Temperature
            </Typography>
            <TextField
              fullWidth
              size="small"
              type="number"
              inputProps={{ min: 0, max: 1, step: 0.1, style: { fontVariantNumeric: 'tabular-nums' } }}
              value={temperature}
              onChange={(e) => setTemperature(e.target.value)}
            />
          </Box>

          <Box>
            <Typography sx={{ fontSize: '12px', fontWeight: 700, color: TOKENS.textMuted, mb: 0.75 }}>
              Max Tokens
            </Typography>
            <TextField
              fullWidth
              size="small"
              type="number"
              inputProps={{ min: 128, max: 4096, step: 64, style: { fontVariantNumeric: 'tabular-nums' } }}
              value={maxTokens}
              onChange={(e) => setMaxTokens(e.target.value)}
            />
          </Box>
        </Box>

        {llmStatus.state !== 'idle' && (
          <Alert severity={llmStatus.state === 'ok' ? 'success' : 'error'}>
            {llmStatus.message}
          </Alert>
        )}

        <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 1 }}>
          <Button
            variant="outlined"
            color="error"
            size="small"
            startIcon={<DeleteOutlineRoundedIcon />}
            disabled={!savedKeyHint && !savedProvider || clearingLlm}
            onClick={() => void handleClearLlm()}
          >
            {clearingLlm ? 'Clearing...' : 'Clear Saved Key'}
          </Button>
          <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap' }}>
            <Button
              variant="outlined"
              disabled={testing || savingLlm}
              startIcon={
                testing ? (
                  <CircularProgress size={15} color="inherit" />
                ) : (
                  <VerifiedUserOutlinedIcon fontSize="small" />
                )
              }
              onClick={() => void handleTestConnection()}
            >
              {testing ? 'Testing...' : 'Test Connection'}
            </Button>
            <Button
              variant="contained"
              disabled={savingLlm || testing}
              onClick={() => void handleSaveLlm()}
            >
              {savingLlm ? 'Saving...' : 'Save LLM Config'}
            </Button>
          </Box>
        </Box>
      </Box>

      {/* Workspace Preferences Card */}
      <Box
        className="glass-card"
        sx={{
          p: 3,
          display: 'flex',
          flexDirection: 'column',
          gap: 2,
        }}
      >
        <Typography sx={{ fontSize: '15.5px', fontWeight: 700 }}>Notifications</Typography>
        <FormControlLabel
          control={<Switch checked={emailAlerts} onChange={(e) => setEmailAlerts(e.target.checked)} />}
          label="Email me when a submission reaches a DONE verdict"
        />
        <FormControlLabel
          control={
            <Switch
              checked={verdictNotifications}
              onChange={(e) => setVerdictNotifications(e.target.checked)}
            />
          }
          label="Alert on DANGEROUS verdicts in workspace"
        />

        <Divider />

        <Typography sx={{ fontSize: '15.5px', fontWeight: 700 }}>Display</Typography>
        <FormControlLabel
          control={
            <Switch checked={defangByDefault} onChange={(e) => setDefangByDefault(e.target.checked)} />
          }
          label="Automatically refang hxxp:// and [.] indicators on paste"
        />
        <FormControlLabel
          control={
            <Switch checked={compactTables} onChange={(e) => setCompactTables(e.target.checked)} />
          }
          label="Use compact row spacing in submission tables"
        />

        <Box
          sx={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            p: 1.5,
            borderRadius: '10px',
            backgroundColor: TOKENS.cardSubtle,
            border: `1px solid ${TOKENS.cardBorder}`,
          }}
        >
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
            {mode === 'dark' ? (
              <DarkModeOutlinedIcon sx={{ fontSize: 20, color: TOKENS.primary }} />
            ) : (
              <LightModeOutlinedIcon sx={{ fontSize: 20, color: TOKENS.verdict.SUSPICIOUS.color }} />
            )}
            <Box>
              <Typography sx={{ fontSize: '14px', fontWeight: 600 }}>
                {mode === 'dark' ? 'Dark glass (default)' : 'Light glass'}
              </Typography>
              <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted }}>
                Switch between dark and light glassmorphism variants
              </Typography>
            </Box>
          </Box>
          <Switch checked={mode === 'light'} onChange={toggle} />
        </Box>

        <Box sx={{ display: 'flex', justifyContent: 'flex-end', pt: 1 }}>
          <Button variant="contained" onClick={() => showToast('Preferences saved')}>
            Save preferences
          </Button>
        </Box>
      </Box>
    </Box>
  );
};
