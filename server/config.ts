import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';
import 'dotenv/config';

const envPath = path.resolve(process.cwd(), '.env');

export function getEnvValue(name: string): string {
  const fromEnv = (process.env[name] || '').trim();
  if (fromEnv) return fromEnv;
  try {
    if (fs.existsSync(envPath)) {
      const parsed = dotenv.parse(fs.readFileSync(envPath, 'utf-8'));
      const val = (parsed[name] || '').trim();
      if (val) return val;
    }
  } catch {
    // ignore .env read errors
  }
  return '';
}

function parseBoolEnv(name: string, fallback: boolean): boolean {
  const raw = getEnvValue(name);
  if (!raw) return fallback;
  return raw.toLowerCase() === 'true' || raw === '1';
}

function parseNumEnv(name: string, fallback: number, min: number, max: number): number {
  const raw = getEnvValue(name);
  if (!raw) return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, n));
}

export const settings = {
  orgName: process.env.ORG_NAME || 'Meridian Group',
  reportAddress: process.env.REPORT_ADDRESS || 'suspicious@meridian.example',
  appName: process.env.APP_NAME || 'Suspicious',
  appVersion: process.env.APP_VERSION || '2.4.0',
  secretKey: process.env.SECRET_KEY || 'dev-suspicious-secret-key-change-me',
  environment: process.env.ENVIRONMENT || process.env.NODE_ENV || 'development',

  get rateLimitEnabled(): boolean {
    return parseBoolEnv('RATE_LIMIT_ENABLED', true);
  },
  get rateLimitPerMinute(): number {
    return parseNumEnv('RATE_LIMIT_PER_MINUTE', 120, 10, 5000);
  },
  get rateLimitAiPerMinute(): number {
    return parseNumEnv('RATE_LIMIT_AI_PER_MINUTE', 40, 5, 1000);
  },
  maxUploadMb: 25,
  maxUploadBytes: 25 * 1024 * 1024,
  maxTextChars: 30_000,
  get fusionAlpha(): number {
    return parseNumEnv('FUSION_ALPHA', 0.8, 0.1, 0.95);
  },
  get hfUrlRepo(): string {
    return getEnvValue('HF_URL_REPO') || 'xynaxdev/ph5-url-distilbert';
  },
  get hfTextRepo(): string {
    return getEnvValue('HF_TEXT_REPO') || 'xynaxdev/ph5-text-bert';
  },
  get hfImageRepo(): string {
    return getEnvValue('HF_IMAGE_REPO') || 'xynaxdev/ph5-image-resnet50';
  },
  get preloadModels(): boolean {
    return parseBoolEnv('PRELOAD_MODELS', true);
  },
  get imgSize(): number {
    return parseNumEnv('IMG_SIZE', 224, 64, 1024);
  },
  get useOcr(): boolean {
    return parseBoolEnv('USE_OCR', true);
  },
  get useLlmIntent(): boolean {
    return parseBoolEnv('USE_LLM_INTENT', true);
  },
  get llmProvider(): string {
    return (getEnvValue('LLM_PROVIDER') || 'gemini').toLowerCase();
  },
  get geminiModel(): string {
    return getEnvValue('GEMINI_MODEL') || 'gemini-4-hydrogen';
  },
  get groqModel(): string {
    return getEnvValue('GROQ_MODEL') || 'qwen/qwen3.8-27b';
  },
  get groqBaseUrl(): string {
    return getEnvValue('GROQ_BASE_URL') || 'https://api.groq.com/openai/v1';
  },
  get openaiModel(): string {
    return getEnvValue('OPENAI_MODEL') || 'gpt-4o-mini';
  },
  get openrouterModel(): string {
    return getEnvValue('OPENROUTER_MODEL') || 'google/gemma-4-31b-it:free';
  },
  get llmMaxTokens(): number {
    return parseNumEnv('LLM_MAX_TOKENS', 700, 128, 4096);
  },
  get llmTemperature(): number {
    return parseNumEnv('LLM_TEMPERATURE', 0.2, 0, 1);
  },
  get vtApiKey(): string {
    return getEnvValue('VT_API_KEY') || getEnvValue('VIRUSTOTAL_API_KEY');
  },
  get abuseIpdbApiKey(): string {
    return getEnvValue('ABUSEIPDB_API_KEY');
  },
  get geminiApiKey(): string {
    return getEnvValue('GEMINI_API_KEY');
  },
  get openaiApiKey(): string {
    return getEnvValue('OPENAI_API_KEY');
  },
  get groqApiKey(): string {
    return getEnvValue('GROQ_API_KEY');
  },
  get openrouterApiKey(): string {
    return getEnvValue('OPENROUTER_API_KEY');
  },
  get ollamaEnabled(): boolean {
    return getEnvValue('OLLAMA_ENABLED').toLowerCase() === 'true';
  },
};

export function getSettings() {
  return settings;
}
