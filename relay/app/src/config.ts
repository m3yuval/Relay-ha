import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { AppError } from './errors.js';

export type LogLevel = 'debug' | 'info' | 'warn' | 'error';

export type Limits = {
  sendPerHour: number;
  pairPerHour: number;
  readPerMinute: number;
  registerPerHour: number;
  loginPerHour: number;
  findPerMinute: number;
  oauthRegisterPerHour: number;
  webhookTestPerHour: number;
};

export type Config = {
  dataDir: string;
  port: number;
  host: string;
  publicBaseUrl: string;
  allowPrivateWebhooks: boolean;
  logLevel: LogLevel;
  rpName: string;
  maxPendingMessages: number;
  cookieSecure: boolean;
  trustIngressHeader: boolean;
  openaiAppsChallenge: string;
  googleClientId: string;
  googleClientSecret: string;
  googleAutoApprove: boolean;
  googleAuthUrl: string;
  googleTokenUrl: string;
  googleJwksUrl: string;
  webhookRetryBaseMs: number;
  webhookPollMs: number;
  webhookMaxAttempts: number;
  limits: Limits;
  captureLog?: (line: string) => void;
  googleHttp?: (url: string, init?: RequestInit) => Promise<Response>;
};

export const GOOGLE_AUTH_URL = 'https://accounts.google.com/o/oauth2/v2/auth';
export const GOOGLE_TOKEN_URL = 'https://oauth2.googleapis.com/token';
export const GOOGLE_JWKS_URL = 'https://www.googleapis.com/oauth2/v3/certs';

export function googleSsoEnabled(config: Pick<Config, 'googleClientId' | 'googleClientSecret'>): boolean {
  return config.googleClientId.length > 0 && config.googleClientSecret.length > 0;
}

const DEFAULT_LIMITS: Limits = {
  sendPerHour: 60,
  pairPerHour: 30,
  readPerMinute: 120,
  registerPerHour: 10,
  loginPerHour: 30,
  findPerMinute: 60,
  oauthRegisterPerHour: 30,
  webhookTestPerHour: 10,
};

export function defaultLimits(): Limits {
  return { ...DEFAULT_LIMITS };
}

export function normalizePublicBase(value: string): string {
  const trimmed = value.trim();
  if (!trimmed) return '';
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    throw new AppError(500, 'invalid_config', 'public_base_url must be an https origin.');
  }
  const local = url.hostname === 'localhost' || url.hostname === '127.0.0.1';
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) {
    throw new AppError(500, 'invalid_config', 'public_base_url must be an https origin.');
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new AppError(500, 'invalid_config', 'public_base_url must be an origin without credentials or a query.');
  }
  if (url.pathname !== '/' && url.pathname !== '') {
    throw new AppError(500, 'invalid_config', 'public_base_url must not include a path.');
  }
  return url.origin;
}

function parseBool(value: unknown, fallback: boolean): boolean {
  if (typeof value === 'boolean') return value;
  if (value === 'true' || value === '1') return true;
  if (value === 'false' || value === '0') return false;
  return fallback;
}

function parseLogLevel(value: unknown): LogLevel {
  if (value === 'warning') return 'warn';
  if (value === 'debug' || value === 'info' || value === 'warn' || value === 'error') return value;
  return 'info';
}

function parseIntIn(value: unknown, fallback: number, min: number, max: number): number {
  const number = typeof value === 'number' ? value : typeof value === 'string' ? Number(value) : Number.NaN;
  if (!Number.isInteger(number) || number < min || number > max) return fallback;
  return number;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const dataDir = env.DATA_DIR?.trim() || (existsSync('/data') ? '/data' : join(process.cwd(), 'data'));
  const optionsPath = env.RELAY_OPTIONS_PATH?.trim() || join(dataDir, 'options.json');
  let options: Record<string, unknown> = {};
  if (existsSync(optionsPath)) {
    try {
      const parsed = JSON.parse(readFileSync(optionsPath, 'utf8')) as unknown;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) options = parsed as Record<string, unknown>;
    } catch {
      throw new AppError(500, 'invalid_config', 'options.json is not valid JSON.');
    }
  }
  const pick = (key: string): unknown => (env[envName(key)] !== undefined ? env[envName(key)] : options[key]);
  const publicBase = typeof pick('public_base_url') === 'string' ? (pick('public_base_url') as string) : '';
  const rpNameRaw = typeof pick('rp_name') === 'string' ? (pick('rp_name') as string).trim() : 'Relay';
  if (rpNameRaw.length < 1 || rpNameRaw.length > 64) {
    throw new AppError(500, 'invalid_config', 'rp_name must be 1 to 64 characters.');
  }
  const challengeRaw = pick('openai_apps_challenge');
  const openaiAppsChallenge = typeof challengeRaw === 'string' ? challengeRaw.trim() : '';
  const googleIdRaw = pick('google_client_id');
  const googleSecretRaw = pick('google_client_secret');
  return {
    dataDir,
    port: parseIntIn(env.PORT, 8787, 1, 65535),
    host: env.HOST?.trim() || '0.0.0.0',
    publicBaseUrl: normalizePublicBase(publicBase),
    allowPrivateWebhooks: parseBool(pick('allow_private_webhooks'), false),
    logLevel: parseLogLevel(pick('log_level')),
    rpName: rpNameRaw,
    maxPendingMessages: parseIntIn(pick('max_pending_messages'), 3, 1, 50),
    cookieSecure: parseBool(pick('cookie_secure'), true),
    trustIngressHeader: parseBool(pick('trust_ingress_header'), true),
    openaiAppsChallenge,
    googleClientId: typeof googleIdRaw === 'string' ? googleIdRaw.trim() : '',
    googleClientSecret: typeof googleSecretRaw === 'string' ? googleSecretRaw.trim() : '',
    googleAutoApprove: parseBool(pick('google_auto_approve'), true),
    googleAuthUrl: env.RELAY_GOOGLE_AUTH_URL?.trim() || GOOGLE_AUTH_URL,
    googleTokenUrl: env.RELAY_GOOGLE_TOKEN_URL?.trim() || GOOGLE_TOKEN_URL,
    googleJwksUrl: env.RELAY_GOOGLE_JWKS_URL?.trim() || GOOGLE_JWKS_URL,
    webhookRetryBaseMs: parseIntIn(env.RELAY_WEBHOOK_RETRY_BASE_MS, 1000, 10, 60_000),
    webhookPollMs: parseIntIn(env.RELAY_WEBHOOK_POLL_MS, 1000, 10, 60_000),
    webhookMaxAttempts: parseIntIn(env.RELAY_WEBHOOK_MAX_ATTEMPTS, 5, 1, 10),
    limits: defaultLimits(),
  };
}

function envName(option: string): string {
  const map: Record<string, string> = {
    public_base_url: 'PUBLIC_BASE_URL',
    allow_private_webhooks: 'ALLOW_PRIVATE_WEBHOOKS',
    log_level: 'LOG_LEVEL',
    rp_name: 'RP_NAME',
    max_pending_messages: 'MAX_PENDING_MESSAGES',
    cookie_secure: 'COOKIE_SECURE',
    trust_ingress_header: 'TRUST_INGRESS_HEADER',
    openai_apps_challenge: 'RELAY_OPENAI_APPS_CHALLENGE',
    google_client_id: 'RELAY_GOOGLE_CLIENT_ID',
    google_client_secret: 'RELAY_GOOGLE_CLIENT_SECRET',
    google_auto_approve: 'RELAY_GOOGLE_AUTO_APPROVE',
  };
  return map[option] ?? option;
}

export function defineConfig(partial: Partial<Config> & Pick<Config, 'dataDir'>): Config {
  const base = loadConfig({ DATA_DIR: partial.dataDir, HOST: '127.0.0.1' });
  return {
    ...base,
    ...partial,
    limits: { ...base.limits, ...partial.limits },
    publicBaseUrl: partial.publicBaseUrl !== undefined ? normalizePublicBase(partial.publicBaseUrl) : base.publicBaseUrl,
    openaiAppsChallenge:
      partial.openaiAppsChallenge !== undefined ? partial.openaiAppsChallenge.trim() : base.openaiAppsChallenge,
    googleClientId: partial.googleClientId !== undefined ? partial.googleClientId.trim() : base.googleClientId,
    googleClientSecret: partial.googleClientSecret !== undefined ? partial.googleClientSecret.trim() : base.googleClientSecret,
    googleAutoApprove: partial.googleAutoApprove !== undefined ? partial.googleAutoApprove : base.googleAutoApprove,
    googleAuthUrl: partial.googleAuthUrl !== undefined ? partial.googleAuthUrl.trim() || GOOGLE_AUTH_URL : base.googleAuthUrl,
    googleTokenUrl: partial.googleTokenUrl !== undefined ? partial.googleTokenUrl.trim() || GOOGLE_TOKEN_URL : base.googleTokenUrl,
    googleJwksUrl: partial.googleJwksUrl !== undefined ? partial.googleJwksUrl.trim() || GOOGLE_JWKS_URL : base.googleJwksUrl,
  };
}
