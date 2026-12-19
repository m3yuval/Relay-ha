import type { FastifyReply, FastifyRequest } from 'fastify';
import type { Config } from './config.js';
import { AppError } from './errors.js';

export const SESSION_COOKIE = 'relay_session';

export function header(req: FastifyRequest, name: string): string | undefined {
  const value = req.headers[name];
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

export function clientIp(req: FastifyRequest): string {
  return req.ip || 'unknown';
}

export function trustedIngressPath(req: FastifyRequest, config: Config): string | undefined {
  if (!config.trustIngressHeader) return undefined;
  const raw = header(req, 'x-ingress-path');
  if (!raw || !/^\/[A-Za-z0-9/_.-]{0,200}$/.test(raw)) return undefined;
  return raw.replace(/\/$/, '') || '/';
}

export function cookiePath(req: FastifyRequest, config: Config): string {
  return trustedIngressPath(req, config) ?? '/';
}

export function requestOrigin(req: FastifyRequest): string | undefined {
  const forwarded = header(req, 'x-forwarded-proto')?.split(',')[0]?.trim();
  const host = header(req, 'x-forwarded-host')?.split(',')[0]?.trim() ?? header(req, 'host');
  if (!host) return undefined;
  try {
    return new URL(`${forwarded || 'http'}://${host}`).origin;
  } catch {
    return undefined;
  }
}

export function isLocalhostHost(hostname: string): boolean {
  return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '::1';
}

export function originAllowed(origin: string, req: FastifyRequest, config: Config): boolean {
  let url: URL;
  try {
    url = new URL(origin);
  } catch {
    return false;
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return false;
  if (url.protocol === 'http:' && !isLocalhostHost(url.hostname)) return false;
  if (config.publicBaseUrl && url.origin === config.publicBaseUrl) return true;
  if (trustedIngressPath(req, config) && (url.protocol === 'https:' || isLocalhostHost(url.hostname))) return true;
  if (!config.publicBaseUrl && isLocalhostHost(url.hostname)) return true;
  if (!config.publicBaseUrl && url.protocol === 'https:' && requestOrigin(req) === url.origin) return true;
  return false;
}

// Same-origin HTML form posts. Chrome sends Origin: null for those posts after
// a cross-site navigation when the page used Referrer-Policy: no-referrer.
// Sec-Fetch-Site is a forbidden header, so a browser cannot claim same-origin
// on a cross-site post. Callers still require the SameSite session cookie and
// a single-use request id. POST /mcp and passkeys stay on originAllowed.
export function formOriginAllowed(req: FastifyRequest, config: Config): boolean {
  const origin = header(req, 'origin');
  const site = header(req, 'sec-fetch-site');
  if (origin === undefined) return site !== 'cross-site';
  if (origin === 'null') return site === 'same-origin' || site === 'none' || site === undefined;
  return originAllowed(origin, req, config);
}

export function resolveWebAuthn(req: FastifyRequest, config: Config): { origin: string; rpId: string } {
  const candidate = header(req, 'origin') ?? requestOrigin(req);
  if (!candidate || !originAllowed(candidate, req, config)) {
    throw new AppError(400, 'origin_not_allowed', 'This origin is not allowed for passkeys.');
  }
  const url = new URL(candidate);
  if (url.protocol !== 'https:' && !isLocalhostHost(url.hostname)) {
    throw new AppError(400, 'https_required', 'Passkeys require HTTPS.');
  }
  return { origin: url.origin, rpId: url.hostname };
}

export function uiBase(req: FastifyRequest, config: Config): string {
  return trustedIngressPath(req, config) ?? '';
}

export function issuer(config: Config, req: FastifyRequest): string {
  if (config.publicBaseUrl) return config.publicBaseUrl;
  return requestOrigin(req) ?? `http://${header(req, 'host') ?? 'localhost'}`;
}

export function canonicalResource(config: Config, req: FastifyRequest): string {
  return `${issuer(config, req)}/mcp`;
}

export function setSessionCookie(reply: FastifyReply, req: FastifyRequest, config: Config, token: string): void {
  reply.setCookie(SESSION_COOKIE, token, {
    httpOnly: true,
    secure: config.cookieSecure,
    sameSite: 'lax',
    path: cookiePath(req, config),
    maxAge: 14 * 24 * 60 * 60,
  });
}

export function clearSessionCookie(reply: FastifyReply, req: FastifyRequest, config: Config): void {
  reply.clearCookie(SESSION_COOKIE, {
    httpOnly: true,
    secure: config.cookieSecure,
    sameSite: 'lax',
    path: cookiePath(req, config),
  });
}

export function readSessionToken(req: FastifyRequest): string | undefined {
  const token = req.cookies[SESSION_COOKIE];
  return typeof token === 'string' && token.startsWith('rly_s_') ? token : undefined;
}

export function safeNext(value: string | undefined): string {
  if (!value || value.length > 2000) return '/app';
  if (!value.startsWith('/') || value.startsWith('//') || value.includes('\\') || /[\r\n]/.test(value)) return '/app';
  const path = value.split('?')[0] ?? '';
  if (path === '/' || path === '/app' || path === '/onboarding' || path.startsWith('/oauth/')) return value;
  return '/app';
}

export function safeRelativePath(value: string | undefined): string | undefined {
  if (!value || value.length > 2000) return undefined;
  if (!value.startsWith('/') || value.startsWith('//')) return undefined;
  if (value.includes('\\') || /[\r\n\0]/.test(value)) return undefined;
  if (value.includes('://')) return undefined;
  try {
    const url = new URL(value, 'http://relay.local');
    if (url.origin !== 'http://relay.local') return undefined;
    if (url.username || url.password) return undefined;
    return `${url.pathname}${url.search}${url.hash}`;
  } catch {
    return undefined;
  }
}

export function wantsJson(req: FastifyRequest): boolean {
  const accept = header(req, 'accept') ?? '';
  return accept.includes('application/json');
}
