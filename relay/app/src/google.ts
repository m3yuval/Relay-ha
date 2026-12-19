import { createHash, createPublicKey, randomBytes, verify as verifySignature } from 'node:crypto';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { audit } from './audit.js';
import { createSession, type SessionUser } from './auth.js';
import { googleSsoEnabled } from './config.js';
import type { Ctx } from './context.js';
import { all, get, maybeText, run, text, transaction } from './db.js';
import { AppError } from './errors.js';
import { newId, safeEqual } from './ids.js';
import { issuer, safeRelativePath, setSessionCookie, uiBase } from './origin.js';
import { clientKey, consume } from './rate.js';
import { normalizeDisplayName, normalizeEmail, normalizeHandle } from './validate.js';

const STATE_TTL = 10 * 60 * 1000;
const GOOGLE_ISSUERS = new Set(['https://accounts.google.com', 'accounts.google.com']);

type GoogleProfile = {
  sub: string;
  email: string;
  displayName: string;
};

type IdClaims = {
  iss?: unknown;
  aud?: unknown;
  nonce?: unknown;
  exp?: unknown;
  sub?: unknown;
  email?: unknown;
  email_verified?: unknown;
  name?: unknown;
};

export function googleEnabled(ctx: Ctx): boolean {
  return googleSsoEnabled(ctx.config);
}

export async function startGoogleLogin(ctx: Ctx, req: FastifyRequest, reply: FastifyReply): Promise<FastifyReply> {
  if (!googleEnabled(ctx)) throw new AppError(404, 'not_found', 'Not found.');
  if (!consume(ctx, `login:${clientKey(req.ip)}`, ctx.config.limits.loginPerHour, 60 * 60 * 1000)) {
    throw new AppError(429, 'rate_limited', 'Too many sign-in attempts.');
  }
  const query = req.query as Record<string, unknown>;
  const requested = typeof query.next === 'string' ? query.next : typeof query.return === 'string' ? query.return : undefined;
  let next = '/app';
  if (requested !== undefined && requested !== '') {
    const safe = safeRelativePath(requested);
    if (!safe) throw new AppError(400, 'invalid_next', 'The next path is not allowed.');
    next = safe;
  }
  cleanupStates(ctx);
  const state = randomToken();
  const nonce = randomToken();
  const verifier = randomToken();
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  const now = Date.now();
  run(
    ctx.db,
    `INSERT INTO google_oauth_states (state, nonce, code_verifier, next_path, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?)`,
    state,
    nonce,
    verifier,
    next,
    now + STATE_TTL,
    now,
  );
  const redirectUri = `${publicOrigin(ctx, req)}/api/auth/google/callback`;
  const target = new URL(ctx.config.googleAuthUrl);
  target.searchParams.set('client_id', ctx.config.googleClientId);
  target.searchParams.set('redirect_uri', redirectUri);
  target.searchParams.set('response_type', 'code');
  target.searchParams.set('scope', 'openid email profile');
  target.searchParams.set('state', state);
  target.searchParams.set('nonce', nonce);
  target.searchParams.set('code_challenge', challenge);
  target.searchParams.set('code_challenge_method', 'S256');
  target.searchParams.set('prompt', 'select_account');
  return reply.redirect(target.toString());
}

export async function finishGoogleLogin(ctx: Ctx, req: FastifyRequest, reply: FastifyReply): Promise<FastifyReply> {
  if (!googleEnabled(ctx)) throw new AppError(404, 'not_found', 'Not found.');
  const query = req.query as Record<string, unknown>;
  const login = (params: string) => reply.redirect(`${uiBase(req, ctx.config)}/login${params}`);
  if (typeof query.error === 'string' && query.error) {
    return login('?error=google_denied');
  }
  const state = typeof query.state === 'string' ? query.state : '';
  const code = typeof query.code === 'string' ? query.code : '';
  const stored = takeState(ctx, state);
  if (!stored || !code) return login('?error=google_failed');
  let profile: GoogleProfile;
  try {
    profile = await exchangeGoogleCode(ctx, req, code, stored.codeVerifier, stored.nonce);
  } catch (error) {
    ctx.log.warn({ reason: error instanceof Error ? error.name : 'google_exchange' }, 'google sign-in failed');
    return login('?error=google_failed');
  }
  const existing = findByGoogleSub(ctx, profile.sub);
  if (existing) {
    return completeGoogleSignIn(ctx, req, reply, existing, stored.nextPath);
  }
  const matches = findUsersForGoogleEmail(ctx, profile.email);
  if (matches.length > 1) return login('?error=google_email');
  if (matches.length === 1) {
    const linked = linkGoogleIdentity(ctx, matches[0]!.id, profile);
    if (linked === 'conflict') return login('?error=google_linked');
    if (!linked) return login('?error=google_failed');
    return completeGoogleSignIn(ctx, req, reply, linked, stored.nextPath);
  }
  let created: SessionUser;
  try {
    created = insertGoogleUser(ctx, profile);
  } catch (error) {
    ctx.log.warn({ reason: error instanceof Error ? error.name : 'google_create' }, 'google account create failed');
    return login('?error=google_failed');
  }
  return completeGoogleSignIn(ctx, req, reply, created, stored.nextPath);
}

function completeGoogleSignIn(
  ctx: Ctx,
  req: FastifyRequest,
  reply: FastifyReply,
  user: SessionUser,
  nextPath: string,
): FastifyReply {
  const login = (params: string) => reply.redirect(`${uiBase(req, ctx.config)}/login${params}`);
  if (user.status === 'pending_approval') return login(pendingQuery(nextPath));
  if (user.status !== 'active') return login('?error=google_disabled');
  const token = createSession(ctx, user.id);
  setSessionCookie(reply, req, ctx.config, token);
  audit(ctx.db, {
    actorType: 'user',
    actorId: user.id,
    targetType: 'user',
    targetId: user.id,
    eventType: 'session.created',
    status: 'ok',
    meta: { method: 'google' },
  });
  return reply.redirect(`${uiBase(req, ctx.config)}${nextPath}`);
}

export function usernameFromEmail(email: string): string {
  const local = (email.split('@')[0] ?? '').toLowerCase();
  let cleaned = local.replace(/[^a-z0-9_-]/g, '').replace(/^[_-]+/, '').replace(/[_-]+$/, '');
  if (cleaned.length < 2) cleaned = `user${cleaned}`.replace(/[^a-z0-9]/g, '') || 'user';
  if (!/^[a-z0-9]/.test(cleaned)) cleaned = `u${cleaned}`;
  if (!/[a-z0-9]$/.test(cleaned)) cleaned = `${cleaned}0`;
  cleaned = cleaned.slice(0, 32);
  if (!/[a-z0-9]$/.test(cleaned)) cleaned = `${cleaned.slice(0, 31)}0`;
  return normalizeHandle(cleaned) ?? 'user';
}

async function exchangeGoogleCode(
  ctx: Ctx,
  req: FastifyRequest,
  code: string,
  verifier: string,
  nonce: string,
): Promise<GoogleProfile> {
  const redirectUri = `${publicOrigin(ctx, req)}/api/auth/google/callback`;
  const body = new URLSearchParams({
    code,
    client_id: ctx.config.googleClientId,
    client_secret: ctx.config.googleClientSecret,
    redirect_uri: redirectUri,
    grant_type: 'authorization_code',
    code_verifier: verifier,
  });
  const response = await googleFetch(ctx, ctx.config.googleTokenUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
    body,
  });
  if (!response.ok) throw new Error('token_exchange_failed');
  const payload = (await response.json()) as { id_token?: unknown };
  if (typeof payload.id_token !== 'string' || !payload.id_token) throw new Error('id_token_missing');
  const claims = await verifyGoogleIdToken(ctx, payload.id_token);
  if (!GOOGLE_ISSUERS.has(String(claims.iss ?? ''))) throw new Error('bad_iss');
  if (!audienceMatches(claims.aud, ctx.config.googleClientId)) throw new Error('bad_aud');
  if (typeof claims.nonce !== 'string' || !safeEqual(claims.nonce, nonce)) throw new Error('bad_nonce');
  const exp = typeof claims.exp === 'number' ? claims.exp : typeof claims.exp === 'string' ? Number(claims.exp) : Number.NaN;
  if (!Number.isFinite(exp) || exp * 1000 <= Date.now()) throw new Error('bad_exp');
  if (typeof claims.sub !== 'string' || !claims.sub.trim()) throw new Error('bad_sub');
  if (claims.email_verified !== true) throw new Error('email_unverified');
  const email = typeof claims.email === 'string' ? normalizeEmail(claims.email) : undefined;
  if (!email) throw new Error('bad_email');
  const named = typeof claims.name === 'string' ? normalizeDisplayName(claims.name) : undefined;
  return {
    sub: claims.sub.trim(),
    email,
    displayName: named ?? usernameFromEmail(email),
  };
}

async function verifyGoogleIdToken(ctx: Ctx, token: string): Promise<IdClaims> {
  const parts = token.split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) throw new Error('bad_jwt');
  const header = parseJson(parts[0]);
  const payload = parseJson(parts[1]);
  if (!header || !payload) throw new Error('bad_jwt');
  if (header.alg !== 'RS256') throw new Error('bad_alg');
  const jwksResponse = await googleFetch(ctx, ctx.config.googleJwksUrl, { method: 'GET', headers: { accept: 'application/json' } });
  if (!jwksResponse.ok) throw new Error('jwks_failed');
  const jwks = (await jwksResponse.json()) as { keys?: unknown };
  const keys = Array.isArray(jwks.keys) ? jwks.keys : [];
  const kid = typeof header.kid === 'string' ? header.kid : '';
  const candidates = keys.filter((key) => key && typeof key === 'object') as Record<string, unknown>[];
  const matched = kid ? candidates.filter((key) => key.kid === kid) : candidates;
  const signingInput = `${parts[0]}.${parts[1]}`;
  const signature = Buffer.from(parts[2], 'base64url');
  let verified = false;
  for (const jwk of matched.length > 0 ? matched : candidates) {
    try {
      const key = createPublicKey({ key: jwk, format: 'jwk' });
      if (verifySignature('RSA-SHA256', Buffer.from(signingInput), key, signature)) {
        verified = true;
        break;
      }
    } catch {
      /* try the next key */
    }
  }
  if (!verified) throw new Error('bad_sig');
  return payload as IdClaims;
}

function insertGoogleUser(ctx: Ctx, profile: GoogleProfile): SessionUser {
  const userId = newId('usr');
  const now = Date.now();
  return transaction(ctx.db, () => {
    const count = get(ctx.db, 'SELECT COUNT(*) AS n FROM users');
    const first = !count || Number(count.n) === 0;
    const role = first ? 'admin' : 'user';
    const status = first || ctx.config.googleAutoApprove ? 'active' : 'pending_approval';
    const handle = uniqueHandle(ctx, usernameFromEmail(profile.email));
    run(
      ctx.db,
      `INSERT INTO users (
         id, handle, email, display_name, role, status, password_hash, must_change_password,
         google_sub, google_email, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, ?, NULL, 0, ?, ?, ?, ?)`,
      userId,
      handle,
      profile.email,
      profile.displayName,
      role,
      status,
      profile.sub,
      profile.email,
      now,
      now,
    );
    audit(ctx.db, {
      actorType: 'user',
      actorId: userId,
      targetType: 'user',
      targetId: userId,
      eventType: 'user.registered',
      status,
      meta: { role, method: 'google' },
    });
    return {
      id: userId,
      handle,
      email: profile.email,
      displayName: profile.displayName,
      role,
      status,
      hasPassword: false,
      hasGoogle: true,
      googleEmail: profile.email,
      mustChangePassword: false,
    };
  });
}

function uniqueHandle(ctx: Ctx, base: string): string {
  for (let n = 0; n < 1000; n += 1) {
    const candidate = n === 0 ? base : suffixedHandle(base, n + 1);
    if (normalizeHandle(candidate) && !get(ctx.db, 'SELECT id FROM users WHERE handle = ?', candidate)) return candidate;
  }
  throw new Error('handle_exhausted');
}

function suffixedHandle(base: string, n: number): string {
  const suffix = String(n);
  let stem = base.slice(0, Math.max(1, 32 - suffix.length)).replace(/[_-]+$/, '');
  if (!stem) stem = 'user';
  let value = `${stem}${suffix}`;
  if (!/^[a-z0-9]/.test(value)) value = `u${value}`.slice(0, 32);
  if (!/[a-z0-9]$/.test(value)) value = `${value.slice(0, 31)}0`;
  return value;
}

function findByGoogleSub(ctx: Ctx, sub: string): SessionUser | undefined {
  const row = get(ctx.db, 'SELECT * FROM users WHERE google_sub = ?', sub);
  if (!row) return undefined;
  return mapGoogleUser(row);
}

function findUsersForGoogleEmail(ctx: Ctx, email: string): SessionUser[] {
  const rows = all(
    ctx.db,
    `SELECT * FROM users
     WHERE email = ? COLLATE NOCASE
        OR (google_email IS NOT NULL AND google_email = ? COLLATE NOCASE)
        OR handle = ? COLLATE NOCASE`,
    email,
    email,
    email,
  );
  const seen = new Set<string>();
  const users: SessionUser[] = [];
  for (const row of rows) {
    const id = text(row, 'id');
    if (seen.has(id)) continue;
    seen.add(id);
    users.push(mapGoogleUser(row));
  }
  return users;
}

function linkGoogleIdentity(ctx: Ctx, userId: string, profile: GoogleProfile): SessionUser | 'conflict' | undefined {
  try {
    return transaction(ctx.db, () => {
      const row = get(ctx.db, 'SELECT * FROM users WHERE id = ?', userId);
      if (!row) return undefined;
      const currentSub = maybeText(row, 'google_sub');
      if (currentSub && currentSub !== profile.sub) return 'conflict';
      const taken = get(ctx.db, 'SELECT id FROM users WHERE google_sub = ? AND id != ?', profile.sub, userId);
      if (taken) return 'conflict';
      const currentEmail = text(row, 'email').trim();
      const currentName = text(row, 'display_name').trim();
      const nextEmail = currentEmail || profile.email;
      const nextName = currentName || profile.displayName;
      run(
        ctx.db,
        `UPDATE users
         SET google_sub = ?, google_email = ?, email = ?, display_name = ?, updated_at = ?
         WHERE id = ? AND (google_sub IS NULL OR google_sub = ?)`,
        profile.sub,
        profile.email,
        nextEmail,
        nextName,
        Date.now(),
        userId,
        profile.sub,
      );
      const updated = get(ctx.db, 'SELECT * FROM users WHERE id = ?', userId);
      if (!updated || maybeText(updated, 'google_sub') !== profile.sub) return 'conflict';
      if (!currentSub) {
        audit(ctx.db, {
          actorType: 'user',
          actorId: userId,
          targetType: 'user',
          targetId: userId,
          eventType: 'google.linked',
          status: 'ok',
          meta: { method: 'google' },
        });
      }
      return mapGoogleUser(updated);
    });
  } catch (error) {
    if (String(error).includes('UNIQUE')) return 'conflict';
    throw error;
  }
}

function mapGoogleUser(row: Record<string, import('node:sqlite').SQLOutputValue>): SessionUser {
  return {
    id: text(row, 'id'),
    handle: text(row, 'handle'),
    email: text(row, 'email'),
    displayName: text(row, 'display_name'),
    role: text(row, 'role') === 'admin' ? 'admin' : 'user',
    status: text(row, 'status'),
    hasPassword: maybeText(row, 'password_hash') !== null,
    hasGoogle: maybeText(row, 'google_sub') !== null,
    googleEmail: maybeText(row, 'google_email'),
    mustChangePassword: Number(row.must_change_password) === 1,
  };
}

function takeState(ctx: Ctx, state: string): { nonce: string; codeVerifier: string; nextPath: string } | undefined {
  if (!state) return undefined;
  const row = get(ctx.db, 'SELECT nonce, code_verifier, next_path, expires_at FROM google_oauth_states WHERE state = ?', state);
  if (!row) return undefined;
  run(ctx.db, 'DELETE FROM google_oauth_states WHERE state = ?', state);
  if (Number(row.expires_at) < Date.now()) return undefined;
  const next = safeRelativePath(text(row, 'next_path')) ?? '/app';
  return { nonce: text(row, 'nonce'), codeVerifier: text(row, 'code_verifier'), nextPath: next };
}

function cleanupStates(ctx: Ctx): void {
  run(ctx.db, 'DELETE FROM google_oauth_states WHERE expires_at < ?', Date.now());
}

function publicOrigin(ctx: Ctx, req: FastifyRequest): string {
  return ctx.config.publicBaseUrl || issuer(ctx.config, req);
}

function pendingQuery(nextPath: string): string {
  const params = new URLSearchParams({ pending: '1' });
  if (nextPath && nextPath !== '/app') params.set('next', nextPath);
  return `?${params.toString()}`;
}

function audienceMatches(aud: unknown, clientId: string): boolean {
  if (typeof aud === 'string') return aud === clientId;
  return Array.isArray(aud) && aud.includes(clientId);
}

function parseJson(part: string): Record<string, unknown> | undefined {
  try {
    const parsed = JSON.parse(Buffer.from(part, 'base64url').toString('utf8')) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return undefined;
    return parsed as Record<string, unknown>;
  } catch {
    return undefined;
  }
}

function googleFetch(ctx: Ctx, url: string, init?: RequestInit): Promise<Response> {
  const http = ctx.config.googleHttp ?? fetch;
  return http(url, init);
}

function randomToken(): string {
  return randomBytes(32).toString('base64url');
}
