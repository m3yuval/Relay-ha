import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from '@simplewebauthn/server';
import type { FastifyRequest } from 'fastify';
import { audit } from './audit.js';
import type { Ctx } from './context.js';
import { all, blob, get, int, maybeText, run, text, transaction } from './db.js';
import { AppError } from './errors.js';
import { iso, newId, newToken, sha256Hex } from './ids.js';
import { resolveWebAuthn } from './origin.js';
import {
  hashPassword,
  MAX_LOGIN_PASSWORD_LENGTH,
  MAX_NEW_PASSWORD_LENGTH,
  MIN_NEW_PASSWORD_LENGTH,
  verifyPassword,
} from './password.js';
import { clientKey, consume } from './rate.js';
import { normalizeDisplayName, normalizeEmail, normalizeHandle } from './validate.js';

export type SessionUser = {
  id: string;
  handle: string;
  email: string;
  displayName: string;
  role: 'admin' | 'user';
  status: string;
  hasPassword: boolean;
  hasGoogle: boolean;
  googleEmail: string | null;
  mustChangePassword: boolean;
};

const CHALLENGE_TTL = 5 * 60 * 1000;
const SESSION_TTL = 14 * 24 * 60 * 60 * 1000;

function cleanupChallenges(ctx: Ctx): void {
  run(ctx.db, 'DELETE FROM webauthn_challenges WHERE expires_at < ?', Date.now());
}

export function needsAdmin(ctx: Ctx): boolean {
  const row = get(ctx.db, 'SELECT COUNT(*) AS n FROM users');
  return !row || Number(row.n) === 0;
}

export async function registrationOptions(
  ctx: Ctx,
  req: FastifyRequest,
  input: { handle: string; email: string; displayName: string },
): Promise<{ challengeId: string; publicKey: Awaited<ReturnType<typeof generateRegistrationOptions>> }> {
  if (!consume(ctx, `register:${clientKey(req.ip)}`, ctx.config.limits.registerPerHour, 60 * 60 * 1000)) {
    throw new AppError(429, 'rate_limited', 'Too many registration attempts.');
  }
  const handle = normalizeHandle(input.handle);
  const email = normalizeEmail(input.email);
  const displayName = normalizeDisplayName(input.displayName);
  if (!handle || !email || !displayName) throw new AppError(400, 'invalid_account', 'Username, email, or display name is invalid.');
  if (get(ctx.db, 'SELECT id FROM users WHERE handle = ?', handle)) throw new AppError(409, 'handle_taken', 'That username is already registered.');
  if (get(ctx.db, 'SELECT id FROM users WHERE email = ?', email)) throw new AppError(409, 'email_taken', 'That email is already registered.');
  const { origin, rpId } = resolveWebAuthn(req, ctx.config);
  const userId = newId('usr');
  const options = await generateRegistrationOptions({
    rpName: ctx.config.rpName,
    rpID: rpId,
    userName: email,
    userID: Buffer.from(userId),
    userDisplayName: displayName,
    attestationType: 'none',
    authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
  });
  cleanupChallenges(ctx);
  const challengeId = newId('wac');
  run(
    ctx.db,
    `INSERT INTO webauthn_challenges (id, user_id, purpose, challenge, rp_id, origin, payload_json, expires_at, created_at)
     VALUES (?, NULL, 'register', ?, ?, ?, ?, ?, ?)`,
    challengeId,
    options.challenge,
    rpId,
    origin,
    JSON.stringify({ userId, handle, email, displayName }),
    Date.now() + CHALLENGE_TTL,
    Date.now(),
  );
  return { challengeId, publicKey: options };
}

export async function registrationVerify(
  ctx: Ctx,
  _req: FastifyRequest,
  challengeId: string,
  credential: RegistrationResponseJSON,
): Promise<{ user: SessionUser; sessionToken?: string }> {
  const row = takeChallenge(ctx, challengeId, 'register');
  if (!row) throw new AppError(400, 'challenge_expired', 'Registration expired. Start again.');
  const payload = JSON.parse(text(row, 'payload_json')) as {
    userId: string;
    handle: string;
    email: string;
    displayName: string;
  };
  let verified;
  try {
    verified = await verifyRegistrationResponse({
      response: credential,
      expectedChallenge: text(row, 'challenge'),
      expectedOrigin: text(row, 'origin'),
      expectedRPID: text(row, 'rp_id'),
      requireUserVerification: true,
    });
  } catch (error) {
    throw passkeyFailed(ctx, 'verification_error', error);
  }
  if (!verified.verified) throw passkeyFailed(ctx, 'verified_false');
  const info = verified.registrationInfo;
  const now = Date.now();
  let created: { role: 'admin' | 'user'; status: string };
  try {
    created = transaction(ctx.db, () => {
    const count = get(ctx.db, 'SELECT COUNT(*) AS n FROM users');
    const first = !count || Number(count.n) === 0;
    const role = first ? 'admin' : 'user';
    const status = first ? 'active' : 'pending_approval';
    run(
      ctx.db,
      `INSERT INTO users (id, handle, email, display_name, role, status, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      payload.userId,
      payload.handle,
      payload.email,
      payload.displayName,
      role,
      status,
      now,
      now,
    );
    run(
      ctx.db,
      `INSERT INTO webauthn_credentials (
        id, user_id, credential_id, public_key, counter, transports, rp_id, device_type, backed_up, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      newId('wcr'),
      payload.userId,
      info.credential.id,
      Buffer.from(info.credential.publicKey),
      info.credential.counter,
      credential.response.transports?.join(',') ?? null,
      text(row, 'rp_id'),
      info.credentialDeviceType,
      info.credentialBackedUp ? 1 : 0,
      now,
    );
    audit(ctx.db, {
      actorType: 'user',
      actorId: payload.userId,
      targetType: 'user',
      targetId: payload.userId,
      eventType: 'user.registered',
      status,
      meta: { role },
    });
    return { role: role as 'admin' | 'user', status };
  });
  } catch (error) {
    if (String(error).includes('UNIQUE')) {
      throw new AppError(409, 'handle_taken', 'That username or email is already registered.');
    }
    throw error;
  }
  const user: SessionUser = {
    id: payload.userId,
    handle: payload.handle,
    email: payload.email,
    displayName: payload.displayName,
    role: created.role,
    status: created.status,
    hasPassword: false,
    hasGoogle: false,
    googleEmail: null,
    mustChangePassword: false,
  };
  if (created.status !== 'active') return { user };
  const sessionToken = createSession(ctx, user.id);
  audit(ctx.db, {
    actorType: 'user',
    actorId: user.id,
    targetType: 'user',
    targetId: user.id,
    eventType: 'session.created',
    status: 'ok',
  });
  return { user, sessionToken };
}

export async function loginOptions(
  ctx: Ctx,
  req: FastifyRequest,
  account: string,
): Promise<{ challengeId: string; publicKey: Awaited<ReturnType<typeof generateAuthenticationOptions>> }> {
  if (!consume(ctx, `login:${clientKey(req.ip)}`, ctx.config.limits.loginPerHour, 60 * 60 * 1000)) {
    throw new AppError(429, 'rate_limited', 'Too many sign-in attempts.');
  }
  const user = findUserByAccount(ctx, account);
  if (!user) throw new AppError(404, 'unknown_account', 'No account matches that username or email.');
  if (user.status === 'disabled' || user.status === 'rejected') {
    throw new AppError(403, 'account_disabled', 'This account cannot sign in.');
  }
  const { origin, rpId } = resolveWebAuthn(req, ctx.config);
  const credentials = all(
    ctx.db,
    'SELECT credential_id, transports FROM webauthn_credentials WHERE user_id = ? AND rp_id = ?',
    user.id,
    rpId,
  );
  if (credentials.length === 0) throw new AppError(404, 'no_credential', 'No passkey is registered for this site.');
  const options = await generateAuthenticationOptions({
    rpID: rpId,
    userVerification: 'required',
    allowCredentials: credentials.map((item) => ({
      id: text(item, 'credential_id'),
      transports: maybeText(item, 'transports')?.split(',').filter(Boolean),
    })),
  });
  cleanupChallenges(ctx);
  const challengeId = newId('wac');
  run(
    ctx.db,
    `INSERT INTO webauthn_challenges (id, user_id, purpose, challenge, rp_id, origin, payload_json, expires_at, created_at)
     VALUES (?, ?, 'login', ?, ?, ?, NULL, ?, ?)`,
    challengeId,
    user.id,
    options.challenge,
    rpId,
    origin,
    Date.now() + CHALLENGE_TTL,
    Date.now(),
  );
  return { challengeId, publicKey: options };
}

export async function loginVerify(
  ctx: Ctx,
  challengeId: string,
  credential: AuthenticationResponseJSON,
): Promise<{ user: SessionUser; sessionToken: string }> {
  const row = takeChallenge(ctx, challengeId, 'login');
  if (!row) throw new AppError(400, 'challenge_expired', 'Sign-in expired. Start again.');
  const user = requireUserRow(ctx, text(row, 'user_id'));
  const stored = get(
    ctx.db,
    'SELECT id, credential_id, public_key, counter, transports FROM webauthn_credentials WHERE user_id = ? AND credential_id = ?',
    user.id,
    credential.id,
  );
  if (!stored) throw passkeyFailed(ctx, 'credential_not_found');
  let verified;
  try {
    verified = await verifyAuthenticationResponse({
      response: credential,
      expectedChallenge: text(row, 'challenge'),
      expectedOrigin: text(row, 'origin'),
      expectedRPID: text(row, 'rp_id'),
      requireUserVerification: true,
      credential: {
        id: text(stored, 'credential_id'),
        publicKey: new Uint8Array(blob(stored, 'public_key')),
        counter: int(stored, 'counter'),
        transports: maybeText(stored, 'transports')?.split(',').filter(Boolean),
      },
    });
  } catch (error) {
    throw passkeyFailed(ctx, 'verification_error', error);
  }
  if (!verified.verified) throw passkeyFailed(ctx, 'verified_false');
  if (user.status === 'pending_approval') {
    throw new AppError(403, 'pending_approval', 'An admin still needs to approve this account.');
  }
  if (user.status !== 'active') throw new AppError(403, 'account_disabled', 'This account cannot sign in.');
  run(ctx.db, 'UPDATE webauthn_credentials SET counter = ? WHERE id = ?', verified.authenticationInfo.newCounter, text(stored, 'id'));
  const sessionToken = createSession(ctx, user.id);
  audit(ctx.db, {
    actorType: 'user',
    actorId: user.id,
    targetType: 'user',
    targetId: user.id,
    eventType: 'session.created',
    status: 'ok',
  });
  return { user, sessionToken };
}

export async function registerWithPassword(
  ctx: Ctx,
  req: FastifyRequest,
  input: { handle: string; email: string; displayName: string; password: string },
): Promise<{ user: SessionUser; sessionToken?: string }> {
  if (!consume(ctx, `register:${clientKey(req.ip)}`, ctx.config.limits.registerPerHour, 60 * 60 * 1000)) {
    throw new AppError(429, 'rate_limited', 'Too many registration attempts.');
  }
  const handle = normalizeHandle(input.handle);
  const email = normalizeEmail(input.email);
  const displayName = normalizeDisplayName(input.displayName);
  if (!handle || !email || !displayName) throw new AppError(400, 'invalid_account', 'Username, email, or display name is invalid.');
  assertNewPassword(input.password);
  if (get(ctx.db, 'SELECT id FROM users WHERE handle = ?', handle)) throw new AppError(409, 'handle_taken', 'That username is already registered.');
  if (get(ctx.db, 'SELECT id FROM users WHERE email = ?', email)) throw new AppError(409, 'email_taken', 'That email is already registered.');
  const passwordHash = await hashPassword(input.password);
  const userId = newId('usr');
  const now = Date.now();
  let created: { role: 'admin' | 'user'; status: string };
  try {
    created = transaction(ctx.db, () => {
      const count = get(ctx.db, 'SELECT COUNT(*) AS n FROM users');
      const first = !count || Number(count.n) === 0;
      const role = first ? 'admin' : 'user';
      const status = first ? 'active' : 'pending_approval';
      run(
        ctx.db,
        `INSERT INTO users (
          id, handle, email, display_name, role, status, password_hash, must_change_password, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?)`,
        userId,
        handle,
        email,
        displayName,
        role,
        status,
        passwordHash,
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
        meta: { role },
      });
      return { role, status };
    });
  } catch (error) {
    if (String(error).includes('UNIQUE')) {
      throw new AppError(409, 'handle_taken', 'That username or email is already registered.');
    }
    throw error;
  }
  const user: SessionUser = {
    id: userId,
    handle,
    email,
    displayName,
    role: created.role,
    status: created.status,
    hasPassword: true,
    hasGoogle: false,
    googleEmail: null,
    mustChangePassword: false,
  };
  if (created.status !== 'active') return { user };
  const sessionToken = createSession(ctx, user.id);
  audit(ctx.db, {
    actorType: 'user',
    actorId: user.id,
    targetType: 'user',
    targetId: user.id,
    eventType: 'session.created',
    status: 'ok',
  });
  return { user, sessionToken };
}

export async function loginWithPassword(
  ctx: Ctx,
  req: FastifyRequest,
  account: string,
  password: string,
): Promise<{ user: SessionUser; sessionToken: string }> {
  if (!consume(ctx, `login:${clientKey(req.ip)}`, ctx.config.limits.loginPerHour, 60 * 60 * 1000)) {
    throw new AppError(429, 'rate_limited', 'Too many sign-in attempts.');
  }
  const user = findUserByAccount(ctx, account);
  if (user && (user.status === 'disabled' || user.status === 'rejected')) {
    throw new AppError(403, 'account_disabled', 'This account cannot sign in.');
  }
  const stored = user ? passwordHashFor(ctx, user.id) : null;
  const hash = stored ?? (await dummyPasswordHash());
  const matches = password.length <= MAX_LOGIN_PASSWORD_LENGTH && (await verifyPassword(password, hash));
  if (!user || !stored || !matches) throw invalidCredentials();
  if (user.status === 'pending_approval') {
    throw new AppError(403, 'pending_approval', 'An admin still needs to approve this account.');
  }
  if (user.status !== 'active') throw new AppError(403, 'account_disabled', 'This account cannot sign in.');
  const sessionToken = createSession(ctx, user.id);
  audit(ctx.db, {
    actorType: 'user',
    actorId: user.id,
    targetType: 'user',
    targetId: user.id,
    eventType: 'session.created',
    status: 'ok',
  });
  return { user, sessionToken };
}

export async function changePassword(
  ctx: Ctx,
  req: FastifyRequest,
  user: SessionUser,
  input: { currentPassword?: string; newPassword: string; confirmPassword: string },
): Promise<void> {
  if (!consume(ctx, `password:${clientKey(req.ip)}`, ctx.config.limits.loginPerHour, 60 * 60 * 1000)) {
    throw new AppError(429, 'rate_limited', 'Too many password attempts.');
  }
  if (input.newPassword !== input.confirmPassword) {
    throw new AppError(400, 'password_mismatch', 'New password and confirmation do not match.');
  }
  assertNewPassword(input.newPassword);
  const stored = passwordHashFor(ctx, user.id);
  if (stored) {
    const current = input.currentPassword ?? '';
    const matches = current.length <= MAX_LOGIN_PASSWORD_LENGTH && (await verifyPassword(current, stored));
    if (!matches) throw new AppError(401, 'invalid_credentials', 'Current password is incorrect.');
  }
  const passwordHash = await hashPassword(input.newPassword);
  run(
    ctx.db,
    'UPDATE users SET password_hash = ?, must_change_password = 0, updated_at = ? WHERE id = ?',
    passwordHash,
    Date.now(),
    user.id,
  );
  audit(ctx.db, {
    actorType: 'user',
    actorId: user.id,
    targetType: 'user',
    targetId: user.id,
    eventType: 'password.changed',
    status: 'ok',
  });
}

export async function adminCreatePassword(
  ctx: Ctx,
  req: FastifyRequest,
  admin: SessionUser,
  userId: string,
  input: { password: string; confirmPassword: string },
): Promise<void> {
  if (admin.role !== 'admin' || admin.status !== 'active') {
    throw new AppError(403, 'forbidden', 'An admin has to do that.');
  }
  if (!consume(ctx, `password:${clientKey(req.ip)}`, ctx.config.limits.loginPerHour, 60 * 60 * 1000)) {
    throw new AppError(429, 'rate_limited', 'Too many password attempts.');
  }
  if (input.password !== input.confirmPassword) {
    throw new AppError(400, 'password_mismatch', 'New password and confirmation do not match.');
  }
  assertNewPassword(input.password);
  const row = get(ctx.db, 'SELECT id, password_hash FROM users WHERE id = ?', userId);
  if (!row) throw new AppError(404, 'not_found', 'User not found.');
  if (row.password_hash !== null && row.password_hash !== undefined) {
    throw new AppError(409, 'password_exists', 'This account already has a password.');
  }
  const passwordHash = await hashPassword(input.password);
  const updated = transaction(ctx.db, () => {
    const changed = run(
      ctx.db,
      `UPDATE users SET password_hash = ?, must_change_password = 1, updated_at = ?
       WHERE id = ? AND password_hash IS NULL`,
      passwordHash,
      Date.now(),
      userId,
    );
    if (changed !== 1) return 0;
    audit(ctx.db, {
      actorType: 'user',
      actorId: admin.id,
      targetType: 'user',
      targetId: userId,
      eventType: 'password.created',
      status: 'ok',
    });
    return changed;
  });
  if (updated !== 1) throw new AppError(409, 'password_exists', 'This account already has a password.');
}

export async function addPasskeyOptions(ctx: Ctx, req: FastifyRequest, user: SessionUser) {
  const { origin, rpId } = resolveWebAuthn(req, ctx.config);
  const existing = all(ctx.db, 'SELECT credential_id, transports FROM webauthn_credentials WHERE user_id = ?', user.id);
  const options = await generateRegistrationOptions({
    rpName: ctx.config.rpName,
    rpID: rpId,
    userName: user.email,
    userID: Buffer.from(user.id),
    userDisplayName: user.displayName,
    attestationType: 'none',
    excludeCredentials: existing.map((item) => ({
      id: text(item, 'credential_id'),
      transports: maybeText(item, 'transports')?.split(',').filter(Boolean),
    })),
    authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
  });
  const challengeId = newId('wac');
  run(
    ctx.db,
    `INSERT INTO webauthn_challenges (id, user_id, purpose, challenge, rp_id, origin, payload_json, expires_at, created_at)
     VALUES (?, ?, 'passkey', ?, ?, ?, NULL, ?, ?)`,
    challengeId,
    user.id,
    options.challenge,
    rpId,
    origin,
    Date.now() + CHALLENGE_TTL,
    Date.now(),
  );
  return { challengeId, publicKey: options };
}

export async function addPasskeyVerify(
  ctx: Ctx,
  user: SessionUser,
  challengeId: string,
  credential: RegistrationResponseJSON,
): Promise<void> {
  const row = takeChallenge(ctx, challengeId, 'passkey');
  if (!row || text(row, 'user_id') !== user.id) throw new AppError(400, 'challenge_expired', 'That passkey prompt expired.');
  let verified;
  try {
    verified = await verifyRegistrationResponse({
      response: credential,
      expectedChallenge: text(row, 'challenge'),
      expectedOrigin: text(row, 'origin'),
      expectedRPID: text(row, 'rp_id'),
      requireUserVerification: true,
    });
  } catch (error) {
    throw passkeyFailed(ctx, 'verification_error', error);
  }
  if (!verified.verified) throw passkeyFailed(ctx, 'verified_false');
  const info = verified.registrationInfo;
  run(
    ctx.db,
    `INSERT INTO webauthn_credentials (
      id, user_id, credential_id, public_key, counter, transports, rp_id, device_type, backed_up, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    newId('wcr'),
    user.id,
    info.credential.id,
    Buffer.from(info.credential.publicKey),
    info.credential.counter,
    credential.response.transports?.join(',') ?? null,
    text(row, 'rp_id'),
    info.credentialDeviceType,
    info.credentialBackedUp ? 1 : 0,
    Date.now(),
  );
  audit(ctx.db, {
    actorType: 'user',
    actorId: user.id,
    targetType: 'user',
    targetId: user.id,
    eventType: 'passkey.added',
    status: 'ok',
  });
}

export function readUser(ctx: Ctx, req: FastifyRequest): SessionUser | undefined {
  const token = req.cookies.relay_session;
  if (typeof token !== 'string' || !token.startsWith('rly_s_')) return undefined;
  const row = get(
    ctx.db,
    `SELECT u.id, u.handle, u.email, u.display_name, u.role, u.status, u.password_hash, u.must_change_password,
            u.google_sub, u.google_email, s.id AS session_id, s.expires_at
     FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?`,
    sha256Hex(token),
  );
  if (!row) return undefined;
  if (int(row, 'expires_at') < Date.now() || text(row, 'status') !== 'active') {
    run(ctx.db, 'DELETE FROM sessions WHERE id = ?', text(row, 'session_id'));
    return undefined;
  }
  return mapUser(row);
}

export function requireUser(ctx: Ctx, req: FastifyRequest): SessionUser {
  const user = readUser(ctx, req);
  if (!user) throw new AppError(401, 'login_required', 'Sign in with your passkey.');
  return user;
}

export function requireAdmin(ctx: Ctx, req: FastifyRequest): SessionUser {
  const user = requireUser(ctx, req);
  if (user.role !== 'admin') throw new AppError(403, 'forbidden', 'An admin has to do that.');
  return user;
}

export function logout(ctx: Ctx, req: FastifyRequest): void {
  const token = req.cookies.relay_session;
  if (typeof token !== 'string') return;
  const row = get(ctx.db, 'SELECT id, user_id FROM sessions WHERE token_hash = ?', sha256Hex(token));
  if (!row) return;
  run(ctx.db, 'DELETE FROM sessions WHERE id = ?', text(row, 'id'));
  audit(ctx.db, {
    actorType: 'user',
    actorId: text(row, 'user_id'),
    targetType: 'user',
    targetId: text(row, 'user_id'),
    eventType: 'session.revoked',
    status: 'ok',
  });
}

export function publicUser(user: SessionUser) {
  return {
    id: user.id,
    handle: user.handle,
    email: user.email,
    display_name: user.displayName,
    role: user.role,
    status: user.status,
    has_password: user.hasPassword,
    hasPassword: user.hasPassword,
    has_google: user.hasGoogle,
    hasGoogle: user.hasGoogle,
    google_email: user.googleEmail,
    googleEmail: user.googleEmail,
    must_change_password: user.mustChangePassword,
  };
}

export function listPasskeys(ctx: Ctx, userId: string) {
  return all(
    ctx.db,
    `SELECT id, rp_id, device_type, backed_up, created_at FROM webauthn_credentials WHERE user_id = ? ORDER BY created_at`,
    userId,
  ).map((row) => ({
    id: text(row, 'id'),
    rp_id: text(row, 'rp_id'),
    device_type: maybeText(row, 'device_type'),
    backed_up: int(row, 'backed_up') === 1,
    created_at: iso(int(row, 'created_at')),
  }));
}

export function deletePasskey(ctx: Ctx, user: SessionUser, passkeyId: string): void {
  const row = get(ctx.db, 'SELECT id FROM webauthn_credentials WHERE id = ? AND user_id = ?', passkeyId, user.id);
  if (!row) throw new AppError(404, 'not_found', 'Passkey not found.');
  const countRow = get(ctx.db, 'SELECT COUNT(*) AS n FROM webauthn_credentials WHERE user_id = ?', user.id);
  const count = countRow ? Number(countRow.n) : 0;
  if (!user.hasPassword && !user.hasGoogle && count <= 1) {
    throw new AppError(
      400,
      'cannot_delete_last_auth_method',
      'Set a password, keep Google sign-in, or add another passkey before deleting your last passkey.',
    );
  }
  run(ctx.db, 'DELETE FROM webauthn_credentials WHERE id = ? AND user_id = ?', passkeyId, user.id);
  audit(ctx.db, {
    actorType: 'user',
    actorId: user.id,
    targetType: 'user',
    targetId: user.id,
    eventType: 'passkey.deleted',
    status: 'ok',
  });
}

export function createSession(ctx: Ctx, userId: string): string {
  const token = newToken('rly_s_');
  const now = Date.now();
  run(
    ctx.db,
    'INSERT INTO sessions (id, user_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)',
    newId('ses'),
    userId,
    sha256Hex(token),
    now + SESSION_TTL,
    now,
  );
  return token;
}

function takeChallenge(ctx: Ctx, challengeId: string, purpose: string) {
  const row = get(ctx.db, 'SELECT * FROM webauthn_challenges WHERE id = ? AND purpose = ?', challengeId, purpose);
  if (!row) return undefined;
  run(ctx.db, 'DELETE FROM webauthn_challenges WHERE id = ?', challengeId);
  if (int(row, 'expires_at') < Date.now()) return undefined;
  return row;
}

function findUserByAccount(ctx: Ctx, account: string): SessionUser | undefined {
  const trimmed = account.trim().toLowerCase();
  const handle = normalizeHandle(trimmed);
  const email = normalizeEmail(trimmed);
  const row = handle
    ? get(ctx.db, 'SELECT * FROM users WHERE handle = ?', handle)
    : email
      ? get(ctx.db, 'SELECT * FROM users WHERE email = ?', email)
      : undefined;
  if (!row) return undefined;
  return mapUser(row);
}

function requireUserRow(ctx: Ctx, id: string): SessionUser {
  const row = get(ctx.db, 'SELECT * FROM users WHERE id = ?', id);
  if (!row) throw passkeyFailed(ctx, 'user_missing');
  return mapUser(row);
}

function passkeyFailed(ctx: Ctx, reason: string, error?: unknown): AppError {
  const message = safePasskeyMessage(error);
  ctx.log.warn(message ? { reason, message } : { reason }, 'passkey verification failed');
  if (reason === 'credential_not_found') {
    return new AppError(400, 'credential_not_found', 'That passkey is not registered for this account.');
  }
  return new AppError(400, 'passkey_rejected', 'The passkey could not be verified.');
}

function safePasskeyMessage(error: unknown): string | undefined {
  if (!(error instanceof Error)) return undefined;
  const message = error.message.replace(/\s+/g, ' ').trim();
  if (!message || message.length > 180) return undefined;
  if (/[A-Za-z0-9+/_-]{40,}/.test(message)) return undefined;
  return message;
}

function mapUser(row: Record<string, import('node:sqlite').SQLOutputValue>): SessionUser {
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
    mustChangePassword: int(row, 'must_change_password') === 1,
  };
}

function passwordHashFor(ctx: Ctx, userId: string): string | null {
  const row = get(ctx.db, 'SELECT password_hash FROM users WHERE id = ?', userId);
  if (!row) return null;
  return maybeText(row, 'password_hash');
}

let dummyPasswordHashPromise: Promise<string> | undefined;

function dummyPasswordHash(): Promise<string> {
  dummyPasswordHashPromise ??= hashPassword('relay-dummy-password');
  return dummyPasswordHashPromise;
}

function invalidCredentials(): AppError {
  return new AppError(401, 'invalid_credentials', 'Username or password is incorrect.');
}

function assertNewPassword(password: string): void {
  if (password.length < MIN_NEW_PASSWORD_LENGTH) {
    throw new AppError(400, 'password_too_short', 'Password must be at least 8 characters.');
  }
  if (password.length > MAX_NEW_PASSWORD_LENGTH) {
    throw new AppError(400, 'password_too_long', 'Password must be at most 200 characters.');
  }
}
