import { randomBytes, scrypt as scryptCallback, timingSafeEqual } from 'node:crypto';
import type { FastifyBaseLogger } from 'fastify';
import { all, run, text, type DB } from './db.js';

function scrypt(password: string, salt: Buffer, keylen: number, N: number, r: number, p: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scryptCallback(password, salt, keylen, { N, r, p, maxmem: 64 * 1024 * 1024 }, (error, derived) => {
      if (error) reject(error);
      else resolve(derived);
    });
  });
}

const SCRYPT_N = 16_384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const KEY_LEN = 32;

export const MIN_NEW_PASSWORD_LENGTH = 8;
export const MAX_NEW_PASSWORD_LENGTH = 200;
export const MIN_BOOTSTRAP_PASSWORD_LENGTH = 6;
export const MAX_BOOTSTRAP_PASSWORD_LENGTH = 1024;
/** Sign-in does not apply the new-password minimum. This only stops a huge body from pinning scrypt. */
export const MAX_LOGIN_PASSWORD_LENGTH = 4096;

export async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(16);
  const derived = await scrypt(password, salt, KEY_LEN, SCRYPT_N, SCRYPT_R, SCRYPT_P);
  return `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt.toString('base64url')}$${derived.toString('base64url')}`;
}

export async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const parts = stored.split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
  const N = Number(parts[1]);
  const r = Number(parts[2]);
  const p = Number(parts[3]);
  if (!Number.isInteger(N) || !Number.isInteger(r) || !Number.isInteger(p)) return false;
  if (N < 2 || N > 1 << 20 || r < 1 || r > 32 || p < 1 || p > 8) return false;
  const salt = Buffer.from(parts[4] ?? '', 'base64url');
  const expected = Buffer.from(parts[5] ?? '', 'base64url');
  if (salt.length < 8 || expected.length < 16 || parts[4] === '' || parts[5] === '') return false;
  let derived: Buffer;
  try {
    derived = await scrypt(password, salt, expected.length, N, r, p);
  } catch {
    return false;
  }
  if (derived.length !== expected.length) return false;
  return timingSafeEqual(derived, expected);
}

export async function applyBootstrapAdminPassword(db: DB, password: string, log: FastifyBaseLogger): Promise<void> {
  if (password.length === 0) return;
  if (password.length < MIN_BOOTSTRAP_PASSWORD_LENGTH || password.length > MAX_BOOTSTRAP_PASSWORD_LENGTH) {
    log.warn('bootstrap admin password ignored');
    return;
  }
  const rows = all(db, `SELECT id FROM users WHERE role = 'admin' AND password_hash IS NULL`);
  const now = Date.now();
  let updated = 0;
  for (const row of rows) {
    const hash = await hashPassword(password);
    updated += run(
      db,
      `UPDATE users SET password_hash = ?, must_change_password = 1, updated_at = ?
       WHERE id = ? AND role = 'admin' AND password_hash IS NULL`,
      hash,
      now,
      text(row, 'id'),
    );
  }
  if (updated > 0) log.info({ count: updated }, 'bootstrap admin password applied');
  else log.info('bootstrap admin password unchanged');
}
