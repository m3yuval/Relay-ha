import { describe, expect, it } from 'vitest';
import { SoftwareAuthenticator } from './authenticator.js';
import { api, createTestApp, json, loginAccount, openDb, registerAccount, sessionCookie } from './helpers.js';

const ALICE_PASSWORD = 'alice-password-1';
const CREATED_PASSWORD = 'initial-pass-1';
const REPLACEMENT = 'other-pass-2';

function bobPasswordRow(dataDir: string) {
  const db = openDb(dataDir);
  try {
    return db.prepare(`SELECT password_hash, must_change_password FROM users WHERE handle = 'bob'`).get() as {
      password_hash: string | null;
      must_change_password: number | bigint;
    };
  } finally {
    db.close();
  }
}

async function registerPassword(
  app: Parameters<typeof api>[0],
  profile: { handle: string; email: string; display_name: string },
  password: string,
) {
  const response = await api(app, { method: 'POST', url: '/api/auth/register/password', body: { ...profile, password } });
  return { response, cookie: sessionCookie(response) };
}

async function loginPassword(app: Parameters<typeof api>[0], account: string, password: string) {
  const response = await api(app, { method: 'POST', url: '/api/auth/login/password', body: { account, password } });
  return {
    response,
    body: json<{ user?: { hasPassword?: boolean; has_password?: boolean; must_change_password?: boolean }; error?: string; message?: string }>(
      response,
    ),
    cookie: sessionCookie(response),
  };
}

describe('admin create password', () => {
  it('sets an initial password only when the account has none', async () => {
    const test = await createTestApp();
    try {
      const alice = await registerPassword(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' }, ALICE_PASSWORD);
      expect(alice.response.statusCode).toBe(200);
      const bobAuth = new SoftwareAuthenticator();
      await registerAccount(test.app, { handle: 'bob', email: 'bob@example.com', display_name: 'Bob' }, bobAuth);

      const before = json<{ users: { id: string; handle: string; hasPassword: boolean }[] }>(
        await api(test.app, { url: '/api/admin/users', cookie: alice.cookie }),
      );
      const aliceId = before.users.find((user) => user.handle === 'alice')?.id ?? '';
      const bobId = before.users.find((user) => user.handle === 'bob')?.id ?? '';
      expect(before.users.find((user) => user.handle === 'alice')?.hasPassword).toBe(true);
      expect(before.users.find((user) => user.handle === 'bob')?.hasPassword).toBe(false);
      expect(JSON.stringify(before)).not.toMatch(/password_hash|scrypt\$/);
      expect(before.users.every((user) => !Object.prototype.hasOwnProperty.call(user, 'password_hash'))).toBe(true);

      const bobBefore = bobPasswordRow(test.dataDir);
      expect(bobBefore.password_hash).toBeNull();
      expect(Number(bobBefore.must_change_password)).toBe(0);

      await api(test.app, { method: 'POST', url: `/api/admin/users/${bobId}/approve`, cookie: alice.cookie, body: {} });
      const bob = await loginAccount(test.app, 'bob', bobAuth);
      const bobMe = json<{ user: { hasPassword: boolean; has_password: boolean } }>(
        await api(test.app, { url: '/api/me', cookie: bob.cookie }),
      );
      expect(bobMe.user).toMatchObject({ hasPassword: false, has_password: false });

      const anonymous = await api(test.app, {
        method: 'POST',
        url: `/api/admin/users/${bobId}/password`,
        body: { password: CREATED_PASSWORD, confirm_password: CREATED_PASSWORD },
      });
      expect(anonymous.statusCode).toBe(401);
      const forbidden = await api(test.app, {
        method: 'POST',
        url: `/api/admin/users/${bobId}/password`,
        cookie: bob.cookie,
        body: { password: CREATED_PASSWORD, confirm_password: CREATED_PASSWORD },
      });
      expect(forbidden.statusCode).toBe(403);
      expect(json<{ error: string; message: string }>(forbidden).error).toBe('forbidden');

      const tooShort = await api(test.app, {
        method: 'POST',
        url: `/api/admin/users/${bobId}/password`,
        cookie: alice.cookie,
        body: { password: 'short', confirm_password: 'short' },
      });
      expect(tooShort.statusCode).toBe(400);
      expect(json<{ error: string }>(tooShort).error).toBe('password_too_short');
      const mismatch = await api(test.app, {
        method: 'POST',
        url: `/api/admin/users/${bobId}/password`,
        cookie: alice.cookie,
        body: { password: CREATED_PASSWORD, confirm_password: REPLACEMENT },
      });
      expect(mismatch.statusCode).toBe(400);
      expect(json<{ error: string }>(mismatch).error).toBe('password_mismatch');

      const stillNone = json<{ users: { handle: string; hasPassword: boolean }[] }>(
        await api(test.app, { url: '/api/admin/users', cookie: alice.cookie }),
      );
      expect(stillNone.users.find((user) => user.handle === 'bob')?.hasPassword).toBe(false);

      const overwriteAlice = await api(test.app, {
        method: 'POST',
        url: `/api/admin/users/${aliceId}/password`,
        cookie: alice.cookie,
        body: { password: REPLACEMENT, confirm_password: REPLACEMENT },
      });
      expect(overwriteAlice.statusCode).toBe(409);
      expect(json<{ error: string; message: string }>(overwriteAlice)).toMatchObject({
        error: 'password_exists',
        message: 'This account already has a password.',
      });
      expect((await loginPassword(test.app, 'alice', ALICE_PASSWORD)).response.statusCode).toBe(200);
      expect((await loginPassword(test.app, 'alice', REPLACEMENT)).response.statusCode).toBe(401);

      const created = await api(test.app, {
        method: 'POST',
        url: `/api/admin/users/${bobId}/password`,
        cookie: alice.cookie,
        body: { password: CREATED_PASSWORD, confirm_password: CREATED_PASSWORD },
      });
      expect(created.statusCode).toBe(200);
      expect(json(created)).toEqual({ ok: true });
      expect(JSON.stringify(json(created))).not.toMatch(/password_hash|scrypt\$|initial-pass-1/);

      const after = json<{ users: { handle: string; hasPassword: boolean }[] }>(
        await api(test.app, { url: '/api/admin/users', cookie: alice.cookie }),
      );
      expect(after.users.find((user) => user.handle === 'bob')?.hasPassword).toBe(true);
      expect(JSON.stringify(after)).not.toMatch(/password_hash|scrypt\$/);

      const row = bobPasswordRow(test.dataDir);
      expect(row.password_hash).toMatch(/^scrypt\$/);
      expect(Number(row.must_change_password)).toBe(1);

      const signedIn = await loginPassword(test.app, 'bob', CREATED_PASSWORD);
      expect(signedIn.response.statusCode).toBe(200);
      expect(signedIn.body.user).toMatchObject({ hasPassword: true, has_password: true, must_change_password: true });
      const me = json<{ user: { hasPassword: boolean; must_change_password: boolean } }>(
        await api(test.app, { url: '/api/me', cookie: signedIn.cookie }),
      );
      expect(me.user).toMatchObject({ hasPassword: true, must_change_password: true });

      const again = await api(test.app, {
        method: 'POST',
        url: `/api/admin/users/${bobId}/password`,
        cookie: alice.cookie,
        body: { password: REPLACEMENT, confirm_password: REPLACEMENT },
      });
      expect(again.statusCode).toBe(409);
      expect(json<{ error: string; message: string }>(again).message).toBe('This account already has a password.');
      expect((await loginPassword(test.app, 'bob', CREATED_PASSWORD)).response.statusCode).toBe(200);
      expect((await loginPassword(test.app, 'bob', REPLACEMENT)).response.statusCode).toBe(401);
      const unchanged = bobPasswordRow(test.dataDir);
      expect(unchanged.password_hash).toBe(row.password_hash);
      expect(Number(unchanged.must_change_password)).toBe(1);

      const auditLog = json<{ events: { event_type: string; actor_id: string; target_id: string; meta: unknown }[] }>(
        await api(test.app, { url: '/api/audit?event_type=password.created', cookie: alice.cookie }),
      );
      expect(auditLog.events).toHaveLength(1);
      expect(auditLog.events[0]).toMatchObject({
        event_type: 'password.created',
        actor_id: aliceId,
        target_id: bobId,
        meta: {},
      });
      expect(JSON.stringify(auditLog)).not.toMatch(/initial-pass-1|other-pass-2|alice-password-1|scrypt\$/);
    } finally {
      await test.close();
    }
  });
});
