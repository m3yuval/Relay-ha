import { statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { masterKeyPath } from '../src/crypto.js';
import { SoftwareAuthenticator } from './authenticator.js';
import { api, createTestApp, json, loginAccount, openDb, registerAccount, sessionCookie } from './helpers.js';

describe('passkeys and approval', () => {
  it('makes the first user an admin and holds later users for approval', async () => {
    const test = await createTestApp();
    try {
      const state = await api(test.app, { url: '/api/auth/state' });
      expect(json(state).needs_admin).toBe(true);
      const adminAuth = new SoftwareAuthenticator();
      const admin = await registerAccount(
        test.app,
        { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' },
        adminAuth,
      );
      expect(admin.response.statusCode).toBe(200);
      expect(admin.body.user).toMatchObject({ handle: 'alice', role: 'admin', status: 'active' });
      expect(admin.cookie).toBeTruthy();
      const setCookie = String(admin.response.headers['set-cookie']);
      expect(setCookie).toMatch(/HttpOnly/i);
      expect(setCookie).toMatch(/Secure/i);
      expect(setCookie).toMatch(/SameSite=Lax/i);
      const me = await api(test.app, { url: '/api/me', cookie: admin.cookie });
      expect(me.statusCode).toBe(200);

      const pendingAuth = new SoftwareAuthenticator();
      const pending = await registerAccount(
        test.app,
        { handle: 'bob', email: 'bob@example.com', display_name: 'Bob' },
        pendingAuth,
      );
      expect(pending.response.statusCode).toBe(200);
      expect(pending.body.pending_approval).toBe(true);
      expect(sessionCookie(pending.response)).toBeUndefined();
      const denied = await loginAccount(test.app, 'bob', pendingAuth);
      expect(denied.response.statusCode).toBe(403);
      expect(denied.body.error).toBe('pending_approval');

      const users = await api(test.app, { url: '/api/admin/users', cookie: admin.cookie });
      const bob = json<{ users: { id: string; handle: string }[] }>(users).users.find((user) => user.handle === 'bob');
      expect(bob).toBeTruthy();
      const approved = await api(test.app, {
        method: 'POST',
        url: `/api/admin/users/${bob?.id}/approve`,
        cookie: admin.cookie,
        body: {},
      });
      expect(approved.statusCode).toBe(200);
      const signedIn = await loginAccount(test.app, 'bob@example.com', pendingAuth);
      expect(signedIn.response.statusCode).toBe(200);
      expect(signedIn.cookie).toBeTruthy();

      const backup = await api(test.app, { method: 'POST', url: '/api/auth/passkeys/options', cookie: admin.cookie, body: {} });
      const backupStart = json<{ challenge_id: string; publicKey: { challenge: string } }>(backup);
      const extra = new SoftwareAuthenticator();
      const added = await api(test.app, {
        method: 'POST',
        url: '/api/auth/passkeys/verify',
        cookie: admin.cookie,
        body: { challenge_id: backupStart.challenge_id, credential: extra.register(backupStart.publicKey, 'http://localhost') },
      });
      expect(added.statusCode).toBe(200);
      const again = await loginAccount(test.app, 'alice', extra);
      expect(again.response.statusCode).toBe(200);

      const loggedOut = await api(test.app, { method: 'POST', url: '/api/auth/logout', cookie: admin.cookie, body: {} });
      expect(loggedOut.statusCode).toBe(200);
      const after = await api(test.app, { url: '/api/me', cookie: admin.cookie });
      expect(after.statusCode).toBe(401);

      const mode = statSync(masterKeyPath(test.dataDir)).mode & 0o777;
      expect(mode).toBe(0o600);
      const db = openDb(test.dataDir);
      const journal = db.prepare('PRAGMA journal_mode').get() as { journal_mode: string };
      expect(journal.journal_mode).toBe('wal');
      db.close();
      expect(statSync(join(test.dataDir, 'keys')).mode & 0o777).toBe(0o700);
    } finally {
      await test.close();
    }
  });

  it('rejects registration without the request header', async () => {
    const test = await createTestApp();
    try {
      const response = await test.app.inject({
        method: 'POST',
        url: '/api/auth/register/options',
        headers: { origin: 'http://localhost', host: 'localhost', 'content-type': 'application/json' },
        payload: { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' },
      });
      expect(response.statusCode).toBe(403);
    } finally {
      await test.close();
    }
  });
});
