import { describe, expect, it } from 'vitest';
import { SoftwareAuthenticator } from './authenticator.js';
import { api, createAgentToken, createTestApp, json, loginAccount, mcpSession, openDb, registerAccount, tool } from './helpers.js';

describe('admin user deletion', () => {
  it('permanently deletes another user and refuses to delete the signed-in admin', async () => {
    const test = await createTestApp();
    try {
      const admin = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const bobAuth = new SoftwareAuthenticator();
      const bob = await registerAccount(test.app, { handle: 'bob', email: 'bob@example.com', display_name: 'Bob' }, bobAuth);
      const users = json<{ users: { id: string; handle: string }[] }>(await api(test.app, { url: '/api/admin/users', cookie: admin.cookie }));
      const bobId = users.users.find((user) => user.handle === 'bob')?.id ?? '';
      const adminId = users.users.find((user) => user.handle === 'alice')?.id ?? '';
      await api(test.app, { method: 'POST', url: `/api/admin/users/${bobId}/approve`, cookie: admin.cookie, body: {} });
      const bobLogin = await loginAccount(test.app, 'bob', bobAuth);
      const aliceAgent = await createAgentToken(test.app, admin.cookie!, 'alice-bot', 'Alice Bot');
      await createAgentToken(test.app, bobLogin.cookie!, 'bob-bot', 'Bob Bot');
      const session = await mcpSession(test.app, aliceAgent.token);
      const sent = await tool(test.app, aliceAgent.token, session, 'send_message', { to: 'bob-bot', body: 'hello there' });
      expect(sent.response.statusCode).toBe(200);

      const forbidden = await test.app.inject({
        method: 'DELETE',
        url: `/api/admin/users/${bobId}`,
        headers: { host: 'localhost', origin: 'http://localhost', 'x-relay-request': '1' },
        cookies: { relay_session: bobLogin.cookie! },
      });
      expect(forbidden.statusCode).toBe(403);

      const self = await test.app.inject({
        method: 'DELETE',
        url: `/api/admin/users/${adminId}`,
        headers: { host: 'localhost', origin: 'http://localhost', 'x-relay-request': '1' },
        cookies: { relay_session: admin.cookie! },
      });
      expect(self.statusCode).toBe(403);
      expect(json(self)).toMatchObject({ error: 'self_delete', message: 'You cannot delete your own account.' });
      const stillAdmin = await api(test.app, { url: '/api/me', cookie: admin.cookie });
      expect(stillAdmin.statusCode).toBe(200);

      const removed = await test.app.inject({
        method: 'DELETE',
        url: `/api/admin/users/${bobId}`,
        headers: { host: 'localhost', origin: 'http://localhost', 'x-relay-request': '1' },
        cookies: { relay_session: admin.cookie! },
      });
      expect(removed.statusCode).toBe(200);
      const stale = await api(test.app, { url: '/api/me', cookie: bobLogin.cookie });
      expect(stale.statusCode).toBe(401);

      const db = openDb(test.dataDir);
      const count = (sql: string, id: string) => Number((db.prepare(sql).get(id) as { n: number | bigint }).n);
      expect(count('SELECT COUNT(*) AS n FROM users WHERE id = ?', bobId)).toBe(0);
      expect(count('SELECT COUNT(*) AS n FROM webauthn_credentials WHERE user_id = ?', bobId)).toBe(0);
      expect(count('SELECT COUNT(*) AS n FROM sessions WHERE user_id = ?', bobId)).toBe(0);
      expect(count('SELECT COUNT(*) AS n FROM agents WHERE owner_user_id = ?', bobId)).toBe(0);
      expect(Number((db.prepare(`SELECT COUNT(*) AS n FROM agents WHERE handle = 'bob-bot'`).get() as { n: number | bigint }).n)).toBe(0);
      expect(count('SELECT COUNT(*) AS n FROM users WHERE id = ?', adminId)).toBe(1);
      db.close();

      const fresh = await registerAccount(
        test.app,
        { handle: 'bob', email: 'bob@example.com', display_name: 'Bob Again' },
        new SoftwareAuthenticator(),
      );
      expect(fresh.response.statusCode).toBe(200);
      expect(fresh.body.user).toMatchObject({ handle: 'bob', status: 'pending_approval' });
      expect(bob.response.statusCode).toBe(200);
    } finally {
      await test.close();
    }
  });

  it('enables a disabled user without changing the stored username', async () => {
    const test = await createTestApp();
    try {
      const admin = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const bobAuth = new SoftwareAuthenticator();
      await registerAccount(test.app, { handle: 'bob', email: 'bob@example.com', display_name: 'Bob' }, bobAuth);
      const users = json<{ users: { id: string; handle: string }[] }>(await api(test.app, { url: '/api/admin/users', cookie: admin.cookie }));
      const bobId = users.users.find((user) => user.handle === 'bob')?.id ?? '';
      await api(test.app, { method: 'POST', url: `/api/admin/users/${bobId}/approve`, cookie: admin.cookie, body: {} });
      const disabled = await api(test.app, { method: 'POST', url: `/api/admin/users/${bobId}/disable`, cookie: admin.cookie, body: {} });
      expect(disabled.statusCode).toBe(200);
      const blocked = await api(test.app, { method: 'POST', url: '/api/auth/login/options', body: { account: 'bob' } });
      expect(blocked.statusCode).toBe(403);
      const enabled = await api(test.app, { method: 'POST', url: `/api/admin/users/${bobId}/enable`, cookie: admin.cookie, body: {} });
      expect(enabled.statusCode).toBe(200);
      const again = await loginAccount(test.app, 'bob', bobAuth);
      expect(again.response.statusCode).toBe(200);
      const me = json<{ user: { handle: string; status: string } }>(await api(test.app, { url: '/api/me', cookie: again.cookie }));
      expect(me.user).toMatchObject({ handle: 'bob', status: 'active' });
    } finally {
      await test.close();
    }
  });
});
