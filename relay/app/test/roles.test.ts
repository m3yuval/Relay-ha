import { describe, expect, it } from 'vitest';
import { api, createTestApp, json, loginAccount, registerAccount } from './helpers.js';
import { SoftwareAuthenticator } from './authenticator.js';

describe('admin role changes', () => {
  it('promotes and demotes, and rejects self-demotion, the last admin, and non-admins', async () => {
    const test = await createTestApp();
    try {
      const aliceAuth = new SoftwareAuthenticator();
      const alice = await registerAccount(
        test.app,
        { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' },
        aliceAuth,
      );
      const bobAuth = new SoftwareAuthenticator();
      await registerAccount(test.app, { handle: 'bob', email: 'bob@example.com', display_name: 'Bob' }, bobAuth);
      const listed = json<{ users: { id: string; handle: string; role: string; hasPassword: boolean }[] }>(
        await api(test.app, { url: '/api/admin/users', cookie: alice.cookie }),
      );
      const aliceId = listed.users.find((user) => user.handle === 'alice')?.id ?? '';
      const bobId = listed.users.find((user) => user.handle === 'bob')?.id ?? '';
      expect(listed.users.find((user) => user.handle === 'bob')?.role).toBe('user');
      expect(listed.users.every((user) => user.hasPassword === false)).toBe(true);
      expect(JSON.stringify(listed)).not.toMatch(/password_hash|scrypt\$/);

      await api(test.app, { method: 'POST', url: `/api/admin/users/${bobId}/approve`, cookie: alice.cookie, body: {} });
      const bob = await loginAccount(test.app, 'bob', bobAuth);
      const anonymous = await api(test.app, { method: 'POST', url: `/api/admin/users/${bobId}/promote`, body: {} });
      expect(anonymous.statusCode).toBe(401);
      const forbidden = await api(test.app, { method: 'POST', url: `/api/admin/users/${aliceId}/promote`, cookie: bob.cookie, body: {} });
      expect(forbidden.statusCode).toBe(403);
      expect(json(forbidden).error).toBe('forbidden');
      const demoteForbidden = await api(test.app, {
        method: 'POST',
        url: `/api/admin/users/${aliceId}/demote`,
        cookie: bob.cookie,
        body: {},
      });
      expect(demoteForbidden.statusCode).toBe(403);

      const missing = await api(test.app, { method: 'POST', url: '/api/admin/users/usr_missing/promote', cookie: alice.cookie, body: {} });
      expect(missing.statusCode).toBe(404);
      const already = await api(test.app, { method: 'POST', url: `/api/admin/users/${aliceId}/promote`, cookie: alice.cookie, body: {} });
      expect(already.statusCode).toBe(409);
      expect(json(already).error).toBe('already_admin');
      const last = await api(test.app, { method: 'POST', url: `/api/admin/users/${aliceId}/demote`, cookie: alice.cookie, body: {} });
      expect(last.statusCode).toBe(409);
      expect(json(last).error).toBe('last_admin');

      const promoted = await api(test.app, { method: 'POST', url: `/api/admin/users/${bobId}/promote`, cookie: alice.cookie, body: {} });
      expect(promoted.statusCode).toBe(200);
      const afterPromote = json<{ users: { id: string; role: string }[] }>(
        await api(test.app, { url: '/api/admin/users', cookie: bob.cookie }),
      );
      expect(afterPromote.users.find((user) => user.id === bobId)?.role).toBe('admin');
      const again = await api(test.app, { method: 'POST', url: `/api/admin/users/${bobId}/promote`, cookie: alice.cookie, body: {} });
      expect(json(again).error).toBe('already_admin');

      const self = await api(test.app, { method: 'POST', url: `/api/admin/users/${aliceId}/demote`, cookie: alice.cookie, body: {} });
      expect(self.statusCode).toBe(403);
      expect(json(self).error).toBe('self_demote');
      const notAdmin = await api(test.app, { method: 'POST', url: `/api/admin/users/${bobId}/demote`, cookie: alice.cookie, body: {} });
      expect(notAdmin.statusCode).toBe(200);
      const demotedTwice = await api(test.app, { method: 'POST', url: `/api/admin/users/${bobId}/demote`, cookie: alice.cookie, body: {} });
      expect(json(demotedTwice).error).toBe('not_admin');

      const bobAgain = await api(test.app, { method: 'POST', url: `/api/admin/users/${bobId}/promote`, cookie: alice.cookie, body: {} });
      expect(bobAgain.statusCode).toBe(200);
      const removed = await api(test.app, { method: 'POST', url: `/api/admin/users/${aliceId}/demote`, cookie: bob.cookie, body: {} });
      expect(removed.statusCode).toBe(200);
      const aliceNow = await api(test.app, { url: '/api/admin/users', cookie: alice.cookie });
      expect(aliceNow.statusCode).toBe(403);
      const onlyBob = await api(test.app, { method: 'POST', url: `/api/admin/users/${bobId}/demote`, cookie: bob.cookie, body: {} });
      expect(onlyBob.statusCode).toBe(409);
      expect(json(onlyBob).error).toBe('last_admin');

      const auditLog = json<{ events: { event_type: string; actor_id: string; target_id: string; meta: Record<string, unknown> }[] }>(
        await api(test.app, { url: '/api/audit', cookie: bob.cookie }),
      );
      const promotedEvent = auditLog.events.find((event) => event.event_type === 'user.promoted' && event.target_id === bobId);
      const demotedEvent = auditLog.events.find((event) => event.event_type === 'user.demoted' && event.target_id === aliceId);
      expect(promotedEvent).toMatchObject({ actor_id: aliceId, meta: { role: 'admin' } });
      expect(demotedEvent).toMatchObject({ actor_id: bobId, meta: { role: 'user' } });
      expect(promotedEvent?.meta).toEqual({ role: 'admin' });
      expect(demotedEvent?.meta).toEqual({ role: 'user' });
    } finally {
      await test.close();
    }
  });
});
