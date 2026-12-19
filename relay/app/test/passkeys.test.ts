import { describe, expect, it } from 'vitest';
import { SoftwareAuthenticator } from './authenticator.js';
import { api, createTestApp, json, loginAccount, registerAccount, sessionCookie } from './helpers.js';

const PASSWORD = 'correct horse battery';

async function registerPassword(
  app: Parameters<typeof api>[0],
  profile: { handle: string; email: string; display_name: string },
) {
  const response = await api(app, { method: 'POST', url: '/api/auth/register/password', body: { ...profile, password: PASSWORD } });
  return { response, cookie: sessionCookie(response) };
}

async function addPasskey(app: Parameters<typeof api>[0], cookie: string, authenticator = new SoftwareAuthenticator()) {
  const options = await api(app, { method: 'POST', url: '/api/auth/passkeys/options', cookie, body: {} });
  const start = json<{ challenge_id: string; publicKey: { challenge: string } }>(options);
  const verified = await api(app, {
    method: 'POST',
    url: '/api/auth/passkeys/verify',
    cookie,
    body: { challenge_id: start.challenge_id, credential: authenticator.register(start.publicKey, 'http://localhost') },
  });
  expect(verified.statusCode).toBe(200);
  return authenticator;
}

function deletePasskey(app: Parameters<typeof api>[0], cookie: string, id: string) {
  return app.inject({
    method: 'DELETE',
    url: `/api/auth/passkeys/${id}`,
    headers: { host: 'localhost', origin: 'http://localhost', 'x-relay-request': '1' },
    cookies: { relay_session: cookie },
  });
}

describe('passkey deletion', () => {
  it('lists own passkeys with id, rp_id, and created_at', async () => {
    const test = await createTestApp();
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const listed = await api(test.app, { url: '/api/auth/passkeys', cookie: alice.cookie });
      expect(listed.statusCode).toBe(200);
      const passkeys = json<{ passkeys: { id: string; rp_id: string; created_at: string }[] }>(listed).passkeys;
      expect(passkeys).toHaveLength(1);
      expect(passkeys[0]?.id).toMatch(/^wcr_/);
      expect(passkeys[0]?.rp_id).toBe('localhost');
      expect(passkeys[0]?.created_at).toMatch(/^\d{4}-\d{2}-\d{2}T/);
      expect(JSON.stringify(passkeys)).not.toMatch(/credential_id|public_key|publicKey/);
    } finally {
      await test.close();
    }
  });

  it('deletes a passkey when a password is set', async () => {
    const test = await createTestApp();
    try {
      const alice = await registerPassword(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      expect(alice.cookie).toBeTruthy();
      await addPasskey(test.app, alice.cookie!);
      const listed = json<{ passkeys: { id: string }[] }>(await api(test.app, { url: '/api/auth/passkeys', cookie: alice.cookie }));
      expect(listed.passkeys).toHaveLength(1);
      const removed = await deletePasskey(test.app, alice.cookie!, listed.passkeys[0]?.id ?? '');
      expect(removed.statusCode).toBe(200);
      const after = json<{ passkeys: unknown[] }>(await api(test.app, { url: '/api/auth/passkeys', cookie: alice.cookie }));
      expect(after.passkeys).toEqual([]);
    } finally {
      await test.close();
    }
  });

  it('deletes one of multiple passkeys', async () => {
    const test = await createTestApp();
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      await addPasskey(test.app, alice.cookie!);
      const listed = json<{ passkeys: { id: string }[] }>(await api(test.app, { url: '/api/auth/passkeys', cookie: alice.cookie }));
      expect(listed.passkeys).toHaveLength(2);
      const removed = await deletePasskey(test.app, alice.cookie!, listed.passkeys[0]?.id ?? '');
      expect(removed.statusCode).toBe(200);
      const after = json<{ passkeys: { id: string }[] }>(await api(test.app, { url: '/api/auth/passkeys', cookie: alice.cookie }));
      expect(after.passkeys).toHaveLength(1);
      expect(after.passkeys[0]?.id).toBe(listed.passkeys[1]?.id);
    } finally {
      await test.close();
    }
  });

  it('rejects deletion of the last passkey when no password is set', async () => {
    const test = await createTestApp();
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const listed = json<{ passkeys: { id: string }[] }>(await api(test.app, { url: '/api/auth/passkeys', cookie: alice.cookie }));
      const blocked = await deletePasskey(test.app, alice.cookie!, listed.passkeys[0]?.id ?? '');
      expect(blocked.statusCode).toBe(400);
      expect(json(blocked)).toEqual({
        error: 'cannot_delete_last_auth_method',
        message: 'Set a password, keep Google sign-in, or add another passkey before deleting your last passkey.',
      });
      const after = json<{ passkeys: unknown[] }>(await api(test.app, { url: '/api/auth/passkeys', cookie: alice.cookie }));
      expect(after.passkeys).toHaveLength(1);
      const stillIn = await loginAccount(test.app, 'alice', alice.authenticator);
      expect(stillIn.response.statusCode).toBe(200);
    } finally {
      await test.close();
    }
  });

  it('rejects deletion of another user\'s passkey', async () => {
    const test = await createTestApp();
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const bobAccount = { handle: 'bob', email: 'bob@example.com', display_name: 'Bob' };
      const bob = await registerAccount(test.app, bobAccount);
      const users = json<{ users: { id: string; handle: string }[] }>(await api(test.app, { url: '/api/admin/users', cookie: alice.cookie }));
      await api(test.app, {
        method: 'POST',
        url: `/api/admin/users/${users.users.find((user) => user.handle === 'bob')?.id}/approve`,
        cookie: alice.cookie,
        body: {},
      });
      const bobLogin = await loginAccount(test.app, 'bob', bob.authenticator);
      const aliceKeys = json<{ passkeys: { id: string }[] }>(await api(test.app, { url: '/api/auth/passkeys', cookie: alice.cookie }));
      const stolen = await deletePasskey(test.app, bobLogin.cookie!, aliceKeys.passkeys[0]?.id ?? '');
      expect(stolen.statusCode).toBe(404);
      const stillThere = json<{ passkeys: unknown[] }>(await api(test.app, { url: '/api/auth/passkeys', cookie: alice.cookie }));
      expect(stillThere.passkeys).toHaveLength(1);
    } finally {
      await test.close();
    }
  });
});
