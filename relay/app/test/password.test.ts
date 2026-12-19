import { execFile } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { describe, expect, it } from 'vitest';
import { createRelay } from '../src/app.js';
import { defineConfig } from '../src/config.js';
import { SoftwareAuthenticator } from './authenticator.js';
import { api, createTestApp, json, loginAccount, openDb, registerAccount, sessionCookie } from './helpers.js';

const execFileAsync = promisify(execFile);
const PASSWORD = 'test-password-1';
const NEXT_PASSWORD = 'test-password-2';
const BOOTSTRAP = 'temp-1';

async function registerPassword(
  app: Parameters<typeof api>[0],
  profile: { handle: string; email: string; display_name: string },
  password = PASSWORD,
) {
  const response = await api(app, { method: 'POST', url: '/api/auth/register/password', body: { ...profile, password } });
  return { response, body: json<{ user?: { handle: string; role: string; status: string }; error?: string; pending_approval?: boolean }>(response), cookie: sessionCookie(response) };
}

async function loginPassword(app: Parameters<typeof api>[0], account: string, password: string) {
  const response = await api(app, { method: 'POST', url: '/api/auth/login/password', body: { account, password } });
  return { response, body: json<{ user?: { must_change_password?: boolean; has_password?: boolean }; error?: string; message?: string }>(response), cookie: sessionCookie(response) };
}

describe('password sign-in', () => {
  it('registers and signs in with a password, and keeps pending and disabled checks', async () => {
    const test = await createTestApp({ limits: { loginPerHour: 8 } });
    try {
      const short = await registerPassword(test.app, { handle: 'ada', email: 'ada@example.com', display_name: 'Ada' }, 'short');
      expect(short.response.statusCode).toBe(400);
      expect(short.body.error).toBe('password_too_short');

      const alice = await registerPassword(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      expect(alice.response.statusCode).toBe(200);
      expect(alice.body.user).toMatchObject({ handle: 'alice', role: 'admin', status: 'active', has_password: true, must_change_password: false });
      expect(alice.cookie).toBeTruthy();
      expect(String(alice.response.headers['set-cookie'])).toMatch(/HttpOnly/i);

      const bob = await registerPassword(test.app, { handle: 'bob', email: 'bob@example.com', display_name: 'Bob' });
      expect(bob.body.pending_approval).toBe(true);
      expect(bob.cookie).toBeUndefined();
      const pendingWrong = await loginPassword(test.app, 'bob', 'not-the-password');
      expect(pendingWrong.response.statusCode).toBe(401);
      expect(pendingWrong.body.error).toBe('invalid_credentials');
      const pending = await loginPassword(test.app, 'bob', PASSWORD);
      expect(pending.response.statusCode).toBe(403);
      expect(pending.body.error).toBe('pending_approval');
      expect(pending.cookie).toBeUndefined();

      const wrong = await loginPassword(test.app, 'alice', 'not-the-password');
      const unknown = await loginPassword(test.app, 'nobody', 'not-the-password');
      expect(wrong.response.statusCode).toBe(401);
      expect(unknown.response.statusCode).toBe(401);
      expect(wrong.body).toEqual(unknown.body);
      expect(wrong.body).toEqual({ error: 'invalid_credentials', message: 'Username or password is incorrect.' });
      const signedIn = await loginPassword(test.app, 'alice', PASSWORD);
      expect(signedIn.response.statusCode).toBe(200);
      expect(signedIn.cookie).toBeTruthy();

      const users = json<{ users: { id: string; handle: string; hasPassword: boolean }[] }>(
        await api(test.app, { url: '/api/admin/users', cookie: alice.cookie }),
      );
      const bobId = users.users.find((user) => user.handle === 'bob')?.id ?? '';
      expect(users.users.every((user) => user.hasPassword === true)).toBe(true);
      expect(JSON.stringify(users)).not.toMatch(/password_hash|scrypt\$/);
      await api(test.app, { method: 'POST', url: `/api/admin/users/${bobId}/approve`, cookie: alice.cookie, body: {} });
      const bobIn = await loginPassword(test.app, 'bob@example.com', PASSWORD);
      expect(bobIn.response.statusCode).toBe(200);
      await api(test.app, { method: 'POST', url: `/api/admin/users/${bobId}/disable`, cookie: alice.cookie, body: {} });
      const disabled = await loginPassword(test.app, 'bob', PASSWORD);
      expect(disabled.response.statusCode).toBe(403);
      expect(disabled.body.error).toBe('account_disabled');
      await api(test.app, { method: 'POST', url: `/api/admin/users/${bobId}/reject`, cookie: alice.cookie, body: {} });
      const rejected = await loginPassword(test.app, 'bob', 'not-the-password');
      expect(rejected.body.error).toBe('account_disabled');

      const loginPage = await api(test.app, { url: '/login' });
      expect(loginPage.body).toContain('Username and password');
      expect(loginPage.body).toContain('Username and passkey');
      expect(loginPage.body).toContain('>Username or email<input');
      expect(loginPage.body).toContain('id="login-form"');
      expect(loginPage.body).not.toContain('<details');
      expect(loginPage.body).not.toContain('>Handle<');
      const registerPage = await api(test.app, { url: '/register' });
      expect(registerPage.body).toContain('Username and password');
      expect(registerPage.body).toContain('Username and passkey');
      expect(registerPage.body).toContain('>Username<input');
      expect(registerPage.body).toContain('placeholder="alice"');
    } finally {
      await test.close();
    }
  });

  it('sets and changes a password, and still accepts the passkey', async () => {
    const test = await createTestApp();
    try {
      const authenticator = new SoftwareAuthenticator();
      const alice = await registerAccount(
        test.app,
        { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' },
        authenticator,
      );
      const me = json<{ user: { has_password: boolean } }>(await api(test.app, { url: '/api/me', cookie: alice.cookie }));
      expect(me.user.has_password).toBe(false);
      const mismatch = await api(test.app, {
        method: 'POST',
        url: '/api/auth/password',
        cookie: alice.cookie,
        body: { new_password: NEXT_PASSWORD, confirm_password: PASSWORD },
      });
      expect(json(mismatch).error).toBe('password_mismatch');
      const tooShort = await api(test.app, {
        method: 'POST',
        url: '/api/auth/password',
        cookie: alice.cookie,
        body: { new_password: 'short', confirm_password: 'short' },
      });
      expect(json(tooShort).error).toBe('password_too_short');
      const set = await api(test.app, {
        method: 'POST',
        url: '/api/auth/password',
        cookie: alice.cookie,
        body: { new_password: PASSWORD, confirm_password: PASSWORD },
      });
      expect(set.statusCode).toBe(200);
      const withPassword = await loginPassword(test.app, 'alice', PASSWORD);
      expect(withPassword.response.statusCode).toBe(200);
      const stillPasskey = await loginAccount(test.app, 'alice', authenticator);
      expect(stillPasskey.response.statusCode).toBe(200);

      const missingCurrent = await api(test.app, {
        method: 'POST',
        url: '/api/auth/password',
        cookie: withPassword.cookie,
        body: { new_password: NEXT_PASSWORD, confirm_password: NEXT_PASSWORD },
      });
      expect(json(missingCurrent).error).toBe('invalid_credentials');
      const changed = await api(test.app, {
        method: 'POST',
        url: '/api/auth/password',
        cookie: withPassword.cookie,
        body: { current_password: PASSWORD, new_password: NEXT_PASSWORD, confirm_password: NEXT_PASSWORD },
      });
      expect(changed.statusCode).toBe(200);
      expect((await loginPassword(test.app, 'alice', PASSWORD)).response.statusCode).toBe(401);
      const next = await loginPassword(test.app, 'alice', NEXT_PASSWORD);
      expect(next.response.statusCode).toBe(200);
      const after = json<{ user: { has_password: boolean; must_change_password: boolean } }>(
        await api(test.app, { url: '/api/me', cookie: next.cookie }),
      );
      expect(after.user).toMatchObject({ has_password: true, must_change_password: false });
      const auditLog = json<{ events: { event_type: string; meta: unknown }[] }>(
        await api(test.app, { url: '/api/audit?event_type=password.changed', cookie: next.cookie }),
      );
      expect(auditLog.events[0]).toMatchObject({ event_type: 'password.changed', meta: {} });
      expect(JSON.stringify(auditLog)).not.toMatch(/test-password|scrypt\$/);
    } finally {
      await test.close();
    }
  });

  it('applies a bootstrap password once to admins without one and clears the change flag', async () => {
    const test = await createTestApp();
    const logs: string[] = [];
    try {
      const aliceAuth = new SoftwareAuthenticator();
      await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' }, aliceAuth);
      const bobAuth = new SoftwareAuthenticator();
      await registerAccount(test.app, { handle: 'bob', email: 'bob@example.com', display_name: 'Bob' }, bobAuth);
      const users = json<{ users: { id: string; handle: string }[] }>(
        await api(test.app, { url: '/api/admin/users', cookie: (await loginAccount(test.app, 'alice', aliceAuth)).cookie }),
      );
      const aliceCookie = (await loginAccount(test.app, 'alice', aliceAuth)).cookie;
      const bobId = users.users.find((user) => user.handle === 'bob')?.id ?? '';
      await api(test.app, { method: 'POST', url: `/api/admin/users/${bobId}/approve`, cookie: aliceCookie, body: {} });
      const bob = await loginAccount(test.app, 'bob', bobAuth);
      await api(test.app, {
        method: 'POST',
        url: '/api/auth/password',
        cookie: bob.cookie,
        body: { new_password: PASSWORD, confirm_password: PASSWORD },
      });
      await test.app.close();

      const ignored = await reopen(test.dataDir, logs, 'short');
      try {
        expect((await loginPassword(ignored, 'alice', 'short')).response.statusCode).toBe(401);
        expect(logs.join('\n')).toContain('bootstrap admin password ignored');
        expect(logs.join('\n')).not.toContain('short');
      } finally {
        await ignored.close();
      }

      const seededLogs: string[] = [];
      const seeded = await reopen(test.dataDir, seededLogs, BOOTSTRAP);
      try {
        expect(BOOTSTRAP.length).toBeGreaterThanOrEqual(6);
        expect(BOOTSTRAP.length).toBeLessThan(8);
        const alice = await loginPassword(seeded, 'alice', BOOTSTRAP);
        expect(alice.response.statusCode).toBe(200);
        const me = json<{ user: { must_change_password: boolean; has_password: boolean } }>(
          await api(seeded, { url: '/api/me', cookie: alice.cookie }),
        );
        expect(me.user).toMatchObject({ must_change_password: true, has_password: true });
        expect((await loginPassword(seeded, 'bob', PASSWORD)).response.statusCode).toBe(200);
        expect((await loginPassword(seeded, 'bob', BOOTSTRAP)).response.statusCode).toBe(401);
        expect((await loginAccount(seeded, 'alice', aliceAuth)).response.statusCode).toBe(200);
        const changed = await api(seeded, {
          method: 'POST',
          url: '/api/auth/password',
          cookie: alice.cookie,
          body: { current_password: BOOTSTRAP, new_password: NEXT_PASSWORD, confirm_password: NEXT_PASSWORD },
        });
        expect(changed.statusCode).toBe(200);
        const after = await loginPassword(seeded, 'alice', NEXT_PASSWORD);
        expect(json<{ user: { must_change_password: boolean } }>(await api(seeded, { url: '/api/me', cookie: after.cookie })).user.must_change_password).toBe(false);
        expect((await loginPassword(seeded, 'alice', BOOTSTRAP)).response.statusCode).toBe(401);
        expect(seededLogs.join('\n')).toContain('bootstrap admin password applied');
        expect(seededLogs.join('\n')).not.toContain(BOOTSTRAP);
        expect(seededLogs.join('\n')).not.toContain(PASSWORD);
      } finally {
        await seeded.close();
      }
      const db = openDb(test.dataDir);
      const hash = String((db.prepare(`SELECT password_hash FROM users WHERE handle = 'alice'`).get() as { password_hash: string }).password_hash);
      db.close();
      expect(hash.startsWith('scrypt$')).toBe(true);
      expect(seededLogs.join('\n')).not.toContain(hash);

      const againLogs: string[] = [];
      const again = await reopen(test.dataDir, againLogs, 'other-temp');
      try {
        expect((await loginPassword(again, 'alice', NEXT_PASSWORD)).response.statusCode).toBe(200);
        expect((await loginPassword(again, 'alice', 'other-temp')).response.statusCode).toBe(401);
        expect(againLogs.join('\n')).toContain('bootstrap admin password unchanged');
        expect(againLogs.join('\n')).not.toContain('other-temp');
        expect(againLogs.join('\n')).not.toContain(NEXT_PASSWORD);
      } finally {
        await again.close();
      }
    } finally {
      rmSync(test.dataDir, { recursive: true, force: true });
    }
  });

  it('keeps passkey sign-in working after migrating an older database', async () => {
    const test = await createTestApp();
    try {
      const authenticator = new SoftwareAuthenticator();
      const registered = await registerAccount(
        test.app,
        { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' },
        authenticator,
      );
      expect(registered.response.statusCode).toBe(200);
      await test.app.close();
      const db = new DatabaseSync(join(test.dataDir, 'relay.sqlite'));
      db.exec('ALTER TABLE users DROP COLUMN password_hash');
      db.exec('ALTER TABLE users DROP COLUMN must_change_password');
      db.exec('DELETE FROM schema_migrations WHERE version >= 4');
      db.close();
      const app = await createRelay(relayConfig(test.dataDir, []));
      try {
        const signedIn = await loginAccount(app, 'alice', authenticator);
        expect(signedIn.response.statusCode).toBe(200);
        expect(signedIn.cookie).toBeTruthy();
        const check = new DatabaseSync(join(test.dataDir, 'relay.sqlite'), { readOnly: true });
        const row = check.prepare('SELECT password_hash, must_change_password FROM users WHERE handle = ?').get('alice') as {
          password_hash: string | null;
          must_change_password: number | bigint;
        };
        expect(row.password_hash).toBeNull();
        expect(Number(row.must_change_password)).toBe(0);
        check.close();
      } finally {
        await app.close();
      }
    } finally {
      rmSync(test.dataDir, { recursive: true, force: true });
    }
  });

  it('uses the same oauth login redirect for password and passkey sessions', async () => {
    const test = await createTestApp();
    try {
      const authenticator = new SoftwareAuthenticator();
      const alice = await registerPassword(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      await api(test.app, {
        method: 'POST',
        url: '/api/auth/passkeys/options',
        cookie: alice.cookie,
        body: {},
      }).then(async (options) => {
        const start = json<{ challenge_id: string; publicKey: { challenge: string } }>(options);
        await api(test.app, {
          method: 'POST',
          url: '/api/auth/passkeys/verify',
          cookie: alice.cookie,
          body: { challenge_id: start.challenge_id, credential: authenticator.register(start.publicKey, 'http://localhost') },
        });
      });
      await api(test.app, {
        method: 'POST',
        url: '/api/agents',
        cookie: alice.cookie,
        body: { handle: 'alice-bot', display_name: 'Alice Bot', discoverable: true },
      });
      const registered = await api(test.app, {
        method: 'POST',
        url: '/oauth/register',
        body: { client_name: 'Example Client', redirect_uris: ['http://127.0.0.1:9/callback'], token_endpoint_auth_method: 'none' },
      });
      const clientId = json<{ client_id: string }>(registered).client_id;
      const challenge = createHash('sha256').update(randomBytes(32)).digest('base64url');
      const url = `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent('http://127.0.0.1:9/callback')}&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent('http://localhost/mcp')}&state=xyz`;
      const loggedOut = await test.app.inject({ method: 'GET', url, headers: { host: 'localhost' } });
      expect(loggedOut.statusCode).toBe(302);
      const location = String(loggedOut.headers.location);
      expect(location).toContain('/login?return=');
      expect(decodeURIComponent(location.split('return=')[1] ?? '')).toContain('/oauth/authorize');

      const password = await loginPassword(test.app, 'alice', PASSWORD);
      const passwordConsent = await api(test.app, { url, cookie: password.cookie, headers: { accept: 'application/json' } });
      expect(passwordConsent.statusCode).toBe(200);
      await api(test.app, { method: 'POST', url: '/api/auth/logout', cookie: password.cookie, body: {} });
      const loggedOutAgain = await test.app.inject({ method: 'GET', url, headers: { host: 'localhost' } });
      expect(String(loggedOutAgain.headers.location)).toBe(location);

      const passkey = await loginAccount(test.app, 'alice', authenticator);
      const passkeyConsent = await api(test.app, { url, cookie: passkey.cookie, headers: { accept: 'application/json' } });
      expect(passkeyConsent.statusCode).toBe(200);
    } finally {
      await test.close();
    }
  });

  it('shares the login rate limit and does not require the new-password minimum at sign-in', async () => {
    const test = await createTestApp({ limits: { loginPerHour: 2 } });
    try {
      await registerPassword(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      expect((await loginPassword(test.app, 'alice', 'nope-nope')).response.statusCode).toBe(401);
      expect((await loginPassword(test.app, 'alice', 'nope-nope')).response.statusCode).toBe(401);
      const limited = await loginPassword(test.app, 'alice', PASSWORD);
      expect(limited.response.statusCode).toBe(429);
      expect(limited.body.error).toBe('rate_limited');
      const header = await test.app.inject({
        method: 'POST',
        url: '/api/auth/login/password',
        headers: { origin: 'http://localhost', host: 'localhost', 'content-type': 'application/json' },
        payload: { account: 'alice', password: PASSWORD },
      });
      expect(header.statusCode).toBe(403);
    } finally {
      await test.close();
    }
  });

  it('exports the bootstrap password from run.sh only when it is non-empty', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'relay-run-'));
    const options = join(dir, 'options.json');
    const fakeNode = join(dir, 'node');
    const nodePath = process.execPath;
    writeFileSync(
      fakeNode,
      `#!/bin/sh
if [ "$1" = "-e" ]; then
  exec '${nodePath}' "$@"
fi
exec '${nodePath}' -e 'const value = process.env.RELAY_BOOTSTRAP_ADMIN_PASSWORD || ""; process.stdout.write(value ? "set:" + value.length : "unset")'
`,
    );
    chmodSync(fakeNode, 0o755);
    try {
      writeFileSync(options, JSON.stringify({ bootstrap_admin_password: '' }));
      const empty = await runScript(dir, options, {});
      expect(empty.stdout).toBe('unset');

      writeFileSync(options, JSON.stringify({ bootstrap_admin_password: BOOTSTRAP }));
      const fromFile = await runScript(dir, options, {});
      expect(fromFile.stdout).toBe(`set:${BOOTSTRAP.length}`);
      expect(fromFile.stdout).not.toContain(BOOTSTRAP);
      expect(fromFile.stderr).not.toContain(BOOTSTRAP);

      const fromEnv = await runScript(dir, options, { RELAY_BOOTSTRAP_ADMIN_PASSWORD: NEXT_PASSWORD });
      expect(fromEnv.stdout).toBe(`set:${NEXT_PASSWORD.length}`);
      expect(`${fromEnv.stdout}\n${fromEnv.stderr}`).not.toContain(NEXT_PASSWORD);
      expect(`${fromEnv.stdout}\n${fromEnv.stderr}`).not.toContain(BOOTSTRAP);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

function relayConfig(dataDir: string, logs: string[]) {
  return defineConfig({
    dataDir,
    publicBaseUrl: 'http://localhost',
    cookieSecure: true,
    allowPrivateWebhooks: false,
    logLevel: 'info',
    webhookPollMs: 30,
    webhookRetryBaseMs: 25,
    captureLog: (line) => logs.push(line),
  });
}

async function reopen(dataDir: string, logs: string[], bootstrapAdminPassword: string) {
  return createRelay(relayConfig(dataDir, logs), { bootstrapAdminPassword });
}

async function runScript(dir: string, options: string, env: Record<string, string>) {
  const result = await execFileAsync('sh', [join(process.cwd(), '../run.sh')], {
    env: {
      ...process.env,
      PATH: `${dir}:${process.env.PATH ?? ''}`,
      RELAY_OPTIONS_PATH: options,
      RELAY_BOOTSTRAP_ADMIN_PASSWORD: '',
      ...env,
    },
  });
  return { stdout: result.stdout.trim(), stderr: result.stderr };
}
