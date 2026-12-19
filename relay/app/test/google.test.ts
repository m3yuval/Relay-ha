import { createHash, createSign, generateKeyPairSync } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { SoftwareAuthenticator } from './authenticator.js';
import { api, createTestApp, json, loginAccount, openDb, registerAccount, sessionCookie } from './helpers.js';

const PASSWORD = 'test-password-1';

const CLIENT_ID = 'relay-google-client.apps.example.com';
const CLIENT_SECRET = 'google-client-secret-value';
const TOKEN_URL = 'https://oauth2.example.com/token';
const JWKS_URL = 'https://oauth2.example.com/certs';
const AUTH_URL = 'https://accounts.example.com/o/oauth2/v2/auth';

type TokenClaims = {
  iss?: string;
  aud?: string;
  nonce?: string;
  exp?: number;
  sub?: string;
  email?: string;
  email_verified?: boolean;
  name?: string;
};

function googleKeys() {
  const pair = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = pair.publicKey.export({ format: 'jwk' }) as Record<string, string>;
  return { ...pair, jwk: { ...jwk, kid: 'test-key', alg: 'RS256', use: 'sig' } };
}

function signIdToken(privateKey: ReturnType<typeof generateKeyPairSync>['privateKey'], claims: TokenClaims): string {
  const header = Buffer.from(JSON.stringify({ alg: 'RS256', kid: 'test-key', typ: 'JWT' })).toString('base64url');
  const payload = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const signer = createSign('RSA-SHA256');
  signer.update(`${header}.${payload}`);
  return `${header}.${payload}.${signer.sign(privateKey).toString('base64url')}`;
}

function googleApp(options: {
  autoApprove?: boolean;
  claims?: TokenClaims | ((nonce: string) => TokenClaims);
  keys?: ReturnType<typeof googleKeys>;
} = {}) {
  const keys = options.keys ?? googleKeys();
  let lastNonce = '';
  const http = async (url: string, init?: RequestInit) => {
    if (url === JWKS_URL) {
      return new Response(JSON.stringify({ keys: [keys.jwk] }), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    if (url === TOKEN_URL) {
      const body = new URLSearchParams(String(init?.body ?? ''));
      expect(body.get('grant_type')).toBe('authorization_code');
      expect(body.get('client_id')).toBe(CLIENT_ID);
      expect(body.get('client_secret')).toBe(CLIENT_SECRET);
      expect(body.get('code_verifier')).toMatch(/^[A-Za-z0-9_-]{43,128}$/);
      const claims = typeof options.claims === 'function' ? options.claims(lastNonce) : (options.claims ?? {});
      const idToken = signIdToken(keys.privateKey, {
        iss: 'https://accounts.google.com',
        aud: CLIENT_ID,
        nonce: lastNonce,
        exp: Math.floor(Date.now() / 1000) + 600,
        sub: 'google-sub-alice',
        email: 'alice@example.com',
        email_verified: true,
        name: 'Alice Example',
        ...claims,
      });
      return new Response(JSON.stringify({ id_token: idToken, token_type: 'Bearer' }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    return new Response('not found', { status: 404 });
  };
  return {
    keys,
    setNonce(nonce: string) {
      lastNonce = nonce;
    },
    config: {
      googleClientId: CLIENT_ID,
      googleClientSecret: CLIENT_SECRET,
      googleAutoApprove: options.autoApprove ?? true,
      googleAuthUrl: AUTH_URL,
      googleTokenUrl: TOKEN_URL,
      googleJwksUrl: JWKS_URL,
      googleHttp: http,
    },
  };
}

async function startGoogle(app: Parameters<typeof api>[0], next?: string) {
  const url = next ? `/api/auth/google/start?next=${encodeURIComponent(next)}` : '/api/auth/google/start';
  return api(app, { url });
}

function parseStart(location: string) {
  const target = new URL(location);
  return {
    target,
    state: target.searchParams.get('state') ?? '',
    nonce: target.searchParams.get('nonce') ?? '',
    challenge: target.searchParams.get('code_challenge') ?? '',
  };
}

async function finishGoogle(app: Parameters<typeof api>[0], state: string, code = 'google-auth-code') {
  return api(app, { url: `/api/auth/google/callback?code=${encodeURIComponent(code)}&state=${encodeURIComponent(state)}` });
}

async function completeGoogle(app: Parameters<typeof api>[0], google: ReturnType<typeof googleApp>, next?: string) {
  const started = await startGoogle(app, next);
  const parsed = parseStart(String(started.headers.location));
  google.setNonce(parsed.nonce);
  return finishGoogle(app, parsed.state);
}

async function registerPassword(
  app: Parameters<typeof api>[0],
  profile: { handle: string; email: string; display_name: string },
  password = PASSWORD,
) {
  const response = await api(app, { method: 'POST', url: '/api/auth/register/password', body: { ...profile, password } });
  return { response, body: json(response), cookie: sessionCookie(response) };
}

async function loginPassword(app: Parameters<typeof api>[0], account: string, password = PASSWORD) {
  const response = await api(app, { method: 'POST', url: '/api/auth/login/password', body: { account, password } });
  return { response, cookie: sessionCookie(response), body: json(response) };
}

function userRow(dataDir: string, email: string) {
  const db = openDb(dataDir);
  try {
    return db.prepare('SELECT id, handle, email, display_name, role, status, password_hash, google_sub, google_email FROM users WHERE email = ? COLLATE NOCASE').get(email) as
      | {
          id: string;
          handle: string;
          email: string;
          display_name: string;
          role: string;
          status: string;
          password_hash: string | null;
          google_sub: string | null;
          google_email: string | null;
        }
      | undefined;
  } finally {
    db.close();
  }
}

function writeDb(dataDir: string) {
  return new DatabaseSync(join(dataDir, 'relay.sqlite'));
}

describe('google sso', () => {
  it('returns 404 for Google routes when SSO is not configured', async () => {
    const test = await createTestApp();
    try {
      expect((await api(test.app, { url: '/api/auth/google/start' })).statusCode).toBe(404);
      expect((await api(test.app, { url: '/api/auth/google/callback?code=x&state=y' })).statusCode).toBe(404);
      const login = await api(test.app, { url: '/login' });
      expect(login.body).not.toContain('Continue with Google');
      expect(json(await api(test.app, { url: '/api/auth/config' }))).toMatchObject({ google_sso: false });
    } finally {
      await test.close();
    }
  });

  it('redirects to Google with PKCE, state, and nonce, and rejects unsafe next paths', async () => {
    const google = googleApp();
    const test = await createTestApp(google.config);
    try {
      const started = await startGoogle(test.app, '/oauth/authorize?client_id=example');
      expect(started.statusCode).toBe(302);
      const parsed = parseStart(String(started.headers.location));
      expect(parsed.target.origin + parsed.target.pathname).toBe(AUTH_URL);
      expect(parsed.target.searchParams.get('client_id')).toBe(CLIENT_ID);
      expect(parsed.target.searchParams.get('redirect_uri')).toBe('http://localhost/api/auth/google/callback');
      expect(parsed.target.searchParams.get('response_type')).toBe('code');
      expect(parsed.target.searchParams.get('scope')).toBe('openid email profile');
      expect(parsed.target.searchParams.get('code_challenge_method')).toBe('S256');
      expect(parsed.target.searchParams.get('prompt')).toBe('select_account');
      expect(parsed.state.length).toBeGreaterThan(20);
      expect(parsed.nonce.length).toBeGreaterThan(20);
      expect(parsed.challenge).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect(parsed.challenge).not.toBe(parsed.state);

      for (const next of ['https://evil.example/phish', '//evil.example', '/\\evil', 'http://localhost/app']) {
        const rejected = await startGoogle(test.app, next);
        expect(rejected.statusCode).toBe(400);
        expect(json(rejected).error).toBe('invalid_next');
      }
    } finally {
      await test.close();
    }
  });

  it('creates an auto-approved Google user and signs a returning user in by subject', async () => {
    const google = googleApp({ autoApprove: true });
    const test = await createTestApp(google.config);
    try {
      const admin = await registerAccount(test.app, { handle: 'keeper', email: 'keeper@example.com', display_name: 'Keeper' });
      expect(admin.cookie).toBeTruthy();

      const started = await startGoogle(test.app);
      const parsed = parseStart(String(started.headers.location));
      google.setNonce(parsed.nonce);
      const created = await finishGoogle(test.app, parsed.state);
      expect(created.statusCode).toBe(302);
      expect(created.headers.location).toBe('/app');
      const cookie = sessionCookie(created);
      expect(cookie).toBeTruthy();
      const me = json<{ user: { handle: string; email: string; hasGoogle: boolean; googleEmail: string; status: string } }>(
        await api(test.app, { url: '/api/auth/me', cookie }),
      );
      expect(me.user).toMatchObject({
        handle: 'alice',
        email: 'alice@example.com',
        hasGoogle: true,
        googleEmail: 'alice@example.com',
        status: 'active',
      });
      expect(JSON.stringify(me)).not.toContain(CLIENT_SECRET);
      expect(test.logs.join('\n')).not.toContain(CLIENT_SECRET);

      const againStart = await startGoogle(test.app);
      const again = parseStart(String(againStart.headers.location));
      google.setNonce(again.nonce);
      const signedIn = await finishGoogle(test.app, again.state);
      expect(signedIn.statusCode).toBe(302);
      expect(sessionCookie(signedIn)).toBeTruthy();
      const againMe = json<{ user: { handle: string } }>(await api(test.app, { url: '/api/me', cookie: sessionCookie(signedIn) }));
      expect(againMe.user.handle).toBe('alice');
    } finally {
      await test.close();
    }
  });

  it('leaves a new Google user pending when auto-approve is off', async () => {
    const google = googleApp({ autoApprove: false });
    const test = await createTestApp(google.config);
    try {
      await registerAccount(test.app, { handle: 'keeper', email: 'keeper@example.com', display_name: 'Keeper' });
      const started = await startGoogle(test.app, '/oauth/authorize?client_id=dot');
      const parsed = parseStart(String(started.headers.location));
      google.setNonce(parsed.nonce);
      const created = await finishGoogle(test.app, parsed.state);
      expect(created.statusCode).toBe(302);
      expect(String(created.headers.location)).toContain('/login?');
      expect(String(created.headers.location)).toContain('pending=1');
      expect(sessionCookie(created)).toBeUndefined();
      const login = await api(test.app, { url: String(created.headers.location) });
      expect(login.body).toContain('An admin still needs to approve this account.');
    } finally {
      await test.close();
    }
  });

  it('adds a numeric suffix when the derived username is taken', async () => {
    const google = googleApp({
      claims: { sub: 'google-sub-alice-2', email: 'alice@example.com', name: 'Alice Two' },
    });
    const test = await createTestApp(google.config);
    try {
      await registerAccount(test.app, { handle: 'alice', email: 'other@example.com', display_name: 'Alice' });
      const started = await startGoogle(test.app);
      const parsed = parseStart(String(started.headers.location));
      google.setNonce(parsed.nonce);
      const created = await finishGoogle(test.app, parsed.state);
      const cookie = sessionCookie(created);
      const me = json<{ user: { handle: string } }>(await api(test.app, { url: '/api/auth/me', cookie }));
      expect(me.user.handle).toBe('alice2');
    } finally {
      await test.close();
    }
  });

  it('rejects reused state, bad nonce, wrong audience, and unverified email', async () => {
    const google = googleApp();
    const test = await createTestApp(google.config);
    try {
      await registerAccount(test.app, { handle: 'keeper', email: 'keeper@example.com', display_name: 'Keeper' });
      const started = await startGoogle(test.app);
      const parsed = parseStart(String(started.headers.location));
      google.setNonce('wrong-nonce');
      const badNonce = await finishGoogle(test.app, parsed.state);
      expect(String(badNonce.headers.location)).toContain('error=google_failed');
      const reused = await finishGoogle(test.app, parsed.state);
      expect(String(reused.headers.location)).toContain('error=google_failed');
    } finally {
      await test.close();
    }

    const badAud = googleApp({ claims: (nonce) => ({ nonce, aud: 'other-client', sub: 'google-sub-aud', email: 'cara@example.com' }) });
    const audApp = await createTestApp(badAud.config);
    try {
      await registerAccount(audApp.app, { handle: 'keeper', email: 'keeper@example.com', display_name: 'Keeper' });
      const start = parseStart(String((await startGoogle(audApp.app)).headers.location));
      badAud.setNonce(start.nonce);
      const denied = await finishGoogle(audApp.app, start.state);
      expect(String(denied.headers.location)).toContain('error=google_failed');
    } finally {
      await audApp.close();
    }

    const unverified = googleApp({
      claims: (nonce) => ({ nonce, email_verified: false, sub: 'google-sub-unverified', email: 'dana@example.com' }),
    });
    const unverifiedApp = await createTestApp(unverified.config);
    try {
      await registerAccount(unverifiedApp.app, { handle: 'keeper', email: 'keeper@example.com', display_name: 'Keeper' });
      const start = parseStart(String((await startGoogle(unverifiedApp.app)).headers.location));
      unverified.setNonce(start.nonce);
      const denied = await finishGoogle(unverifiedApp.app, start.state);
      expect(String(denied.headers.location)).toContain('error=google_failed');
      expect(sessionCookie(denied)).toBeUndefined();
    } finally {
      await unverifiedApp.close();
    }
  });

  it('preserves a safe next path back to OAuth consent', async () => {
    const google = googleApp();
    const test = await createTestApp(google.config);
    try {
      await registerAccount(test.app, { handle: 'keeper', email: 'keeper@example.com', display_name: 'Keeper' });
      const next = '/oauth/authorize?response_type=code&client_id=example';
      const started = await startGoogle(test.app, next);
      const parsed = parseStart(String(started.headers.location));
      google.setNonce(parsed.nonce);
      const done = await finishGoogle(test.app, parsed.state);
      expect(done.headers.location).toBe(next);
    } finally {
      await test.close();
    }
  });

  it('renders Continue with Google on login when configured and keeps username sign-in', async () => {
    const google = googleApp();
    const test = await createTestApp(google.config);
    try {
      const login = await api(test.app, { url: '/login?next=/oauth/authorize?client_id=example' });
      expect(login.body).toContain('Continue with Google');
      expect(login.body).toContain('or sign in with username');
      expect(login.body).toContain('/api/auth/google/start?next=');
      expect(login.body).toContain('Username or email');
      expect(login.body).toContain('Sign in with passkey');
      expect(login.body).not.toContain(CLIENT_SECRET);
      expect(json(await api(test.app, { url: '/api/auth/config' }))).toMatchObject({ google_sso: true });
    } finally {
      await test.close();
    }
  });

  it('lets a Google-linked user delete the last passkey', async () => {
    const google = googleApp({
      claims: { sub: 'google-sub-erin', email: 'erin@example.com', name: 'Erin Example' },
    });
    const test = await createTestApp(google.config);
    try {
      await registerAccount(test.app, { handle: 'keeper', email: 'keeper@example.com', display_name: 'Keeper' });
      const started = await startGoogle(test.app);
      const parsed = parseStart(String(started.headers.location));
      google.setNonce(parsed.nonce);
      const created = await finishGoogle(test.app, parsed.state);
      const cookie = sessionCookie(created);
      expect(cookie).toBeTruthy();
      const authenticator = new SoftwareAuthenticator();
      const options = await api(test.app, { method: 'POST', url: '/api/auth/passkeys/options', cookie, body: {} });
      const start = json<{ challenge_id: string; publicKey: { challenge: string } }>(options);
      const verified = await api(test.app, {
        method: 'POST',
        url: '/api/auth/passkeys/verify',
        cookie,
        body: { challenge_id: start.challenge_id, credential: authenticator.register(start.publicKey, 'http://localhost') },
      });
      expect(verified.statusCode).toBe(200);
      const listed = json<{ passkeys: { id: string }[] }>(await api(test.app, { url: '/api/auth/passkeys', cookie }));
      expect(listed.passkeys).toHaveLength(1);
      const removed = await test.app.inject({
        method: 'DELETE',
        url: `/api/auth/passkeys/${listed.passkeys[0]?.id}`,
        headers: { host: 'localhost', origin: 'http://localhost', 'x-relay-request': '1' },
        cookies: { relay_session: cookie! },
      });
      expect(removed.statusCode).toBe(200);
      const after = json<{ passkeys: unknown[] }>(await api(test.app, { url: '/api/auth/passkeys', cookie }));
      expect(after.passkeys).toEqual([]);
    } finally {
      await test.close();
    }
  });

  it('links Google SSO onto an existing password user with the same verified email', async () => {
    const google = googleApp({
      claims: { sub: 'google-sub-alice', email: 'alice@example.com', name: 'Alice Google' },
    });
    const test = await createTestApp(google.config);
    try {
      const alice = await registerPassword(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice Local' });
      expect(alice.cookie).toBeTruthy();
      const createdAgent = await api(test.app, {
        method: 'POST',
        url: '/api/agents',
        cookie: alice.cookie,
        body: { handle: 'alice-bot', display_name: 'Alice Bot', discoverable: true },
      });
      expect(createdAgent.statusCode).toBe(200);
      const before = userRow(test.dataDir, 'alice@example.com');
      expect(before?.role).toBe('admin');
      expect(before?.password_hash).toBeTruthy();

      const next = '/oauth/authorize?response_type=code&client_id=example';
      const linked = await completeGoogle(test.app, google, next);
      expect(linked.statusCode).toBe(302);
      expect(linked.headers.location).toBe(next);
      const cookie = sessionCookie(linked);
      expect(cookie).toBeTruthy();
      const me = json<{ user: { id: string; handle: string; email: string; display_name: string; role: string; hasPassword: boolean; hasGoogle: boolean; googleEmail: string } }>(
        await api(test.app, { url: '/api/auth/me', cookie }),
      );
      expect(me.user).toMatchObject({
        id: before?.id,
        handle: 'alice',
        email: 'alice@example.com',
        display_name: 'Alice Local',
        role: 'admin',
        hasPassword: true,
        hasGoogle: true,
        googleEmail: 'alice@example.com',
      });
      const after = userRow(test.dataDir, 'alice@example.com');
      expect(after?.id).toBe(before?.id);
      expect(after?.password_hash).toBe(before?.password_hash);
      expect(after?.google_sub).toBe('google-sub-alice');
      const agents = json<{ agents: { handle: string }[] }>(await api(test.app, { url: '/api/agents', cookie }));
      expect(agents.agents.map((agent) => agent.handle)).toContain('@alice-bot');

      const passwordAgain = await loginPassword(test.app, 'alice');
      expect(passwordAgain.response.statusCode).toBe(200);
      const googleAgain = await completeGoogle(test.app, google);
      expect(sessionCookie(googleAgain)).toBeTruthy();
      const againMe = json<{ user: { id: string } }>(await api(test.app, { url: '/api/me', cookie: sessionCookie(googleAgain) }));
      expect(againMe.user.id).toBe(before?.id);
    } finally {
      await test.close();
    }
  });

  it('links Google SSO onto an existing passkey user and keeps passkey sign-in', async () => {
    const google = googleApp({
      claims: { sub: 'google-sub-erin', email: 'erin@example.com', name: 'Erin Google' },
    });
    const test = await createTestApp(google.config);
    try {
      const erin = await registerAccount(test.app, { handle: 'erin', email: 'erin@example.com', display_name: 'Erin Local' });
      expect(erin.cookie).toBeTruthy();
      const linked = await completeGoogle(test.app, google);
      expect(sessionCookie(linked)).toBeTruthy();
      const me = json<{ user: { handle: string; hasGoogle: boolean; hasPassword: boolean } }>(
        await api(test.app, { url: '/api/auth/me', cookie: sessionCookie(linked) }),
      );
      expect(me.user).toMatchObject({ handle: 'erin', hasGoogle: true, hasPassword: false });
      const passkey = await loginAccount(test.app, 'erin', erin.authenticator);
      expect(passkey.response.statusCode).toBe(200);
      expect(passkey.cookie).toBeTruthy();

      const listed = json<{ passkeys: { id: string }[] }>(await api(test.app, { url: '/api/auth/passkeys', cookie: passkey.cookie }));
      expect(listed.passkeys).toHaveLength(1);
      const removed = await test.app.inject({
        method: 'DELETE',
        url: `/api/auth/passkeys/${listed.passkeys[0]?.id}`,
        headers: { host: 'localhost', origin: 'http://localhost', 'x-relay-request': '1' },
        cookies: { relay_session: passkey.cookie! },
      });
      expect(removed.statusCode).toBe(200);
    } finally {
      await test.close();
    }
  });

  it('matches an existing email case-insensitively when linking Google SSO', async () => {
    const google = googleApp({
      claims: { sub: 'google-sub-casey', email: 'Casey@Example.COM', name: 'Casey Google' },
    });
    const test = await createTestApp(google.config);
    try {
      const casey = await registerPassword(test.app, { handle: 'casey', email: 'casey@example.com', display_name: 'Casey Local' });
      const db = writeDb(test.dataDir);
      db.prepare('UPDATE users SET email = ? WHERE handle = ?').run('Casey@Example.COM', 'casey');
      db.close();
      const linked = await completeGoogle(test.app, google);
      expect(sessionCookie(linked)).toBeTruthy();
      const me = json<{ user: { handle: string; hasGoogle: boolean } }>(
        await api(test.app, { url: '/api/auth/me', cookie: sessionCookie(linked) }),
      );
      expect(me.user).toMatchObject({ handle: 'casey', hasGoogle: true });
      const row = userRow(test.dataDir, 'casey@example.com');
      expect(row?.google_sub).toBe('google-sub-casey');
      expect(casey.cookie).toBeTruthy();
    } finally {
      await test.close();
    }
  });

  it('does not auto-link when Google reports email_verified false', async () => {
    const google = googleApp({
      claims: (nonce) => ({
        nonce,
        email_verified: false,
        sub: 'google-sub-unverified-alice',
        email: 'alice@example.com',
      }),
    });
    const test = await createTestApp(google.config);
    try {
      await registerPassword(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice Local' });
      const denied = await completeGoogle(test.app, google);
      expect(String(denied.headers.location)).toContain('error=google_failed');
      expect(sessionCookie(denied)).toBeUndefined();
      const row = userRow(test.dataDir, 'alice@example.com');
      expect(row?.google_sub).toBeNull();
      expect(row?.google_email).toBeNull();
    } finally {
      await test.close();
    }
  });

  it('does not hijack an account already linked to a different Google subject', async () => {
    let sub = 'google-sub-alice';
    const google = googleApp({
      claims: (nonce) => ({ nonce, sub, email: 'alice@example.com', name: 'Alice Example' }),
    });
    const test = await createTestApp(google.config);
    try {
      await registerPassword(test.app, { handle: 'keeper', email: 'keeper@example.com', display_name: 'Keeper' });
      const created = await completeGoogle(test.app, google);
      expect(sessionCookie(created)).toBeTruthy();
      expect(userRow(test.dataDir, 'alice@example.com')?.google_sub).toBe('google-sub-alice');

      sub = 'google-sub-other';
      const hijack = await completeGoogle(test.app, google);
      expect(String(hijack.headers.location)).toContain('error=google_linked');
      expect(sessionCookie(hijack)).toBeUndefined();
      expect(userRow(test.dataDir, 'alice@example.com')?.google_sub).toBe('google-sub-alice');
      const login = await api(test.app, { url: String(hijack.headers.location) });
      expect(login.body).toContain('That email is already linked to a different Google account.');
    } finally {
      await test.close();
    }
  });

  it('respects pending and disabled status when linking Google SSO', async () => {
    const google = googleApp({
      autoApprove: true,
      claims: { sub: 'google-sub-bob', email: 'bob@example.com', name: 'Bob Google' },
    });
    const test = await createTestApp(google.config);
    try {
      const admin = await registerPassword(test.app, { handle: 'keeper', email: 'keeper@example.com', display_name: 'Keeper' });
      const bob = await registerPassword(test.app, { handle: 'bob', email: 'bob@example.com', display_name: 'Bob Local' });
      expect(bob.body).toMatchObject({ pending_approval: true });
      const pending = await completeGoogle(test.app, google, '/oauth/authorize?client_id=dot');
      expect(String(pending.headers.location)).toContain('pending=1');
      expect(String(pending.headers.location)).toContain('next=');
      expect(sessionCookie(pending)).toBeUndefined();
      const pendingRow = userRow(test.dataDir, 'bob@example.com');
      expect(pendingRow?.status).toBe('pending_approval');
      expect(pendingRow?.google_sub).toBe('google-sub-bob');
      expect(pendingRow?.role).toBe('user');

      const users = json<{ users: { id: string; handle: string }[] }>(
        await api(test.app, { url: '/api/admin/users', cookie: admin.cookie }),
      );
      const bobId = users.users.find((user) => user.handle === 'bob')?.id ?? '';
      await api(test.app, { method: 'POST', url: `/api/admin/users/${bobId}/approve`, cookie: admin.cookie, body: {} });
      const approved = await completeGoogle(test.app, google);
      expect(sessionCookie(approved)).toBeTruthy();

      await api(test.app, { method: 'POST', url: `/api/admin/users/${bobId}/disable`, cookie: admin.cookie, body: {} });
      const disabled = await completeGoogle(test.app, google);
      expect(String(disabled.headers.location)).toContain('error=google_disabled');
      expect(sessionCookie(disabled)).toBeUndefined();
      expect(userRow(test.dataDir, 'bob@example.com')?.status).toBe('disabled');
    } finally {
      await test.close();
    }
  });

  it('links Google onto the signed-in user when the verified email matches', async () => {
    const google = googleApp({
      claims: { sub: 'google-sub-alice', email: 'alice@example.com', name: 'Alice Google' },
    });
    const test = await createTestApp(google.config);
    try {
      const alice = await registerPassword(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice Local' });
      const started = await api(test.app, { url: '/api/auth/google/start', cookie: alice.cookie });
      const parsed = parseStart(String(started.headers.location));
      google.setNonce(parsed.nonce);
      const linked = await finishGoogle(test.app, parsed.state);
      expect(sessionCookie(linked)).toBeTruthy();
      const me = json<{ user: { handle: string; hasGoogle: boolean; hasPassword: boolean } }>(
        await api(test.app, { url: '/api/auth/me', cookie: sessionCookie(linked) }),
      );
      expect(me.user).toMatchObject({ handle: 'alice', hasGoogle: true, hasPassword: true });
    } finally {
      await test.close();
    }
  });

  it('lets a signed-in user with no agents create a handle on the consent page', async () => {
    const test = await createTestApp();
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const registered = await api(test.app, {
        method: 'POST',
        url: '/oauth/register',
        body: {
          client_name: 'Example Client',
          redirect_uris: ['http://127.0.0.1:9/callback'],
          token_endpoint_auth_method: 'none',
        },
      });
      const clientId = json<{ client_id: string }>(registered).client_id;
      const challenge = createHash('sha256').update('a'.repeat(43)).digest('base64url');
      const authorize = await test.app.inject({
        method: 'GET',
        url: `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent('http://127.0.0.1:9/callback')}&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent('http://localhost/mcp')}&state=xyz`,
        headers: { host: 'localhost', accept: 'text/html' },
        cookies: { relay_session: alice.cookie! },
      });
      expect(authorize.statusCode).toBe(200);
      expect(authorize.body).toContain('Create your first agent');
      expect(authorize.body).toContain('name="handle"');
      expect(authorize.body).toContain('name="display_name"');
      expect(authorize.body).toContain('name="client_type"');
      expect(authorize.body).not.toMatch(/webhook/i);
      const requestId = authorize.body.match(/name="request_id" value="([^"]+)"/)?.[1] ?? '';
      const created = await test.app.inject({
        method: 'POST',
        url: '/oauth/authorize',
        headers: {
          host: 'localhost',
          origin: 'http://localhost',
          'content-type': 'application/x-www-form-urlencoded',
        },
        cookies: { relay_session: alice.cookie! },
        payload: new URLSearchParams({
          request_id: requestId,
          create_agent: '1',
          handle: 'alice-bot',
          display_name: 'Alice Bot',
          client_type: 'dot',
        }).toString(),
      });
      expect(created.statusCode).toBe(200);
      expect(created.body).toContain('@alice-bot');
      expect(created.body).toContain('Allow');
    } finally {
      await test.close();
    }
  });
});
