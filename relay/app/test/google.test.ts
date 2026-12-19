import { createHash, createSign, generateKeyPairSync } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { SoftwareAuthenticator } from './authenticator.js';
import { api, createTestApp, json, registerAccount, sessionCookie } from './helpers.js';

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
