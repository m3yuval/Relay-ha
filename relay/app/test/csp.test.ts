import { createHash, randomBytes } from 'node:crypto';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { describe, expect, it } from 'vitest';
import { AUTHORIZE_CONTENT_SECURITY_POLICY, CONTENT_SECURITY_POLICY, contentSecurityPolicyForRequest } from '../src/csp.js';
import { api, createAgentToken, createTestApp, json, registerAccount } from './helpers.js';

const STRICT =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'self'; base-uri 'self'";
const AUTHORIZE =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'self'; base-uri 'self'";

function directives(policy: string): string[] {
  return policy
    .split(';')
    .map((part) => part.trim())
    .filter(Boolean);
}

function pkce() {
  const verifier = randomBytes(32).toString('base64url');
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  return { verifier, challenge };
}

function csp(response: LightMyRequestResponse): string {
  const value = response.headers['content-security-policy'];
  expect(Array.isArray(value)).toBe(false);
  return String(value ?? '');
}

function authorizeUrl(clientId: string, redirectUri: string, challenge: string): string {
  return `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent('http://localhost/mcp')}&state=xyz`;
}

async function registerClient(app: FastifyInstance, cookie: string, redirectUri: string) {
  const registered = await api(app, {
    method: 'POST',
    url: '/oauth/register',
    cookie,
    body: {
      client_name: 'Example Client',
      redirect_uris: [redirectUri],
      token_endpoint_auth_method: 'none',
    },
  });
  expect(registered.statusCode).toBe(200);
  return json<{ client_id: string }>(registered).client_id;
}

describe('content security policy', () => {
  it('omits only form-action on the authorize endpoint', () => {
    expect(CONTENT_SECURITY_POLICY).toBe(STRICT);
    expect(AUTHORIZE_CONTENT_SECURITY_POLICY).toBe(AUTHORIZE);
    expect(directives(AUTHORIZE_CONTENT_SECURITY_POLICY)).toEqual(
      directives(CONTENT_SECURITY_POLICY).filter((part) => !part.startsWith('form-action')),
    );
    expect(AUTHORIZE_CONTENT_SECURITY_POLICY).not.toMatch(/form-action/i);

    expect(contentSecurityPolicyForRequest('/oauth/authorize')).toBe(AUTHORIZE_CONTENT_SECURITY_POLICY);
    expect(contentSecurityPolicyForRequest('/oauth/authorize?response_type=code&state=xyz')).toBe(
      AUTHORIZE_CONTENT_SECURITY_POLICY,
    );
    for (const url of ['/', '/login', '/register', '/app', '/agents', '/api/agents', '/oauth/token', '/oauth/register']) {
      expect(contentSecurityPolicyForRequest(url)).toBe(CONTENT_SECURITY_POLICY);
    }
    expect(contentSecurityPolicyForRequest('/oauth/authorize/extra')).toBe(CONTENT_SECURITY_POLICY);
  });
});

describe('oauth authorize form-action', () => {
  it.each([
    ['https://www.example.com/callback', 'https://www.example.com'],
    ['https://client.example/callback', 'https://client.example'],
    ['http://127.0.0.1:9/callback', 'http://127.0.0.1:9'],
  ])('omits form-action on GET and POST for %s', async (redirectUri, source) => {
    const test = await createTestApp();
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      const clientId = await registerClient(test.app, alice.cookie!, redirectUri);
      const { challenge } = pkce();
      const page = await api(test.app, {
        url: authorizeUrl(clientId, redirectUri, challenge),
        cookie: alice.cookie,
      });
      expect(page.statusCode).toBe(200);
      expect(String(page.headers['content-type'])).toContain('text/html');
      expect(csp(page)).toBe(AUTHORIZE);
      expect(csp(page)).not.toMatch(/form-action/i);
      expect(csp(page)).not.toContain(source);
      expect(csp(page)).not.toContain(redirectUri);
      expect(page.body.toLowerCase()).not.toContain('content-security-policy');
      expect(page.body).not.toContain('form-action');

      const requestId = /name="request_id" value="([^"]+)"/.exec(page.body)?.[1];
      const agentId = /name="agent_id" value="([^"]+)"/.exec(page.body)?.[1];
      expect(requestId).toBeTruthy();
      expect(agentId).toBeTruthy();
      const approved = await test.app.inject({
        method: 'POST',
        url: '/oauth/authorize',
        headers: {
          host: 'localhost',
          origin: 'http://localhost',
          'sec-fetch-site': 'same-origin',
          'content-type': 'application/x-www-form-urlencoded',
        },
        cookies: { relay_session: alice.cookie! },
        payload: new URLSearchParams({ request_id: requestId ?? '', agent_id: agentId ?? '', replace: 'true' }).toString(),
      });
      expect(approved.statusCode).toBe(302);
      const location = new URL(String(approved.headers.location));
      expect(location.origin).toBe(source);
      expect(location.pathname).toBe('/callback');
      const code = location.searchParams.get('code') ?? '';
      expect(code).toMatch(/^rly_ac_/);
      expect(csp(approved)).toBe(AUTHORIZE);
      expect(csp(approved)).not.toMatch(/form-action/i);
      expect(csp(approved)).not.toContain(source);
      expect(csp(approved)).not.toContain(code);
      expect(csp(approved)).not.toContain('redirect_uri');
    } finally {
      await test.close();
    }
  });

  it('omits form-action on authorize errors and client error redirects', async () => {
    const test = await createTestApp();
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const redirectUri = 'https://www.example.com/callback';
      const clientId = await registerClient(test.app, alice.cookie!, redirectUri);
      const denied = await api(test.app, {
        url: authorizeUrl(clientId, 'https://evil.example/steal', 'not-a-challenge'),
        cookie: alice.cookie,
      });
      expect(denied.statusCode).toBe(400);
      expect(csp(denied)).toBe(AUTHORIZE);
      expect(csp(denied)).not.toContain('evil.example');
      expect(csp(denied)).not.toMatch(/form-action/i);

      const { challenge } = pkce();
      const bounced = await api(test.app, {
        url: authorizeUrl(clientId, redirectUri, challenge).replace(`code_challenge=${challenge}`, 'code_challenge=short'),
        cookie: alice.cookie,
      });
      expect(bounced.statusCode).toBe(302);
      const location = new URL(String(bounced.headers.location));
      expect(location.origin).toBe('https://www.example.com');
      expect(location.searchParams.get('error')).toBe('invalid_request');
      expect(csp(bounced)).toBe(AUTHORIZE);
      expect(csp(bounced)).not.toContain('www.example.com');

      const blocked = await test.app.inject({
        method: 'POST',
        url: '/oauth/authorize',
        headers: {
          host: 'localhost',
          origin: 'https://evil.example',
          'content-type': 'application/x-www-form-urlencoded',
        },
        cookies: { relay_session: alice.cookie! },
        payload: 'request_id=oar_example&agent_id=agt_example',
      });
      expect(blocked.statusCode).toBe(403);
      expect(csp(blocked)).toBe(AUTHORIZE);
      expect(csp(blocked)).not.toContain('evil.example');
    } finally {
      await test.close();
    }
  });

  it('keeps form-action self on non-authorize routes', async () => {
    const test = await createTestApp();
    try {
      for (const url of ['/', '/app', '/onboarding', '/login', '/register', '/logo.png', '/favicon.png', '/agents', '/api/agents', '/healthz']) {
        const response = await api(test.app, { url });
        expect(csp(response)).toBe(STRICT);
        expect(csp(response)).toContain("form-action 'self'");
      }
      const token = await api(test.app, { method: 'POST', url: '/oauth/token', body: {} });
      expect(token.statusCode).toBe(401);
      expect(csp(token)).toBe(STRICT);
      const registered = await api(test.app, {
        method: 'POST',
        url: '/oauth/register',
        body: { client_name: 'Example Client', redirect_uris: ['https://www.example.com/callback'] },
      });
      expect(registered.statusCode).toBe(200);
      expect(csp(registered)).toBe(STRICT);
      expect(csp(registered)).not.toContain('www.example.com');
    } finally {
      await test.close();
    }
  });

  it('does not copy a semicolon into the authorize policy', async () => {
    const test = await createTestApp();
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      const redirectUri = 'https://a;b.example/callback';
      const clientId = await registerClient(test.app, alice.cookie!, redirectUri);
      const { challenge } = pkce();
      const page = await api(test.app, {
        url: authorizeUrl(clientId, redirectUri, challenge),
        cookie: alice.cookie,
      });
      expect(page.statusCode).toBe(200);
      expect(csp(page)).toBe(AUTHORIZE);
      expect(csp(page)).not.toContain('a;b');
      expect(csp(page)).not.toMatch(/form-action/i);
    } finally {
      await test.close();
    }
  });
});
