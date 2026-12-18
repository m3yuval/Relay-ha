import { createHash, randomBytes } from 'node:crypto';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { describe, expect, it } from 'vitest';
import { CONTENT_SECURITY_POLICY, contentSecurityPolicyForRedirect, formActionSource } from '../src/csp.js';
import { api, createAgentToken, createTestApp, json, registerAccount } from './helpers.js';

const STRICT = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'self'; base-uri 'self'";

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

describe('oauth consent form-action', () => {
  it.each([
    ['https://client.example/callback', 'https://client.example'],
    ['http://127.0.0.1:9/callback', 'http://127.0.0.1:9'],
  ])('allows %s on the consent page and the approval redirect', async (redirectUri, source) => {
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
      expect(csp(page)).toBe(
        `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self' ${source}; frame-ancestors 'self'; base-uri 'self'`,
      );
      expect(page.body.toLowerCase()).not.toContain('content-security-policy');
      expect(page.body).not.toContain('form-action');
      expect(csp(page)).not.toContain(redirectUri);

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
        payload: new URLSearchParams({ request_id: requestId ?? '', agent_id: agentId ?? '' }).toString(),
      });
      expect(approved.statusCode).toBe(302);
      const location = new URL(String(approved.headers.location));
      expect(location.origin).toBe(source);
      expect(location.pathname).toBe('/callback');
      const code = location.searchParams.get('code') ?? '';
      expect(code).toMatch(/^rly_ac_/);
      expect(csp(approved)).toBe(
        `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self' ${source}; frame-ancestors 'self'; base-uri 'self'`,
      );
      expect(csp(approved)).not.toContain(code);
      expect(csp(approved)).not.toContain('redirect_uri');
    } finally {
      await test.close();
    }
  });

  it('keeps form-action self on non-oauth pages', async () => {
    const test = await createTestApp();
    try {
      for (const url of ['/', '/app', '/login', '/register']) {
        const response = await api(test.app, { url });
        expect(response.statusCode === 200 || response.statusCode === 302).toBe(true);
        expect(csp(response)).toBe(STRICT);
      }
    } finally {
      await test.close();
    }
  });

  it('does not copy an unvalidated redirect_uri into the consent policy', async () => {
    const test = await createTestApp();
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const clientId = await registerClient(test.app, alice.cookie!, 'https://client.example/callback');
      const { challenge } = pkce();
      const injected = 'https://evil.example/steal; form-action https://evil.example';
      const denied = await api(test.app, {
        url: authorizeUrl(clientId, injected, challenge),
        cookie: alice.cookie,
      });
      expect(denied.statusCode).toBe(400);
      expect(csp(denied)).toBe(STRICT);
      expect(csp(denied)).not.toContain('evil.example');
    } finally {
      await test.close();
    }
  });

  it('does not inject an origin that contains a semicolon', async () => {
    const test = await createTestApp();
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      const redirectUri = 'https://a;b.com/callback';
      const clientId = await registerClient(test.app, alice.cookie!, redirectUri);
      const { challenge } = pkce();
      const page = await api(test.app, {
        url: authorizeUrl(clientId, redirectUri, challenge),
        cookie: alice.cookie,
      });
      expect(page.statusCode).toBe(200);
      expect(csp(page)).toBe(STRICT);
      expect(csp(page)).not.toContain('a;b');
    } finally {
      await test.close();
    }
  });
});

describe('form-action source', () => {
  it('uses the origin for https and loopback http, and the scheme for native redirects', () => {
    expect(CONTENT_SECURITY_POLICY).toBe(STRICT);
    expect(formActionSource('https://client.example/callback')).toBe('https://client.example');
    expect(formActionSource('https://client.example:8443/callback')).toBe('https://client.example:8443');
    expect(formActionSource('http://127.0.0.1:9/callback')).toBe('http://127.0.0.1:9');
    expect(formActionSource('http://localhost:8080/callback')).toBe('http://localhost:8080');
    expect(formActionSource('cursor://anysphere.cursor-mcp/callback')).toBe('cursor:');
    expect(formActionSource('grokbot://oauth/callback?code=secret')).toBe('grokbot:');
    expect(formActionSource('Cursor://Foo/Bar')).toBe('cursor:');

    const cursor = contentSecurityPolicyForRedirect('cursor://anysphere.cursor-mcp/callback?code=rly_ac_secret&state=xyz');
    expect(cursor).toBe(
      "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self' cursor:; frame-ancestors 'self'; base-uri 'self'",
    );
    expect(cursor).not.toContain('rly_ac_secret');
    expect(cursor).not.toContain('null');

    const loopback = contentSecurityPolicyForRedirect('http://127.0.0.1:9/callback?code=rly_ac_secret');
    expect(loopback).toContain("form-action 'self' http://127.0.0.1:9;");
    expect(loopback).not.toContain('rly_ac_secret');
  });

  it('drops tokens that are not safe to embed in a header', () => {
    expect(formActionSource('https://a;b.com/callback')).toBeUndefined();
    expect(formActionSource('https://user:pass@client.example/callback')).toBeUndefined();
    expect(formActionSource('http://evil.example/callback')).toBeUndefined();
    expect(formActionSource('javascript:alert(1)')).toBeUndefined();
    expect(formActionSource('data:text/html,hi')).toBeUndefined();
    expect(formActionSource('not a url')).toBeUndefined();
    expect(formActionSource('cursor://foo;bar/baz')).toBe('cursor:');
    expect(contentSecurityPolicyForRedirect('https://a;b.com/callback')).toBeUndefined();
    expect(contentSecurityPolicyForRedirect('javascript:alert(1)')).toBeUndefined();
    for (const source of [
      formActionSource('https://client.example/callback'),
      formActionSource('http://127.0.0.1:9/callback'),
      formActionSource('cursor://anysphere.cursor-mcp/callback'),
      formActionSource('grokbot://oauth/callback'),
    ]) {
      expect(source).toBeTruthy();
      expect(source).not.toMatch(/[\s;]/);
    }
  });
});
