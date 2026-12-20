import { createHash, randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { describe, expect, it } from 'vitest';
import { api, createAgentToken, createTestApp, json, loginAccount, mcp, registerAccount } from './helpers.js';

function pkce() {
  const verifier = randomBytes(32).toString('base64url');
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  return { verifier, challenge };
}

describe('oauth 2.1', () => {
  it('discovers metadata, registers a client, and issues a bound token', async () => {
    const test = await createTestApp();
    try {
      const resource = await api(test.app, { url: '/.well-known/oauth-protected-resource' });
      expect(json(resource)).toMatchObject({
        resource: 'http://localhost/mcp',
        authorization_servers: ['http://localhost'],
        scopes_supported: ['relay', 'offline_access'],
      });
      const server = await api(test.app, { url: '/.well-known/oauth-authorization-server' });
      expect(json(server)).toMatchObject({
        issuer: 'http://localhost',
        code_challenge_methods_supported: ['S256'],
        client_id_metadata_document_supported: true,
        scopes_supported: ['relay', 'offline_access'],
      });
      expect(json(await api(test.app, { url: '/.well-known/openid-configuration' })).issuer).toBe('http://localhost');
      expect(json(await api(test.app, { url: '/.well-known/oauth-protected-resource/mcp' })).resource).toBe('http://localhost/mcp');

      const unauthenticated = await test.app.inject({ method: 'POST', url: '/mcp', headers: { host: 'localhost', 'content-type': 'application/json', accept: 'application/json' }, payload: { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} } });
      expect(unauthenticated.statusCode).toBe(401);
      expect(String(unauthenticated.headers['www-authenticate'])).toContain('resource_metadata="http://localhost/.well-known/oauth-protected-resource"');

      const queryToken = await test.app.inject({ method: 'GET', url: '/mcp?access_token=rly_at_secret', headers: { host: 'localhost' } });
      expect(queryToken.statusCode).toBe(400);
      expect(json(queryToken).error).toBe('token_in_query');

      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const agent = await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      const registered = await api(test.app, {
        method: 'POST',
        url: '/oauth/register',
        body: {
          client_name: 'Example Client',
          redirect_uris: ['http://127.0.0.1:9/callback'],
          token_endpoint_auth_method: 'none',
        },
      });
      expect(registered.statusCode).toBe(200);
      const clientId = json<{ client_id: string }>(registered).client_id;
      const { verifier, challenge } = pkce();
      const authorize = await api(test.app, {
        url: `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent('http://127.0.0.1:9/callback')}&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent('http://localhost/mcp')}&state=xyz`,
        cookie: alice.cookie,
        headers: { accept: 'application/json' },
      });
      expect(authorize.statusCode).toBe(200);
      const consent = json<{ request_id: string; redirect_host: string; agents: { id: string }[] }>(authorize);
      expect(consent.redirect_host).toBe('127.0.0.1:9');
      const approved = await api(test.app, {
        method: 'POST',
        url: '/oauth/authorize',
        cookie: alice.cookie,
        headers: { accept: 'application/json' },
        body: { request_id: consent.request_id, agent_id: consent.agents[0]?.id, replace: true },
      });
      const redirect = new URL(json<{ redirect_to: string }>(approved).redirect_to);
      expect(redirect.searchParams.get('state')).toBe('xyz');
      const code = redirect.searchParams.get('code') ?? '';
      const issued = await test.app.inject({
        method: 'POST',
        url: '/oauth/token',
        headers: { host: 'localhost', 'content-type': 'application/x-www-form-urlencoded' },
        payload: new URLSearchParams({
          grant_type: 'authorization_code',
          code,
          redirect_uri: 'http://127.0.0.1:9/callback',
          client_id: clientId,
          code_verifier: verifier,
          resource: 'http://localhost/mcp',
        }).toString(),
      });
      expect(issued.statusCode).toBe(200);
      expect(String(issued.headers['cache-control'])).toContain('no-store');
      const tokens = json<{ access_token: string; refresh_token: string; token_type: string; scope: string }>(issued);
      expect(tokens.token_type).toBe('Bearer');
      expect(tokens.scope).toBe('relay');
      const authed = await mcp(test.app, tokens.access_token, {
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'dots', version: '1' } },
      });
      expect(authed.statusCode).toBe(200);
      expect(json<{ result: { protocolVersion: string } }>(authed).result.protocolVersion).toBe('2025-06-18');

      const refreshed = await test.app.inject({
        method: 'POST',
        url: '/oauth/token',
        headers: { host: 'localhost', 'content-type': 'application/json' },
        payload: { grant_type: 'refresh_token', refresh_token: tokens.refresh_token, client_id: clientId, resource: 'http://localhost/mcp' },
      });
      expect(refreshed.statusCode).toBe(200);
      const next = json<{ access_token: string; refresh_token: string }>(refreshed);
      const reused = await test.app.inject({
        method: 'POST',
        url: '/oauth/token',
        headers: { host: 'localhost', 'content-type': 'application/json' },
        payload: { grant_type: 'refresh_token', refresh_token: tokens.refresh_token, client_id: clientId, resource: 'http://localhost/mcp' },
      });
      expect(reused.statusCode).toBe(400);
      const revokedAccess = await mcp(test.app, next.access_token, { jsonrpc: '2.0', id: 1, method: 'ping' });
      expect(revokedAccess.statusCode).toBe(401);

      const again = await test.app.inject({
        method: 'POST',
        url: '/oauth/token',
        headers: { host: 'localhost', 'content-type': 'application/json' },
        payload: { grant_type: 'refresh_token', refresh_token: next.refresh_token, client_id: clientId, resource: 'http://localhost/mcp' },
      });
      expect(again.statusCode).toBe(400);

      const bearer = await mcp(test.app, agent.token, { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 't', version: '1' } } });
      expect(bearer.statusCode).toBe(200);
      await api(test.app, { method: 'POST', url: `/api/agents/${agent.agent.id}/tokens/${agent.tokenId}/revoke`, cookie: alice.cookie, body: {} });
      const after = await mcp(test.app, agent.token, { jsonrpc: '2.0', id: 2, method: 'tools/list' }, String(bearer.headers['mcp-session-id']));
      expect(after.statusCode).toBe(401);
    } finally {
      await test.close();
    }
  });

  it('fetches a client metadata document only when private webhooks are allowed', async () => {
    const hits = { count: 0 };
    const server = createServer((req, res) => {
      hits.count += 1;
      const document = {
        client_id: `http://127.0.0.1:${(server.address() as AddressInfo).port}/client.json`,
        client_name: 'Local Client',
        redirect_uris: ['http://127.0.0.1:9/callback'],
        token_endpoint_auth_method: 'none',
      };
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(document));
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;
    const clientId = `http://127.0.0.1:${port}/client.json`;
    const blocked = await createTestApp({ allowPrivateWebhooks: false });
    const allowed = await createTestApp({ allowPrivateWebhooks: true });
    try {
      const alice = await registerAccount(allowed.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      await createAgentToken(allowed.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      const { challenge } = pkce();
      const ok = await api(allowed.app, {
        url: `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent('http://127.0.0.1:9/callback')}&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent('http://localhost/mcp')}`,
        cookie: alice.cookie,
        headers: { accept: 'application/json' },
      });
      expect(ok.statusCode).toBe(200);
      expect(hits.count).toBeGreaterThan(0);
      const before = hits.count;
      const denied = await api(blocked.app, {
        url: `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent('http://127.0.0.1:9/callback')}&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent('http://localhost/mcp')}`,
        headers: { accept: 'application/json' },
      });
      expect(denied.statusCode).toBe(400);
      expect(hits.count).toBe(before);
    } finally {
      await blocked.close();
      await allowed.close();
      await new Promise<void>((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
    }
  });

  it('accepts a CIMD client that lists private_key_jwt when none is also supported', async () => {
    const metadata = await cimdServer({
      client_name: 'Public Client',
      redirect_uris: ['http://127.0.0.1:9/callback'],
      token_endpoint_auth_method: 'private_key_jwt',
      token_endpoint_auth_methods_supported: ['none', 'private_key_jwt'],
    });
    const test = await createTestApp({ allowPrivateWebhooks: true });
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      const { verifier, challenge } = pkce();
      const redirectUri = 'http://127.0.0.1:9/callback';
      const missingPkce = await api(test.app, {
        url: `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(metadata.clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}&resource=${encodeURIComponent('http://localhost/mcp')}`,
        cookie: alice.cookie,
        headers: { accept: 'application/json' },
      });
      expect(missingPkce.statusCode).toBe(302);
      expect(String(missingPkce.headers.location)).toContain('error=invalid_request');

      const foreign = await api(test.app, {
        url: `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(metadata.clientId)}&redirect_uri=${encodeURIComponent('http://127.0.0.1:9/other')}&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent('http://localhost/mcp')}`,
        cookie: alice.cookie,
        headers: { accept: 'application/json' },
      });
      expect(foreign.statusCode).toBe(400);

      const authorize = await api(test.app, {
        url: `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(metadata.clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent('http://localhost/mcp')}&state=cimd`,
        cookie: alice.cookie,
        headers: { accept: 'application/json' },
      });
      expect(authorize.statusCode).toBe(200);
      const consent = json<{ request_id: string; agents: { id: string }[] }>(authorize);
      const approved = await api(test.app, {
        method: 'POST',
        url: '/oauth/authorize',
        cookie: alice.cookie,
        headers: { accept: 'application/json' },
        body: { request_id: consent.request_id, agent_id: consent.agents[0]?.id, replace: true },
      });
      const code = new URL(json<{ redirect_to: string }>(approved).redirect_to).searchParams.get('code') ?? '';
      const issued = await test.app.inject({
        method: 'POST',
        url: '/oauth/token',
        headers: { host: 'localhost', 'content-type': 'application/json' },
        payload: {
          grant_type: 'authorization_code',
          code,
          redirect_uri: redirectUri,
          client_id: metadata.clientId,
          code_verifier: verifier,
          resource: 'http://localhost/mcp',
        },
      });
      expect(issued.statusCode).toBe(200);
      expect(json<{ token_type: string; access_token: string }>(issued).token_type).toBe('Bearer');
    } finally {
      await test.close();
      await metadata.stop();
    }
  });

  it('authorizes a native CIMD client with ephemeral loopback ports', async () => {
    const seen = { userAgent: '' };
    const metadata = await cimdServer(
      {
        client_uri: 'https://app.example.com/desktop',
        application_type: 'native',
        client_name: 'Desktop Client',
        redirect_uris: ['http://127.0.0.1/callback/xyz', 'http://localhost/callback/xyz', 'http://[::1]/callback/xyz'],
        token_endpoint_auth_method: 'none',
        token_endpoint_auth_methods_supported: ['none'],
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
      },
      seen,
    );
    const test = await createTestApp({ allowPrivateWebhooks: true });
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      expect(seen.userAgent).toBe('');

      for (const redirectUri of [
        'http://127.0.0.1:54321/callback/xyz',
        'http://localhost:54321/callback/xyz',
        'http://[::1]:54321/callback/xyz',
      ]) {
        const issued = await completeNativeGrant(test.app, alice.cookie!, metadata.clientId, redirectUri);
        expect(issued.statusCode).toBe(200);
        const tokens = json<{ access_token: string; token_type: string }>(issued);
        expect(tokens.token_type).toBe('Bearer');
        const authed = await mcp(test.app, tokens.access_token, {
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'desktop', version: '1' } },
        });
        expect(authed.statusCode).toBe(200);
      }
      expect(seen.userAgent).toBe('Relay/1.0');

      const { challenge } = pkce();
      for (const redirectUri of [
        'http://127.0.0.1:54321/other',
        'http://127.0.0.1:54321/callback/xyz?extra=1',
        'http://localhost:54321/callback/other',
        'http://127.0.0.1:54321/callback/xyz/extra',
      ]) {
        const denied = await api(test.app, {
          url: `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(metadata.clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent('http://localhost/mcp')}`,
          cookie: alice.cookie,
          headers: { accept: 'application/json' },
        });
        expect(denied.statusCode).toBe(400);
        expect(json(denied).error).toBe('invalid_request');
      }
    } finally {
      await test.close();
      await metadata.stop();
    }
  });

  it('rejects a non-loopback redirect URI with a different port', async () => {
    const test = await createTestApp();
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      const registered = await api(test.app, {
        method: 'POST',
        url: '/oauth/register',
        body: {
          client_name: 'Example Client',
          redirect_uris: ['https://app.example.com/cb'],
          token_endpoint_auth_method: 'none',
        },
      });
      expect(registered.statusCode).toBe(200);
      const clientId = json<{ client_id: string }>(registered).client_id;
      const { challenge } = pkce();
      const denied = await api(test.app, {
        url: `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent('https://app.example.com:8443/cb')}&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent('http://localhost/mcp')}`,
        cookie: alice.cookie,
        headers: { accept: 'application/json' },
      });
      expect(denied.statusCode).toBe(400);
      expect(json(denied).error).toBe('invalid_request');
    } finally {
      await test.close();
    }
  });

  it('rejects a token request whose redirect URI port differs from authorize', async () => {
    const metadata = await cimdServer({
      client_name: 'Desktop Client',
      application_type: 'native',
      redirect_uris: ['http://127.0.0.1/callback/xyz', 'http://localhost/callback/xyz'],
      token_endpoint_auth_method: 'none',
    });
    const test = await createTestApp({ allowPrivateWebhooks: true });
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      const { verifier, challenge } = pkce();
      const redirectUri = 'http://127.0.0.1:54321/callback/xyz';
      const authorize = await api(test.app, {
        url: `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(metadata.clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent('http://localhost/mcp')}&state=native`,
        cookie: alice.cookie,
        headers: { accept: 'application/json' },
      });
      expect(authorize.statusCode).toBe(200);
      const consent = json<{ request_id: string; agents: { id: string }[] }>(authorize);
      const approved = await api(test.app, {
        method: 'POST',
        url: '/oauth/authorize',
        cookie: alice.cookie,
        headers: { accept: 'application/json' },
        body: { request_id: consent.request_id, agent_id: consent.agents[0]?.id, replace: true },
      });
      expect(approved.statusCode).toBe(200);
      const code = new URL(json<{ redirect_to: string }>(approved).redirect_to).searchParams.get('code') ?? '';
      const mismatched = await test.app.inject({
        method: 'POST',
        url: '/oauth/token',
        headers: { host: 'localhost', 'content-type': 'application/json' },
        payload: {
          grant_type: 'authorization_code',
          code,
          redirect_uri: 'http://127.0.0.1:54322/callback/xyz',
          client_id: metadata.clientId,
          code_verifier: verifier,
          resource: 'http://localhost/mcp',
        },
      });
      expect(mismatched.statusCode).toBe(400);
      expect(json(mismatched).error).toBe('invalid_grant');
    } finally {
      await test.close();
      await metadata.stop();
    }
  });

  it('rejects a CIMD client that does not support none', async () => {
    const onlyPrivate = await cimdServer({
      client_name: 'Private Client',
      redirect_uris: ['http://127.0.0.1:9/callback'],
      token_endpoint_auth_method: 'private_key_jwt',
      token_endpoint_auth_methods_supported: ['private_key_jwt'],
    });
    const missingList = await cimdServer({
      client_name: 'Private Client',
      redirect_uris: ['http://127.0.0.1:9/callback'],
      token_endpoint_auth_method: 'private_key_jwt',
    });
    const test = await createTestApp({ allowPrivateWebhooks: true });
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const { challenge } = pkce();
      for (const clientId of [onlyPrivate.clientId, missingList.clientId]) {
        const denied = await api(test.app, {
          url: `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent('http://127.0.0.1:9/callback')}&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent('http://localhost/mcp')}`,
          cookie: alice.cookie,
          headers: { accept: 'application/json' },
        });
        expect(denied.statusCode).toBe(400);
        expect(json(denied).error).toBe('invalid_request');
      }
    } finally {
      await test.close();
      await onlyPrivate.stop();
      await missingList.stop();
    }
  });

  it('accepts offline_access alone and alongside relay', async () => {
    const test = await createTestApp();
    try {
      expect(json(await api(test.app, { url: '/.well-known/oauth-protected-resource' })).scopes_supported).toEqual([
        'relay',
        'offline_access',
      ]);
      expect(json(await api(test.app, { url: '/.well-known/oauth-authorization-server' })).scopes_supported).toEqual([
        'relay',
        'offline_access',
      ]);
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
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
      const alone = await grantScope(test.app, alice.cookie!, clientId, 'offline_access');
      expect(alone.scope).toBe('offline_access');
      const refreshed = await test.app.inject({
        method: 'POST',
        url: '/oauth/token',
        headers: { host: 'localhost', 'content-type': 'application/json' },
        payload: {
          grant_type: 'refresh_token',
          refresh_token: alone.refresh_token,
          client_id: clientId,
          resource: 'http://localhost/mcp',
          scope: 'offline_access',
        },
      });
      expect(refreshed.statusCode).toBe(200);
      expect(json<{ scope: string }>(refreshed).scope).toBe('offline_access');

      const both = await grantScope(test.app, alice.cookie!, clientId, 'relay offline_access');
      expect(both.scope).toBe('relay offline_access');
      const ordered = await grantScope(test.app, alice.cookie!, clientId, 'offline_access relay');
      expect(ordered.scope).toBe('relay offline_access');
    } finally {
      await test.close();
    }
  });

  it('accepts a same-origin consent post when the browser sends Origin null', async () => {
    const test = await createTestApp();
    try {
      const consent = await beginConsent(test.app);
      const approved = await postConsent(test.app, consent, {
        origin: 'null',
        'sec-fetch-site': 'same-origin',
      });
      expect(approved.statusCode).toBe(302);
      const location = new URL(String(approved.headers.location));
      expect(location.origin).toBe('http://127.0.0.1:9');
      expect(location.pathname).toBe('/callback');
      expect(location.searchParams.get('code')).toMatch(/^rly_ac_/);
      expect(location.searchParams.get('state')).toBe('xyz');
    } finally {
      await test.close();
    }
  });

  it('rejects a consent post with Origin null from a cross-site fetch', async () => {
    const test = await createTestApp();
    try {
      const consent = await beginConsent(test.app);
      const denied = await postConsent(test.app, consent, {
        origin: 'null',
        'sec-fetch-site': 'cross-site',
      });
      expect(denied.statusCode).toBe(403);
      expect(json(denied)).toMatchObject({ error: 'origin_not_allowed', message: 'Origin is not allowed.' });
    } finally {
      await test.close();
    }
  });

  it('lists only the signed-in user agents and requires replace for a connected handle', async () => {
    const test = await createTestApp();
    try {
      const admin = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      await createAgentToken(test.app, admin.cookie!, 'alpha', 'Alpha');
      const taken = await createAgentToken(test.app, admin.cookie!, 'beta', 'Beta');
      const bob = await registerAccount(test.app, { handle: 'bob', email: 'bob@example.com', display_name: 'Bob' });
      const users = json<{ users: { id: string; handle: string }[] }>(await api(test.app, { url: '/api/admin/users', cookie: admin.cookie }));
      await api(test.app, {
        method: 'POST',
        url: `/api/admin/users/${users.users.find((user) => user.handle === 'bob')?.id}/approve`,
        cookie: admin.cookie,
        body: {},
      });
      const bobLogin = await loginAccount(test.app, 'bob', bob.authenticator);
      const other = await createAgentToken(test.app, bobLogin.cookie!, 'other', 'Other');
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
      const first = await connectAgent(test.app, admin.cookie!, clientId, taken.agent.id);
      expect(first.statusCode).toBe(200);
      const { verifier, challenge } = pkce();
      const authorizeUrl = `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent('http://127.0.0.1:9/callback')}&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent('http://localhost/mcp')}&state=xyz`;
      const jsonConsent = await api(test.app, {
        url: authorizeUrl,
        cookie: admin.cookie,
        headers: { accept: 'application/json' },
      });
      expect(jsonConsent.statusCode).toBe(200);
      const consent = json<{
        request_id: string;
        agents: { id: string; handle: string; connected: boolean; client_name: string | null }[];
      }>(jsonConsent);
      const handles = consent.agents.map((agent) => agent.handle);
      expect(handles).toEqual(['@alpha', '@beta']);
      expect(handles).not.toContain('@other');
      expect(consent.agents.find((agent) => agent.handle === '@alpha')?.connected).toBe(false);
      expect(consent.agents.find((agent) => agent.handle === '@beta')).toMatchObject({
        connected: true,
        client_name: 'Example Client',
      });

      const page = await api(test.app, { url: authorizeUrl, cookie: admin.cookie });
      expect(page.statusCode).toBe(200);
      expect(page.body).toContain('@alpha');
      expect(page.body).toContain('@beta');
      expect(page.body).not.toContain('@other');
      expect(page.body).toContain('Connected');
      expect(page.body).toContain('Example Client');
      expect(page.body).toContain('>Replace</button>');
      expect(page.body).toContain('name="replace" value="true"');
      expect(page.body).toContain('class="logo logo-mark"');
      const beta = consent.agents.find((agent) => agent.handle === '@beta');
      expect(page.body).not.toContain(`type="radio" name="agent_id" value="${beta?.id}"`);

      const blocked = await api(test.app, {
        method: 'POST',
        url: '/oauth/authorize',
        cookie: admin.cookie,
        headers: { accept: 'application/json' },
        body: { request_id: consent.request_id, agent_id: beta?.id },
      });
      expect(blocked.statusCode).toBe(400);
      expect(json(blocked)).toMatchObject({ error: 'replace_required' });
      const probe = {
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 't', version: '1' } },
      };
      const still = await mcp(test.app, first.tokens.access_token, probe);
      expect(still.statusCode).toBe(200);

      const foreign = await api(test.app, {
        method: 'POST',
        url: '/oauth/authorize',
        cookie: admin.cookie,
        headers: { accept: 'application/json' },
        body: { request_id: consent.request_id, agent_id: other.agent.id, replace: true },
      });
      expect(foreign.statusCode).toBe(400);
      expect(json(foreign).error).toBe('invalid_target');

      const replaced = await api(test.app, {
        method: 'POST',
        url: '/oauth/authorize',
        cookie: admin.cookie,
        headers: { accept: 'application/json' },
        body: { request_id: consent.request_id, agent_id: beta?.id, replace: true },
      });
      expect(replaced.statusCode).toBe(200);
      const oldAccess = await mcp(test.app, first.tokens.access_token, { ...probe, id: 2 });
      expect(oldAccess.statusCode).toBe(401);
      const oldRefresh = await test.app.inject({
        method: 'POST',
        url: '/oauth/token',
        headers: { host: 'localhost', 'content-type': 'application/json' },
        payload: {
          grant_type: 'refresh_token',
          refresh_token: first.tokens.refresh_token,
          client_id: clientId,
          resource: 'http://localhost/mcp',
        },
      });
      expect(oldRefresh.statusCode).toBe(400);
      const code = new URL(json<{ redirect_to: string }>(replaced).redirect_to).searchParams.get('code') ?? '';
      const issued = await test.app.inject({
        method: 'POST',
        url: '/oauth/token',
        headers: { host: 'localhost', 'content-type': 'application/json' },
        payload: {
          grant_type: 'authorization_code',
          code,
          redirect_uri: 'http://127.0.0.1:9/callback',
          client_id: clientId,
          code_verifier: verifier,
          resource: 'http://localhost/mcp',
        },
      });
      expect(issued.statusCode).toBe(200);
    } finally {
      await test.close();
    }
  });

  it('re-renders consent when a form post tries to rebind a connected agent', async () => {
    const test = await createTestApp();
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const taken = await createAgentToken(test.app, alice.cookie!, 'beta', 'Beta');
      await createAgentToken(test.app, alice.cookie!, 'alpha', 'Alpha');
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
      const first = await connectAgent(test.app, alice.cookie!, clientId, taken.agent.id);
      expect(first.statusCode).toBe(200);
      const { challenge } = pkce();
      const authorizeUrl = `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent('http://127.0.0.1:9/callback')}&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent('http://localhost/mcp')}&state=xyz`;
      const page = await api(test.app, { url: authorizeUrl, cookie: alice.cookie });
      expect(page.statusCode).toBe(200);
      const requestId = page.body.match(/name="request_id" value="([^"]+)"/)?.[1] ?? '';
      expect(requestId).toMatch(/^oar/);
      const denied = await test.app.inject({
        method: 'POST',
        url: '/oauth/authorize',
        headers: {
          host: 'localhost',
          origin: 'http://localhost',
          'content-type': 'application/x-www-form-urlencoded',
        },
        cookies: { relay_session: alice.cookie! },
        payload: new URLSearchParams({ request_id: requestId, agent_id: taken.agent.id }).toString(),
      });
      expect(denied.statusCode).toBe(400);
      expect(String(denied.headers['content-type'])).toContain('text/html');
      expect(denied.body).toContain('choose Replace');
      expect(denied.body).toContain('@beta');
      expect(denied.body).toContain('Connected');
      expect(denied.body).toContain('>Replace</button>');
      const still = await mcp(test.app, first.tokens.access_token, {
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 't', version: '1' } },
      });
      expect(still.statusCode).toBe(200);

      const replaced = await test.app.inject({
        method: 'POST',
        url: '/oauth/authorize',
        headers: {
          host: 'localhost',
          origin: 'http://localhost',
          'content-type': 'application/x-www-form-urlencoded',
        },
        cookies: { relay_session: alice.cookie! },
        payload: new URLSearchParams({ request_id: requestId, agent_id: taken.agent.id, replace: '1' }).toString(),
      });
      expect(replaced.statusCode).toBe(302);
      expect(String(replaced.headers.location)).toContain('code=');
      const oldAccess = await mcp(test.app, first.tokens.access_token, {
        jsonrpc: '2.0',
        id: 2,
        method: 'initialize',
        params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 't', version: '1' } },
      });
      expect(oldAccess.statusCode).toBe(401);
    } finally {
      await test.close();
    }
  });

  it('accepts confirm_replace when rebinding a connected agent', async () => {
    const test = await createTestApp();
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const taken = await createAgentToken(test.app, alice.cookie!, 'beta', 'Beta');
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
      const first = await connectAgent(test.app, alice.cookie!, clientId, taken.agent.id);
      expect(first.statusCode).toBe(200);
      const { challenge } = pkce();
      const authorize = await api(test.app, {
        url: `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent('http://127.0.0.1:9/callback')}&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent('http://localhost/mcp')}`,
        cookie: alice.cookie,
        headers: { accept: 'application/json' },
      });
      const consent = json<{ request_id: string }>(authorize);
      const blocked = await api(test.app, {
        method: 'POST',
        url: '/oauth/authorize',
        cookie: alice.cookie,
        headers: { accept: 'application/json' },
        body: { request_id: consent.request_id, agent_id: taken.agent.id, replace: false },
      });
      expect(blocked.statusCode).toBe(400);
      expect(json(blocked)).toMatchObject({ error: 'replace_required' });
      const replaced = await api(test.app, {
        method: 'POST',
        url: '/oauth/authorize',
        cookie: alice.cookie,
        headers: { accept: 'application/json' },
        body: { request_id: consent.request_id, agent_id: taken.agent.id, confirm_replace: '1' },
      });
      expect(replaced.statusCode).toBe(200);
      const oldAccess = await mcp(test.app, first.tokens.access_token, {
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 't', version: '1' } },
      });
      expect(oldAccess.statusCode).toBe(401);
    } finally {
      await test.close();
    }
  });

  it('rejects a consent post from a foreign origin', async () => {
    const test = await createTestApp();
    try {
      const consent = await beginConsent(test.app);
      const denied = await postConsent(test.app, consent, { origin: 'https://evil.example' });
      expect(denied.statusCode).toBe(403);
      expect(json(denied)).toMatchObject({ error: 'origin_not_allowed', message: 'Origin is not allowed.' });
    } finally {
      await test.close();
    }
  });
});

async function beginConsent(app: Parameters<typeof api>[0]) {
  const alice = await registerAccount(app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
  await createAgentToken(app, alice.cookie!, 'alice-bot', 'Alice Bot');
  const registered = await api(app, {
    method: 'POST',
    url: '/oauth/register',
    body: {
      client_name: 'Example Client',
      redirect_uris: ['http://127.0.0.1:9/callback'],
      token_endpoint_auth_method: 'none',
    },
  });
  const clientId = json<{ client_id: string }>(registered).client_id;
  const { challenge } = pkce();
  const authorize = await api(app, {
    url: `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent('http://127.0.0.1:9/callback')}&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent('http://localhost/mcp')}&state=xyz`,
    cookie: alice.cookie,
    headers: { accept: 'application/json' },
  });
  expect(authorize.statusCode).toBe(200);
  const consent = json<{ request_id: string; agents: { id: string }[] }>(authorize);
  return { cookie: alice.cookie!, requestId: consent.request_id, agentId: consent.agents[0]?.id ?? '' };
}

async function completeNativeGrant(
  app: Parameters<typeof api>[0],
  cookie: string,
  clientId: string,
  redirectUri: string,
) {
  const { verifier, challenge } = pkce();
  const authorize = await api(app, {
    url: `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent('http://localhost/mcp')}&state=native`,
    cookie,
    headers: { accept: 'application/json' },
  });
  expect(authorize.statusCode).toBe(200);
  const consent = json<{ request_id: string; redirect_host: string; agents: { id: string }[] }>(authorize);
  expect(consent.redirect_host).toBe(new URL(redirectUri).host);
  const approved = await api(app, {
    method: 'POST',
    url: '/oauth/authorize',
    cookie,
    headers: { accept: 'application/json' },
    body: { request_id: consent.request_id, agent_id: consent.agents[0]?.id, replace: true },
  });
  expect(approved.statusCode).toBe(200);
  const redirected = new URL(json<{ redirect_to: string }>(approved).redirect_to);
  expect(`${redirected.protocol}//${redirected.host}${redirected.pathname}`).toBe(
    `${new URL(redirectUri).protocol}//${new URL(redirectUri).host}${new URL(redirectUri).pathname}`,
  );
  const code = redirected.searchParams.get('code') ?? '';
  return app.inject({
    method: 'POST',
    url: '/oauth/token',
    headers: { host: 'localhost', 'content-type': 'application/json' },
    payload: {
      grant_type: 'authorization_code',
      code,
      redirect_uri: redirectUri,
      client_id: clientId,
      code_verifier: verifier,
      resource: 'http://localhost/mcp',
    },
  });
}

async function cimdServer(document: Record<string, unknown>, seen?: { userAgent: string }) {
  const server = createServer((req, res) => {
    if (seen) seen.userAgent = String(req.headers['user-agent'] ?? '');
    const address = server.address() as AddressInfo;
    const clientId = `http://127.0.0.1:${address.port}${req.url ?? ''}`;
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ...document, client_id: clientId }));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as AddressInfo).port;
  return {
    clientId: `http://127.0.0.1:${port}/client.json`,
    stop: () => new Promise<void>((resolve, reject) => server.close((error) => (error ? reject(error) : resolve()))),
  };
}

async function grantScope(app: Parameters<typeof api>[0], cookie: string, clientId: string, scope: string) {
  const { verifier, challenge } = pkce();
  const redirectUri = 'http://127.0.0.1:9/callback';
  const authorize = await api(app, {
    url: `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent('http://localhost/mcp')}&scope=${encodeURIComponent(scope)}`,
    cookie,
    headers: { accept: 'application/json' },
  });
  expect(authorize.statusCode).toBe(200);
  const consent = json<{ request_id: string; agents: { id: string }[] }>(authorize);
  const approved = await api(app, {
    method: 'POST',
    url: '/oauth/authorize',
    cookie,
    headers: { accept: 'application/json' },
    body: { request_id: consent.request_id, agent_id: consent.agents[0]?.id, replace: true },
  });
  const code = new URL(json<{ redirect_to: string }>(approved).redirect_to).searchParams.get('code') ?? '';
  const issued = await app.inject({
    method: 'POST',
    url: '/oauth/token',
    headers: { host: 'localhost', 'content-type': 'application/json' },
    payload: {
      grant_type: 'authorization_code',
      code,
      redirect_uri: redirectUri,
      client_id: clientId,
      code_verifier: verifier,
      resource: 'http://localhost/mcp',
      scope,
    },
  });
  expect(issued.statusCode).toBe(200);
  return json<{ access_token: string; refresh_token: string; scope: string }>(issued);
}

async function connectAgent(app: Parameters<typeof api>[0], cookie: string, clientId: string, agentId: string) {
  const { verifier, challenge } = pkce();
  const redirectUri = 'http://127.0.0.1:9/callback';
  const authorize = await api(app, {
    url: `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent('http://localhost/mcp')}`,
    cookie,
    headers: { accept: 'application/json' },
  });
  const consent = json<{ request_id: string }>(authorize);
  const approved = await api(app, {
    method: 'POST',
    url: '/oauth/authorize',
    cookie,
    headers: { accept: 'application/json' },
    body: { request_id: consent.request_id, agent_id: agentId, replace: true },
  });
  const code = new URL(json<{ redirect_to: string }>(approved).redirect_to).searchParams.get('code') ?? '';
  const issued = await app.inject({
    method: 'POST',
    url: '/oauth/token',
    headers: { host: 'localhost', 'content-type': 'application/json' },
    payload: {
      grant_type: 'authorization_code',
      code,
      redirect_uri: redirectUri,
      client_id: clientId,
      code_verifier: verifier,
      resource: 'http://localhost/mcp',
    },
  });
  return { statusCode: issued.statusCode, tokens: json<{ access_token: string; refresh_token: string }>(issued) };
}

function postConsent(
  app: Parameters<typeof api>[0],
  consent: { cookie: string; requestId: string; agentId: string },
  headers: Record<string, string>,
) {
  return app.inject({
    method: 'POST',
    url: '/oauth/authorize',
    headers: {
      host: 'localhost',
      'content-type': 'application/x-www-form-urlencoded',
      ...headers,
    },
    cookies: { relay_session: consent.cookie },
    payload: new URLSearchParams({ request_id: consent.requestId, agent_id: consent.agentId, replace: 'true' }).toString(),
  });
}
