import { createHash, randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { describe, expect, it } from 'vitest';
import { detectClientType } from '../src/client-detect.js';
import { SoftwareAuthenticator } from './authenticator.js';
import { api, createAgentToken, createTestApp, json, loginAccount, mcp, openDb, registerAccount } from './helpers.js';

function pkce() {
  const verifier = randomBytes(32).toString('base64url');
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  return { verifier, challenge };
}

function authorizeUrl(clientId: string, redirectUri: string, challenge: string) {
  return `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent(redirectUri)}&code_challenge=${challenge}&code_challenge_method=S256&resource=${encodeURIComponent('http://localhost/mcp')}&state=xyz`;
}

async function registerClient(
  app: Parameters<typeof api>[0],
  input: { name: string; redirect: string; uri?: string },
) {
  const registered = await api(app, {
    method: 'POST',
    url: '/oauth/register',
    body: {
      client_name: input.name,
      client_uri: input.uri,
      redirect_uris: [input.redirect],
      token_endpoint_auth_method: 'none',
    },
  });
  expect(registered.statusCode).toBe(200);
  return json<{ client_id: string }>(registered).client_id;
}

async function cimdServer(document: Record<string, unknown>) {
  const server = createServer((req, res) => {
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

function readAgent(dataDir: string, handle: string) {
  const db = openDb(dataDir);
  try {
    return db.prepare('SELECT id, owner_user_id, handle, display_name, client_type, auth_method FROM agents WHERE handle = ?').get(handle) as
      | {
          id: string;
          owner_user_id: string;
          handle: string;
          display_name: string;
          client_type: string;
          auth_method: string;
        }
      | undefined;
  } finally {
    db.close();
  }
}

describe('oauth-time agent creation', () => {
  it('detects grok_bot, dot, and other from client metadata', () => {
    expect(detectClientType({ clientName: 'Grok Bot' })).toBe('grok_bot');
    expect(detectClientType({ clientName: 'grokbot' })).toBe('grok_bot');
    expect(detectClientType({ clientName: 'Cursor' })).toBe('grok_bot');
    expect(detectClientType({ clientName: 'xAI' })).toBe('grok_bot');
    expect(detectClientType({ clientId: 'https://mcp.cursor.com/client.json' })).toBe('grok_bot');
    expect(detectClientType({ clientUri: 'https://grok.com/app' })).toBe('grok_bot');
    expect(detectClientType({ redirectUri: 'https://accounts.x.ai/callback' })).toBe('grok_bot');
    expect(detectClientType({ clientName: 'ChatGPT' })).toBe('dot');
    expect(detectClientType({ clientName: 'OpenAI Codex' })).toBe('dot');
    expect(detectClientType({ clientName: 'Dot' })).toBe('dot');
    expect(detectClientType({ clientId: 'https://chatgpt.com/oauth/client.json' })).toBe('dot');
    expect(detectClientType({ clientUri: 'https://chat.openai.com' })).toBe('dot');
    expect(detectClientType({ redirectUri: 'https://chatgpt.com/connector_platform_oauth_redirect' })).toBe('dot');
    expect(detectClientType({ clientName: 'Example Client', redirectUri: 'http://127.0.0.1:9/callback' })).toBe('other');
  });

  it('creates a new agent during consent and binds the OAuth grant', async () => {
    const test = await createTestApp();
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const clientId = await registerClient(test.app, { name: 'Grok Bot', redirect: 'http://127.0.0.1:9/callback' });
      const { verifier, challenge } = pkce();
      const page = await api(test.app, { url: authorizeUrl(clientId, 'http://127.0.0.1:9/callback', challenge), cookie: alice.cookie });
      expect(page.statusCode).toBe(200);
      expect(page.body).toContain('name="handle"');
      expect(page.body).toContain('name="display_name"');
      expect(page.body).toContain('Client platform');
      expect(page.body).toContain('Grok Bot');
      expect(page.body).not.toContain('name="client_type"');
      expect(page.body).not.toContain('Replace an existing agent');
      const jsonConsent = json<{ request_id: string; client_type: string; agents: unknown[] }>(
        await api(test.app, {
          url: authorizeUrl(clientId, 'http://127.0.0.1:9/callback', challenge),
          cookie: alice.cookie,
          headers: { accept: 'application/json' },
        }),
      );
      expect(jsonConsent.client_type).toBe('grok_bot');
      expect(jsonConsent.agents).toEqual([]);

      const created = await api(test.app, {
        method: 'POST',
        url: '/oauth/authorize',
        cookie: alice.cookie,
        headers: { accept: 'application/json' },
        body: { request_id: jsonConsent.request_id, create_agent: true, handle: '@alice-bot' },
      });
      expect(created.statusCode).toBe(200);
      const stored = readAgent(test.dataDir, 'alice-bot');
      const me = json<{ user: { id: string } }>(await api(test.app, { url: '/api/me', cookie: alice.cookie }));
      expect(stored).toMatchObject({
        owner_user_id: me.user.id,
        display_name: 'Alice Bot',
        client_type: 'grok_bot',
        auth_method: 'oauth',
      });
      const code = new URL(json<{ redirect_to: string }>(created).redirect_to).searchParams.get('code') ?? '';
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
      const authed = await mcp(test.app, json<{ access_token: string }>(issued).access_token, {
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'grok', version: '1' } },
      });
      expect(authed.statusCode).toBe(200);
    } finally {
      await test.close();
    }
  });

  it('shows inline errors for an invalid or taken handle', async () => {
    const test = await createTestApp();
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      await createAgentToken(test.app, alice.cookie!, 'taken-bot', 'Taken Bot');
      const clientId = await registerClient(test.app, { name: 'Example Client', redirect: 'http://127.0.0.1:9/callback' });
      const { challenge } = pkce();
      const page = await api(test.app, { url: authorizeUrl(clientId, 'http://127.0.0.1:9/callback', challenge), cookie: alice.cookie });
      const requestId = page.body.match(/name="request_id" value="([^"]+)"/)?.[1] ?? '';

      const invalid = await test.app.inject({
        method: 'POST',
        url: '/oauth/authorize',
        headers: { host: 'localhost', origin: 'http://localhost', 'content-type': 'application/x-www-form-urlencoded' },
        cookies: { relay_session: alice.cookie! },
        payload: new URLSearchParams({ request_id: requestId, create_agent: '1', handle: 'x' }).toString(),
      });
      expect(invalid.statusCode).toBe(400);
      expect(invalid.body).toContain('Handle is invalid.');
      expect(invalid.body).toContain('value="x"');

      const taken = await test.app.inject({
        method: 'POST',
        url: '/oauth/authorize',
        headers: { host: 'localhost', origin: 'http://localhost', 'content-type': 'application/x-www-form-urlencoded' },
        cookies: { relay_session: alice.cookie! },
        payload: new URLSearchParams({ request_id: requestId, create_agent: '1', handle: 'taken-bot' }).toString(),
      });
      expect(taken.statusCode).toBe(409);
      expect(taken.body).toContain('That agent handle is taken.');
      expect(readAgent(test.dataDir, 'taken-bot')?.display_name).toBe('Taken Bot');
    } finally {
      await test.close();
    }
  });

  it('detects client_type from DCR name, DCR client_uri, redirect_uri, and CIMD', async () => {
    const test = await createTestApp({ allowPrivateWebhooks: true });
    const metadata = await cimdServer({
      client_name: 'Desktop Client',
      client_uri: 'https://chatgpt.com/connector',
      redirect_uris: ['http://127.0.0.1:9/callback'],
      token_endpoint_auth_method: 'none',
    });
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const { challenge } = pkce();

      const named = await registerClient(test.app, { name: 'ChatGPT', redirect: 'http://127.0.0.1:9/callback' });
      expect(
        json<{ client_type: string }>(
          await api(test.app, {
            url: authorizeUrl(named, 'http://127.0.0.1:9/callback', challenge),
            cookie: alice.cookie,
            headers: { accept: 'application/json' },
          }),
        ).client_type,
      ).toBe('dot');

      const uriClient = await registerClient(test.app, {
        name: 'Desktop Client',
        uri: 'https://cursor.com/app',
        redirect: 'http://127.0.0.1:9/callback',
      });
      expect(
        json<{ client_type: string }>(
          await api(test.app, {
            url: authorizeUrl(uriClient, 'http://127.0.0.1:9/callback', challenge),
            cookie: alice.cookie,
            headers: { accept: 'application/json' },
          }),
        ).client_type,
      ).toBe('grok_bot');

      const redirectClient = await registerClient(test.app, {
        name: 'Desktop Client',
        redirect: 'https://chatgpt.com/connector_platform_oauth_redirect',
      });
      expect(
        json<{ client_type: string }>(
          await api(test.app, {
            url: authorizeUrl(redirectClient, 'https://chatgpt.com/connector_platform_oauth_redirect', challenge),
            cookie: alice.cookie,
            headers: { accept: 'application/json' },
          }),
        ).client_type,
      ).toBe('dot');

      const cimd = json<{ client_type: string }>(
        await api(test.app, {
          url: authorizeUrl(metadata.clientId, 'http://127.0.0.1:9/callback', challenge),
          cookie: alice.cookie,
          headers: { accept: 'application/json' },
        }),
      );
      expect(cimd.client_type).toBe('dot');

      const other = await registerClient(test.app, { name: 'Example Client', redirect: 'http://127.0.0.1:9/callback' });
      expect(
        json<{ client_type: string }>(
          await api(test.app, {
            url: authorizeUrl(other, 'http://127.0.0.1:9/callback', challenge),
            cookie: alice.cookie,
            headers: { accept: 'application/json' },
          }),
        ).client_type,
      ).toBe('other');
    } finally {
      await test.close();
      await metadata.stop();
    }
  });

  it('lists only the signed-in owner agents, including for an admin', async () => {
    const test = await createTestApp();
    try {
      const admin = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      await createAgentToken(test.app, admin.cookie!, 'alpha', 'Alpha');
      const bob = await registerAccount(test.app, { handle: 'bob', email: 'bob@example.com', display_name: 'Bob' }, new SoftwareAuthenticator());
      const users = json<{ users: { id: string; handle: string }[] }>(await api(test.app, { url: '/api/admin/users', cookie: admin.cookie }));
      await api(test.app, {
        method: 'POST',
        url: `/api/admin/users/${users.users.find((user) => user.handle === 'bob')?.id}/approve`,
        cookie: admin.cookie,
        body: {},
      });
      const bobLogin = await loginAccount(test.app, 'bob', bob.authenticator);
      await createAgentToken(test.app, bobLogin.cookie!, 'bravo', 'Bravo');
      const clientId = await registerClient(test.app, { name: 'Example Client', redirect: 'http://127.0.0.1:9/callback' });
      const { challenge } = pkce();
      const consent = json<{ agents: { handle: string }[] }>(
        await api(test.app, {
          url: authorizeUrl(clientId, 'http://127.0.0.1:9/callback', challenge),
          cookie: admin.cookie,
          headers: { accept: 'application/json' },
        }),
      );
      expect(consent.agents.map((agent) => agent.handle)).toEqual(['@alpha']);
      const page = await api(test.app, {
        url: authorizeUrl(clientId, 'http://127.0.0.1:9/callback', challenge),
        cookie: admin.cookie,
      });
      expect(page.body).toContain('@alpha');
      expect(page.body).not.toContain('@bravo');
      expect(page.body).toContain('Replace an existing agent');
      expect(page.body).toContain('<details class="card consent-replace">');
      expect(page.body).not.toContain('<details class="card consent-replace" open');
    } finally {
      await test.close();
    }
  });

  it('replaces an owned agent, updates client_type, and rejects another user agent', async () => {
    const test = await createTestApp();
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const owned = await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      const bob = await registerAccount(test.app, { handle: 'bob', email: 'bob@example.com', display_name: 'Bob' });
      const users = json<{ users: { id: string; handle: string }[] }>(await api(test.app, { url: '/api/admin/users', cookie: alice.cookie }));
      await api(test.app, {
        method: 'POST',
        url: `/api/admin/users/${users.users.find((user) => user.handle === 'bob')?.id}/approve`,
        cookie: alice.cookie,
        body: {},
      });
      const bobLogin = await loginAccount(test.app, 'bob', bob.authenticator);
      const foreign = await createAgentToken(test.app, bobLogin.cookie!, 'bob-bot', 'Bob Bot');
      const firstClient = await registerClient(test.app, { name: 'Example Client', redirect: 'http://127.0.0.1:9/callback' });
      const first = await connectExisting(test.app, alice.cookie!, firstClient, owned.agent.id);
      expect(first.statusCode).toBe(200);
      expect(readAgent(test.dataDir, 'alice-bot')?.client_type).toBe('other');

      const nextClient = await registerClient(test.app, { name: 'ChatGPT', redirect: 'http://127.0.0.1:9/callback' });
      const { verifier, challenge } = pkce();
      const consent = json<{ request_id: string }>(
        await api(test.app, {
          url: authorizeUrl(nextClient, 'http://127.0.0.1:9/callback', challenge),
          cookie: alice.cookie,
          headers: { accept: 'application/json' },
        }),
      );
      const stolen = await api(test.app, {
        method: 'POST',
        url: '/oauth/authorize',
        cookie: alice.cookie,
        headers: { accept: 'application/json' },
        body: { request_id: consent.request_id, agent_id: foreign.agent.id, replace: true },
      });
      expect(stolen.statusCode).toBe(400);
      expect(json(stolen).error).toBe('invalid_target');

      const replaced = await api(test.app, {
        method: 'POST',
        url: '/oauth/authorize',
        cookie: alice.cookie,
        headers: { accept: 'application/json' },
        body: { request_id: consent.request_id, agent_id: owned.agent.id, replace: true },
      });
      expect(replaced.statusCode).toBe(200);
      expect(readAgent(test.dataDir, 'alice-bot')?.client_type).toBe('dot');
      const oldAccess = await mcp(test.app, first.tokens.access_token, {
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 't', version: '1' } },
      });
      expect(oldAccess.statusCode).toBe(401);
      const code = new URL(json<{ redirect_to: string }>(replaced).redirect_to).searchParams.get('code') ?? '';
      const issued = await test.app.inject({
        method: 'POST',
        url: '/oauth/token',
        headers: { host: 'localhost', 'content-type': 'application/json' },
        payload: {
          grant_type: 'authorization_code',
          code,
          redirect_uri: 'http://127.0.0.1:9/callback',
          client_id: nextClient,
          code_verifier: verifier,
          resource: 'http://localhost/mcp',
        },
      });
      expect(issued.statusCode).toBe(200);
    } finally {
      await test.close();
    }
  });
});

async function connectExisting(app: Parameters<typeof api>[0], cookie: string, clientId: string, agentId: string) {
  const { verifier, challenge } = pkce();
  const redirectUri = 'http://127.0.0.1:9/callback';
  const authorize = await api(app, {
    url: authorizeUrl(clientId, redirectUri, challenge),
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
  return { statusCode: issued.statusCode, tokens: json<{ access_token: string }>(issued) };
}
