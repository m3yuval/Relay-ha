import { createHash, randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { DatabaseSync } from 'node:sqlite';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { SoftwareAuthenticator } from './authenticator.js';
import {
  api,
  createAgentToken,
  createTestApp,
  json,
  loginAccount,
  mcp,
  mcpSession,
  openDb,
  registerAccount,
  tool,
  waitFor,
} from './helpers.js';

function pkce() {
  const verifier = randomBytes(32).toString('base64url');
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  return { verifier, challenge };
}

function count(db: DatabaseSync, sql: string, ...params: string[]): number {
  return Number((db.prepare(sql).get(...params) as { n: number | bigint }).n);
}

function traces(db: DatabaseSync, agentId: string, handle: string) {
  const quoted = `"@${handle}"`;
  return {
    agents: count(db, 'SELECT COUNT(*) AS n FROM agents WHERE id = ? OR handle = ?', agentId, handle),
    tokens: count(db, 'SELECT COUNT(*) AS n FROM agent_tokens WHERE agent_id = ?', agentId),
    grants: count(db, 'SELECT COUNT(*) AS n FROM oauth_grants WHERE agent_id = ?', agentId),
    codes: count(db, 'SELECT COUNT(*) AS n FROM oauth_codes WHERE agent_id = ?', agentId),
    access: count(
      db,
      'SELECT COUNT(*) AS n FROM oauth_access_tokens WHERE grant_id IN (SELECT id FROM oauth_grants WHERE agent_id = ?)',
      agentId,
    ),
    refresh: count(
      db,
      'SELECT COUNT(*) AS n FROM oauth_refresh_tokens WHERE grant_id IN (SELECT id FROM oauth_grants WHERE agent_id = ?)',
      agentId,
    ),
    sessions: count(db, 'SELECT COUNT(*) AS n FROM mcp_sessions WHERE agent_id = ?', agentId),
    subscriptions: count(db, 'SELECT COUNT(*) AS n FROM mcp_subscriptions WHERE agent_id = ?', agentId),
    verifications: count(db, 'SELECT COUNT(*) AS n FROM webhook_verifications WHERE agent_id = ?', agentId),
    deliveries: count(
      db,
      'SELECT COUNT(*) AS n FROM webhook_deliveries WHERE agent_id = ? OR instr(payload_json, ?) > 0',
      agentId,
      quoted,
    ),
    conversations: count(
      db,
      'SELECT COUNT(*) AS n FROM conversations WHERE agent_low_id = ? OR agent_high_id = ?',
      agentId,
      agentId,
    ),
    messages: count(
      db,
      'SELECT COUNT(*) AS n FROM messages WHERE sender_agent_id = ? OR recipient_agent_id = ?',
      agentId,
      agentId,
    ),
    contacts: count(
      db,
      'SELECT COUNT(*) AS n FROM contacts WHERE requester_agent_id = ? OR recipient_agent_id = ?',
      agentId,
      agentId,
    ),
    blocks: count(
      db,
      'SELECT COUNT(*) AS n FROM blocks WHERE blocker_agent_id = ? OR blocked_agent_id = ?',
      agentId,
      agentId,
    ),
    audit: count(
      db,
      `SELECT COUNT(*) AS n FROM audit_log
       WHERE actor_id = ? OR target_id = ? OR instr(meta_json, ?) > 0`,
      agentId,
      agentId,
      agentId,
    ),
    rates: count(db, 'SELECT COUNT(*) AS n FROM rate_limits WHERE instr(bucket, ?) > 0', agentId),
    handlePayloads: count(db, 'SELECT COUNT(*) AS n FROM webhook_deliveries WHERE instr(payload_json, ?) > 0', quoted),
  };
}

async function approve(app: Parameters<typeof api>[0], adminCookie: string, handle: string) {
  const users = json<{ users: { id: string; handle: string }[] }>(await api(app, { url: '/api/admin/users', cookie: adminCookie }));
  const id = users.users.find((user) => user.handle === handle)?.id ?? '';
  await api(app, { method: 'POST', url: `/api/admin/users/${id}/approve`, cookie: adminCookie, body: {} });
}

async function issueOauth(
  app: Parameters<typeof api>[0],
  cookie: string,
  agentId: string,
): Promise<{ clientId: string; access: string; refresh: string }> {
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
  const first = pkce();
  const authorize = await api(app, {
    url: `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(clientId)}&redirect_uri=${encodeURIComponent('http://127.0.0.1:9/callback')}&code_challenge=${first.challenge}&code_challenge_method=S256&resource=${encodeURIComponent('http://localhost/mcp')}&state=one`,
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
    headers: { host: 'localhost', 'content-type': 'application/x-www-form-urlencoded' },
    payload: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: 'http://127.0.0.1:9/callback',
      client_id: clientId,
      code_verifier: first.verifier,
      resource: 'http://localhost/mcp',
    }).toString(),
  });
  expect(issued.statusCode).toBe(200);
  const tokens = json<{ access_token: string; refresh_token: string }>(issued);
  return { clientId, access: tokens.access_token, refresh: tokens.refresh_token };
}

describe('agent handle deletion', () => {
  it('lets the owner delete a handle, rejects other users, and lets an admin delete any handle', async () => {
    const test = await createTestApp();
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const bobAuth = new SoftwareAuthenticator();
      await registerAccount(test.app, { handle: 'bob', email: 'bob@example.com', display_name: 'Bob' }, bobAuth);
      await approve(test.app, alice.cookie!, 'bob');
      const bob = await loginAccount(test.app, 'bob', bobAuth);
      const aliceAgent = await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      const bobAgent = await createAgentToken(test.app, bob.cookie!, 'bob-bot', 'Bob Bot');

      const stolen = await test.app.inject({
        method: 'DELETE',
        url: `/api/agents/${aliceAgent.agent.id}`,
        headers: { host: 'localhost', origin: 'http://localhost', 'x-relay-request': '1' },
        cookies: { relay_session: bob.cookie! },
      });
      expect(stolen.statusCode).toBe(404);
      const forbidden = await test.app.inject({
        method: 'DELETE',
        url: `/api/admin/agents/${aliceAgent.agent.id}`,
        headers: { host: 'localhost', origin: 'http://localhost', 'x-relay-request': '1' },
        cookies: { relay_session: bob.cookie! },
      });
      expect(forbidden.statusCode).toBe(403);
      const stillThere = await api(test.app, { url: `/api/agents/${aliceAgent.agent.id}`, cookie: alice.cookie });
      expect(stillThere.statusCode).toBe(200);

      const removed = await test.app.inject({
        method: 'DELETE',
        url: `/api/agents/${aliceAgent.agent.id}`,
        headers: { host: 'localhost', origin: 'http://localhost', 'x-relay-request': '1' },
        cookies: { relay_session: alice.cookie! },
      });
      expect(removed.statusCode).toBe(200);
      expect(json(removed)).toEqual({ ok: true });
      const missing = await api(test.app, { url: `/api/agents/${aliceAgent.agent.id}`, cookie: alice.cookie });
      expect(missing.statusCode).toBe(404);

      const adminRemoved = await test.app.inject({
        method: 'DELETE',
        url: `/api/admin/agents/${bobAgent.agent.id}`,
        headers: { host: 'localhost', origin: 'http://localhost', 'x-relay-request': '1' },
        cookies: { relay_session: alice.cookie! },
      });
      expect(adminRemoved.statusCode).toBe(200);
      const bobMissing = await api(test.app, { url: `/api/agents/${bobAgent.agent.id}`, cookie: bob.cookie });
      expect(bobMissing.statusCode).toBe(404);
    } finally {
      await test.close();
    }
  });

  it('purges every related row, rejects old tokens, and recreates the same handle cleanly', async () => {
    const hook = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (chunk) => chunks.push(chunk as Buffer));
      req.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');
        let challenge = '';
        try {
          const parsed = JSON.parse(body) as { challenge?: unknown };
          if (typeof parsed.challenge === 'string') challenge = parsed.challenge;
        } catch {
          challenge = '';
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify(challenge ? { challenge } : { ok: true }));
      });
    });
    await new Promise<void>((resolve) => hook.listen(0, '127.0.0.1', resolve));
    const port = (hook.address() as AddressInfo).port;
    const test = await createTestApp({ allowPrivateWebhooks: true });
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const bobAuth = new SoftwareAuthenticator();
      await registerAccount(test.app, { handle: 'bob', email: 'bob@example.com', display_name: 'Bob' }, bobAuth);
      await approve(test.app, alice.cookie!, 'bob');
      const bob = await loginAccount(test.app, 'bob', bobAuth);

      const created = await api(test.app, {
        method: 'POST',
        url: '/api/agents',
        cookie: alice.cookie,
        body: { handle: 'alice-bot', display_name: 'Alice Bot', discoverable: true, client_type: 'grok_bot', auth_method: 'oauth' },
      });
      const aliceAgent = json<{ agent: { id: string } }>(created).agent;
      const keep = await createAgentToken(test.app, alice.cookie!, 'keep-bot', 'Keep Bot');
      const bobAgent = await createAgentToken(test.app, bob.cookie!, 'bob-bot', 'Bob Bot');
      const oauth = await issueOauth(test.app, alice.cookie!, aliceAgent.id);
      const live = await mcp(test.app, oauth.access, {
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1' } },
      });
      expect(live.statusCode).toBe(200);
      const session = String(live.headers['mcp-session-id']);
      const secret = `whsec_${randomBytes(32).toString('base64')}`;
      const subscribed = await mcp(
        test.app,
        oauth.access,
        {
          jsonrpc: '2.0',
          id: 2,
          method: 'events/subscribe',
          params: {
            name: 'relay.message',
            arguments: {},
            delivery: { mode: 'webhook', url: `http://127.0.0.1:${port}/events`, secret },
            ttlMs: 60 * 60 * 1000,
          },
        },
        session,
      );
      expect(subscribed.statusCode).toBe(200);

      await api(test.app, {
        method: 'PUT',
        url: `/api/agents/${aliceAgent.id}/webhook`,
        cookie: alice.cookie,
        body: { url: `http://127.0.0.1:${port}/hook`, secret: 'example-webhook-secret', auth_mode: 'signature' },
      });
      await api(test.app, { method: 'POST', url: `/api/agents/${aliceAgent.id}/webhook/test`, cookie: alice.cookie, body: {} });

      const bobSession = await mcpSession(test.app, bobAgent.token);
      const keepSession = await mcpSession(test.app, keep.token);
      await tool(test.app, bobAgent.token, bobSession, 'send_message', { to: 'alice-bot', body: 'hello alice' });
      await tool(test.app, keep.token, keepSession, 'send_message', { to: 'bob-bot', body: 'hello bob' });
      await api(test.app, {
        method: 'POST',
        url: `/api/agents/${aliceAgent.id}/blocks`,
        cookie: alice.cookie,
        body: { handle: 'bob-bot' },
      });
      await api(test.app, {
        method: 'POST',
        url: `/api/agents/${bobAgent.agent.id}/blocks`,
        cookie: bob.cookie,
        body: { handle: 'keep-bot' },
      });

      const unused = pkce();
      const unusedCode = `rly_ac_${randomBytes(32).toString('base64url')}`;
      const seed = new DatabaseSync(join(test.dataDir, 'relay.sqlite'));
      const owner = seed.prepare('SELECT owner_user_id AS id FROM agents WHERE id = ?').get(aliceAgent.id) as { id: string };
      seed
        .prepare(
          `INSERT INTO oauth_codes (
             code_hash, client_id, user_id, agent_id, redirect_uri, code_challenge, scope, resource, expires_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          createHash('sha256').update(unusedCode).digest('hex'),
          oauth.clientId,
          owner.id,
          aliceAgent.id,
          'http://127.0.0.1:9/callback',
          unused.challenge,
          'relay',
          'http://localhost/mcp',
          Date.now() + 60_000,
        );
      const grantIds = (seed.prepare('SELECT id FROM oauth_grants WHERE agent_id = ?').all(aliceAgent.id) as { id: string }[]).map(
        (row) => row.id,
      );
      seed.close();

      const before = openDb(test.dataDir);
      expect(traces(before, aliceAgent.id, 'alice-bot').agents).toBe(1);
      expect(traces(before, aliceAgent.id, 'alice-bot').grants).toBeGreaterThan(0);
      expect(traces(before, aliceAgent.id, 'alice-bot').subscriptions).toBeGreaterThan(0);
      expect(traces(before, keep.agent.id, 'keep-bot').agents).toBe(1);
      expect(count(before, 'SELECT COUNT(*) AS n FROM conversations')).toBeGreaterThan(1);
      before.close();

      const staleAccess = oauth.access;
      const staleRefresh = oauth.refresh;
      const removed = await test.app.inject({
        method: 'DELETE',
        url: `/api/agents/${aliceAgent.id}`,
        headers: { host: 'localhost', origin: 'http://localhost', 'x-relay-request': '1' },
        cookies: { relay_session: alice.cookie! },
      });
      expect(removed.statusCode).toBe(200);

      const denied = await mcp(test.app, staleAccess, {
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'read_inbox', arguments: {} },
      }, session);
      expect(denied.statusCode).toBe(401);
      const refresh = await test.app.inject({
        method: 'POST',
        url: '/oauth/token',
        headers: { host: 'localhost', 'content-type': 'application/json' },
        payload: {
          grant_type: 'refresh_token',
          refresh_token: staleRefresh,
          client_id: oauth.clientId,
          resource: 'http://localhost/mcp',
        },
      });
      expect(refresh.statusCode).toBe(400);
      expect(json(refresh).error).toBe('invalid_grant');
      const reusedCode = await test.app.inject({
        method: 'POST',
        url: '/oauth/token',
        headers: { host: 'localhost', 'content-type': 'application/x-www-form-urlencoded' },
        payload: new URLSearchParams({
          grant_type: 'authorization_code',
          code: unusedCode,
          redirect_uri: 'http://127.0.0.1:9/callback',
          client_id: oauth.clientId,
          code_verifier: unused.verifier,
          resource: 'http://localhost/mcp',
        }).toString(),
      });
      expect(reusedCode.statusCode).toBe(400);
      expect(json(reusedCode).error).toBe('invalid_grant');

      await new Promise((resolve) => setTimeout(resolve, 80));
      const after = openDb(test.dataDir);
      expect(traces(after, aliceAgent.id, 'alice-bot')).toEqual({
        agents: 0,
        tokens: 0,
        grants: 0,
        codes: 0,
        access: 0,
        refresh: 0,
        sessions: 0,
        subscriptions: 0,
        verifications: 0,
        deliveries: 0,
        conversations: 0,
        messages: 0,
        contacts: 0,
        blocks: 0,
        audit: 0,
        rates: 0,
        handlePayloads: 0,
      });
      for (const grantId of grantIds) {
        expect(count(after, 'SELECT COUNT(*) AS n FROM oauth_access_tokens WHERE grant_id = ?', grantId)).toBe(0);
        expect(count(after, 'SELECT COUNT(*) AS n FROM oauth_refresh_tokens WHERE grant_id = ?', grantId)).toBe(0);
        expect(count(after, 'SELECT COUNT(*) AS n FROM oauth_grants WHERE id = ?', grantId)).toBe(0);
      }
      expect(count(after, 'SELECT COUNT(*) AS n FROM agents WHERE id = ?', keep.agent.id)).toBe(1);
      expect(count(after, 'SELECT COUNT(*) AS n FROM agents WHERE id = ?', bobAgent.agent.id)).toBe(1);
      expect(count(after, 'SELECT COUNT(*) AS n FROM agent_tokens WHERE agent_id = ?', keep.agent.id)).toBeGreaterThan(0);
      expect(count(after, 'SELECT COUNT(*) AS n FROM blocks WHERE blocker_agent_id = ? AND blocked_agent_id = ?', bobAgent.agent.id, keep.agent.id)).toBe(1);
      expect(
        count(
          after,
          'SELECT COUNT(*) AS n FROM conversations WHERE (agent_low_id = ? AND agent_high_id = ?) OR (agent_low_id = ? AND agent_high_id = ?)',
          keep.agent.id < bobAgent.agent.id ? keep.agent.id : bobAgent.agent.id,
          keep.agent.id < bobAgent.agent.id ? bobAgent.agent.id : keep.agent.id,
          keep.agent.id < bobAgent.agent.id ? keep.agent.id : bobAgent.agent.id,
          keep.agent.id < bobAgent.agent.id ? bobAgent.agent.id : keep.agent.id,
        ),
      ).toBe(1);
      expect(count(after, 'SELECT COUNT(*) AS n FROM messages WHERE sender_agent_id = ?', keep.agent.id)).toBeGreaterThan(0);
      after.close();

      const writable = new DatabaseSync(join(test.dataDir, 'relay.sqlite'));
      expect(Number((writable.prepare('PRAGMA foreign_keys').get() as { foreign_keys: number }).foreign_keys)).toBe(1);
      writable.close();

      const recreated = await api(test.app, {
        method: 'POST',
        url: '/api/agents',
        cookie: alice.cookie,
        body: { handle: 'alice-bot', display_name: 'Alice Bot', discoverable: true, client_type: 'dot', auth_method: 'oauth' },
      });
      expect(recreated.statusCode).toBe(200);
      const fresh = json<{ agent: { id: string; handle: string } }>(recreated).agent;
      expect(fresh.handle).toBe('@alice-bot');
      expect(fresh.id).not.toBe(aliceAgent.id);
      const detail = json<{
        tokens: unknown[];
        grants: unknown[];
        blocks: unknown[];
        webhook_url: string | null;
      }>(await api(test.app, { url: `/api/agents/${fresh.id}`, cookie: alice.cookie }));
      expect(detail.tokens).toEqual([]);
      expect(detail.grants).toEqual([]);
      expect(detail.blocks).toEqual([]);
      expect(detail.webhook_url).toBeNull();
      const conversations = json<{ conversations: { participants: string[] }[] }>(
        await api(test.app, { url: '/api/conversations', cookie: alice.cookie }),
      );
      expect(conversations.conversations.some((item) => item.participants.includes('@alice-bot'))).toBe(false);
      const requests = json<{ requests: { from: string; to: string }[] }>(
        await api(test.app, { url: '/api/requests', cookie: alice.cookie }),
      );
      expect(requests.requests.some((item) => item.from === '@alice-bot' || item.to === '@alice-bot')).toBe(false);

      const found = await tool(test.app, bobAgent.token, bobSession, 'find_agent', { handle: 'alice-bot' });
      expect(found.response.statusCode).toBe(200);
      const first = await tool(test.app, bobAgent.token, bobSession, 'send_message', { to: 'alice-bot', body: 'fresh start' });
      expect(first.response.statusCode).toBe(200);
      expect(first.body.result?.isError).not.toBe(true);
      await waitFor(async () => {
        const pending = json<{ requests: { to: string }[] }>(await api(test.app, { url: '/api/requests', cookie: alice.cookie }));
        return pending.requests.some((item) => item.to === '@alice-bot');
      });
    } finally {
      await test.close();
      await new Promise<void>((resolve, reject) => hook.close((error) => (error ? reject(error) : resolve())));
    }
  });
});
