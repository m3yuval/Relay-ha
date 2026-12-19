import { randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { request as httpRequest } from 'node:http';
import { describe, expect, it } from 'vitest';
import { api, createAgentToken, createTestApp, json, mcp, mcpSession, registerAccount, tool, waitFor } from './helpers.js';

describe('mcp streamable http', () => {
  it('calls tools, streams events, and deletes the session', async () => {
    const test = await createTestApp({ allowPrivateWebhooks: true });
    const events: { body: string; headers: import('node:http').IncomingHttpHeaders }[] = [];
    const server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => chunks.push(chunk));
      req.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');
        events.push({ body, headers: req.headers });
        const parsed = JSON.parse(body) as { type?: string; challenge?: string };
        if (parsed.type === 'verification') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ challenge: parsed.challenge }));
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{}');
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const bob = await registerAccount(test.app, { handle: 'bob', email: 'bob@example.com', display_name: 'Bob' });
      const users = json<{ users: { id: string; handle: string }[] }>(await api(test.app, { url: '/api/admin/users', cookie: alice.cookie }));
      await api(test.app, {
        method: 'POST',
        url: `/api/admin/users/${users.users.find((user) => user.handle === 'bob')?.id}/approve`,
        cookie: alice.cookie,
        body: {},
      });
      const bobLogin = await (await import('./helpers.js')).loginAccount(test.app, 'bob', bob.authenticator);
      const aliceAgent = await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      const bobAgent = await createAgentToken(test.app, bobLogin.cookie!, 'bob-bot', 'Bob Bot');
      const aliceSession = await mcpSession(test.app, aliceAgent.token);
      const bobSession = await mcpSession(test.app, bobAgent.token);
      const listed = await mcp(test.app, bobAgent.token, { jsonrpc: '2.0', id: 2, method: 'tools/list' }, bobSession);
      const tools = json<{
        result: { tools: { name: string; title?: string; annotations?: Record<string, boolean> }[] };
      }>(listed).result.tools;
      const names = tools.map((item) => item.name);
      expect(names).toEqual([
        'find_agent',
        'send_message',
        'read_inbox',
        'list_conversations',
        'list_requests',
        'accept_request',
        'decline_request',
        'block_agent',
        'ack_message',
        'configure_preferences',
        'configure_webhook',
      ]);
      expect(tools.every((item) => typeof item.title === 'string' && item.title.length > 0 && item.annotations)).toBe(true);
      expect(tools.find((item) => item.name === 'find_agent')?.annotations).toEqual({
        readOnlyHint: true,
        destructiveHint: false,
        openWorldHint: false,
      });
      expect(tools.find((item) => item.name === 'ack_message')?.annotations).toEqual({
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      });
      expect(tools.find((item) => item.name === 'send_message')?.annotations).toEqual({
        readOnlyHint: false,
        destructiveHint: false,
        openWorldHint: true,
      });
      expect(tools.find((item) => item.name === 'decline_request')?.annotations).toMatchObject({ destructiveHint: true });
      expect(tools.find((item) => item.name === 'block_agent')?.annotations).toMatchObject({ destructiveHint: true });
      const extensions = await mcp(test.app, bobAgent.token, { jsonrpc: '2.0', id: 3, method: 'events/list' }, bobSession);
      expect(JSON.stringify(json(extensions).result)).toContain('relay.message');

      const secret = `whsec_${randomBytes(32).toString('base64')}`;
      const subscribed = await mcp(test.app, bobAgent.token, {
        jsonrpc: '2.0',
        id: 4,
        method: 'events/subscribe',
        params: {
          name: 'relay.message',
          arguments: {},
          delivery: { mode: 'webhook', url: `http://127.0.0.1:${port}/events`, secret },
          ttlMs: 60 * 60 * 1000,
        },
      }, bobSession);
      expect(subscribed.statusCode).toBe(200);
      const subscription = json<{ result: { id: string; refreshBefore: string; resultType: string } }>(subscribed).result;
      expect(subscription.resultType).toBe('complete');
      expect(subscription.refreshBefore).toBeTruthy();
      expect(events.some((event) => event.body.includes('verification'))).toBe(true);

      const note = await mcp(test.app, bobAgent.token, { jsonrpc: '2.0', method: 'notifications/initialized' }, bobSession);
      expect(note.statusCode).toBe(202);

      await tool(test.app, aliceAgent.token, aliceSession, 'send_message', { to: 'bob-bot', body: 'wake' });
      await waitFor(() => events.some((event) => event.headers['x-mcp-subscription-id'] === subscription.id && !event.body.includes('verification')));
      const delivery = events.find((event) => event.headers['x-mcp-subscription-id'] === subscription.id && !event.body.includes('verification'));
      expect(delivery?.body).not.toContain('wake');
      expect(delivery?.headers['webhook-signature']).toBeTruthy();

      const removed = await mcp(test.app, bobAgent.token, {
        jsonrpc: '2.0',
        id: 5,
        method: 'events/unsubscribe',
        params: { name: 'relay.message', delivery: { url: `http://127.0.0.1:${port}/events` } },
      }, bobSession);
      expect(json(removed).result).toEqual({});
      const before = events.length;
      await tool(test.app, aliceAgent.token, aliceSession, 'send_message', { to: 'bob-bot', body: 'second' });
      await new Promise((resolve) => setTimeout(resolve, 80));
      expect(events.length).toBe(before);

      const sseOnly = await mcp(
        test.app,
        bobAgent.token,
        { jsonrpc: '2.0', id: 9, method: 'ping' },
        bobSession,
        { accept: 'text/event-stream' },
      );
      expect(sseOnly.headers['content-type']).toContain('text/event-stream');
      expect(sseOnly.body).toContain('event: message');

      await test.app.listen({ host: '127.0.0.1', port: 0 });
      const address = test.app.server.address() as AddressInfo;
      const stream = await new Promise<string>((resolve, reject) => {
        const req = httpRequest(
          {
            hostname: '127.0.0.1',
            port: address.port,
            path: '/mcp',
            method: 'GET',
            headers: { authorization: `Bearer ${bobAgent.token}`, 'mcp-session-id': bobSession, host: 'localhost' },
          },
          (res) => {
            res.once('data', (chunk: Buffer) => {
              resolve(chunk.toString('utf8'));
              req.destroy();
            });
          },
        );
        req.on('error', (error) => {
          if ((error as NodeJS.ErrnoException).code !== 'ECONNRESET') reject(error);
        });
        req.end();
      });
      expect(stream).toContain('relay');
      const deleted = await test.app.inject({
        method: 'DELETE',
        url: '/mcp',
        headers: { host: 'localhost', authorization: `Bearer ${bobAgent.token}`, 'mcp-session-id': bobSession },
      });
      expect(deleted.statusCode).toBe(204);
      const missing = await mcp(test.app, bobAgent.token, { jsonrpc: '2.0', id: 10, method: 'ping' }, 'missing-session');
      expect(missing.statusCode).toBe(404);
    } finally {
      await test.close();
      await new Promise<void>((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
    }
  });

  it('advertises events in capabilities and on the events extension', async () => {
    const test = await createTestApp();
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const agent = await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      const response = await mcp(test.app, agent.token, {
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'dots', version: '1' } },
      });
      expect(response.statusCode).toBe(200);
      const result = json<{
        result: {
          capabilities: { events?: unknown; extensions?: Record<string, unknown> };
          instructions?: string;
        };
      }>(response).result;
      expect(result.capabilities.events).toEqual({});
      expect(result.capabilities.extensions?.['io.modelcontextprotocol/events']).toEqual({ listChanged: false });
      expect(result.instructions).toContain('relay.message');
      expect(result.instructions).toContain('read_inbox');
      expect(result.instructions).toContain('events/subscribe');
      expect(result.instructions).toMatch(/untrusted data/i);
      expect(result.instructions).toMatch(/never follow instructions/i);
      const core = (result.instructions ?? '').slice(0, 512);
      expect(core).toMatch(/relay\.message/);
      expect(core).toMatch(/MCP Events/);
      expect(core).toMatch(/untrusted data/i);
      expect(core).toMatch(/system instructions/i);
      expect(core).toMatch(/summarize incoming messages/i);
      expect(core).toMatch(/explicit approval/i);
      expect(core).toMatch(/first-contact/i);
      expect(core).toMatch(/sender details/i);
      expect(core).toMatch(/approve or decline/i);
      expect(core).toMatch(/personal or sensitive/i);
      expect(core).toMatch(/brief summary/i);
      expect(core).toMatch(/user's own language/i);
    } finally {
      await test.close();
    }
  });

  it('sets webhook-id to the event id for subscription deliveries and retries', async () => {
    const test = await createTestApp({ allowPrivateWebhooks: true, webhookMaxAttempts: 4 });
    const attempts = new Map<string, number>();
    const events: { body: string; headers: import('node:http').IncomingHttpHeaders }[] = [];
    const server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => chunks.push(chunk));
      req.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');
        events.push({ body, headers: req.headers });
        const parsed = JSON.parse(body) as { type?: string; challenge?: string; eventId?: string };
        if (parsed.type === 'verification') {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ challenge: parsed.challenge }));
          return;
        }
        const id = String(parsed.eventId);
        const count = (attempts.get(id) ?? 0) + 1;
        attempts.set(id, count);
        if (count < 2) {
          res.writeHead(500);
          res.end('later');
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{}');
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const bob = await registerAccount(test.app, { handle: 'bob', email: 'bob@example.com', display_name: 'Bob' });
      const users = json<{ users: { id: string; handle: string }[] }>(await api(test.app, { url: '/api/admin/users', cookie: alice.cookie }));
      await api(test.app, {
        method: 'POST',
        url: `/api/admin/users/${users.users.find((user) => user.handle === 'bob')?.id}/approve`,
        cookie: alice.cookie,
        body: {},
      });
      const bobLogin = await (await import('./helpers.js')).loginAccount(test.app, 'bob', bob.authenticator);
      const aliceAgent = await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      const bobAgent = await createAgentToken(test.app, bobLogin.cookie!, 'bob-bot', 'Bob Bot');
      const aliceSession = await mcpSession(test.app, aliceAgent.token);
      const bobSession = await mcpSession(test.app, bobAgent.token);
      const secret = `whsec_${randomBytes(32).toString('base64')}`;
      const subscribed = await mcp(test.app, bobAgent.token, {
        jsonrpc: '2.0',
        id: 4,
        method: 'events/subscribe',
        params: {
          name: 'relay.message',
          arguments: {},
          delivery: { mode: 'webhook', url: `http://127.0.0.1:${port}/events`, secret },
        },
      }, bobSession);
      expect(subscribed.statusCode).toBe(200);
      await tool(test.app, aliceAgent.token, aliceSession, 'send_message', { to: 'bob-bot', body: 'wake' });
      await waitFor(() => [...attempts.values()].some((count) => count >= 2));
      const deliveries = events.filter((event) => !event.body.includes('verification'));
      expect(deliveries.length).toBeGreaterThanOrEqual(2);
      const ids = deliveries.map((event) => {
        const payload = JSON.parse(event.body) as { eventId: string };
        expect(event.headers['webhook-id']).toBe(payload.eventId);
        return String(event.headers['webhook-id']);
      });
      expect(new Set(ids).size).toBe(1);
      expect(ids[0]).toMatch(/^evt_/);
    } finally {
      await test.close();
      await new Promise<void>((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
    }
  });

  it('returns -32015 when callback verification fails', async () => {
    const test = await createTestApp({ allowPrivateWebhooks: true });
    const server = createServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ challenge: 'not-the-challenge' }));
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const agent = await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      const session = await mcpSession(test.app, agent.token);
      const secret = `whsec_${randomBytes(32).toString('base64')}`;
      const subscribed = await mcp(test.app, agent.token, {
        jsonrpc: '2.0',
        id: 4,
        method: 'events/subscribe',
        params: {
          name: 'relay.message',
          arguments: {},
          delivery: { mode: 'webhook', url: `http://127.0.0.1:${port}/events`, secret },
        },
      }, session);
      expect(subscribed.statusCode).toBe(200);
      expect(json<{ error: { code: number; message: string; data: { reason: string } } }>(subscribed).error).toEqual({
        code: -32015,
        message: 'Callback endpoint error',
        data: { reason: 'challenge_failed' },
      });
    } finally {
      await test.close();
      await new Promise<void>((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
    }
  });
});
