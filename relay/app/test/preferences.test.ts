import { randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { DatabaseSync } from 'node:sqlite';
import { describe, expect, it } from 'vitest';
import { DOT_EVENTS_HINT, sessionInstructions } from '../src/preferences.js';
import { api, createAgentToken, createTestApp, json, mcp, mcpSession, openDb, registerAccount, tool, waitFor } from './helpers.js';

describe('initialize instructions', () => {
  it('keeps core wake-up rules and adds configure_webhook only for an unconfigured Grok Bot agent', () => {
    const grok = sessionInstructions({ clientType: 'grok_bot', webhookConfigured: false });
    expect(grok).toContain('configure_webhook');
    expect(grok).toContain('webhook_url');
    expect(grok).toContain('X-Relay-Signature');
    expect(grok).not.toContain('configure_preferences');
    expect(grok.slice(0, 512)).toMatch(/relay\.message/);
    expect(grok.slice(0, 512)).not.toMatch(/webhook/i);

    const configured = sessionInstructions({ clientType: 'grok_bot', webhookConfigured: true });
    expect(configured).not.toContain('configure_webhook');
    expect(configured).not.toMatch(/webhook/i);

    for (const clientType of ['dot', 'other'] as const) {
      const instructions = sessionInstructions({ clientType, webhookConfigured: false });
      expect(instructions).not.toContain('configure_webhook');
      expect(instructions).not.toContain('configure_preferences');
      expect(instructions).not.toMatch(/webhook/i);
    }
  });

  it('tells an unsubscribed Dot agent to subscribe to both wake-up events and ask before first contact', () => {
    const pending = sessionInstructions({ clientType: 'dot', webhookConfigured: false, eventsSubscribed: false });
    expect(pending).toContain(DOT_EVENTS_HINT.trim());
    expect(pending).toContain('relay.message');
    expect(pending).toContain('relay.contact_request');
    expect(pending).toContain('events/subscribe');
    expect(pending.toLowerCase()).toContain('proactively ask the user');
    expect(pending).not.toContain('configure_webhook');
    expect(pending).not.toMatch(/webhook/i);
    expect(pending.slice(0, 512)).toMatch(/relay\.message/);
    expect(pending.slice(0, 512)).not.toContain('relay.contact_request');

    const subscribed = sessionInstructions({ clientType: 'dot', webhookConfigured: false, eventsSubscribed: true });
    expect(subscribed).not.toContain('relay.contact_request, subscribe to both');
    expect(subscribed).not.toContain(DOT_EVENTS_HINT.trim());

    const other = sessionInstructions({ clientType: 'other', webhookConfigured: false, eventsSubscribed: false });
    expect(other).not.toContain(DOT_EVENTS_HINT.trim());
  });

  it('includes the Dot wake-up hint on initialize until both MCP event subscriptions are active', async () => {
    const test = await createTestApp({ allowPrivateWebhooks: true });
    const server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => chunks.push(chunk));
      req.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8');
        const parsed = JSON.parse(body) as { type?: string; challenge?: string };
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(parsed.type === 'verification' ? JSON.stringify({ challenge: parsed.challenge }) : '{}');
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const created = await api(test.app, {
        method: 'POST',
        url: '/api/agents',
        cookie: alice.cookie,
        body: { handle: 'dot-bot', display_name: 'Dot Bot', client_type: 'dot', auth_method: 'oauth' },
      });
      const agent = json<{ agent: { id: string } }>(created).agent;
      const issued = json<{ token: string }>(
        await api(test.app, { method: 'POST', url: `/api/agents/${agent.id}/tokens`, cookie: alice.cookie, body: { label: 'dot' } }),
      );

      const first = await mcp(test.app, issued.token, {
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'dot', version: '1' } },
      });
      const firstInstructions = json<{ result: { instructions: string } }>(first).result.instructions;
      expect(firstInstructions).toContain('relay.contact_request');
      expect(firstInstructions).toContain('events/subscribe');
      expect(firstInstructions.toLowerCase()).toContain('proactively ask the user');
      expect(firstInstructions).not.toContain('configure_webhook');
      expect(firstInstructions).not.toMatch(/webhook/i);

      const session = await mcpSession(test.app, issued.token);
      const secret = `whsec_${randomBytes(32).toString('base64')}`;
      const delivery = { mode: 'webhook', url: `http://127.0.0.1:${port}/events`, secret };
      const subscribe = async (name: string, id: number) => {
        const response = await mcp(
          test.app,
          issued.token,
          {
            jsonrpc: '2.0',
            id,
            method: 'events/subscribe',
            params: { name, arguments: {}, delivery, ttlMs: 60 * 60 * 1000 },
          },
          session,
        );
        expect(response.statusCode).toBe(200);
      };

      await subscribe('relay.message', 2);
      const partial = await mcp(test.app, issued.token, {
        jsonrpc: '2.0',
        id: 3,
        method: 'initialize',
        params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'dot', version: '1' } },
      });
      expect(json<{ result: { instructions: string } }>(partial).result.instructions).toContain(DOT_EVENTS_HINT.trim());

      await subscribe('relay.contact_request', 4);
      const ready = await mcp(test.app, issued.token, {
        jsonrpc: '2.0',
        id: 5,
        method: 'initialize',
        params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'dot', version: '1' } },
      });
      const readyInstructions = json<{ result: { instructions: string } }>(ready).result.instructions;
      expect(readyInstructions).not.toContain(DOT_EVENTS_HINT.trim());
      expect(readyInstructions).not.toContain('configure_webhook');
    } finally {
      server.close();
      await test.close();
    }
  });

  it('does not list or accept configure_preferences', async () => {
    const test = await createTestApp();
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const agent = await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      const session = await mcpSession(test.app, agent.token);
      const listed = await mcp(test.app, agent.token, { jsonrpc: '2.0', id: 2, method: 'tools/list' }, session);
      const names = json<{ result: { tools: { name: string }[] } }>(listed).result.tools.map((item) => item.name);
      expect(names).not.toContain('configure_preferences');
      expect(names).toContain('configure_webhook');

      const rejected = await tool(test.app, agent.token, session, 'configure_preferences', {
        language: 'Hebrew',
        approval_policy: 'always_ask',
      });
      expect(rejected.body.error?.message ?? '').toMatch(/Unknown tool/i);

      const init = await mcp(test.app, agent.token, {
        jsonrpc: '2.0',
        id: 3,
        method: 'initialize',
        params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1' } },
      });
      const instructions = json<{ result: { instructions: string } }>(init).result.instructions;
      expect(instructions).toContain('configure_webhook');
      expect(instructions).not.toContain('configure_preferences');
    } finally {
      await test.close();
    }
  });

  it('still deletes leftover v1.0.21 preference rows when an agent is removed', async () => {
    const test = await createTestApp();
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const agent = await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      const db = openDb(test.dataDir);
      db.close();
      const writable = new DatabaseSync(`${test.dataDir}/relay.sqlite`);
      writable
        .prepare(
          'INSERT INTO agent_preferences (agent_id, preferred_language, approval_policy, preferences_configured_at) VALUES (?, ?, ?, ?)',
        )
        .run(agent.agent.id, 'Hebrew', 'always_ask', Date.now());
      writable.close();

      const removed = await test.app.inject({
        method: 'DELETE',
        url: `/api/agents/${agent.agent.id}`,
        headers: { host: 'localhost', origin: 'http://localhost', 'x-relay-request': '1' },
        cookies: { relay_session: alice.cookie! },
      });
      expect(removed.statusCode).toBe(200);
      await waitFor(() => {
        const check = openDb(test.dataDir);
        const remaining = check.prepare('SELECT COUNT(*) AS n FROM agent_preferences WHERE agent_id = ?').get(agent.agent.id) as {
          n: number;
        };
        check.close();
        return remaining.n === 0;
      });
    } finally {
      await test.close();
    }
  });
});
