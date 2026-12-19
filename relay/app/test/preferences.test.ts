import { DatabaseSync } from 'node:sqlite';
import { describe, expect, it } from 'vitest';
import { sessionInstructions } from '../src/preferences.js';
import { createAgentToken, createTestApp, json, mcp, mcpSession, openDb, registerAccount, tool, waitFor } from './helpers.js';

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
