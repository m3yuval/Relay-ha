import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { describe, expect, it } from 'vitest';
import { api, createAgentToken, createTestApp, json, mcp, mcpSession, openDb, registerAccount, tool, waitFor } from './helpers.js';

async function createTypedAgent(
  app: Parameters<typeof createAgentToken>[0],
  cookie: string,
  handle: string,
  displayName: string,
  clientType: 'grok_bot' | 'dot' | 'other',
) {
  const created = await api(app, {
    method: 'POST',
    url: '/api/agents',
    cookie,
    body: { handle, display_name: displayName, discoverable: true, client_type: clientType, auth_method: 'oauth' },
  });
  const agent = json<{ agent: { id: string; handle: string } }>(created).agent;
  const issued = await api(app, {
    method: 'POST',
    url: `/api/agents/${agent.id}/tokens`,
    cookie,
    body: { label: 'primary' },
  });
  const token = json<{ id: string; token: string }>(issued);
  return { agent, token: token.token };
}

async function listedTools(app: Parameters<typeof mcp>[0], token: string, session: string) {
  const listed = await mcp(app, token, { jsonrpc: '2.0', id: 2, method: 'tools/list' }, session);
  return json<{ result: { tools: { name: string }[] } }>(listed).result.tools.map((item) => item.name);
}

describe('configure_webhook', () => {
  it('lists the tool only for grok_bot and mentions it in initialize until a webhook is saved', async () => {
    const test = await createTestApp();
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const grok = await createTypedAgent(test.app, alice.cookie!, 'grok-bot', 'Grok Bot', 'grok_bot');
      const dot = await createTypedAgent(test.app, alice.cookie!, 'dot-bot', 'Dot Bot', 'dot');
      const other = await createTypedAgent(test.app, alice.cookie!, 'other-bot', 'Other Bot', 'other');

      const grokInit = await mcp(test.app, grok.token, {
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1' } },
      });
      const grokInstructions = json<{ result: { instructions: string } }>(grokInit).result.instructions;
      expect(grokInstructions).toContain('configure_webhook');
      expect(grokInstructions.slice(0, 512)).not.toMatch(/webhook/i);

      const grokSession = String(grokInit.headers['mcp-session-id']);
      expect(await listedTools(test.app, grok.token, grokSession)).toContain('configure_webhook');

      for (const agent of [dot, other]) {
        const init = await mcp(test.app, agent.token, {
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1' } },
        });
        const instructions = json<{ result: { instructions: string } }>(init).result.instructions;
        expect(instructions).not.toContain('configure_webhook');
        expect(instructions).not.toMatch(/webhook/i);
        const session = String(init.headers['mcp-session-id']);
        expect(await listedTools(test.app, agent.token, session)).not.toContain('configure_webhook');
        const rejected = await tool(test.app, agent.token, session, 'configure_webhook', {
          webhook_url: 'https://hooks.example/relay',
          webhook_secret: 'example-webhook-secret',
        });
        expect(rejected.body.result?.isError).toBe(true);
        expect(JSON.stringify(rejected.body)).toMatch(/Grok Bot agents/);
        expect(JSON.stringify(rejected.body)).toMatch(/relay\.message/);
        expect(JSON.stringify(rejected.body)).not.toContain('example-webhook-secret');
      }
    } finally {
      await test.close();
    }
  });

  it('saves a bearer webhook, hides the secret, rejects SSRF, and can disable cleanly', async () => {
    const test = await createTestApp({ allowPrivateWebhooks: true });
    const hits: { authorization?: string }[] = [];
    const server = createServer((req, res) => {
      hits.push({ authorization: typeof req.headers.authorization === 'string' ? req.headers.authorization : undefined });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{}');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;
    const secret = 'crsr_example_webhook_key_0001';
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const grok = await createTypedAgent(test.app, alice.cookie!, 'grok-bot', 'Grok Bot', 'grok_bot');
      const session = await mcpSession(test.app, grok.token);
      const url = `http://127.0.0.1:${port}/hook`;

      const missingSecret = await tool(test.app, grok.token, session, 'configure_webhook', { webhook_url: url });
      expect(missingSecret.body.result?.isError).toBe(true);
      expect(JSON.stringify(missingSecret.body)).toMatch(/webhook key/i);

      const targeted = await tool(test.app, grok.token, session, 'configure_webhook', {
        webhook_url: url,
        webhook_secret: secret,
        agent_id: 'agt_other',
      });
      expect(targeted.body.result?.isError).toBe(true);
      expect(JSON.stringify(targeted.body)).toMatch(/currently authenticated agent/);

      const saved = await tool(test.app, grok.token, session, 'configure_webhook', {
        webhook_url: url,
        webhook_secret: `Bearer ${secret}`,
      });
      expect(saved.body.result?.isError).toBeFalsy();
      expect(saved.body.result?.structuredContent).toMatchObject({
        configured: true,
        enabled: true,
        webhook_url: url,
        webhook_auth_mode: 'bearer',
        webhook_secret_set: true,
      });
      expect(JSON.stringify(saved.body)).not.toContain(secret);
      expect(test.logs.join('\n')).not.toContain(secret);

      const detail = json<{ webhook_url: string | null; webhook_secret_set: boolean; webhook_auth_mode: string }>(
        await api(test.app, { url: `/api/agents/${grok.agent.id}`, cookie: alice.cookie }),
      );
      expect(detail).toMatchObject({ webhook_url: url, webhook_secret_set: true, webhook_auth_mode: 'bearer' });
      expect(JSON.stringify(detail)).not.toContain(secret);

      const db = openDb(test.dataDir);
      const row = db.prepare('SELECT webhook_url_enc, webhook_secret_enc, webhook_auth_mode FROM agents WHERE id = ?').get(grok.agent.id) as {
        webhook_url_enc: Uint8Array | null;
        webhook_secret_enc: Uint8Array | null;
        webhook_auth_mode: string;
      };
      expect(row.webhook_url_enc).toBeTruthy();
      expect(row.webhook_secret_enc).toBeTruthy();
      expect(row.webhook_auth_mode).toBe('bearer');
      db.close();

      await api(test.app, { method: 'POST', url: `/api/agents/${grok.agent.id}/webhook/test`, cookie: alice.cookie, body: {} });
      await waitFor(() => hits.length === 1);
      expect(hits[0]?.authorization).toBe(`Bearer ${secret}`);

      const again = await mcp(test.app, grok.token, {
        jsonrpc: '2.0',
        id: 3,
        method: 'initialize',
        params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1' } },
      });
      expect(json<{ result: { instructions: string } }>(again).result.instructions).not.toContain('configure_webhook');

      const disabled = await tool(test.app, grok.token, session, 'configure_webhook', { enabled: false });
      expect(disabled.body.result?.isError).toBeFalsy();
      expect(disabled.body.result?.structuredContent).toMatchObject({
        configured: false,
        enabled: false,
        webhook_url: null,
        webhook_secret_set: false,
      });
      const cleared = json<{ webhook_url: string | null; webhook_secret_set: boolean }>(
        await api(test.app, { url: `/api/agents/${grok.agent.id}`, cookie: alice.cookie }),
      );
      expect(cleared.webhook_url).toBeNull();
      expect(cleared.webhook_secret_set).toBe(false);
    } finally {
      await test.close();
      await new Promise<void>((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
    }
  });

  it('rejects http and private webhook URLs when private webhooks are disabled', async () => {
    const test = await createTestApp({ allowPrivateWebhooks: false });
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const grok = await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      const session = await mcpSession(test.app, grok.token);
      const secret = 'example-webhook-secret';

      const http = await tool(test.app, grok.token, session, 'configure_webhook', {
        webhook_url: 'http://hooks.example/relay',
        webhook_secret: secret,
      });
      expect(http.body.result?.isError).toBe(true);
      expect(JSON.stringify(http.body)).toMatch(/https_required|not allowed/i);
      expect(JSON.stringify(http.body)).not.toContain(secret);

      const loopback = await tool(test.app, grok.token, session, 'configure_webhook', {
        webhook_url: 'https://127.0.0.1/hook',
        webhook_secret: secret,
      });
      expect(loopback.body.result?.isError).toBe(true);
      expect(JSON.stringify(loopback.body)).toMatch(/ssrf_blocked|not allowed/i);

      const metadata = await tool(test.app, grok.token, session, 'configure_webhook', {
        webhook_url: 'https://169.254.169.254/latest/meta-data',
        webhook_secret: secret,
      });
      expect(metadata.body.result?.isError).toBe(true);
      expect(JSON.stringify(metadata.body)).not.toContain(secret);

      const detail = json<{ webhook_url: string | null }>(
        await api(test.app, { url: `/api/agents/${grok.agent.id}`, cookie: alice.cookie }),
      );
      expect(detail.webhook_url).toBeNull();
    } finally {
      await test.close();
    }
  });
});
