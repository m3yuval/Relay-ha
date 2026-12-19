import { createHmac } from 'node:crypto';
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

function parseHmacHeader(header: string | undefined) {
  const match = /^t=(\d+),v1=([0-9a-f]+)$/.exec(header ?? '');
  expect(match).toBeTruthy();
  return { timestamp: match![1], v1: match![2] };
}

describe('configure_webhook', () => {
  it('lists the tool only for grok_bot and mentions HMAC webhook_url setup until a webhook is saved', async () => {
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
      expect(grokInstructions).toContain('webhook_url');
      expect(grokInstructions).toContain('X-Relay-Signature');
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
        });
        expect(rejected.body.result?.isError).toBe(true);
        expect(JSON.stringify(rejected.body)).toMatch(/Grok Bot agents/);
        expect(JSON.stringify(rejected.body)).toMatch(/relay\.message/);
      }
    } finally {
      await test.close();
    }
  });

  it('defaults to hmac, returns a whsec signing secret once, and delivers X-Relay-Signature without Authorization', async () => {
    const test = await createTestApp({ allowPrivateWebhooks: true });
    const hits: { headers: import('node:http').IncomingHttpHeaders; body: string }[] = [];
    const server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => chunks.push(chunk));
      req.on('end', () => {
        hits.push({ headers: req.headers, body: Buffer.concat(chunks).toString('utf8') });
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{}');
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const grok = await createTypedAgent(test.app, alice.cookie!, 'grok-bot', 'Grok Bot', 'grok_bot');
      const session = await mcpSession(test.app, grok.token);
      const url = `http://127.0.0.1:${port}/hook`;

      const targeted = await tool(test.app, grok.token, session, 'configure_webhook', {
        webhook_url: url,
        agent_id: 'agt_other',
      });
      expect(targeted.body.result?.isError).toBe(true);
      expect(JSON.stringify(targeted.body)).toMatch(/currently authenticated agent/);

      const saved = await tool(test.app, grok.token, session, 'configure_webhook', { webhook_url: url });
      expect(saved.body.result?.isError).toBeFalsy();
      const structured = saved.body.result?.structuredContent as {
        ok: boolean;
        configured: boolean;
        webhook_url: string;
        auth_mode: string;
        signature_header: string;
        signature_format: string;
        signing_secret: string;
      };
      expect(structured).toMatchObject({
        ok: true,
        configured: true,
        webhook_url: url,
        auth_mode: 'hmac',
        signature_header: 'X-Relay-Signature',
        signature_format: 't=<unix_seconds>,v1=<hex_hmac_sha256>',
      });
      expect(structured.signing_secret).toMatch(/^whsec_[0-9a-f]{64}$/);
      expect(test.logs.join('\n')).not.toContain(structured.signing_secret);

      const detail = json<{ webhook_url: string | null; webhook_secret_set: boolean; webhook_auth_mode: string }>(
        await api(test.app, { url: `/api/agents/${grok.agent.id}`, cookie: alice.cookie }),
      );
      expect(detail).toMatchObject({ webhook_url: url, webhook_secret_set: true, webhook_auth_mode: 'hmac' });
      expect(JSON.stringify(detail)).not.toContain(structured.signing_secret);

      const listed = json<{ agents: unknown }>(await api(test.app, { url: '/api/agents', cookie: alice.cookie }));
      expect(JSON.stringify(listed)).not.toContain(structured.signing_secret);

      const db = openDb(test.dataDir);
      const row = db.prepare('SELECT webhook_url_enc, webhook_secret_enc, webhook_auth_mode FROM agents WHERE id = ?').get(grok.agent.id) as {
        webhook_url_enc: Uint8Array | null;
        webhook_secret_enc: Uint8Array | null;
        webhook_auth_mode: string;
      };
      expect(row.webhook_url_enc).toBeTruthy();
      expect(row.webhook_secret_enc).toBeTruthy();
      expect(row.webhook_auth_mode).toBe('hmac');
      db.close();

      await api(test.app, { method: 'POST', url: `/api/agents/${grok.agent.id}/webhook/test`, cookie: alice.cookie, body: {} });
      await waitFor(() => hits.length === 1);
      const headers = hits[0]!.headers;
      expect(headers.authorization).toBeUndefined();
      expect(headers['webhook-signature']).toBeUndefined();
      const parsed = parseHmacHeader(typeof headers['x-relay-signature'] === 'string' ? headers['x-relay-signature'] : undefined);
      expect(parsed.v1).toBe(
        createHmac('sha256', structured.signing_secret).update(`${parsed.timestamp}.${hits[0]!.body}`, 'utf8').digest('hex'),
      );

      const again = await mcp(test.app, grok.token, {
        jsonrpc: '2.0',
        id: 3,
        method: 'initialize',
        params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1' } },
      });
      expect(json<{ result: { instructions: string } }>(again).result.instructions).not.toContain('configure_webhook');

      const cleared = await tool(test.app, grok.token, session, 'configure_webhook', { webhook_url: null });
      expect(cleared.body.result?.isError).toBeFalsy();
      expect(cleared.body.result?.structuredContent).toEqual({ ok: true, configured: false });
      const after = json<{ webhook_url: string | null; webhook_secret_set: boolean; webhook_auth_mode: string }>(
        await api(test.app, { url: `/api/agents/${grok.agent.id}`, cookie: alice.cookie }),
      );
      expect(after.webhook_url).toBeNull();
      expect(after.webhook_secret_set).toBe(false);
      expect(after.webhook_auth_mode).toBe('bearer');
    } finally {
      await test.close();
      await new Promise<void>((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
    }
  });

  it('saves a bearer webhook, hides the secret, rejects SSRF, and can disable cleanly', async () => {
    const test = await createTestApp({ allowPrivateWebhooks: true });
    const hits: { authorization?: string; signature?: string }[] = [];
    const server = createServer((req, res) => {
      hits.push({
        authorization: typeof req.headers.authorization === 'string' ? req.headers.authorization : undefined,
        signature: typeof req.headers['x-relay-signature'] === 'string' ? req.headers['x-relay-signature'] : undefined,
      });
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

      const missingSecret = await tool(test.app, grok.token, session, 'configure_webhook', {
        webhook_url: url,
        auth_mode: 'bearer',
      });
      expect(missingSecret.body.result?.isError).toBe(true);
      expect(JSON.stringify(missingSecret.body)).toMatch(/webhook key/i);

      const saved = await tool(test.app, grok.token, session, 'configure_webhook', {
        webhook_url: url,
        webhook_secret: `Bearer ${secret}`,
      });
      expect(saved.body.result?.isError).toBeFalsy();
      expect(saved.body.result?.structuredContent).toMatchObject({
        ok: true,
        configured: true,
        webhook_url: url,
        auth_mode: 'bearer',
        webhook_secret_set: true,
      });
      expect(JSON.stringify(saved.body)).not.toContain(secret);
      expect(JSON.stringify(saved.body)).not.toContain('signing_secret');
      expect(test.logs.join('\n')).not.toContain(secret);

      const detail = json<{ webhook_url: string | null; webhook_secret_set: boolean; webhook_auth_mode: string }>(
        await api(test.app, { url: `/api/agents/${grok.agent.id}`, cookie: alice.cookie }),
      );
      expect(detail).toMatchObject({ webhook_url: url, webhook_secret_set: true, webhook_auth_mode: 'bearer' });
      expect(JSON.stringify(detail)).not.toContain(secret);

      await api(test.app, { method: 'POST', url: `/api/agents/${grok.agent.id}/webhook/test`, cookie: alice.cookie, body: {} });
      await waitFor(() => hits.length === 1);
      expect(hits[0]?.authorization).toBe(`Bearer ${secret}`);
      expect(hits[0]?.signature).toBeUndefined();

      const disabled = await tool(test.app, grok.token, session, 'configure_webhook', { webhook_url: '' });
      expect(disabled.body.result?.isError).toBeFalsy();
      expect(disabled.body.result?.structuredContent).toEqual({ ok: true, configured: false });
      const cleared = json<{ webhook_url: string | null; webhook_secret_set: boolean; webhook_auth_mode: string }>(
        await api(test.app, { url: `/api/agents/${grok.agent.id}`, cookie: alice.cookie }),
      );
      expect(cleared.webhook_url).toBeNull();
      expect(cleared.webhook_secret_set).toBe(false);
      expect(cleared.webhook_auth_mode).toBe('bearer');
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

      const http = await tool(test.app, grok.token, session, 'configure_webhook', {
        webhook_url: 'http://hooks.example/relay',
      });
      expect(http.body.result?.isError).toBe(true);
      expect(JSON.stringify(http.body)).toMatch(/https_required|not allowed/i);

      const loopback = await tool(test.app, grok.token, session, 'configure_webhook', {
        webhook_url: 'https://127.0.0.1/hook',
      });
      expect(loopback.body.result?.isError).toBe(true);
      expect(JSON.stringify(loopback.body)).toMatch(/ssrf_blocked|not allowed/i);

      const metadata = await tool(test.app, grok.token, session, 'configure_webhook', {
        webhook_url: 'https://169.254.169.254/latest/meta-data',
      });
      expect(metadata.body.result?.isError).toBe(true);

      const detail = json<{ webhook_url: string | null }>(
        await api(test.app, { url: `/api/agents/${grok.agent.id}`, cookie: alice.cookie }),
      );
      expect(detail.webhook_url).toBeNull();
    } finally {
      await test.close();
    }
  });
});
