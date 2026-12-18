import { createHmac, randomBytes } from 'node:crypto';
import { createServer, type IncomingMessage } from 'node:http';
import type { AddressInfo } from 'node:net';
import { describe, expect, it } from 'vitest';
import { api, createAgentToken, createTestApp, json, mcpSession, registerAccount, tool, waitFor } from './helpers.js';

function listen(handler: (req: IncomingMessage, body: string, res: import('node:http').ServerResponse) => void) {
  const hits: { headers: IncomingMessage['headers']; body: string }[] = [];
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      hits.push({ headers: req.headers, body });
      handler(req, body, res);
    });
  });
  return {
    hits,
    server,
    async start() {
      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
      return (server.address() as AddressInfo).port;
    },
    stop() {
      return new Promise<void>((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
    },
  };
}

describe('signed webhooks and SSRF', () => {
  it('signs deliveries, retries, and does not follow redirects', async () => {
    const test = await createTestApp({ allowPrivateWebhooks: true, webhookMaxAttempts: 4 });
    const attempts = new Map<string, number>();
    const hook = listen((req, _body, res) => {
      const id = String(req.headers['webhook-id']);
      const count = (attempts.get(id) ?? 0) + 1;
      attempts.set(id, count);
      if (count < 3) {
        res.writeHead(500);
        res.end('later');
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{}');
    });
    const redirect = listen((_req, _body, res) => {
      res.writeHead(302, { location: 'http://169.254.169.254/latest/meta-data' });
      res.end();
    });
    try {
      const port = await hook.start();
      const redirectPort = await redirect.start();
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const bob = await registerAccount(test.app, { handle: 'bob', email: 'bob@example.com', display_name: 'Bob' });
      const users = json<{ users: { id: string; handle: string }[] }>(await api(test.app, { url: '/api/admin/users', cookie: alice.cookie }));
      const bobId = users.users.find((user) => user.handle === 'bob')?.id;
      await api(test.app, { method: 'POST', url: `/api/admin/users/${bobId}/approve`, cookie: alice.cookie, body: {} });
      const bobLogin = await (await import('./helpers.js')).loginAccount(test.app, 'bob', bob.authenticator);
      const aliceAgent = await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      const bobAgent = await createAgentToken(test.app, bobLogin.cookie!, 'bob-bot', 'Bob Bot');
      const saved = await api(test.app, {
        method: 'PUT',
        url: `/api/agents/${bobAgent.agent.id}/webhook`,
        cookie: bobLogin.cookie,
        body: { url: `http://127.0.0.1:${port}/hook` },
      });
      const secret = json<{ secret: string }>(saved).secret;
      expect(secret.startsWith('whsec_')).toBe(true);
      const aliceSession = await mcpSession(test.app, aliceAgent.token);
      const body = `hello-${randomBytes(8).toString('hex')}`;
      await tool(test.app, aliceAgent.token, aliceSession, 'send_message', { to: 'bob-bot', body });
      await waitFor(() => [...attempts.values()].some((count) => count >= 3));
      const retried = [...attempts.entries()].find(([, count]) => count >= 3)?.[0];
      const same = hook.hits.filter((hit) => hit.headers['webhook-id'] === retried);
      const last = same[same.length - 1];
      expect(same.length).toBeGreaterThanOrEqual(3);
      expect(last?.body).not.toContain(body);
      const key = Buffer.from(secret.slice('whsec_'.length), 'base64');
      const signed = `${last?.headers['webhook-id']}.${last?.headers['webhook-timestamp']}.${last?.body}`;
      const expected = createHmac('sha256', key).update(signed).digest('base64');
      expect(last?.headers['webhook-signature']).toBe(`v1,${expected}`);
      const relay = createHmac('sha256', key).update(`${last?.headers['x-relay-timestamp']}.${last?.headers['x-relay-nonce']}.${last?.body}`).digest('hex');
      expect(last?.headers['x-relay-signature']).toBe(relay);
      expect(new Set(same.map((hit) => hit.headers['webhook-id'])).size).toBe(1);

      const moved = await api(test.app, {
        method: 'PUT',
        url: `/api/agents/${aliceAgent.agent.id}/webhook`,
        cookie: alice.cookie,
        body: { url: `http://127.0.0.1:${redirectPort}/hook` },
      });
      expect(moved.statusCode).toBe(200);
      await api(test.app, { method: 'POST', url: `/api/agents/${aliceAgent.agent.id}/webhook/test`, cookie: alice.cookie, body: {} });
      await waitFor(() => redirect.hits.length === 1);
      await new Promise((resolve) => setTimeout(resolve, 80));
      expect(redirect.hits).toHaveLength(1);
    } finally {
      await test.close();
      await hook.stop();
      await redirect.stop();
    }
  });

  it('does not connect to private webhook targets by default', async () => {
    const test = await createTestApp({ allowPrivateWebhooks: false });
    const hook = listen((_req, _body, res) => {
      res.writeHead(200);
      res.end('no');
    });
    try {
      const port = await hook.start();
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const agent = await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      const blocked = await api(test.app, {
        method: 'PUT',
        url: `/api/agents/${agent.agent.id}/webhook`,
        cookie: alice.cookie,
        body: { url: `http://127.0.0.1:${port}/hook` },
      });
      expect(blocked.statusCode).toBe(400);
      const metadata = await api(test.app, {
        method: 'PUT',
        url: `/api/agents/${agent.agent.id}/webhook`,
        cookie: alice.cookie,
        body: { url: 'https://169.254.169.254/latest/meta-data' },
      });
      expect(metadata.statusCode).toBe(400);
      expect(json(metadata).error).toBe('ssrf_blocked');
      expect(hook.hits).toHaveLength(0);
    } finally {
      await test.close();
      await hook.stop();
    }
  });
});
