import { randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { describe, expect, it } from 'vitest';
import { api, createTestApp, json, mcp, mcpSession, registerAccount } from './helpers.js';

describe('dot wake-up subscription', () => {
  it('reports relay.message only while the subscription is active', async () => {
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
      const owner = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const created = await api(test.app, {
        method: 'POST',
        url: '/api/agents',
        cookie: owner.cookie,
        body: { handle: 'dot-bot', display_name: 'Dot Bot', client_type: 'dot', auth_method: 'oauth' },
      });
      expect(created.statusCode).toBe(200);
      const agent = json<{ agent: { id: string } }>(created).agent;
      const absent = json<{ wake_up: { subscribed: boolean; event: string } }>(
        await api(test.app, { url: `/api/agents/${agent.id}`, cookie: owner.cookie }),
      );
      expect(absent.wake_up).toEqual({ subscribed: false, event: 'relay.message', created_at: null, last_delivery_at: null });

      const issued = json<{ token: string }>(
        await api(test.app, { method: 'POST', url: `/api/agents/${agent.id}/tokens`, cookie: owner.cookie, body: { label: 'wake' } }),
      );
      const session = await mcpSession(test.app, issued.token);
      const secret = `whsec_${randomBytes(32).toString('base64')}`;
      const subscribed = await mcp(
        test.app,
        issued.token,
        {
          jsonrpc: '2.0',
          id: 4,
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

      const detail = json<{ wake_up: { subscribed: boolean; event: string; created_at: string | null; last_delivery_at: string | null } }>(
        await api(test.app, { url: `/api/agents/${agent.id}`, cookie: owner.cookie }),
      );
      expect(detail.wake_up.subscribed).toBe(true);
      expect(detail.wake_up.event).toBe('relay.message');
      expect(detail.wake_up.created_at).toBeTruthy();
      expect(detail.wake_up.last_delivery_at).toBeNull();

      const home = json<{ agents: { handle: string; wake_up: { subscribed: boolean } }[] }>(
        await api(test.app, { url: '/api/agents', cookie: owner.cookie }),
      );
      expect(home.agents.find((item) => item.handle === '@dot-bot')?.wake_up.subscribed).toBe(true);
      const admin = json<{ agents: { handle: string; wake_up: { subscribed: boolean }; client_type: string }[] }>(
        await api(test.app, { url: '/api/admin/agents', cookie: owner.cookie }),
      );
      expect(admin.agents.find((item) => item.handle === '@dot-bot')).toMatchObject({
        client_type: 'dot',
        wake_up: { subscribed: true, event: 'relay.message' },
      });

      const removed = await mcp(
        test.app,
        issued.token,
        {
          jsonrpc: '2.0',
          id: 5,
          method: 'events/unsubscribe',
          params: { name: 'relay.message', delivery: { url: `http://127.0.0.1:${port}/events` } },
        },
        session,
      );
      expect(removed.statusCode).toBe(200);
      const after = json<{ wake_up: { subscribed: boolean } }>(await api(test.app, { url: `/api/agents/${agent.id}`, cookie: owner.cookie }));
      expect(after.wake_up.subscribed).toBe(false);
    } finally {
      server.close();
      await test.close();
    }
  });
});
