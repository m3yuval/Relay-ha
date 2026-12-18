import { createHmac, randomBytes } from 'node:crypto';
import { createServer, type IncomingHttpHeaders, type IncomingMessage } from 'node:http';
import type { AddressInfo } from 'node:net';
import { describe, expect, it } from 'vitest';
import { generateWhsec, signHeaders } from '../src/webhooks.js';
import { api, createAgentToken, createTestApp, json, mcpSession, registerAccount, tool, waitFor } from './helpers.js';

function expectSignatures(headers: IncomingHttpHeaders | Record<string, string | undefined>, body: string, secret: string) {
  const key = secret.startsWith('whsec_') ? Buffer.from(secret.slice('whsec_'.length), 'base64') : Buffer.from(secret, 'utf8');
  const signed = `${headers['webhook-id']}.${headers['webhook-timestamp']}.${body}`;
  expect(headers['webhook-signature']).toBe(`v1,${createHmac('sha256', key).update(signed).digest('base64')}`);
  expect(headers['x-relay-signature']).toBe(
    createHmac('sha256', key).update(`${headers['x-relay-timestamp']}.${headers['x-relay-nonce']}.${body}`).digest('hex'),
  );
      expect(headers['x-hub-signature-256']).toBe(`sha256=${createHmac('sha256', Buffer.from(secret, 'utf8')).update(body).digest('hex')}`);
  expect(headers.authorization).toBeUndefined();
  expect(headers['x-relay-delivery-id']).toBeUndefined();
}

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
      expect(last).toBeTruthy();
      expectSignatures(last!.headers, last!.body, secret);
      const decodedHub = createHmac('sha256', Buffer.from(secret.slice('whsec_'.length), 'base64')).update(last!.body).digest('hex');
      expect(last!.headers['x-hub-signature-256']).not.toBe(`sha256=${decodedHub}`);
      expect(String(last!.headers['user-agent'])).toBe('Relay/1.0');
      expect(new Set(same.map((hit) => hit.headers['webhook-id'])).size).toBe(1);
      const agentPayload = JSON.parse(last!.body) as { event_id?: string };
      expect(String(last!.headers['webhook-id'])).toMatch(/^msg_/);
      expect(last!.headers['webhook-id']).not.toBe(agentPayload.event_id);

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

  it('signs a receiver-supplied secret and clears it with the webhook URL', async () => {
    const test = await createTestApp({ allowPrivateWebhooks: true });
    const hook = listen((_req, _body, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{}');
    });
    const custom = 'example-webhook-secret';
    try {
      const port = await hook.start();
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const agent = await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      const url = `http://127.0.0.1:${port}/hook`;
      const put = (body: unknown) =>
        api(test.app, { method: 'PUT', url: `/api/agents/${agent.agent.id}/webhook`, cookie: alice.cookie, body });
      const short = await put({ url, secret: 'short-secret' });
      expect(short.statusCode).toBe(400);
      expect(json(short).error).toBe('invalid_secret');
      const long = await put({ url, secret: 'x'.repeat(513) });
      expect(long.statusCode).toBe(400);
      expect(json(long).error).toBe('invalid_secret');
      const weird = await put({ url, secret: 1234567890123456 });
      expect(weird.statusCode).toBe(400);
      expect(json(weird).error).toBe('invalid_secret');

      const saved = await put({ url, secret: `  ${custom}  ` });
      expect(saved.statusCode).toBe(200);
      expect(json<{ url: string; secret: string | null; webhook_auth_mode: string }>(saved)).toEqual({
        url,
        secret: null,
        webhook_auth_mode: 'signature',
      });
      expect(saved.body).not.toContain(custom);
      const detail = json<{ webhook_url: string | null; webhook_secret_set: boolean; webhook_auth_mode: string }>(
        await api(test.app, { url: `/api/agents/${agent.agent.id}`, cookie: alice.cookie }),
      );
      expect(detail.webhook_url).toBe(url);
      expect(detail.webhook_secret_set).toBe(true);
      expect(detail.webhook_auth_mode).toBe('signature');
      expect(JSON.stringify(detail)).not.toContain(custom);

      await api(test.app, { method: 'POST', url: `/api/agents/${agent.agent.id}/webhook/test`, cookie: alice.cookie, body: {} });
      await waitFor(() => hook.hits.length === 1);
      expectSignatures(hook.hits[0]!.headers, hook.hits[0]!.body, custom);

      const kept = json<{ url: string; secret: string | null; webhook_auth_mode: string }>(await put({ url, secret: '   ' }));
      expect(kept).toEqual({ url, secret: null, webhook_auth_mode: 'signature' });
      await api(test.app, { method: 'POST', url: `/api/agents/${agent.agent.id}/webhook/test`, cookie: alice.cookie, body: {} });
      await waitFor(() => hook.hits.length === 2);
      expectSignatures(hook.hits[1]!.headers, hook.hits[1]!.body, custom);

      const cleared = json<{ url: null; secret: null; webhook_auth_mode: string }>(await put({ url: '' }));
      expect(cleared).toEqual({ url: null, secret: null, webhook_auth_mode: 'signature' });
      const after = json<{ webhook_url: string | null; webhook_secret_set: boolean; webhook_auth_mode: string }>(
        await api(test.app, { url: `/api/agents/${agent.agent.id}`, cookie: alice.cookie }),
      );
      expect(after.webhook_url).toBeNull();
      expect(after.webhook_secret_set).toBe(false);
      expect(after.webhook_auth_mode).toBe('signature');
      const missing = await api(test.app, {
        method: 'POST',
        url: `/api/agents/${agent.agent.id}/webhook/test`,
        cookie: alice.cookie,
        body: {},
      });
      expect(missing.statusCode).toBe(409);
      expect(hook.hits).toHaveLength(2);

      const generated = json<{ url: string; secret: string }>(await put({ url }));
      expect(generated.secret.startsWith('whsec_')).toBe(true);
      await api(test.app, { method: 'POST', url: `/api/agents/${agent.agent.id}/webhook/test`, cookie: alice.cookie, body: {} });
      await waitFor(() => hook.hits.length === 3);
      expectSignatures(hook.hits[2]!.headers, hook.hits[2]!.body, generated.secret);
    } finally {
      await test.close();
      await hook.stop();
    }
  });
});

describe('bearer webhooks', () => {
  it('stores a bearer key, strips a leading Bearer prefix, and delivers without signatures', async () => {
    const test = await createTestApp({ allowPrivateWebhooks: true });
    const hook = listen((_req, _body, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{}');
    });
    const key = 'crsr_example_webhook_key_0001';
    const dashed = 'crsr-example-webhook-key-0001';
    try {
      const port = await hook.start();
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const agent = await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      const url = `http://127.0.0.1:${port}/hook`;
      const put = (body: unknown) =>
        api(test.app, { method: 'PUT', url: `/api/agents/${agent.agent.id}/webhook`, cookie: alice.cookie, body });

      const missing = await put({ url, auth_mode: 'bearer' });
      expect(missing.statusCode).toBe(400);
      expect(json(missing)).toMatchObject({ error: 'secret_required', message: 'Bearer webhooks require a webhook key.' });

      const saved = await put({ url, auth_mode: 'bearer', secret: `  Bearer ${key}  ` });
      expect(saved.statusCode).toBe(200);
      expect(json(saved)).toEqual({ url, secret: null, webhook_auth_mode: 'bearer' });
      expect(saved.body).not.toContain(key);
      const detail = json<{ webhook_url: string; webhook_secret_set: boolean; webhook_auth_mode: string }>(
        await api(test.app, { url: `/api/agents/${agent.agent.id}`, cookie: alice.cookie }),
      );
      expect(detail.webhook_auth_mode).toBe('bearer');
      expect(detail.webhook_secret_set).toBe(true);
      expect(JSON.stringify(detail)).not.toContain(key);

      await api(test.app, { method: 'POST', url: `/api/agents/${agent.agent.id}/webhook/test`, cookie: alice.cookie, body: {} });
      await waitFor(() => hook.hits.length === 1);
      const headers = hook.hits[0]!.headers;
      expect(headers.authorization).toBe(`Bearer ${key}`);
      expect(String(headers['content-type'])).toContain('application/json');
      expect(String(headers['user-agent'])).toBe('Relay/1.0');
      expect(String(headers['x-relay-delivery-id'])).toMatch(/^msg_/);
      expect(headers['webhook-signature']).toBeUndefined();
      expect(headers['x-hub-signature-256']).toBeUndefined();
      expect(headers['webhook-id']).toBeUndefined();
      expect(headers['x-relay-signature']).toBeUndefined();

      const inferred = json<{ webhook_auth_mode: string }>(await put({ url, secret: dashed }));
      expect(inferred.webhook_auth_mode).toBe('bearer');
      await api(test.app, { method: 'POST', url: `/api/agents/${agent.agent.id}/webhook/test`, cookie: alice.cookie, body: {} });
      await waitFor(() => hook.hits.length === 2);
      expect(hook.hits[1]!.headers.authorization).toBe(`Bearer ${dashed}`);
      expect(hook.hits[1]!.headers['webhook-signature']).toBeUndefined();

      const explicit = json<{ webhook_auth_mode: string; secret: string | null }>(
        await put({ url, auth_mode: 'signature', secret: 'example-webhook-secret' }),
      );
      expect(explicit).toEqual({ url, secret: null, webhook_auth_mode: 'signature' });
      await api(test.app, { method: 'POST', url: `/api/agents/${agent.agent.id}/webhook/test`, cookie: alice.cookie, body: {} });
      await waitFor(() => hook.hits.length === 3);
      expectSignatures(hook.hits[2]!.headers, hook.hits[2]!.body, 'example-webhook-secret');

      const cleared = json<{ url: null; secret: null; webhook_auth_mode: string }>(await put({ url: null }));
      expect(cleared).toEqual({ url: null, secret: null, webhook_auth_mode: 'signature' });
      const after = json<{ webhook_url: string | null; webhook_secret_set: boolean; webhook_auth_mode: string }>(
        await api(test.app, { url: `/api/agents/${agent.agent.id}`, cookie: alice.cookie }),
      );
      expect(after.webhook_url).toBeNull();
      expect(after.webhook_secret_set).toBe(false);
      expect(after.webhook_auth_mode).toBe('signature');
    } finally {
      await test.close();
      await hook.stop();
    }
  });

  it('rejects an unknown auth mode and a bearer prefix that leaves the key too short', async () => {
    const test = await createTestApp({ allowPrivateWebhooks: true });
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const agent = await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      const url = 'http://127.0.0.1:9/hook';
      const put = (body: unknown) =>
        api(test.app, { method: 'PUT', url: `/api/agents/${agent.agent.id}/webhook`, cookie: alice.cookie, body });
      const unknown = await put({ url, auth_mode: 'basic', secret: 'example-webhook-secret' });
      expect(unknown.statusCode).toBe(400);
      expect(json(unknown).error).toBe('invalid_auth_mode');
      const short = await put({ url, auth_mode: 'bearer', secret: 'BEARER short-key' });
      expect(short.statusCode).toBe(400);
      expect(json(short).error).toBe('invalid_secret');
    } finally {
      await test.close();
    }
  });
});

describe('signHeaders', () => {
  it('keeps whsec signatures and adds a hub signature over the raw secret', () => {
    const secret = generateWhsec();
    const body = '{"spec":"relay.wakeup.v1","type":"webhook.test"}';
    const headers = signHeaders(secret, 'msg_example', body);
    expect(headers['content-type']).toBe('application/json');
    expect(headers['user-agent']).toBe('Relay/1.0');
    expect(headers['webhook-id']).toBe('msg_example');
    expectSignatures(headers, body, secret);
    const decodedHub = createHmac('sha256', Buffer.from(secret.slice('whsec_'.length), 'base64')).update(body).digest('hex');
    expect(headers['x-hub-signature-256']).not.toBe(`sha256=${decodedHub}`);
  });

  it('signs a non-whsec secret with its UTF-8 bytes', () => {
    const secret = 'example-webhook-secret';
    const body = '{"type":"webhook.test"}';
    const headers = signHeaders(secret, 'msg_example', body, { 'x-extra': '1' });
    expectSignatures(headers, body, secret);
    expect(headers['x-extra']).toBe('1');
    const key = Buffer.from(secret, 'utf8');
    expect(headers['webhook-signature']).toBe(
      `v1,${createHmac('sha256', key).update(`msg_example.${headers['webhook-timestamp']}.${body}`).digest('base64')}`,
    );
  });

  it('rejects an empty secret and a malformed whsec value', () => {
    expect(() => signHeaders('', 'msg_example', '{}')).toThrow('bad_secret');
    expect(() => signHeaders('whsec_not-a-key', 'msg_example', '{}')).toThrow('bad_secret');
  });
});
