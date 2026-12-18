import { mkdtempSync, rmSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { createRelay } from '../src/app.js';
import { defineConfig, type Config } from '../src/config.js';
import { SoftwareAuthenticator } from './authenticator.js';

export type TestApp = {
  app: FastifyInstance;
  logs: string[];
  dataDir: string;
  close: () => Promise<void>;
};

export async function createTestApp(overrides: Partial<Config> & { bootstrapAdminPassword?: string } = {}): Promise<TestApp> {
  const dataDir = mkdtempSync(join(tmpdir(), 'relay-'));
  const logs: string[] = [];
  const { bootstrapAdminPassword, ...configOverrides } = overrides;
  const config = defineConfig({
    dataDir,
    publicBaseUrl: 'http://localhost',
    cookieSecure: true,
    allowPrivateWebhooks: false,
    logLevel: 'warn',
    webhookPollMs: 30,
    webhookRetryBaseMs: 25,
    webhookMaxAttempts: 5,
    captureLog: (line) => logs.push(line),
    ...configOverrides,
    limits: { ...defineConfig({ dataDir }).limits, ...configOverrides.limits },
  });
  const app = await createRelay(config, { bootstrapAdminPassword });
  return {
    app,
    logs,
    dataDir,
    async close() {
      await app.close();
      rmSync(dataDir, { recursive: true, force: true });
    },
  };
}

export function api(
  app: FastifyInstance,
  input: {
    method?: string;
    url: string;
    body?: unknown;
    cookie?: string;
    headers?: Record<string, string>;
  },
) {
  return app.inject({
    method: (input.method ?? 'GET') as 'GET',
    url: input.url,
    headers: {
      origin: 'http://localhost',
      host: 'localhost',
      'content-type': 'application/json',
      'x-relay-request': '1',
      ...input.headers,
    },
    payload: input.body === undefined ? undefined : (input.body as never),
    cookies: input.cookie ? { relay_session: input.cookie } : undefined,
  });
}

export function json<T = Record<string, unknown>>(response: LightMyRequestResponse): T {
  return response.json() as T;
}

export function sessionCookie(response: LightMyRequestResponse): string | undefined {
  const raw = response.headers['set-cookie'];
  const line = Array.isArray(raw) ? raw.join('\n') : raw;
  const match = line?.match(/relay_session=([^;]+)/);
  return match?.[1];
}

export async function registerAccount(
  app: FastifyInstance,
  profile: { handle: string; email: string; display_name: string },
  authenticator = new SoftwareAuthenticator(),
) {
  const options = await api(app, { method: 'POST', url: '/api/auth/register/options', body: profile });
  const start = json<{ challenge_id: string; publicKey: { challenge: string } }>(options);
  const credential = authenticator.register(start.publicKey, 'http://localhost');
  const verified = await api(app, {
    method: 'POST',
    url: '/api/auth/register/verify',
    body: { challenge_id: start.challenge_id, credential },
  });
  return { response: verified, body: json(verified), cookie: sessionCookie(verified), authenticator };
}

export async function loginAccount(app: FastifyInstance, account: string, authenticator: SoftwareAuthenticator) {
  const options = await api(app, { method: 'POST', url: '/api/auth/login/options', body: { account } });
  const start = json<{ challenge_id: string; publicKey: { challenge: string } }>(options);
  const credential = authenticator.authenticate(start.publicKey, 'http://localhost');
  const verified = await api(app, {
    method: 'POST',
    url: '/api/auth/login/verify',
    body: { challenge_id: start.challenge_id, credential },
  });
  return { response: verified, body: json(verified), cookie: sessionCookie(verified) };
}

export function openDb(dataDir: string): DatabaseSync {
  return new DatabaseSync(join(dataDir, 'relay.sqlite'), { readOnly: true });
}

export async function createAgentToken(app: FastifyInstance, cookie: string, handle: string, displayName: string) {
  const created = await api(app, {
    method: 'POST',
    url: '/api/agents',
    cookie,
    body: { handle, display_name: displayName, discoverable: true },
  });
  const agent = json<{ agent: { id: string; handle: string } }>(created).agent;
  const issued = await api(app, {
    method: 'POST',
    url: `/api/agents/${agent.id}/tokens`,
    cookie,
    body: { label: 'primary' },
  });
  const token = json<{ id: string; token: string }>(issued);
  return { agent, token: token.token, tokenId: token.id, created, issued };
}

export async function mcp(
  app: FastifyInstance,
  token: string,
  body: unknown,
  session?: string,
  headers: Record<string, string> = {},
) {
  return app.inject({
    method: 'POST',
    url: '/mcp',
    headers: {
      host: 'localhost',
      authorization: `Bearer ${token}`,
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      ...(session ? { 'mcp-session-id': session } : {}),
      ...headers,
    },
    payload: body as never,
  });
}

export async function mcpSession(app: FastifyInstance, token: string): Promise<string> {
  const response = await mcp(app, token, {
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1' } },
  });
  const session = response.headers['mcp-session-id'];
  if (response.statusCode !== 200 || typeof session !== 'string') {
    throw new Error(`initialize failed ${response.statusCode} ${response.body}`);
  }
  return session;
}

export async function tool(app: FastifyInstance, token: string, session: string, name: string, args: Record<string, unknown> = {}) {
  const response = await mcp(app, token, {
    jsonrpc: '2.0',
    id: name,
    method: 'tools/call',
    params: { name, arguments: args },
  }, session);
  return { response, body: json<{ result?: { isError?: boolean; structuredContent?: Record<string, unknown> }; error?: { code: number; message: string } }>(response) };
}

export async function waitFor(check: () => boolean | Promise<boolean>, timeoutMs = 3000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (await check()) return;
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  throw new Error('timed out');
}
