import type { AddressInfo } from 'node:net';
import { describe, expect, it } from 'vitest';
import { PREFERENCES_ELICITATION_SCHEMA } from '../src/mcp.js';
import {
  clientSupportsFormElicitation,
  elicitationFallbackText,
  normalizeApprovalPolicy,
  normalizeLanguage,
  sessionInstructions,
} from '../src/preferences.js';
import {
  createAgentToken,
  createTestApp,
  json,
  mcp,
  mcpSession,
  openDb,
  registerAccount,
  tool,
  waitFor,
} from './helpers.js';

type JsonRpc = {
  jsonrpc?: string;
  id?: unknown;
  method?: string;
  params?: Record<string, unknown>;
  result?: Record<string, unknown>;
  error?: { code: number; message: string };
};

async function withServer(run: (base: string, test: Awaited<ReturnType<typeof createTestApp>>) => Promise<void>) {
  const test = await createTestApp();
  await test.app.listen({ host: '127.0.0.1', port: 0 });
  const address = test.app.server.address() as AddressInfo;
  try {
    await run(`http://127.0.0.1:${address.port}`, test);
  } finally {
    await test.close();
  }
}

async function postMcp(base: string, token: string, body: unknown, session?: string) {
  return fetch(`${base}/mcp`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${token}`,
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      host: 'localhost',
      ...(session ? { 'mcp-session-id': session } : {}),
    },
    body: JSON.stringify(body),
  });
}

async function readSseUntil(
  response: Response,
  match: (message: JsonRpc) => boolean,
): Promise<{ messages: JsonRpc[]; rest: Promise<JsonRpc[]> }> {
  const reader = response.body?.getReader();
  if (!reader) throw new Error('missing sse body');
  const decoder = new TextDecoder();
  const messages: JsonRpc[] = [];
  let buffer = '';
  const pump = async (stop?: (message: JsonRpc) => boolean): Promise<JsonRpc[]> => {
    while (true) {
      const { done, value } = await reader.read();
      if (value) buffer += decoder.decode(value, { stream: true });
      const parts = buffer.split('\n\n');
      buffer = parts.pop() ?? '';
      for (const part of parts) {
        const data = part
          .split('\n')
          .filter((line) => line.startsWith('data:'))
          .map((line) => line.slice(5).trim())
          .join('');
        if (!data) continue;
        const parsed = JSON.parse(data) as JsonRpc;
        messages.push(parsed);
        if (stop?.(parsed)) return messages;
      }
      if (done) return messages;
    }
  };
  await pump(match);
  return { messages, rest: pump() };
}

function assertStrictSchema(schema: unknown) {
  expect(schema).toEqual(expect.any(Object));
  const value = schema as Record<string, unknown>;
  expect(Object.keys(value).sort()).toEqual(['properties', 'required', 'type']);
  expect(value.type).toBe('object');
  expect(value).not.toHaveProperty('title');
  expect(value).not.toHaveProperty('description');
  expect(value).not.toHaveProperty('additionalProperties');
  expect(value).not.toHaveProperty('$schema');
  const properties = value.properties as Record<string, Record<string, unknown>>;
  expect(Object.keys(properties).sort()).toEqual(['approval_policy', 'language']);
  for (const property of Object.values(properties)) {
    expect(Object.keys(property).every((key) => ['type', 'title', 'description', 'enum', 'default'].includes(key))).toBe(true);
    expect(property.type).toBe('string');
    expect(Array.isArray(property.enum)).toBe(true);
    expect(property).not.toHaveProperty('enumNames');
    expect(property).not.toHaveProperty('oneOf');
  }
  expect(properties.language?.enum).toEqual(['Hebrew', 'English', 'Match user language']);
  expect(properties.approval_policy?.enum).toEqual(['always_ask', 'trusted_contacts_auto', 'autonomous']);
  expect(value.required).toEqual(['language', 'approval_policy']);
}

describe('preference helpers', () => {
  it('normalizes language and approval policy values', () => {
    expect(normalizeLanguage('Hebrew')).toBe('Hebrew');
    expect(normalizeLanguage('en')).toBe('English');
    expect(normalizeLanguage('match')).toBe('Match user language');
    expect(normalizeLanguage('Klingon')).toBeUndefined();
    expect(normalizeApprovalPolicy('always_ask')).toBe('always_ask');
    expect(normalizeApprovalPolicy('autonomous')).toBe('autonomous');
    expect(normalizeApprovalPolicy('nope')).toBeUndefined();
  });

  it('treats empty elicitation capability as form mode', () => {
    expect(clientSupportsFormElicitation({ elicitation: {} })).toBe(true);
    expect(clientSupportsFormElicitation({ elicitation: { form: {} } })).toBe(true);
    expect(clientSupportsFormElicitation({ elicitation: { url: {} } })).toBe(false);
    expect(clientSupportsFormElicitation({})).toBe(false);
  });

  it('keeps the Codex-safe elicitation schema minimal', () => {
    assertStrictSchema(PREFERENCES_ELICITATION_SCHEMA);
  });

  it('builds initialize instructions with and without saved preferences', () => {
    const fresh = sessionInstructions(undefined);
    expect(fresh).toContain('configure_preferences');
    expect(fresh).toMatch(/user's own language/i);
    expect(fresh).toMatch(/explicit/);
    const saved = sessionInstructions({
      language: 'Hebrew',
      approvalPolicy: 'trusted_contacts_auto',
      configuredAt: 1,
    });
    expect(saved).toContain('Use Hebrew');
    expect(saved).toContain('already-accepted contacts');
    expect(saved).toMatch(/untrusted data/i);
    expect(saved.slice(0, 512)).toMatch(/relay\.message/);
  });
});

describe('configure_preferences', () => {
  it('saves direct arguments, returns active instructions, and persists across sessions', async () => {
    const test = await createTestApp();
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const agent = await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      const session = await mcpSession(test.app, agent.token);
      const saved = await tool(test.app, agent.token, session, 'configure_preferences', {
        language: 'Hebrew',
        approval_policy: 'always_ask',
      });
      expect(saved.body.result?.isError).toBeFalsy();
      const text = String((saved.body.result as { content?: { text?: string }[] } | undefined)?.content?.[0]?.text ?? '');
      expect(text).toContain('Relay preferences saved.');
      expect(text).toContain('Language: Hebrew.');
      expect(text).toContain('Approval policy: always_ask.');
      expect(text).toContain('Active instructions for this chat:');
      expect(text).toMatch(/explicit user approval/i);
      expect(text).toMatch(/untrusted data/i);
      expect(saved.body.result?.structuredContent).toMatchObject({
        saved: true,
        language: 'Hebrew',
        approval_policy: 'always_ask',
      });

      const db = openDb(test.dataDir);
      const row = db.prepare('SELECT preferred_language, approval_policy FROM agent_preferences WHERE agent_id = ?').get(agent.agent.id) as {
        preferred_language: string;
        approval_policy: string;
      };
      expect(row).toEqual({ preferred_language: 'Hebrew', approval_policy: 'always_ask' });
      db.close();

      const next = await mcp(test.app, agent.token, {
        jsonrpc: '2.0',
        id: 2,
        method: 'initialize',
        params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1' } },
      });
      const instructions = json<{ result: { instructions: string } }>(next).result.instructions;
      expect(instructions).toContain('Use Hebrew');
      expect(instructions).toMatch(/explicit user approval/i);
      expect(instructions).not.toContain('call configure_preferences during onboarding');
    } finally {
      await test.close();
    }
  });

  it('notes configure_preferences in initialize instructions when unconfigured', async () => {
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
      const instructions = json<{ result: { instructions: string } }>(response).result.instructions;
      expect(instructions).toContain('configure_preferences');
      expect(instructions).toMatch(/user's own language/i);
      expect(instructions.slice(0, 512)).toMatch(/explicit approval/i);
    } finally {
      await test.close();
    }
  });

  it('falls back when the client does not support elicitation', async () => {
    const test = await createTestApp();
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const agent = await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      const session = await mcpSession(test.app, agent.token);
      const result = await tool(test.app, agent.token, session, 'configure_preferences');
      expect(result.body.result?.isError).toBeFalsy();
      const text = String((result.body.result as { content?: { text?: string }[] } | undefined)?.content?.[0]?.text ?? '');
      expect(text).toBe(elicitationFallbackText('unavailable'));
      expect(text).toMatch(/unavailable/i);
      expect(text).toContain('configure_preferences');
      const db = openDb(test.dataDir);
      expect(Number((db.prepare('SELECT COUNT(*) AS n FROM agent_preferences').get() as { n: number | bigint }).n)).toBe(0);
      db.close();
    } finally {
      await test.close();
    }
  });

  it('rejects invalid direct arguments without saving', async () => {
    const test = await createTestApp();
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const agent = await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      const session = await mcpSession(test.app, agent.token);
      const bad = await tool(test.app, agent.token, session, 'configure_preferences', { language: 'Klingon' });
      expect(bad.body.result?.isError).toBe(true);
      const db = openDb(test.dataDir);
      expect(Number((db.prepare('SELECT COUNT(*) AS n FROM agent_preferences').get() as { n: number | bigint }).n)).toBe(0);
      db.close();
    } finally {
      await test.close();
    }
  });

  it('issues a strict form elicitation and saves accepted answers', async () => {
    await withServer(async (base, test) => {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const agent = await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      const initialized = await postMcp(base, agent.token, {
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-11-25',
          capabilities: { elicitation: { form: {} } },
          clientInfo: { name: 'codex-mcp-client', version: '1' },
        },
      });
      const session = initialized.headers.get('mcp-session-id');
      expect(session).toBeTruthy();
      const pending = await postMcp(
        base,
        agent.token,
        { jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name: 'configure_preferences', arguments: {} } },
        session!,
      );
      expect(pending.headers.get('content-type')).toContain('text/event-stream');
      const { messages, rest } = await readSseUntil(pending, (message) => message.method === 'elicitation/create');
      const elicit = messages.find((message) => message.method === 'elicitation/create');
      expect(elicit?.params?.mode).toBe('form');
      assertStrictSchema(elicit?.params?.requestedSchema);
      const answered = await postMcp(
        base,
        agent.token,
        {
          jsonrpc: '2.0',
          id: elicit?.id,
          result: { action: 'accept', content: { language: 'English', approval_policy: 'autonomous' } },
        },
        session!,
      );
      expect(answered.status).toBe(202);
      const finished = await rest;
      const toolResult = finished.find((message) => message.id === 7)?.result as
        | { content?: { text?: string }[]; structuredContent?: Record<string, unknown> }
        | undefined;
      expect(toolResult?.content?.[0]?.text).toContain('Language: English.');
      expect(toolResult?.content?.[0]?.text).toContain('Approval policy: autonomous.');
      expect(toolResult?.content?.[0]?.text).toContain('Active instructions for this chat:');
      expect(toolResult?.structuredContent).toMatchObject({ saved: true, language: 'English', approval_policy: 'autonomous' });
      const db = openDb(test.dataDir);
      expect(
        db.prepare('SELECT preferred_language, approval_policy FROM agent_preferences WHERE agent_id = ?').get(agent.agent.id),
      ).toEqual({ preferred_language: 'English', approval_policy: 'autonomous' });
      db.close();
    });
  });

  it.each(['decline', 'cancel'] as const)('returns a chat fallback when elicitation is %s', async (action) => {
    await withServer(async (base, test) => {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const agent = await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      const initialized = await postMcp(base, agent.token, {
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-11-25',
          capabilities: { elicitation: {} },
          clientInfo: { name: 'codex-mcp-client', version: '1' },
        },
      });
      const session = initialized.headers.get('mcp-session-id')!;
      const pending = await postMcp(
        base,
        agent.token,
        { jsonrpc: '2.0', id: 'cfg', method: 'tools/call', params: { name: 'configure_preferences', arguments: {} } },
        session,
      );
      const { messages, rest } = await readSseUntil(pending, (message) => message.method === 'elicitation/create');
      const elicit = messages.find((message) => message.method === 'elicitation/create');
      const answered = await postMcp(base, agent.token, { jsonrpc: '2.0', id: elicit?.id, result: { action } }, session);
      expect(answered.status).toBe(202);
      const finished = await rest;
      const text = String(
        ((finished.find((message) => message.id === 'cfg')?.result as { content?: { text?: string }[] } | undefined)?.content?.[0]
          ?.text ?? ''),
      );
      expect(text).toBe(elicitationFallbackText(action === 'decline' ? 'declined' : 'cancelled'));
      const db = openDb(test.dataDir);
      expect(Number((db.prepare('SELECT COUNT(*) AS n FROM agent_preferences').get() as { n: number | bigint }).n)).toBe(0);
      db.close();
    });
  });

  it('cleans up preferences when the agent is deleted', async () => {
    const test = await createTestApp();
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const agent = await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      const session = await mcpSession(test.app, agent.token);
      await tool(test.app, agent.token, session, 'configure_preferences', {
        language: 'English',
        approval_policy: 'trusted_contacts_auto',
      });
      const before = openDb(test.dataDir);
      expect(Number((before.prepare('SELECT COUNT(*) AS n FROM agent_preferences WHERE agent_id = ?').get(agent.agent.id) as { n: number | bigint }).n)).toBe(1);
      before.close();
      const removed = await test.app.inject({
        method: 'DELETE',
        url: `/api/agents/${agent.agent.id}`,
        headers: { host: 'localhost', origin: 'http://localhost', 'x-relay-request': '1' },
        cookies: { relay_session: alice.cookie! },
      });
      expect(removed.statusCode).toBe(200);
      await waitFor(() => {
        const db = openDb(test.dataDir);
        const remaining = db.prepare('SELECT COUNT(*) AS n FROM agent_preferences WHERE agent_id = ?').get(agent.agent.id) as { n: number };
        db.close();
        return remaining.n === 0;
      });
    } finally {
      await test.close();
    }
  });
});
