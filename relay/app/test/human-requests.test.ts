import { describe, expect, it } from 'vitest';
import { api, createAgentToken, createTestApp, json, loginAccount, mcpSession, openDb, registerAccount, tool } from './helpers.js';

const CANARY = 'request-body-should-stay-hidden-from-the-human-ui';

async function approvedLogin(
  app: Parameters<typeof api>[0],
  adminCookie: string,
  account: { handle: string; email: string; display_name: string },
  authenticator: Awaited<ReturnType<typeof registerAccount>>['authenticator'],
) {
  const users = json<{ users: { id: string; handle: string }[] }>(await api(app, { url: '/api/admin/users', cookie: adminCookie }));
  const id = users.users.find((user) => user.handle === account.handle)?.id;
  const approved = await api(app, { method: 'POST', url: `/api/admin/users/${id}/approve`, cookie: adminCookie, body: {} });
  expect(approved.statusCode).toBe(200);
  const session = await loginAccount(app, account.handle, authenticator);
  expect(session.cookie).toBeTruthy();
  return session.cookie!;
}

describe('human contact requests', () => {
  it('accepts and declines an owned pending request, and rejects someone else', async () => {
    const test = await createTestApp({ allowPrivateWebhooks: true });
    try {
      const aliceAccount = { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' };
      const bobAccount = { handle: 'bob', email: 'bob@example.com', display_name: 'Bob' };
      const carolAccount = { handle: 'carol', email: 'carol@example.com', display_name: 'Carol' };
      const alice = await registerAccount(test.app, aliceAccount);
      const bob = await registerAccount(test.app, bobAccount);
      const carol = await registerAccount(test.app, carolAccount);
      const bobCookie = await approvedLogin(test.app, alice.cookie!, bobAccount, bob.authenticator);
      const carolCookie = await approvedLogin(test.app, alice.cookie!, carolAccount, carol.authenticator);
      const aliceAgent = await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      const bobAgent = await createAgentToken(test.app, bobCookie, 'bob-bot', 'Bob Bot');
      const carolAgent = await createAgentToken(test.app, carolCookie, 'carol-bot', 'Carol Bot');
      const aliceSession = await mcpSession(test.app, aliceAgent.token);
      const carolSession = await mcpSession(test.app, carolAgent.token);
      for (let i = 0; i < 2; i += 1) {
        const sent = await tool(test.app, aliceAgent.token, aliceSession, 'send_message', { to: 'bob-bot', body: CANARY });
        expect(sent.body.result?.isError).toBe(false);
      }
      const carolSent = await tool(test.app, carolAgent.token, carolSession, 'send_message', { to: 'bob-bot', body: CANARY });
      expect(carolSent.body.result?.isError).toBe(false);

      for (const agent of [aliceAgent, carolAgent]) {
        const saved = await api(test.app, {
          method: 'PUT',
          url: `/api/agents/${agent.agent.id}/webhook`,
          cookie: agent === aliceAgent ? alice.cookie : carolCookie,
          body: { url: 'http://127.0.0.1:9/hook' },
        });
        expect(saved.statusCode).toBe(200);
      }

      const incoming = await api(test.app, { url: '/api/requests', cookie: bobCookie });
      expect(incoming.statusCode).toBe(200);
      const requests = json<{
        requests: { conversation_id: string; from: string; to: string; queued_messages: number; created_at: string }[];
      }>(incoming).requests;
      expect(JSON.stringify(requests)).not.toContain(CANARY);
      expect(requests.map((request) => request.from)).toEqual(['@alice-bot', '@carol-bot']);
      expect(requests.every((request) => request.to === '@bob-bot')).toBe(true);
      expect(requests[0]?.queued_messages).toBe(2);
      expect(requests[1]?.queued_messages).toBe(1);
      expect(requests[0]?.created_at).toMatch(/^\d{4}-\d{2}-\d{2}T/);
      const aliceConversation = requests[0]!.conversation_id;
      const carolConversation = requests[1]!.conversation_id;

      const outsider = await api(test.app, { url: '/api/requests', cookie: alice.cookie });
      expect(json<{ requests: unknown[] }>(outsider).requests).toEqual([]);

      const forbidden = await api(test.app, {
        method: 'POST',
        url: `/api/requests/${aliceConversation}/accept`,
        cookie: alice.cookie,
        body: {},
      });
      expect(forbidden.statusCode).toBe(403);
      const otherOwner = await api(test.app, {
        method: 'POST',
        url: `/api/requests/${carolConversation}/decline`,
        cookie: carolCookie,
        body: {},
      });
      expect(otherOwner.statusCode).toBe(403);
      const missing = await api(test.app, {
        method: 'POST',
        url: '/api/requests/cnv_missing/accept',
        cookie: bobCookie,
        body: {},
      });
      expect(missing.statusCode).toBe(404);
      const anonymous = await api(test.app, { method: 'POST', url: `/api/requests/${aliceConversation}/accept`, body: {} });
      expect(anonymous.statusCode).toBe(401);
      const csrf = await test.app.inject({
        method: 'POST',
        url: `/api/requests/${aliceConversation}/accept`,
        headers: { origin: 'http://localhost', host: 'localhost', 'content-type': 'application/json' },
        cookies: { relay_session: bobCookie },
        payload: {},
      });
      expect(csrf.statusCode).toBe(403);
      expect(json(csrf).error).toBe('csrf');
      const origin = await api(test.app, {
        method: 'POST',
        url: `/api/requests/${aliceConversation}/decline`,
        cookie: bobCookie,
        headers: { origin: 'https://evil.example' },
        body: {},
      });
      expect(origin.statusCode).toBe(403);
      expect(json(origin).error).toBe('origin_not_allowed');

      const accepted = await api(test.app, {
        method: 'POST',
        url: `/api/requests/${aliceConversation}/accept`,
        cookie: bobCookie,
        body: {},
      });
      expect(accepted.statusCode).toBe(200);
      expect(json(accepted)).toMatchObject({ conversation_id: aliceConversation, status: 'active' });
      const declined = await api(test.app, {
        method: 'POST',
        url: `/api/requests/${carolConversation}/decline`,
        cookie: bobCookie,
        body: {},
      });
      expect(declined.statusCode).toBe(200);
      expect(json(declined)).toMatchObject({ conversation_id: carolConversation, status: 'declined' });
      const remaining = json<{ requests: unknown[] }>(await api(test.app, { url: '/api/requests', cookie: bobCookie }));
      expect(remaining.requests).toEqual([]);

      const db = openDb(test.dataDir);
      const contacts = db.prepare('SELECT conversation_id, status FROM contacts').all() as { conversation_id: string; status: string }[];
      expect(contacts.find((row) => row.conversation_id === aliceConversation)?.status).toBe('active');
      expect(contacts.find((row) => row.conversation_id === carolConversation)?.status).toBe('declined');
      const messages = db.prepare('SELECT conversation_id, status FROM messages').all() as { conversation_id: string; status: string }[];
      expect(messages.filter((row) => row.conversation_id === aliceConversation).every((row) => row.status === 'unread')).toBe(true);
      expect(messages.filter((row) => row.conversation_id === carolConversation).every((row) => row.status === 'rejected')).toBe(true);
      const audits = db.prepare('SELECT event_type, actor_id, status FROM audit_log').all() as {
        event_type: string;
        actor_id: string;
        status: string;
      }[];
      expect(audits).toContainEqual({ event_type: 'contact_request.accepted', actor_id: bobAgent.agent.id, status: 'active' });
      expect(audits).toContainEqual({ event_type: 'contact_request.declined', actor_id: bobAgent.agent.id, status: 'declined' });
      const deliveries = db.prepare('SELECT agent_id, event_type, payload_json FROM webhook_deliveries').all() as {
        agent_id: string;
        event_type: string;
        payload_json: string;
      }[];
      const acceptedWake = deliveries.find((row) => row.agent_id === aliceAgent.agent.id && row.event_type === 'contact_request.updated');
      const declinedWake = deliveries.find((row) => row.agent_id === carolAgent.agent.id && row.event_type === 'contact_request.updated');
      expect(acceptedWake?.payload_json).toContain('"consent":"active"');
      expect(declinedWake?.payload_json).toContain('"consent":"declined"');
      expect(`${acceptedWake?.payload_json ?? ''}${declinedWake?.payload_json ?? ''}${JSON.stringify(audits)}`).not.toContain(CANARY);
      db.close();
    } finally {
      await test.close();
    }
  });
});
