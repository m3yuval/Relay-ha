import { describe, expect, it } from 'vitest';
import { UNTRUSTED_NOTICE } from '../src/untrusted.js';
import { api, createAgentToken, createTestApp, json, mcpSession, openDb, registerAccount, tool } from './helpers.js';

describe('1:1 messaging', () => {
  it('requires consent, caps pending messages, and keeps bodies out of the audit log', async () => {
    const test = await createTestApp({ allowPrivateWebhooks: true });
    const canary = `canary-${'zeta'.repeat(40)}-body-should-never-leak`;
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const bob = await registerAccount(test.app, { handle: 'bob', email: 'bob@example.com', display_name: 'Bob' });
      const bobId = json<{ users: { id: string; handle: string }[] }>(
        await api(test.app, { url: '/api/admin/users', cookie: alice.cookie }),
      ).users.find((user) => user.handle === 'bob')?.id;
      await api(test.app, { method: 'POST', url: `/api/admin/users/${bobId}/approve`, cookie: alice.cookie, body: {} });
      const bobLogin = await (await import('./helpers.js')).loginAccount(test.app, 'bob', bob.authenticator);
      const aliceAgent = await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      const bobAgent = await createAgentToken(test.app, bobLogin.cookie!, 'bob-bot', 'Bob Bot');
      await api(test.app, {
        method: 'POST',
        url: '/api/agents',
        cookie: alice.cookie,
        body: { handle: 'quiet-bot', display_name: 'Quiet', discoverable: false },
      });
      const aliceSession = await mcpSession(test.app, aliceAgent.token);
      const bobSession = await mcpSession(test.app, bobAgent.token);

      const hidden = await tool(test.app, aliceAgent.token, aliceSession, 'find_agent', { handle: 'quiet-bot' });
      expect(hidden.body.result?.structuredContent?.agent).toMatchObject({ handle: '@quiet-bot', discoverable: false });
      const search = await tool(test.app, aliceAgent.token, aliceSession, 'find_agent', { query: 'quiet' });
      expect(search.body.result?.structuredContent?.agents).toEqual([]);

      for (let i = 1; i <= 3; i += 1) {
        const sent = await tool(test.app, aliceAgent.token, aliceSession, 'send_message', {
          to: '@bob-bot',
          body: i === 1 ? canary : `hello ${i}`,
        });
        expect(sent.body.result?.isError).toBe(false);
        expect(sent.body.result?.structuredContent).toMatchObject({ status: 'pending_acceptance' });
        expect(JSON.stringify(sent.body.result?.structuredContent)).not.toContain(canary);
      }
      const limited = await tool(test.app, aliceAgent.token, aliceSession, 'send_message', { to: 'bob-bot', body: canary });
      expect(limited.body.result?.isError).toBe(true);
      expect(limited.body.result?.structuredContent?.error).toBe('pending_limit');

      const requests = await tool(test.app, bobAgent.token, bobSession, 'list_requests');
      expect(requests.body.result?.structuredContent?.requests).toHaveLength(1);
      expect(requests.body.result?.structuredContent?.untrusted).toBe(true);
      const pending = (requests.body.result?.structuredContent?.requests as { initial_message?: string; queued_messages?: number }[])[0];
      expect(pending?.queued_messages).toBe(3);
      expect(pending?.initial_message).toBe(canary);
      const inbox = await tool(test.app, bobAgent.token, bobSession, 'read_inbox');
      const envelope = inbox.body.result?.structuredContent as {
        envelope: string;
        untrusted: boolean;
        notice: string;
        messages: { body: string; id: string }[];
      };
      expect(envelope.envelope).toBe('relay.untrusted_agent_data.v1');
      expect(envelope.untrusted).toBe(true);
      expect(envelope.notice).toBe(UNTRUSTED_NOTICE);
      expect(envelope.messages.map((message) => message.body)).toContain(canary);

      const accepted = await tool(test.app, bobAgent.token, bobSession, 'accept_request', { from: '@alice-bot' });
      expect(accepted.body.result?.structuredContent).toMatchObject({ status: 'active' });
      const more = await tool(test.app, aliceAgent.token, aliceSession, 'send_message', { to: 'bob-bot', body: 'after accept' });
      expect(more.body.result?.structuredContent).toMatchObject({ status: 'sent' });

      const acked = await tool(test.app, bobAgent.token, bobSession, 'ack_message', { message_id: envelope.messages[0]?.id });
      expect(acked.body.result?.structuredContent).toMatchObject({ status: 'acked' });

      const self = await tool(test.app, aliceAgent.token, aliceSession, 'send_message', { to: 'alice-bot', body: 'nope' });
      expect(self.body.result?.structuredContent?.error).toBe('invalid_target');

      const carol = await registerAccount(test.app, { handle: 'carol', email: 'carol@example.com', display_name: 'Carol' });
      const carolId = json<{ users: { id: string; handle: string }[] }>(
        await api(test.app, { url: '/api/admin/users', cookie: alice.cookie }),
      ).users.find((user) => user.handle === 'carol')?.id;
      await api(test.app, { method: 'POST', url: `/api/admin/users/${carolId}/approve`, cookie: alice.cookie, body: {} });
      const carolLogin = await (await import('./helpers.js')).loginAccount(test.app, 'carol', carol.authenticator);
      const carolAgent = await createAgentToken(test.app, carolLogin.cookie!, 'carol-bot', 'Carol Bot');
      const carolSession = await mcpSession(test.app, carolAgent.token);
      await tool(test.app, carolAgent.token, carolSession, 'send_message', { to: 'bob-bot', body: 'first' });
      const declined = await tool(test.app, bobAgent.token, bobSession, 'decline_request', { from: 'carol-bot' });
      expect(declined.body.result?.structuredContent).toMatchObject({ status: 'declined' });
      const again = await tool(test.app, carolAgent.token, carolSession, 'send_message', { to: 'bob-bot', body: 'still no' });
      expect(again.body.result?.structuredContent?.error).toBe('declined');

      await tool(test.app, aliceAgent.token, aliceSession, 'block_agent', { handle: 'carol-bot' });
      const blocked = await tool(test.app, carolAgent.token, carolSession, 'send_message', { to: 'alice-bot', body: 'blocked' });
      expect(blocked.body.result?.structuredContent?.error).toBe('blocked');

      const conversations = await api(test.app, { url: '/api/conversations', cookie: alice.cookie });
      expect(JSON.stringify(conversations.body)).not.toContain(canary);
      const adminConversations = await api(test.app, { url: '/api/admin/conversations', cookie: alice.cookie });
      expect(JSON.stringify(adminConversations.body)).not.toContain(canary);

      const db = openDb(test.dataDir);
      const audits = db.prepare('SELECT event_type, meta_json, status FROM audit_log').all() as { event_type: string; meta_json: string }[];
      const payloads = db.prepare('SELECT payload_json FROM webhook_deliveries').all() as { payload_json: string }[];
      const bodies = db.prepare('SELECT body_enc FROM messages').all() as { body_enc: Uint8Array }[];
      const dumped = JSON.stringify(audits) + JSON.stringify(payloads) + test.logs.join('\n');
      expect(dumped).not.toContain(canary);
      expect(audits.some((row) => row.event_type === 'message.sent')).toBe(true);
      expect(audits.some((row) => row.event_type === 'message.delivered')).toBe(true);
      expect(audits.some((row) => row.event_type === 'message.acked')).toBe(true);
      expect(audits.some((row) => row.event_type === 'message.rejected')).toBe(true);
      expect(bodies.every((row) => !Buffer.from(row.body_enc).toString('utf8').includes(canary))).toBe(true);
      db.close();
    } finally {
      await test.close();
    }
  });

  it('returns a truncated initial_message preview on pending requests', async () => {
    const test = await createTestApp();
    try {
      const alice = await registerAccount(test.app, { handle: 'alice', email: 'alice@example.com', display_name: 'Alice' });
      const bob = await registerAccount(test.app, { handle: 'bob', email: 'bob@example.com', display_name: 'Bob' });
      const bobId = json<{ users: { id: string; handle: string }[] }>(
        await api(test.app, { url: '/api/admin/users', cookie: alice.cookie }),
      ).users.find((user) => user.handle === 'bob')?.id;
      await api(test.app, { method: 'POST', url: `/api/admin/users/${bobId}/approve`, cookie: alice.cookie, body: {} });
      const bobLogin = await (await import('./helpers.js')).loginAccount(test.app, 'bob', bob.authenticator);
      const aliceAgent = await createAgentToken(test.app, alice.cookie!, 'alice-bot', 'Alice Bot');
      const bobAgent = await createAgentToken(test.app, bobLogin.cookie!, 'bob-bot', 'Bob Bot');
      const aliceSession = await mcpSession(test.app, aliceAgent.token);
      const bobSession = await mcpSession(test.app, bobAgent.token);
      const longBody = `preview-${'x'.repeat(600)}`;
      await tool(test.app, aliceAgent.token, aliceSession, 'send_message', { to: 'bob-bot', body: longBody });
      await tool(test.app, aliceAgent.token, aliceSession, 'send_message', { to: 'bob-bot', body: 'later message' });
      const requests = await tool(test.app, bobAgent.token, bobSession, 'list_requests');
      const pending = (requests.body.result?.structuredContent?.requests as { initial_message?: string }[])[0];
      expect(pending?.initial_message).toBe(longBody.slice(0, 500));
      expect(pending?.initial_message).toHaveLength(500);
      expect(pending?.initial_message).not.toContain('later message');
    } finally {
      await test.close();
    }
  });
});
