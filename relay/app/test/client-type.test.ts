import { describe, expect, it } from 'vitest';
import { SoftwareAuthenticator } from './authenticator.js';
import { api, createTestApp, json, loginAccount, openDb, registerAccount } from './helpers.js';

type KindRow = { client_type: string; updated_at: number };

function readAgent(dataDir: string, id: string): KindRow {
  const db = openDb(dataDir);
  try {
    const row = db.prepare('SELECT client_type, updated_at FROM agents WHERE id = ?').get(id) as KindRow | undefined;
    if (!row) throw new Error(`missing agent ${id}`);
    return row;
  } finally {
    db.close();
  }
}

describe('client type changes', () => {
  it('lets the owner or an admin change client type, and rejects everyone else', async () => {
    const test = await createTestApp();
    try {
      const owner = await registerAccount(test.app, {
        handle: 'keeper',
        email: 'keeper@example.com',
        display_name: 'Relay Owner',
      });
      const memberAuth = new SoftwareAuthenticator();
      await registerAccount(
        test.app,
        { handle: 'member', email: 'member@example.com', display_name: 'Member' },
        memberAuth,
      );
      const users = json<{ users: { id: string; handle: string }[] }>(
        await api(test.app, { url: '/api/admin/users', cookie: owner.cookie }),
      );
      const memberId = users.users.find((user) => user.handle === 'member')?.id ?? '';
      await api(test.app, { method: 'POST', url: `/api/admin/users/${memberId}/approve`, cookie: owner.cookie, body: {} });
      const member = await loginAccount(test.app, 'member', memberAuth);

      const created = await api(test.app, {
        method: 'POST',
        url: '/api/agents',
        cookie: owner.cookie,
        body: { handle: 'switch-bot', display_name: 'Switch Bot', client_type: 'grok_bot', auth_method: 'oauth' },
      });
      expect(created.statusCode).toBe(200);
      const agent = json<{ agent: { id: string; client_type: string } }>(created).agent;
      expect(agent.client_type).toBe('grok_bot');
      const before = readAgent(test.dataDir, agent.id);

      const dot = await api(test.app, {
        method: 'POST',
        url: `/api/agents/${agent.id}/client-type`,
        cookie: owner.cookie,
        body: { client_type: 'dot' },
      });
      expect(dot.statusCode).toBe(200);
      expect(json(dot).agent).toMatchObject({
        id: agent.id,
        handle: '@switch-bot',
        client_type: 'dot',
        wake_up: { subscribed: false, event: 'relay.message', created_at: null, last_delivery_at: null },
      });
      const storedDot = readAgent(test.dataDir, agent.id);
      expect(storedDot.client_type).toBe('dot');
      expect(storedDot.updated_at).toBeGreaterThanOrEqual(before.updated_at);

      const listed = json<{ agents: { id: string; client_type: string; wake_up: { subscribed: boolean; event: string } }[] }>(
        await api(test.app, { url: '/api/agents', cookie: owner.cookie }),
      );
      expect(listed.agents.find((item) => item.id === agent.id)).toMatchObject({
        client_type: 'dot',
        wake_up: { subscribed: false, event: 'relay.message' },
      });
      const detail = json<{ client_type: string; wake_up: { subscribed: boolean } }>(
        await api(test.app, { url: `/api/agents/${agent.id}`, cookie: owner.cookie }),
      );
      expect(detail).toMatchObject({ client_type: 'dot', wake_up: { subscribed: false, event: 'relay.message' } });

      const other = await api(test.app, {
        method: 'POST',
        url: `/api/agents/${agent.id}/client-type`,
        cookie: owner.cookie,
        body: { client_type: 'other' },
      });
      expect(other.statusCode).toBe(200);
      expect(json(other).agent).toMatchObject({ client_type: 'other', wake_up: { subscribed: false, event: 'relay.message' } });
      expect(readAgent(test.dataDir, agent.id).client_type).toBe('other');

      const notOwner = await api(test.app, {
        method: 'POST',
        url: `/api/agents/${agent.id}/client-type`,
        cookie: member.cookie,
        body: { client_type: 'dot' },
      });
      expect(notOwner.statusCode).toBe(404);
      expect(json(notOwner).error).toBe('not_found');
      expect(readAgent(test.dataDir, agent.id).client_type).toBe('other');

      const missing = await api(test.app, {
        method: 'POST',
        url: '/api/agents/agt_missing/client-type',
        cookie: owner.cookie,
        body: { client_type: 'dot' },
      });
      expect(missing.statusCode).toBe(404);

      const invalid = await api(test.app, {
        method: 'POST',
        url: `/api/agents/${agent.id}/client-type`,
        cookie: owner.cookie,
        body: { client_type: 'custom' },
      });
      expect(invalid.statusCode).toBe(400);
      expect(json(invalid).error).toBe('invalid_client_type');
      const blank = await api(test.app, {
        method: 'POST',
        url: `/api/agents/${agent.id}/client-type`,
        cookie: owner.cookie,
        body: { client_type: '' },
      });
      expect(blank.statusCode).toBe(400);
      expect(json(blank).error).toBe('invalid_client_type');
      expect(readAgent(test.dataDir, agent.id).client_type).toBe('other');

      const memberAgent = json<{ agent: { id: string } }>(
        await api(test.app, {
          method: 'POST',
          url: '/api/agents',
          cookie: member.cookie,
          body: { handle: 'member-bot', display_name: 'Member Bot', client_type: 'grok_bot', auth_method: 'oauth' },
        }),
      ).agent;
      const forbidden = await api(test.app, {
        method: 'POST',
        url: `/api/admin/agents/${memberAgent.id}/client-type`,
        cookie: member.cookie,
        body: { client_type: 'dot' },
      });
      expect(forbidden.statusCode).toBe(403);
      expect(json(forbidden).error).toBe('forbidden');
      const anonymous = await api(test.app, {
        method: 'POST',
        url: `/api/admin/agents/${memberAgent.id}/client-type`,
        body: { client_type: 'dot' },
      });
      expect(anonymous.statusCode).toBe(401);
      const ownerOnForeign = await api(test.app, {
        method: 'POST',
        url: `/api/agents/${memberAgent.id}/client-type`,
        cookie: owner.cookie,
        body: { client_type: 'dot' },
      });
      expect(ownerOnForeign.statusCode).toBe(404);
      expect(readAgent(test.dataDir, memberAgent.id).client_type).toBe('grok_bot');

      const adminInvalid = await api(test.app, {
        method: 'POST',
        url: `/api/admin/agents/${memberAgent.id}/client-type`,
        cookie: owner.cookie,
        body: { client_type: 'nope' },
      });
      expect(adminInvalid.statusCode).toBe(400);
      expect(json(adminInvalid).error).toBe('invalid_client_type');
      const adminMissing = await api(test.app, {
        method: 'POST',
        url: '/api/admin/agents/agt_missing/client-type',
        cookie: owner.cookie,
        body: { client_type: 'dot' },
      });
      expect(adminMissing.statusCode).toBe(404);

      const adminDot = await api(test.app, {
        method: 'POST',
        url: `/api/admin/agents/${memberAgent.id}/client-type`,
        cookie: owner.cookie,
        body: { client_type: 'dot' },
      });
      expect(adminDot.statusCode).toBe(200);
      expect(json(adminDot).agent).toMatchObject({
        id: memberAgent.id,
        client_type: 'dot',
        wake_up: { subscribed: false, event: 'relay.message', created_at: null, last_delivery_at: null },
      });
      expect(readAgent(test.dataDir, memberAgent.id).client_type).toBe('dot');
      const memberList = json<{ agents: { id: string; client_type: string; wake_up: { subscribed: boolean } }[] }>(
        await api(test.app, { url: '/api/agents', cookie: member.cookie }),
      );
      expect(memberList.agents.find((item) => item.id === memberAgent.id)).toMatchObject({
        client_type: 'dot',
        wake_up: { subscribed: false, event: 'relay.message' },
      });
      const adminList = json<{ agents: { id: string; client_type: string; wake_up: { subscribed: boolean } }[] }>(
        await api(test.app, { url: '/api/admin/agents', cookie: owner.cookie }),
      );
      expect(adminList.agents.find((item) => item.id === memberAgent.id)).toMatchObject({
        client_type: 'dot',
        wake_up: { subscribed: false },
      });

      const auditLog = json<{ events: { event_type: string; target_id: string; meta: Record<string, unknown> }[] }>(
        await api(test.app, { url: '/api/audit?event_type=agent.updated', cookie: owner.cookie }),
      );
      const ownerEvents = auditLog.events.filter((event) => event.target_id === agent.id).map((event) => event.meta);
      expect(ownerEvents).toContainEqual({ client_type: 'dot' });
      expect(ownerEvents).toContainEqual({ client_type: 'other' });
      expect(auditLog.events.find((event) => event.target_id === memberAgent.id)?.meta).toEqual({ client_type: 'dot' });
    } finally {
      await test.close();
    }
  });
});
