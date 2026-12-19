import type { FastifyRequest } from 'fastify';
import {
  addPasskeyOptions,
  addPasskeyVerify,
  deletePasskey,
  listPasskeys,
  adminCreatePassword,
  changePassword,
  loginOptions,
  loginVerify,
  loginWithPassword,
  logout,
  needsAdmin,
  publicUser,
  registerWithPassword,
  registrationOptions,
  registrationVerify,
  requireAdmin,
  requireUser,
} from './auth.js';
import {
  agentDetail,
  createAgent,
  issueToken,
  listAllAgents,
  listHomeAgents,
  listOwnedAgents,
  revokeToken,
  rotateWebhookSecret,
  setAdminAgentStatus,
  setWebhook,
  testWebhook,
  updateAdminClientType,
  updateOwnedClientType,
  type AgentRow,
} from './agents.js';
import { audit } from './audit.js';
import type { Ctx } from './context.js';
import { all, get, int, run, text, transaction } from './db.js';
import { AppError } from './errors.js';
import { iso } from './ids.js';
import { blockAgent, decideOwnedRequest, listConversationMetadata, listOwnedRequests, unblockAgent } from './messaging.js';
import { clearSessionCookie, header, originAllowed, setSessionCookie } from './origin.js';
import { listGrants, revokeOwnedGrant } from './oauth.js';
import { asObject, boolField, clampLimit, strField } from './validate.js';

export function registerHuman(ctx: Ctx): void {
  ctx.app.register(async (app) => {
    app.addHook('onRequest', async (req, reply) => {
      if (req.method === 'GET' || req.method === 'HEAD') return;
      if (header(req, 'x-relay-request') !== '1') {
        return reply.code(403).send({ error: 'csrf', message: 'Missing request header.' });
      }
    });

    app.get('/api/auth/state', async () => ({ needs_admin: needsAdmin(ctx) }));
    app.post('/api/auth/register/options', async (req) => {
      const body = bodyOf(req);
      const result = await registrationOptions(ctx, req, {
        handle: strField(body, 'handle') ?? '',
        email: strField(body, 'email') ?? '',
        displayName: strField(body, 'display_name') ?? '',
      });
      return { challenge_id: result.challengeId, publicKey: result.publicKey };
    });
    app.post('/api/auth/register/verify', async (req, reply) => {
      const body = bodyOf(req);
      const credential = asObject(body.credential);
      if (!credential || typeof body.challenge_id !== 'string') throw new AppError(400, 'invalid_request', 'Passkey response is missing.');
      const result = await registrationVerify(ctx, req, body.challenge_id, credential as never);
      if (result.sessionToken) setSessionCookie(reply, req, ctx.config, result.sessionToken);
      return { user: publicUser(result.user), pending_approval: result.user.status === 'pending_approval' };
    });
    app.post('/api/auth/login/options', async (req) => {
      const account = strField(bodyOf(req), 'account') ?? '';
      const result = await loginOptions(ctx, req, account);
      return { challenge_id: result.challengeId, publicKey: result.publicKey };
    });
    app.post('/api/auth/login/verify', async (req, reply) => {
      const body = bodyOf(req);
      const credential = asObject(body.credential);
      if (!credential || typeof body.challenge_id !== 'string') throw new AppError(400, 'invalid_request', 'Passkey response is missing.');
      const result = await loginVerify(ctx, body.challenge_id, credential as never);
      setSessionCookie(reply, req, ctx.config, result.sessionToken);
      return { user: publicUser(result.user) };
    });
    app.post('/api/auth/register/password', async (req, reply) => {
      const body = bodyOf(req);
      const result = await registerWithPassword(ctx, req, {
        handle: strField(body, 'handle') ?? '',
        email: strField(body, 'email') ?? '',
        displayName: strField(body, 'display_name') ?? '',
        password: strField(body, 'password') ?? '',
      });
      if (result.sessionToken) setSessionCookie(reply, req, ctx.config, result.sessionToken);
      return { user: publicUser(result.user), pending_approval: result.user.status === 'pending_approval' };
    });
    app.post('/api/auth/login/password', async (req, reply) => {
      const body = bodyOf(req);
      const result = await loginWithPassword(ctx, req, strField(body, 'account') ?? '', strField(body, 'password') ?? '');
      setSessionCookie(reply, req, ctx.config, result.sessionToken);
      return { user: publicUser(result.user) };
    });
    app.post('/api/auth/password', async (req) => {
      const user = requireUser(ctx, req);
      const body = bodyOf(req);
      await changePassword(ctx, req, user, {
        currentPassword: strField(body, 'current_password'),
        newPassword: strField(body, 'new_password') ?? '',
        confirmPassword: strField(body, 'confirm_password') ?? '',
      });
      return { ok: true };
    });
    app.post('/api/auth/logout', async (req, reply) => {
      logout(ctx, req);
      clearSessionCookie(reply, req, ctx.config);
      return { ok: true };
    });
    app.post('/api/auth/passkeys/options', async (req) => {
      const user = requireUser(ctx, req);
      const result = await addPasskeyOptions(ctx, req, user);
      return { challenge_id: result.challengeId, publicKey: result.publicKey };
    });
    app.post('/api/auth/passkeys/verify', async (req) => {
      const user = requireUser(ctx, req);
      const body = bodyOf(req);
      const credential = asObject(body.credential);
      if (!credential || typeof body.challenge_id !== 'string') throw new AppError(400, 'invalid_request', 'Passkey response is missing.');
      await addPasskeyVerify(ctx, user, body.challenge_id, credential as never);
      return { ok: true };
    });

    app.get('/api/me', async (req) => ({ user: publicUser(requireUser(ctx, req)) }));
    app.get('/api/auth/me', async (req) => ({ user: publicUser(requireUser(ctx, req)) }));
    app.get('/api/auth/passkeys', async (req) => ({ passkeys: listPasskeys(ctx, requireUser(ctx, req).id) }));
    app.delete('/api/auth/passkeys/:id', async (req) => {
      deletePasskey(ctx, requireUser(ctx, req), param(req, 'id'));
      return { ok: true };
    });
    app.get('/api/agents', async (req) => ({ agents: listHomeAgents(ctx, requireUser(ctx, req).id) }));
    app.post('/api/agents', async (req) => {
      const user = requireUser(ctx, req);
      const body = bodyOf(req);
      const agent = createAgent(ctx, user, {
        handle: strField(body, 'handle') ?? '',
        displayName: strField(body, 'display_name') ?? '',
        discoverable: boolField(body, 'discoverable') !== false,
        clientType: body.client_type,
        authMethod: body.auth_method,
      });
      return { agent: publicOwned(agent) };
    });
    app.get('/api/agents/:id', async (req) => agentDetail(ctx, requireUser(ctx, req).id, param(req, 'id')));
    app.post('/api/agents/:id/client-type', async (req) => {
      const user = requireUser(ctx, req);
      return { agent: updateOwnedClientType(ctx, user, param(req, 'id'), bodyOf(req).client_type) };
    });
    app.post('/api/agents/:id/tokens', async (req) => {
      const user = requireUser(ctx, req);
      return issueToken(ctx, user, param(req, 'id'), bodyOf(req).label);
    });
    app.post('/api/agents/:id/tokens/:tokenId/revoke', async (req) => {
      revokeToken(ctx, requireUser(ctx, req), param(req, 'id'), param(req, 'tokenId'));
      return { ok: true };
    });
    app.put('/api/agents/:id/webhook', async (req) => {
      const user = requireUser(ctx, req);
      const body = bodyOf(req);
      return setWebhook(ctx, user, param(req, 'id'), body.url ?? null, body.secret, body.auth_mode);
    });
    app.post('/api/agents/:id/webhook/rotate', async (req) => rotateWebhookSecret(ctx, requireUser(ctx, req), param(req, 'id')));
    app.post('/api/agents/:id/webhook/test', async (req) => testWebhook(ctx, requireUser(ctx, req), param(req, 'id')));
    app.post('/api/agents/:id/blocks', async (req) => {
      const user = requireUser(ctx, req);
      const agent = listOwnedAgents(ctx, user.id).find((item) => item.id === param(req, 'id'));
      if (!agent) throw new AppError(404, 'not_found', 'Agent not found.');
      const handle = strField(bodyOf(req), 'handle') ?? '';
      return blockAgent(ctx, { agentId: agent.id, handle: agent.handle, ownerUserId: user.id, method: 'bearer' }, handle);
    });
    app.delete('/api/agents/:id/blocks/:handle', async (req) => {
      const user = requireUser(ctx, req);
      const agent = listOwnedAgents(ctx, user.id).find((item) => item.id === param(req, 'id'));
      if (!agent) throw new AppError(404, 'not_found', 'Agent not found.');
      return unblockAgent(ctx, { agentId: agent.id, handle: agent.handle, ownerUserId: user.id, method: 'bearer' }, param(req, 'handle'));
    });

    app.get('/api/conversations', async (req) => ({
      conversations: listConversationMetadata(ctx, requireUser(ctx, req).id),
    }));
    app.get('/api/requests', async (req) => ({
      requests: listOwnedRequests(ctx, requireUser(ctx, req).id),
    }));
    app.post('/api/requests/:id/accept', async (req) => {
      const user = requireUser(ctx, req);
      assertBrowserOrigin(ctx, req);
      return decideOwnedRequest(ctx, user.id, param(req, 'id'), 'active');
    });
    app.post('/api/requests/:id/decline', async (req) => {
      const user = requireUser(ctx, req);
      assertBrowserOrigin(ctx, req);
      return decideOwnedRequest(ctx, user.id, param(req, 'id'), 'declined');
    });
    app.get('/api/oauth/grants', async (req) => ({ grants: listGrants(ctx, requireUser(ctx, req).id) }));
    app.post('/api/oauth/grants/:id/revoke', async (req) => {
      revokeOwnedGrant(ctx, requireUser(ctx, req), param(req, 'id'));
      return { ok: true };
    });

    app.get('/api/admin/users', async (req) => {
      requireAdmin(ctx, req);
      return { users: listUsers(ctx) };
    });
    app.post('/api/admin/users/:id/approve', async (req) => {
      setUserStatus(ctx, requireAdmin(ctx, req), param(req, 'id'), 'active', 'user.approved');
      return { ok: true };
    });
    app.post('/api/admin/users/:id/reject', async (req) => {
      setUserStatus(ctx, requireAdmin(ctx, req), param(req, 'id'), 'rejected', 'user.rejected');
      return { ok: true };
    });
    app.post('/api/admin/users/:id/disable', async (req) => {
      setUserStatus(ctx, requireAdmin(ctx, req), param(req, 'id'), 'disabled', 'user.disabled');
      return { ok: true };
    });
    app.post('/api/admin/users/:id/enable', async (req) => {
      setUserStatus(ctx, requireAdmin(ctx, req), param(req, 'id'), 'active', 'user.enabled');
      return { ok: true };
    });
    app.post('/api/admin/users/:id/promote', async (req) => {
      setUserRole(ctx, requireAdmin(ctx, req), param(req, 'id'), 'admin');
      return { ok: true };
    });
    app.post('/api/admin/users/:id/demote', async (req) => {
      setUserRole(ctx, requireAdmin(ctx, req), param(req, 'id'), 'user');
      return { ok: true };
    });
    app.post('/api/admin/users/:id/password', async (req) => {
      const admin = requireAdmin(ctx, req);
      const body = bodyOf(req);
      await adminCreatePassword(ctx, req, admin, param(req, 'id'), {
        password: strField(body, 'password') ?? '',
        confirmPassword: strField(body, 'confirm_password') ?? '',
      });
      return { ok: true };
    });
    app.delete('/api/admin/users/:id', async (req) => {
      deleteUser(ctx, requireAdmin(ctx, req), param(req, 'id'));
      return { ok: true };
    });
    app.get('/api/admin/agents', async (req) => {
      requireAdmin(ctx, req);
      return { agents: listAllAgents(ctx) };
    });
    app.post('/api/admin/agents/:id/block', async (req) => {
      setAdminAgentStatus(ctx, requireAdmin(ctx, req), param(req, 'id'), true);
      return { ok: true };
    });
    app.post('/api/admin/agents/:id/unblock', async (req) => {
      setAdminAgentStatus(ctx, requireAdmin(ctx, req), param(req, 'id'), false);
      return { ok: true };
    });
    app.post('/api/admin/agents/:id/client-type', async (req) => {
      const admin = requireAdmin(ctx, req);
      return { agent: updateAdminClientType(ctx, admin, param(req, 'id'), bodyOf(req).client_type) };
    });
    app.get('/api/admin/conversations', async (req) => {
      requireAdmin(ctx, req);
      return { conversations: listConversationMetadata(ctx, null) };
    });
    app.get('/api/audit', async (req) => {
      requireAdmin(ctx, req);
      return { events: listAudit(ctx, req.query as Record<string, unknown>) };
    });
  });
}

function publicOwned(agent: AgentRow) {
  return {
    id: agent.id,
    handle: agent.handle.startsWith('@') ? agent.handle : `@${agent.handle}`,
    display_name: agent.displayName,
    discoverable: agent.discoverable,
    status: agent.status,
    client_type: agent.clientType,
    auth_method: agent.authMethod,
  };
}

function assertBrowserOrigin(ctx: Ctx, req: FastifyRequest): void {
  const origin = header(req, 'origin');
  if (!origin || !originAllowed(origin, req, ctx.config)) {
    throw new AppError(403, 'origin_not_allowed', 'Origin is not allowed.');
  }
}

function listUsers(ctx: Ctx) {
  return all(
    ctx.db,
    'SELECT id, handle, email, display_name, role, status, password_hash, created_at FROM users ORDER BY created_at',
  ).map((row) => ({
    id: text(row, 'id'),
    handle: text(row, 'handle'),
    email: text(row, 'email'),
    display_name: text(row, 'display_name'),
    role: text(row, 'role'),
    status: text(row, 'status'),
    hasPassword: Boolean(row.password_hash),
    created_at: iso(int(row, 'created_at')),
  }));
}

function setUserRole(ctx: Ctx, admin: { id: string }, userId: string, role: 'admin' | 'user') {
  const row = get(ctx.db, 'SELECT id, role, status FROM users WHERE id = ?', userId);
  if (!row) throw new AppError(404, 'not_found', 'User not found.');
  const current = text(row, 'role') === 'admin' ? 'admin' : 'user';
  if (role === 'admin') {
    if (current === 'admin') throw new AppError(409, 'already_admin', 'This account is already an admin.');
    run(ctx.db, 'UPDATE users SET role = ?, updated_at = ? WHERE id = ?', 'admin', Date.now(), userId);
    audit(ctx.db, {
      actorType: 'user',
      actorId: admin.id,
      targetType: 'user',
      targetId: userId,
      eventType: 'user.promoted',
      status: 'ok',
      meta: { role: 'admin' },
    });
    return;
  }
  if (current !== 'admin') throw new AppError(409, 'not_admin', 'This account is not an admin.');
  if (text(row, 'status') === 'active') {
    const others = get(ctx.db, `SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND status = 'active' AND id != ?`, userId);
    if (!others || Number(others.n) === 0) throw new AppError(409, 'last_admin', 'The last admin cannot be demoted.');
  }
  if (admin.id === userId) throw new AppError(403, 'self_demote', 'You cannot remove your own admin role.');
  run(ctx.db, 'UPDATE users SET role = ?, updated_at = ? WHERE id = ?', 'user', Date.now(), userId);
  audit(ctx.db, {
    actorType: 'user',
    actorId: admin.id,
    targetType: 'user',
    targetId: userId,
    eventType: 'user.demoted',
    status: 'ok',
    meta: { role: 'user' },
  });
}

function setUserStatus(ctx: Ctx, admin: { id: string }, userId: string, status: 'active' | 'rejected' | 'disabled', eventType: string) {
  const row = get(ctx.db, 'SELECT id, role, status FROM users WHERE id = ?', userId);
  if (!row) throw new AppError(404, 'not_found', 'User not found.');
  if (status === 'disabled' && text(row, 'role') === 'admin') {
    const others = get(ctx.db, `SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND status = 'active' AND id != ?`, userId);
    if (!others || Number(others.n) === 0) throw new AppError(409, 'last_admin', 'The last admin cannot be disabled.');
  }
  run(ctx.db, 'UPDATE users SET status = ?, updated_at = ? WHERE id = ?', status, Date.now(), userId);
  if (status !== 'active') run(ctx.db, 'DELETE FROM sessions WHERE user_id = ?', userId);
  audit(ctx.db, { actorType: 'user', actorId: admin.id, targetType: 'user', targetId: userId, eventType, status: 'ok' });
}

function deleteUser(ctx: Ctx, admin: { id: string }, userId: string) {
  if (admin.id === userId) throw new AppError(403, 'self_delete', 'You cannot delete your own account.');
  const row = get(ctx.db, 'SELECT id FROM users WHERE id = ?', userId);
  if (!row) throw new AppError(404, 'not_found', 'User not found.');
  const owned = 'SELECT id FROM agents WHERE owner_user_id = ?';
  transaction(ctx.db, () => {
    run(ctx.db, `DELETE FROM webhook_deliveries WHERE agent_id IN (${owned})`, userId);
    run(ctx.db, `DELETE FROM webhook_verifications WHERE agent_id IN (${owned})`, userId);
    run(ctx.db, `DELETE FROM mcp_subscriptions WHERE agent_id IN (${owned})`, userId);
    run(ctx.db, `DELETE FROM mcp_sessions WHERE agent_id IN (${owned})`, userId);
    run(
      ctx.db,
      `DELETE FROM oauth_access_tokens WHERE grant_id IN (
         SELECT id FROM oauth_grants WHERE user_id = ? OR agent_id IN (${owned})
       )`,
      userId,
      userId,
    );
    run(
      ctx.db,
      `DELETE FROM oauth_refresh_tokens WHERE grant_id IN (
         SELECT id FROM oauth_grants WHERE user_id = ? OR agent_id IN (${owned})
       )`,
      userId,
      userId,
    );
    run(ctx.db, `DELETE FROM oauth_grants WHERE user_id = ? OR agent_id IN (${owned})`, userId, userId);
    run(ctx.db, `DELETE FROM oauth_codes WHERE user_id = ? OR agent_id IN (${owned})`, userId, userId);
    run(
      ctx.db,
      `DELETE FROM messages WHERE sender_agent_id IN (${owned}) OR recipient_agent_id IN (${owned})
         OR conversation_id IN (
           SELECT id FROM conversations WHERE agent_low_id IN (${owned}) OR agent_high_id IN (${owned})
         )`,
      userId,
      userId,
      userId,
      userId,
    );
    run(
      ctx.db,
      `DELETE FROM contacts WHERE requester_agent_id IN (${owned}) OR recipient_agent_id IN (${owned})
         OR conversation_id IN (
           SELECT id FROM conversations WHERE agent_low_id IN (${owned}) OR agent_high_id IN (${owned})
         )`,
      userId,
      userId,
      userId,
      userId,
    );
    run(ctx.db, `DELETE FROM blocks WHERE blocker_agent_id IN (${owned}) OR blocked_agent_id IN (${owned})`, userId, userId);
    run(ctx.db, `DELETE FROM conversations WHERE agent_low_id IN (${owned}) OR agent_high_id IN (${owned})`, userId, userId);
    run(ctx.db, `DELETE FROM agent_tokens WHERE agent_id IN (${owned})`, userId);
    run(ctx.db, 'DELETE FROM agents WHERE owner_user_id = ?', userId);
    run(ctx.db, 'DELETE FROM webauthn_credentials WHERE user_id = ?', userId);
    run(ctx.db, 'DELETE FROM webauthn_challenges WHERE user_id = ?', userId);
    run(ctx.db, 'DELETE FROM sessions WHERE user_id = ?', userId);
    run(ctx.db, 'DELETE FROM users WHERE id = ?', userId);
    audit(ctx.db, { actorType: 'user', actorId: admin.id, targetType: 'user', targetId: userId, eventType: 'user.deleted', status: 'ok' });
  });
}

function listAudit(ctx: Ctx, query: Record<string, unknown>) {
  const eventType = typeof query.event_type === 'string' && /^[a-z0-9._]{0,80}$/.test(query.event_type) ? query.event_type : '';
  const cursor = typeof query.cursor === 'string' ? Number(query.cursor) : 0;
  const limit = clampLimit(typeof query.limit === 'string' ? Number(query.limit) : query.limit, 50, 200);
  const rows = all(
    ctx.db,
    `SELECT id, ts, actor_type, actor_id, target_type, target_id, conversation_id, event_type, status, meta_json
     FROM audit_log
     WHERE (? = '' OR event_type = ?) AND (? = 0 OR ts < ?)
     ORDER BY ts DESC, id DESC LIMIT ?`,
    eventType,
    eventType,
    Number.isFinite(cursor) ? cursor : 0,
    Number.isFinite(cursor) ? cursor : 0,
    limit,
  );
  return rows.map((row) => ({
    id: text(row, 'id'),
    ts: iso(int(row, 'ts')),
    cursor: int(row, 'ts'),
    actor_type: text(row, 'actor_type'),
    actor_id: text(row, 'actor_id'),
    target_type: maybeTextSafe(row, 'target_type'),
    target_id: maybeTextSafe(row, 'target_id'),
    conversation_id: maybeTextSafe(row, 'conversation_id'),
    event_type: text(row, 'event_type'),
    status: text(row, 'status'),
    meta: JSON.parse(text(row, 'meta_json')) as unknown,
  }));
}

function maybeTextSafe(row: Record<string, import('node:sqlite').SQLOutputValue>, key: string): string | null {
  const value = row[key];
  return typeof value === 'string' ? value : null;
}

function bodyOf(req: FastifyRequest): Record<string, unknown> {
  return asObject(req.body) ?? {};
}

function param(req: FastifyRequest, key: string): string {
  const params = req.params as Record<string, unknown>;
  const value = params[key];
  if (typeof value !== 'string' || value.length > 200) throw new AppError(400, 'invalid_request', 'Missing path parameter.');
  return decodeURIComponent(value);
}
