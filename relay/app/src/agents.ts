import { audit } from './audit.js';
import type { SessionUser } from './auth.js';
import type { Ctx } from './context.js';
import { decryptString, encryptString } from './crypto.js';
import { all, get, int, maybeBlob, maybeInt, maybeText, run, text, transaction, type DB, type Row } from './db.js';
import { AppError } from './errors.js';
import { atHandle, iso, newId, newToken, sha256Hex, tokenHint } from './ids.js';
import { consume } from './rate.js';
import { assessDestination } from './ssrf.js';
import { normalizeDisplayName, normalizeHandle, normalizeLabel } from './validate.js';
import {
  enqueueWake,
  generateHmacWhsec,
  generateWhsec,
  HMAC_SIGNATURE_FORMAT,
  HMAC_SIGNATURE_HEADER,
  type Wake,
} from './webhooks.js';

const WEBHOOK_SECRET_MIN = 16;
const WEBHOOK_SECRET_MAX = 512;

export const CLIENT_TYPES = ['grok_bot', 'dot', 'other'] as const;
export const AUTH_METHODS = ['oauth', 'bearer'] as const;
export type ClientType = (typeof CLIENT_TYPES)[number];
export type AuthMethod = (typeof AUTH_METHODS)[number];

export type AgentRow = {
  id: string;
  ownerUserId: string;
  handle: string;
  displayName: string;
  discoverable: boolean;
  status: string;
  clientType: ClientType;
  authMethod: AuthMethod;
};

export function parseClientType(input: unknown): ClientType {
  if (input === undefined || input === null || input === '') return 'grok_bot';
  if (typeof input === 'string' && (CLIENT_TYPES as readonly string[]).includes(input)) return input as ClientType;
  throw new AppError(400, 'invalid_client_type', 'Client type must be grok_bot, dot, or other.');
}

export function parseAuthMethod(input: unknown): AuthMethod {
  if (input === undefined || input === null || input === '') return 'oauth';
  if (typeof input === 'string' && (AUTH_METHODS as readonly string[]).includes(input)) return input as AuthMethod;
  throw new AppError(400, 'invalid_auth_method', 'Auth method must be oauth or bearer.');
}

export function createAgent(
  ctx: Ctx,
  user: SessionUser,
  input: { handle: string; displayName: string; discoverable: boolean; clientType?: unknown; authMethod?: unknown },
): AgentRow {
  const handle = normalizeHandle(input.handle);
  const displayName = normalizeDisplayName(input.displayName.trim() ? input.displayName : defaultDisplayName(handle ?? ''));
  const clientType = parseClientType(input.clientType);
  const authMethod = parseAuthMethod(input.authMethod);
  if (!handle) throw new AppError(400, 'invalid_agent', 'Handle is invalid.');
  if (!displayName) throw new AppError(400, 'invalid_agent', 'Display name is invalid.');
  const count = get(ctx.db, 'SELECT COUNT(*) AS n FROM agents WHERE owner_user_id = ?', user.id);
  if (count && Number(count.n) >= 20) throw new AppError(409, 'agent_limit', 'This account already has 20 agents.');
  if (get(ctx.db, 'SELECT id FROM agents WHERE handle = ?', handle)) throw new AppError(409, 'handle_taken', 'That agent handle is taken.');
  const now = Date.now();
  const id = newId('agt');
  try {
    run(
      ctx.db,
      `INSERT INTO agents (
         id, owner_user_id, handle, display_name, discoverable, status, client_type, auth_method, created_at, updated_at
       ) VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?, ?)`,
      id,
      user.id,
      handle,
      displayName,
      input.discoverable ? 1 : 0,
      clientType,
      authMethod,
      now,
      now,
    );
  } catch (error) {
    if (String(error).includes('UNIQUE')) throw new AppError(409, 'handle_taken', 'That agent handle is taken.');
    throw error;
  }
  audit(ctx.db, {
    actorType: 'user',
    actorId: user.id,
    targetType: 'agent',
    targetId: id,
    eventType: 'agent.created',
    status: 'ok',
    meta: { discoverable: input.discoverable, client_type: clientType, auth_method: authMethod },
  });
  return {
    id,
    ownerUserId: user.id,
    handle,
    displayName,
    discoverable: input.discoverable,
    status: 'active',
    clientType,
    authMethod,
  };
}

export function listOwnedAgents(ctx: Ctx, userId: string) {
  return all(ctx.db, 'SELECT * FROM agents WHERE owner_user_id = ? ORDER BY created_at', userId).map(summary);
}

export type WakeUpStatus = {
  subscribed: boolean;
  event: 'relay.message';
  created_at: string | null;
  last_delivery_at: string | null;
};

const wakeJoin = `LEFT JOIN mcp_subscriptions wake ON wake.id = (
        SELECT s.id FROM mcp_subscriptions s
        WHERE s.agent_id = a.id AND s.event_name = 'relay.message' AND s.expires_at > ?
        ORDER BY s.created_at DESC
        LIMIT 1
      )`;

export function listHomeAgents(ctx: Ctx, userId: string) {
  const now = Date.now();
  const rows = all(
    ctx.db,
    `SELECT a.*,
        CASE WHEN a.webhook_url_enc IS NOT NULL THEN 1 ELSE 0 END AS webhook_set,
        EXISTS (SELECT 1 FROM oauth_grants g WHERE g.agent_id = a.id AND g.revoked_at IS NULL) AS grant_live,
        EXISTS (SELECT 1 FROM agent_tokens t WHERE t.agent_id = a.id AND t.revoked_at IS NULL) AS token_live,
        wake.created_at AS wake_created_at,
        wake.last_delivery_at AS wake_last_delivery_at
     FROM agents a
     ${wakeJoin}
     WHERE a.owner_user_id = ?
     ORDER BY a.created_at`,
    now,
    userId,
  );
  return rows.map((row) => {
    const agent = summary(row);
    const webhookSet = Number(row.webhook_set) === 1;
    const authLive = agent.authMethod === 'bearer' ? Number(row.token_live) === 1 : Number(row.grant_live) === 1;
    const connected = agent.status === 'active' && (agent.clientType === 'dot' ? authLive : webhookSet);
    return {
      ...publicAgent(agent),
      webhook_set: webhookSet,
      connected,
      updated_at: iso(int(row, 'updated_at')),
      wake_up: wakeUpStatus(row),
    };
  });
}

export function getOwnedAgent(ctx: Ctx, userId: string, agentId: string): AgentRow {
  const row = get(ctx.db, 'SELECT * FROM agents WHERE id = ? AND owner_user_id = ?', agentId, userId);
  if (!row) throw new AppError(404, 'not_found', 'Agent not found.');
  return summary(row);
}

export function agentDetail(ctx: Ctx, userId: string, agentId: string) {
  const row = get(ctx.db, 'SELECT * FROM agents WHERE id = ? AND owner_user_id = ?', agentId, userId);
  if (!row) throw new AppError(404, 'not_found', 'Agent not found.');
  const tokens = all(
    ctx.db,
    'SELECT id, label, token_hint, created_at, revoked_at, last_used_at FROM agent_tokens WHERE agent_id = ? ORDER BY created_at DESC',
    agentId,
  ).map((token) => ({
    id: text(token, 'id'),
    label: text(token, 'label'),
    hint: text(token, 'token_hint'),
    created_at: iso(int(token, 'created_at')),
    revoked_at: maybeInt(token, 'revoked_at') ? iso(int(token, 'revoked_at')) : null,
    last_used_at: maybeInt(token, 'last_used_at') ? iso(int(token, 'last_used_at')) : null,
  }));
  const blocks = all(
    ctx.db,
    `SELECT b.blocked_agent_id, a.handle FROM blocks b JOIN agents a ON a.id = b.blocked_agent_id
     WHERE b.blocker_agent_id = ? ORDER BY a.handle`,
    agentId,
  ).map((block) => ({ id: text(block, 'blocked_agent_id'), handle: atHandle(text(block, 'handle')) }));
  const grants = all(
    ctx.db,
    `SELECT id, client_id, scope, created_at, revoked_at FROM oauth_grants WHERE agent_id = ? AND revoked_at IS NULL ORDER BY created_at DESC`,
    agentId,
  ).map((grant) => ({
    id: text(grant, 'id'),
    client_id: text(grant, 'client_id'),
    scope: text(grant, 'scope'),
    created_at: iso(int(grant, 'created_at')),
  }));
  let webhookUrl: string | null = null;
  const urlBlob = maybeBlob(row, 'webhook_url_enc');
  if (urlBlob) {
    try {
      webhookUrl = decryptString(ctx.masterKey, urlBlob);
    } catch {
      webhookUrl = null;
    }
  }
  return {
    ...publicAgent(summary(row)),
    webhook_url: webhookUrl,
    webhook_secret_set: maybeBlob(row, 'webhook_secret_enc') !== null,
    webhook_auth_mode: webhookAuthMode(maybeText(row, 'webhook_auth_mode')),
    wake_up: wakeUpFor(ctx, agentId),
    tokens,
    blocks,
    grants,
  };
}

export function issueToken(ctx: Ctx, user: SessionUser, agentId: string, labelInput: unknown) {
  getOwnedAgent(ctx, user.id, agentId);
  const label = normalizeLabel(labelInput ?? 'default');
  if (!label) throw new AppError(400, 'invalid_label', 'Token label must be 1 to 40 characters.');
  const active = get(ctx.db, 'SELECT COUNT(*) AS n FROM agent_tokens WHERE agent_id = ? AND revoked_at IS NULL', agentId);
  if (active && Number(active.n) >= 10) throw new AppError(409, 'token_limit', 'Revoke an existing token first.');
  const token = newToken('rly_ag_');
  const id = newId('atk');
  const now = Date.now();
  run(
    ctx.db,
    `INSERT INTO agent_tokens (id, agent_id, token_hash, token_hint, label, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
    id,
    agentId,
    sha256Hex(token),
    tokenHint(token),
    label,
    now,
  );
  audit(ctx.db, {
    actorType: 'user',
    actorId: user.id,
    targetType: 'token',
    targetId: id,
    eventType: 'token.issued',
    status: 'ok',
  });
  return { id, token, hint: tokenHint(token), label, created_at: iso(now) };
}

export function revokeToken(ctx: Ctx, user: SessionUser, agentId: string, tokenId: string): void {
  getOwnedAgent(ctx, user.id, agentId);
  const row = get(ctx.db, 'SELECT id, revoked_at FROM agent_tokens WHERE id = ? AND agent_id = ?', tokenId, agentId);
  if (!row) throw new AppError(404, 'not_found', 'Token not found.');
  if (!maybeInt(row, 'revoked_at')) {
    run(ctx.db, 'UPDATE agent_tokens SET revoked_at = ? WHERE id = ?', Date.now(), tokenId);
    audit(ctx.db, {
      actorType: 'user',
      actorId: user.id,
      targetType: 'token',
      targetId: tokenId,
      eventType: 'token.revoked',
      status: 'ok',
    });
  }
}

type WebhookActor = { actorType: 'user' | 'agent'; actorId: string };

export type AgentMcpProfile = {
  clientType: ClientType;
  webhookConfigured: boolean;
  eventsSubscribed: boolean;
};

function activeEventSubscription(ctx: Ctx, agentId: string, eventName: string, now: number): boolean {
  return Boolean(
    get(
      ctx.db,
      'SELECT 1 AS ok FROM mcp_subscriptions WHERE agent_id = ? AND event_name = ? AND expires_at > ? LIMIT 1',
      agentId,
      eventName,
      now,
    ),
  );
}

export function agentMcpProfile(ctx: Ctx, agentId: string): AgentMcpProfile {
  const row = get(ctx.db, 'SELECT client_type, webhook_url_enc FROM agents WHERE id = ?', agentId);
  if (!row) throw new AppError(404, 'not_found', 'Agent not found.');
  const now = Date.now();
  return {
    clientType: storedClientType(maybeText(row, 'client_type')),
    webhookConfigured: maybeBlob(row, 'webhook_url_enc') !== null,
    eventsSubscribed:
      activeEventSubscription(ctx, agentId, 'relay.message', now) &&
      activeEventSubscription(ctx, agentId, 'relay.contact_request', now),
  };
}

export async function setWebhook(
  ctx: Ctx,
  user: SessionUser,
  agentId: string,
  urlInput: unknown,
  secretInput?: unknown,
  authModeInput?: unknown,
) {
  getOwnedAgent(ctx, user.id, agentId);
  return writeWebhook(ctx, agentId, urlInput, secretInput, authModeInput, { actorType: 'user', actorId: user.id });
}

export async function configureAgentWebhook(
  ctx: Ctx,
  agentId: string,
  input: {
    webhook_url?: unknown;
    webhook_secret?: unknown;
    auth_mode?: unknown;
    enabled?: unknown;
    agent_id?: unknown;
    handle?: unknown;
  },
) {
  if (input.agent_id !== undefined || input.handle !== undefined) {
    throw new AppError(400, 'invalid_target', 'configure_webhook only configures the currently authenticated agent.');
  }
  const profile = agentMcpProfile(ctx, agentId);
  if (profile.clientType !== 'grok_bot') {
    throw new AppError(
      403,
      'webhook_unsupported',
      'Webhooks are only for Grok Bot agents. Dot uses MCP Events relay.message.',
    );
  }
  if (input.enabled !== undefined && typeof input.enabled !== 'boolean') {
    throw new AppError(400, 'invalid_enabled', 'enabled must be true or false.');
  }
  const actor: WebhookActor = { actorType: 'agent', actorId: agentId };
  const clearing =
    input.enabled === false ||
    input.webhook_url === null ||
    input.webhook_url === undefined ||
    (typeof input.webhook_url === 'string' && !input.webhook_url.trim());
  if (clearing) {
    await clearWebhook(ctx, agentId, actor);
    return { ok: true as const, configured: false as const };
  }
  if (typeof input.webhook_url !== 'string') {
    throw new AppError(400, 'invalid_url', 'webhook_url is required unless the webhook is cleared.');
  }
  const provided = providedWebhookSecret(input.webhook_secret);
  const requested = requestedConfigureAuthMode(input.auth_mode);
  const authMode = requested ?? (provided ? 'bearer' : 'hmac');
  if (authMode === 'hmac') {
    const saved = await writeHmacWebhook(ctx, agentId, input.webhook_url.trim(), actor);
    return {
      ok: true as const,
      configured: true as const,
      webhook_url: saved.url,
      auth_mode: 'hmac' as const,
      signature_header: HMAC_SIGNATURE_HEADER,
      signature_format: HMAC_SIGNATURE_FORMAT,
      signing_secret: saved.secret,
    };
  }
  if (!provided) {
    const existing = get(ctx.db, 'SELECT webhook_secret_enc, webhook_auth_mode FROM agents WHERE id = ?', agentId);
    const existingMode = webhookAuthMode(existing ? maybeText(existing, 'webhook_auth_mode') : null);
    if (!(existing && maybeBlob(existing, 'webhook_secret_enc') && existingMode === 'bearer')) {
      throw new AppError(400, 'secret_required', 'Bearer webhooks require a webhook key.');
    }
  }
  const saved = await writeWebhook(ctx, agentId, input.webhook_url.trim(), input.webhook_secret, 'bearer', actor);
  return {
    ok: true as const,
    configured: true as const,
    webhook_url: saved.url,
    auth_mode: 'bearer' as const,
    webhook_auth_mode: 'bearer' as const,
    webhook_secret_set: true,
  };
}

async function writeWebhook(
  ctx: Ctx,
  agentId: string,
  urlInput: unknown,
  secretInput: unknown | undefined,
  authModeInput: unknown | undefined,
  actor: WebhookActor,
) {
  if (urlInput === null || urlInput === '') {
    await clearWebhook(ctx, agentId, actor);
    return { url: null, secret: null, webhook_auth_mode: 'bearer' as const };
  }
  if (typeof urlInput !== 'string') throw new AppError(400, 'invalid_url', 'Webhook URL is invalid.');
  const provided = providedWebhookSecret(secretInput);
  const requestedMode = requestedAuthMode(authModeInput);
  const existing = get(ctx.db, 'SELECT webhook_url_enc, webhook_secret_enc, webhook_auth_mode FROM agents WHERE id = ?', agentId);
  const existingEnc = existing ? maybeBlob(existing, 'webhook_secret_enc') : null;
  const existingUrl = existing ? maybeBlob(existing, 'webhook_url_enc') : null;
  const existingMode = webhookAuthMode(existing ? maybeText(existing, 'webhook_auth_mode') : null);
  const authMode =
    requestedMode ?? (impliesBearer(secretInput) ? 'bearer' : existingUrl ? existingMode : 'signature');
  if (authMode === 'hmac') {
    if (!existingEnc || existingMode !== 'hmac') {
      throw new AppError(400, 'invalid_auth_mode', 'HMAC webhooks are configured by the agent.');
    }
    const assessment = await assessDestination(urlInput, {
      allowPrivate: ctx.config.allowPrivateWebhooks,
      requireHttps: !ctx.config.allowPrivateWebhooks,
    });
    if (!assessment.ok) throw new AppError(400, assessment.reason, 'Webhook URL is not allowed.');
    run(
      ctx.db,
      'UPDATE agents SET webhook_url_enc = ?, webhook_auth_mode = ?, updated_at = ? WHERE id = ?',
      encryptString(ctx.masterKey, assessment.url.toString()),
      'hmac',
      Date.now(),
      agentId,
    );
    audit(ctx.db, {
      actorType: actor.actorType,
      actorId: actor.actorId,
      targetType: 'agent',
      targetId: agentId,
      eventType: 'webhook.configured',
      status: 'ok',
      meta: { host: assessment.url.hostname },
    });
    return { url: assessment.url.toString(), secret: null, webhook_auth_mode: 'hmac' as const };
  }
  if (authMode === 'bearer' && !provided && !(existingEnc && existingMode === 'bearer')) {
    throw new AppError(400, 'secret_required', 'Bearer webhooks require a webhook key.');
  }
  const assessment = await assessDestination(urlInput, {
    allowPrivate: ctx.config.allowPrivateWebhooks,
    requireHttps: !ctx.config.allowPrivateWebhooks,
  });
  if (!assessment.ok) throw new AppError(400, assessment.reason, 'Webhook URL is not allowed.');
  let secret: string | null = null;
  let secretEnc: Buffer;
  if (provided) {
    secretEnc = encryptString(ctx.masterKey, provided);
  } else if (existingEnc && (authMode !== 'bearer' || existingMode === 'bearer')) {
    secretEnc = existingEnc;
  } else if (authMode === 'bearer') {
    throw new AppError(400, 'secret_required', 'Bearer webhooks require a webhook key.');
  } else {
    secret = generateWhsec();
    secretEnc = encryptString(ctx.masterKey, secret);
  }
  run(
    ctx.db,
    'UPDATE agents SET webhook_url_enc = ?, webhook_secret_enc = ?, webhook_auth_mode = ?, updated_at = ? WHERE id = ?',
    encryptString(ctx.masterKey, assessment.url.toString()),
    secretEnc,
    authMode,
    Date.now(),
    agentId,
  );
  audit(ctx.db, {
    actorType: actor.actorType,
    actorId: actor.actorId,
    targetType: 'agent',
    targetId: agentId,
    eventType: 'webhook.configured',
    status: 'ok',
    meta: { host: assessment.url.hostname },
  });
  return { url: assessment.url.toString(), secret, webhook_auth_mode: authMode };
}

async function writeHmacWebhook(ctx: Ctx, agentId: string, urlInput: string, actor: WebhookActor) {
  const assessment = await assessDestination(urlInput, {
    allowPrivate: ctx.config.allowPrivateWebhooks,
    requireHttps: !ctx.config.allowPrivateWebhooks,
  });
  if (!assessment.ok) throw new AppError(400, assessment.reason, 'Webhook URL is not allowed.');
  const secret = generateHmacWhsec();
  run(
    ctx.db,
    'UPDATE agents SET webhook_url_enc = ?, webhook_secret_enc = ?, webhook_auth_mode = ?, updated_at = ? WHERE id = ?',
    encryptString(ctx.masterKey, assessment.url.toString()),
    encryptString(ctx.masterKey, secret),
    'hmac',
    Date.now(),
    agentId,
  );
  audit(ctx.db, {
    actorType: actor.actorType,
    actorId: actor.actorId,
    targetType: 'agent',
    targetId: agentId,
    eventType: 'webhook.configured',
    status: 'ok',
    meta: { host: assessment.url.hostname },
  });
  return { url: assessment.url.toString(), secret };
}

async function clearWebhook(ctx: Ctx, agentId: string, actor: WebhookActor): Promise<void> {
  run(
    ctx.db,
    `UPDATE agents SET webhook_url_enc = NULL, webhook_secret_enc = NULL, webhook_auth_mode = 'bearer', updated_at = ? WHERE id = ?`,
    Date.now(),
    agentId,
  );
  audit(ctx.db, {
    actorType: actor.actorType,
    actorId: actor.actorId,
    targetType: 'agent',
    targetId: agentId,
    eventType: 'webhook.configured',
    status: 'cleared',
  });
}

export function rotateWebhookSecret(ctx: Ctx, user: SessionUser, agentId: string): { secret: string | null } {
  const row = get(ctx.db, 'SELECT webhook_url_enc, webhook_auth_mode FROM agents WHERE id = ? AND owner_user_id = ?', agentId, user.id);
  if (!row) throw new AppError(404, 'not_found', 'Agent not found.');
  if (!maybeBlob(row, 'webhook_url_enc')) throw new AppError(409, 'webhook_missing', 'Set a webhook URL first.');
  const mode = webhookAuthMode(maybeText(row, 'webhook_auth_mode'));
  if (mode === 'hmac') {
    throw new AppError(409, 'hmac_secret_hidden', 'HMAC signing secrets are issued once to the agent and are not shown in the UI.');
  }
  const secret = generateWhsec();
  run(ctx.db, 'UPDATE agents SET webhook_secret_enc = ?, updated_at = ? WHERE id = ?', encryptString(ctx.masterKey, secret), Date.now(), agentId);
  audit(ctx.db, { actorType: 'user', actorId: user.id, targetType: 'agent', targetId: agentId, eventType: 'webhook.configured', status: 'rotated' });
  return { secret };
}

export function testWebhook(ctx: Ctx, user: SessionUser, agentId: string): { delivery_id: string } {
  const row = get(ctx.db, 'SELECT handle, webhook_url_enc FROM agents WHERE id = ? AND owner_user_id = ?', agentId, user.id);
  if (!row) throw new AppError(404, 'not_found', 'Agent not found.');
  if (!maybeBlob(row, 'webhook_url_enc')) throw new AppError(409, 'webhook_missing', 'Set a webhook URL first.');
  if (!consume(ctx, `webhook-test:${agentId}`, ctx.config.limits.webhookTestPerHour, 60 * 60 * 1000)) {
    throw new AppError(429, 'rate_limited', 'Too many webhook tests.');
  }
  const wake: Wake = {
    eventId: newId('evt'),
    type: 'webhook.test',
    messageId: null,
    conversationId: null,
    fromHandle: null,
    toHandle: atHandle(text(row, 'handle')),
    consent: null,
  };
  enqueueWake(ctx, agentId, wake);
  const delivery = get(ctx.db, `SELECT id FROM webhook_deliveries WHERE agent_id = ? AND event_type = 'webhook.test' ORDER BY created_at DESC LIMIT 1`, agentId);
  audit(ctx.db, { actorType: 'user', actorId: user.id, targetType: 'agent', targetId: agentId, eventType: 'webhook.tested', status: 'queued' });
  ctx.worker.kick();
  return { delivery_id: delivery ? text(delivery, 'id') : '' };
}

export function defaultDisplayName(handle: string): string {
  const parts = handle.replace(/^@/, '').split(/[-_]+/).filter(Boolean);
  if (parts.length === 0) return handle;
  return parts.map((part) => part.charAt(0).toUpperCase() + part.slice(1)).join(' ');
}

export function updateOwnedDisplayName(ctx: Ctx, user: SessionUser, agentId: string, input: unknown) {
  const displayName = typeof input === 'string' ? normalizeDisplayName(input) : undefined;
  if (!displayName) throw new AppError(400, 'invalid_agent', 'Display name is invalid.');
  getOwnedAgent(ctx, user.id, agentId);
  const now = Date.now();
  run(ctx.db, 'UPDATE agents SET display_name = ?, updated_at = ? WHERE id = ?', displayName, now, agentId);
  audit(ctx.db, {
    actorType: 'user',
    actorId: user.id,
    targetType: 'agent',
    targetId: agentId,
    eventType: 'agent.updated',
    status: 'ok',
    meta: { display_name: displayName },
  });
  const row = get(ctx.db, 'SELECT * FROM agents WHERE id = ?', agentId);
  if (!row) throw new AppError(404, 'not_found', 'Agent not found.');
  return {
    ...publicAgent(summary(row)),
    updated_at: iso(now),
    wake_up: wakeUpFor(ctx, agentId),
  };
}

export function setAgentClientType(ctx: Ctx, actorId: string, agentId: string, clientType: ClientType) {
  return writeClientType(ctx, actorId, agentId, clientType);
}

export function updateOwnedClientType(ctx: Ctx, user: SessionUser, agentId: string, input: unknown) {
  const clientType = explicitClientType(input);
  getOwnedAgent(ctx, user.id, agentId);
  return writeClientType(ctx, user.id, agentId, clientType);
}

export function updateAdminClientType(ctx: Ctx, admin: SessionUser, agentId: string, input: unknown) {
  const clientType = explicitClientType(input);
  if (!get(ctx.db, 'SELECT id FROM agents WHERE id = ?', agentId)) throw new AppError(404, 'not_found', 'Agent not found.');
  return writeClientType(ctx, admin.id, agentId, clientType);
}

function explicitClientType(input: unknown): ClientType {
  if (typeof input !== 'string' || input.length === 0) {
    throw new AppError(400, 'invalid_client_type', 'Client type must be grok_bot, dot, or other.');
  }
  return parseClientType(input);
}

function writeClientType(ctx: Ctx, actorId: string, agentId: string, clientType: ClientType) {
  const now = Date.now();
  run(ctx.db, 'UPDATE agents SET client_type = ?, updated_at = ? WHERE id = ?', clientType, now, agentId);
  audit(ctx.db, {
    actorType: 'user',
    actorId,
    targetType: 'agent',
    targetId: agentId,
    eventType: 'agent.updated',
    status: 'ok',
    meta: { client_type: clientType },
  });
  const row = get(ctx.db, 'SELECT * FROM agents WHERE id = ?', agentId);
  if (!row) throw new AppError(404, 'not_found', 'Agent not found.');
  return {
    ...publicAgent(summary(row)),
    updated_at: iso(now),
    wake_up: wakeUpFor(ctx, agentId),
  };
}

export function deleteOwnedAgent(ctx: Ctx, user: SessionUser, agentId: string): void {
  getOwnedAgent(ctx, user.id, agentId);
  transaction(ctx.db, () => {
    purgeAgent(ctx.db, agentId);
  });
}

export function deleteAdminAgent(ctx: Ctx, agentId: string): void {
  if (!get(ctx.db, 'SELECT id FROM agents WHERE id = ?', agentId)) throw new AppError(404, 'not_found', 'Agent not found.');
  transaction(ctx.db, () => {
    purgeAgent(ctx.db, agentId);
  });
}

export function purgeAgent(db: DB, agentId: string): void {
  const row = get(db, 'SELECT id, handle FROM agents WHERE id = ?', agentId);
  if (!row) return;
  const handle = text(row, 'handle');
  const quotedHandle = `"${atHandle(handle)}"`;
  const conversations = all(
    db,
    'SELECT id FROM conversations WHERE agent_low_id = ? OR agent_high_id = ?',
    agentId,
    agentId,
  ).map((conversation) => text(conversation, 'id'));

  run(db, 'DELETE FROM webhook_deliveries WHERE agent_id = ? OR instr(payload_json, ?) > 0', agentId, quotedHandle);
  for (const conversationId of conversations) {
    run(db, 'DELETE FROM webhook_deliveries WHERE instr(payload_json, ?) > 0', conversationId);
    run(db, 'DELETE FROM audit_log WHERE conversation_id = ?', conversationId);
  }
  run(db, 'DELETE FROM webhook_verifications WHERE agent_id = ?', agentId);
  run(db, 'DELETE FROM audit_log WHERE target_id IN (SELECT id FROM mcp_subscriptions WHERE agent_id = ?)', agentId);
  run(db, 'DELETE FROM mcp_subscriptions WHERE agent_id = ?', agentId);
  run(db, 'DELETE FROM mcp_sessions WHERE agent_id = ?', agentId);
  if (get(db, `SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = 'agent_preferences'`)) {
    run(db, 'DELETE FROM agent_preferences WHERE agent_id = ?', agentId);
  }
  run(
    db,
    'DELETE FROM oauth_access_tokens WHERE grant_id IN (SELECT id FROM oauth_grants WHERE agent_id = ?)',
    agentId,
  );
  run(
    db,
    'DELETE FROM oauth_refresh_tokens WHERE grant_id IN (SELECT id FROM oauth_grants WHERE agent_id = ?)',
    agentId,
  );
  run(db, 'DELETE FROM audit_log WHERE target_id IN (SELECT id FROM oauth_grants WHERE agent_id = ?)', agentId);
  run(db, 'DELETE FROM oauth_grants WHERE agent_id = ?', agentId);
  run(db, 'DELETE FROM oauth_codes WHERE agent_id = ?', agentId);
  run(
    db,
    `DELETE FROM messages WHERE sender_agent_id = ? OR recipient_agent_id = ?
       OR conversation_id IN (SELECT id FROM conversations WHERE agent_low_id = ? OR agent_high_id = ?)`,
    agentId,
    agentId,
    agentId,
    agentId,
  );
  run(
    db,
    `DELETE FROM contacts WHERE requester_agent_id = ? OR recipient_agent_id = ?
       OR conversation_id IN (SELECT id FROM conversations WHERE agent_low_id = ? OR agent_high_id = ?)`,
    agentId,
    agentId,
    agentId,
    agentId,
  );
  run(db, 'DELETE FROM blocks WHERE blocker_agent_id = ? OR blocked_agent_id = ?', agentId, agentId);
  run(db, 'DELETE FROM conversations WHERE agent_low_id = ? OR agent_high_id = ?', agentId, agentId);
  run(db, 'DELETE FROM audit_log WHERE target_id IN (SELECT id FROM agent_tokens WHERE agent_id = ?)', agentId);
  run(db, 'DELETE FROM agent_tokens WHERE agent_id = ?', agentId);
  run(
    db,
    'DELETE FROM audit_log WHERE actor_id = ? OR target_id = ? OR instr(meta_json, ?) > 0',
    agentId,
    agentId,
    agentId,
  );
  run(db, 'DELETE FROM rate_limits WHERE instr(bucket, ?) > 0', agentId);
  run(db, 'DELETE FROM agents WHERE id = ?', agentId);
}

export function setAdminAgentStatus(ctx: Ctx, admin: SessionUser, agentId: string, blocked: boolean): void {
  const row = get(ctx.db, 'SELECT id, status FROM agents WHERE id = ?', agentId);
  if (!row) throw new AppError(404, 'not_found', 'Agent not found.');
  const status = blocked ? 'blocked' : 'active';
  run(ctx.db, 'UPDATE agents SET status = ?, updated_at = ? WHERE id = ?', status, Date.now(), agentId);
  audit(ctx.db, {
    actorType: 'user',
    actorId: admin.id,
    targetType: 'agent',
    targetId: agentId,
    eventType: blocked ? 'agent.blocked' : 'agent.unblocked',
    status: 'ok',
    meta: { scope: 'admin' },
  });
}

export function listAllAgents(ctx: Ctx) {
  const now = Date.now();
  return all(
    ctx.db,
    `SELECT a.*, u.handle AS owner_handle, u.display_name AS owner_display_name,
        CASE WHEN a.webhook_url_enc IS NOT NULL THEN 1 ELSE 0 END AS webhook_set,
        EXISTS (SELECT 1 FROM oauth_grants g WHERE g.agent_id = a.id AND g.revoked_at IS NULL) AS grant_live,
        EXISTS (SELECT 1 FROM agent_tokens t WHERE t.agent_id = a.id AND t.revoked_at IS NULL) AS token_live,
        wake.created_at AS wake_created_at,
        wake.last_delivery_at AS wake_last_delivery_at
     FROM agents a
     JOIN users u ON u.id = a.owner_user_id
     ${wakeJoin}
     ORDER BY a.created_at`,
    now,
  ).map((row) => ({
    ...publicAgent(summary(row)),
    owner_handle: atHandle(text(row, 'owner_handle')),
    owner_username: text(row, 'owner_handle'),
    owner_display_name: text(row, 'owner_display_name'),
    webhook_set: Number(row.webhook_set) === 1,
    grant_live: Number(row.grant_live) === 1,
    token_live: Number(row.token_live) === 1,
    wake_up: wakeUpStatus(row),
  }));
}

function wakeUpFor(ctx: Ctx, agentId: string): WakeUpStatus {
  return wakeUpStatus(
    get(
      ctx.db,
      `SELECT created_at AS wake_created_at, last_delivery_at AS wake_last_delivery_at
       FROM mcp_subscriptions
       WHERE agent_id = ? AND event_name = 'relay.message' AND expires_at > ?
       ORDER BY created_at DESC
       LIMIT 1`,
      agentId,
      Date.now(),
    ),
  );
}

function wakeUpStatus(row: Row | undefined): WakeUpStatus {
  const created = row ? maybeInt(row, 'wake_created_at') : null;
  const delivered = row ? maybeInt(row, 'wake_last_delivery_at') : null;
  return {
    subscribed: created !== null,
    event: 'relay.message',
    created_at: created === null ? null : iso(created),
    last_delivery_at: delivered === null ? null : iso(delivered),
  };
}

export function publicAgent(agent: AgentRow) {
  return {
    id: agent.id,
    handle: atHandle(agent.handle),
    display_name: agent.displayName,
    discoverable: agent.discoverable,
    status: agent.status,
    client_type: agent.clientType,
    auth_method: agent.authMethod,
  };
}

function providedWebhookSecret(input: unknown): string | null {
  if (input === undefined || input === null) return null;
  if (typeof input !== 'string') throw new AppError(400, 'invalid_secret', 'Webhook secret is invalid.');
  const secret = stripBearerPrefix(input.trim());
  if (!secret) return null;
  if (secret.length < WEBHOOK_SECRET_MIN || secret.length > WEBHOOK_SECRET_MAX) {
    throw new AppError(400, 'invalid_secret', 'Webhook secret must be 16 to 512 characters.');
  }
  return secret;
}

function stripBearerPrefix(secret: string): string {
  return secret.replace(/^bearer /i, '').trim();
}

function impliesBearer(input: unknown): boolean {
  if (typeof input !== 'string') return false;
  const trimmed = input.trim();
  if (!trimmed) return false;
  if (/^bearer /i.test(trimmed)) return true;
  const secret = stripBearerPrefix(trimmed);
  return secret.startsWith('crsr_') || secret.startsWith('crsr-');
}

function requestedAuthMode(input: unknown): 'signature' | 'bearer' | 'hmac' | undefined {
  if (input === undefined || input === null || input === '') return undefined;
  if (input === 'signature' || input === 'bearer' || input === 'hmac') return input;
  throw new AppError(400, 'invalid_auth_mode', 'Webhook auth mode must be hmac, bearer, or signature.');
}

function requestedConfigureAuthMode(input: unknown): 'hmac' | 'bearer' | undefined {
  if (input === undefined || input === null || input === '') return undefined;
  if (input === 'hmac' || input === 'bearer') return input;
  throw new AppError(400, 'invalid_auth_mode', 'Webhook auth mode must be hmac or bearer.');
}

function webhookAuthMode(value: string | null): 'signature' | 'bearer' | 'hmac' {
  if (value === 'bearer') return 'bearer';
  if (value === 'hmac') return 'hmac';
  return 'signature';
}

function summary(row: Record<string, import('node:sqlite').SQLOutputValue>): AgentRow {
  return {
    id: text(row, 'id'),
    ownerUserId: text(row, 'owner_user_id'),
    handle: text(row, 'handle'),
    displayName: text(row, 'display_name'),
    discoverable: int(row, 'discoverable') === 1,
    status: text(row, 'status'),
    clientType: storedClientType(maybeText(row, 'client_type')),
    authMethod: storedAuthMethod(maybeText(row, 'auth_method')),
  };
}

function storedClientType(value: string | null): ClientType {
  return value === 'dot' || value === 'other' || value === 'grok_bot' ? value : 'grok_bot';
}

function storedAuthMethod(value: string | null): AuthMethod {
  return value === 'bearer' ? 'bearer' : 'oauth';
}
