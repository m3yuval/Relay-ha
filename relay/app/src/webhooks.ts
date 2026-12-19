import { createHmac, randomBytes } from 'node:crypto';
import { assertMetadataOnly, audit } from './audit.js';
import type { Ctx, Worker } from './context.js';
import { all, get, int, maybeInt, maybeText, run, text } from './db.js';
import { decryptString, encryptString } from './crypto.js';
import { iso, newId, safeEqual, sha256Hex } from './ids.js';
import { postJson, type PostResult } from './outbound.js';
import { consume } from './rate.js';

export type Wake = {
  eventId: string;
  type: 'message.created' | 'contact_request.created' | 'contact_request.updated' | 'message.acked' | 'webhook.test';
  messageId: string | null;
  conversationId: string | null;
  fromHandle: string | null;
  toHandle: string | null;
  consent: string | null;
};

const EVENTS = [
  {
    name: 'relay.message',
    title: 'Direct message',
    description: 'Metadata wake-up when a 1:1 message is waiting. The payload never includes message text. Call read_inbox for the untrusted body.',
    delivery: ['webhook'],
    inputSchema: { type: 'object', additionalProperties: false, properties: {} },
    payloadSchema: {
      type: 'object',
      properties: {
        message_id: { type: 'string' },
        conversation_id: { type: 'string' },
        from_handle: { type: 'string' },
        to_handle: { type: 'string' },
        consent: { type: 'string' },
      },
    },
  },
  {
    name: 'relay.contact_request',
    title: 'Contact request',
    description: 'A first-contact request was created, accepted, or declined. Payload is metadata only.',
    delivery: ['webhook'],
    inputSchema: { type: 'object', additionalProperties: false, properties: {} },
    payloadSchema: {
      type: 'object',
      properties: {
        conversation_id: { type: 'string' },
        from_handle: { type: 'string' },
        to_handle: { type: 'string' },
        consent: { type: 'string' },
      },
    },
  },
] as const;

const MIN_TTL = 5 * 60 * 1000;
const MAX_TTL = 7 * 24 * 60 * 60 * 1000;
const DEFAULT_TTL = 24 * 60 * 60 * 1000;

export function listEventTypes() {
  return { resultType: 'complete' as const, events: EVENTS.map((event) => ({ ...event })) };
}

export function generateWhsec(): string {
  return `whsec_${randomBytes(32).toString('base64')}`;
}

export function generateHmacWhsec(): string {
  return `whsec_${randomBytes(32).toString('hex')}`;
}

export const HMAC_SIGNATURE_HEADER = 'X-Relay-Signature';
export const HMAC_SIGNATURE_FORMAT = 't=<unix_seconds>,v1=<hex_hmac_sha256>';

export function hmacSignatureHeader(secret: string, body: string, timestamp = Math.floor(Date.now() / 1000)): string {
  const v1 = createHmac('sha256', secret).update(`${timestamp}.${body}`, 'utf8').digest('hex');
  return `t=${timestamp},v1=${v1}`;
}

export function parseWhsec(secret: string): Buffer | null {
  if (!secret.startsWith('whsec_')) return null;
  const encoded = secret.slice('whsec_'.length);
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) return null;
  const key = Buffer.from(encoded, 'base64');
  if (key.length < 24 || key.length > 64) return null;
  return key;
}

export function enqueueWake(ctx: Ctx, agentId: string, wake: Wake): void {
  const payload = agentPayload(wake);
  const agent = get(ctx.db, 'SELECT webhook_url_enc FROM agents WHERE id = ?', agentId);
  if (agent && agent.webhook_url_enc) {
    insertDelivery(ctx, {
      targetKind: 'agent_webhook',
      agentId,
      subscriptionId: null,
      eventId: wake.eventId,
      eventType: wake.type,
      payload,
    });
  }
  const mcpName = wake.type.startsWith('contact_request') ? 'relay.contact_request' : wake.type === 'message.acked' ? 'relay.message' : 'relay.message';
  if (wake.type === 'webhook.test') return;
  enqueueSubscriptionEvents(ctx, agentId, mcpName, {
    message_id: wake.messageId,
    conversation_id: wake.conversationId,
    from_handle: wake.fromHandle,
    to_handle: wake.toHandle,
    consent: wake.consent,
  }, wake.eventId);
}

export function enqueueSubscriptionEvents(
  ctx: Ctx,
  agentId: string,
  eventName: string,
  data: Record<string, string | null>,
  eventId = newId('evt'),
): void {
  const subs = all(
    ctx.db,
    'SELECT id, expires_at FROM mcp_subscriptions WHERE agent_id = ? AND event_name = ?',
    agentId,
    eventName,
  );
  const now = Date.now();
  for (const sub of subs) {
    if (int(sub, 'expires_at') < now) continue;
    const payload = mcpPayload(eventId, eventName, data);
    insertDelivery(ctx, {
      targetKind: 'mcp_subscription',
      agentId,
      subscriptionId: text(sub, 'id'),
      eventId,
      eventType: eventName,
      payload,
    });
  }
}

export function subscriptionKey(agentId: string, url: string, name: string, args: Record<string, unknown>): string {
  return `sub_${sha256Hex(canonicalJson({ agent: agentId, url, name, arguments: args })).slice(0, 32)}`;
}

export async function subscribeEvent(
  ctx: Ctx,
  agentId: string,
  params: {
    name?: unknown;
    arguments?: unknown;
    delivery?: unknown;
    ttlMs?: unknown;
  },
): Promise<
  | { ok: true; body: Record<string, unknown> }
  | { ok: false; code: number; message: string; data?: Record<string, string> }
> {
  const name = params.name;
  if (name !== 'relay.message' && name !== 'relay.contact_request') {
    return { ok: false, code: -32602, message: 'Unknown event name.' };
  }
  const args = params.arguments === undefined ? {} : params.arguments;
  if (!args || typeof args !== 'object' || Array.isArray(args) || Object.keys(args as object).length > 0) {
    return { ok: false, code: -32602, message: 'This event does not accept subscription arguments.' };
  }
  const delivery = params.delivery;
  if (!delivery || typeof delivery !== 'object' || Array.isArray(delivery)) {
    return { ok: false, code: -32602, message: 'delivery.url and delivery.secret are required.' };
  }
  const record = delivery as Record<string, unknown>;
  if (record.mode !== undefined && record.mode !== 'webhook') {
    return { ok: false, code: -32602, message: 'Only webhook delivery is supported.' };
  }
  if (typeof record.url !== 'string' || typeof record.secret !== 'string') {
    return { ok: false, code: -32602, message: 'delivery.url and delivery.secret are required.' };
  }
  if (!parseWhsec(record.secret)) {
    return { ok: false, code: -32602, message: 'delivery.secret must be a whsec_ Standard Webhooks secret.' };
  }
  const allowPrivate = ctx.config.allowPrivateWebhooks;
  const url = record.url;
  if (!allowPrivate && !url.startsWith('https://')) {
    return { ok: false, code: -32602, message: 'Callback URLs must use https.' };
  }
  const id = subscriptionKey(agentId, url, name, {});
  const existing = get(ctx.db, 'SELECT id, expires_at FROM mcp_subscriptions WHERE id = ?', id);
  const verified = get(
    ctx.db,
    'SELECT verified_at FROM webhook_verifications WHERE agent_id = ? AND url_hash = ?',
    agentId,
    sha256Hex(url),
  );
  if (!existing && !verified) {
    const count = get(ctx.db, 'SELECT COUNT(*) AS n FROM mcp_subscriptions WHERE agent_id = ?', agentId);
    if (count && Number(count.n) >= 20) return { ok: false, code: -32602, message: 'Too many subscriptions.' };
    const host = safeHost(url);
    if (!host) return { ok: false, code: -32602, message: 'Callback URL is invalid.' };
    if (!consume(ctx, `verify:${agentId}:${host}`, 20, 60 * 60 * 1000)) {
      return { ok: false, code: -32602, message: 'Too many verification requests for this host.' };
    }
    const challenge = await sendChallenge(ctx, url, record.secret, id);
    if (!challenge.ok) {
      if (challenge.kind === 'invalid') return { ok: false, code: -32602, message: 'Callback URL is not allowed.' };
      return {
        ok: false,
        code: -32015,
        message: 'Callback endpoint error',
        data: { reason: challenge.reason },
      };
    }
    run(
      ctx.db,
      `INSERT INTO webhook_verifications (agent_id, url_hash, verified_at) VALUES (?, ?, ?)
       ON CONFLICT (agent_id, url_hash) DO UPDATE SET verified_at = excluded.verified_at`,
      agentId,
      sha256Hex(url),
      Date.now(),
    );
  }
  const ttl = grantTtl(params.ttlMs);
  const expires = Date.now() + ttl;
  const secretEnc = encryptString(ctx.masterKey, record.secret);
  const urlEnc = encryptString(ctx.masterKey, url);
  if (existing) {
    run(
      ctx.db,
      `UPDATE mcp_subscriptions SET secret_enc = ?, url_enc = ?, expires_at = ?, arguments_json = ? WHERE id = ?`,
      secretEnc,
      urlEnc,
      expires,
      '{}',
      id,
    );
  } else {
    run(
      ctx.db,
      `INSERT INTO mcp_subscriptions (
        id, agent_id, url_enc, secret_enc, event_name, arguments_json, expires_at, created_at
      ) VALUES (?, ?, ?, ?, ?, '{}', ?, ?)`,
      id,
      agentId,
      urlEnc,
      secretEnc,
      name,
      expires,
      Date.now(),
    );
  }
  audit(ctx.db, {
    actorType: 'agent',
    actorId: agentId,
    targetType: 'webhook',
    targetId: id,
    eventType: 'webhook.configured',
    status: existing ? 'refreshed' : 'subscribed',
    meta: { host: safeHost(url) ?? '' },
  });
  const sub = get(ctx.db, 'SELECT last_error, last_delivery_at FROM mcp_subscriptions WHERE id = ?', id);
  return {
    ok: true,
    body: {
      resultType: 'complete',
      id,
      refreshBefore: iso(expires),
      cursor: null,
      truncated: false,
      deliveryStatus: {
        active: true,
        lastDeliveryAt: sub && maybeInt(sub, 'last_delivery_at') ? iso(int(sub, 'last_delivery_at')) : null,
        lastError: sub ? maybeText(sub, 'last_error') : null,
      },
    },
  };
}

export function unsubscribeEvent(ctx: Ctx, agentId: string, params: { name?: unknown; arguments?: unknown; delivery?: unknown }): { ok: true } | { ok: false; code: number; message: string } {
  const name = params.name;
  const delivery = params.delivery;
  if ((name !== 'relay.message' && name !== 'relay.contact_request') || !delivery || typeof delivery !== 'object') {
    return { ok: false, code: -32602, message: 'name and delivery.url are required.' };
  }
  const url = (delivery as Record<string, unknown>).url;
  if (typeof url !== 'string') return { ok: false, code: -32602, message: 'delivery.url is required.' };
  const id = subscriptionKey(agentId, url, name, {});
  const existing = get(ctx.db, 'SELECT id FROM mcp_subscriptions WHERE id = ? AND agent_id = ?', id, agentId);
  if (existing) {
    run(ctx.db, 'DELETE FROM mcp_subscriptions WHERE id = ?', id);
    audit(ctx.db, {
      actorType: 'agent',
      actorId: agentId,
      targetType: 'webhook',
      targetId: id,
      eventType: 'webhook.configured',
      status: 'unsubscribed',
    });
  }
  return { ok: true };
}

export function startWorker(ctx: Ctx): Worker {
  let stopped = false;
  let running = false;
  const tick = async () => {
    if (running || stopped) return;
    running = true;
    try {
      while (!stopped) {
        const job = claim(ctx);
        if (!job) break;
        await deliver(ctx, job);
      }
    } catch (error) {
      ctx.log.error({ name: error instanceof Error ? error.name : 'error' }, 'webhook worker failed');
    } finally {
      running = false;
    }
  };
  const timer = setInterval(() => {
    void tick();
  }, ctx.config.webhookPollMs);
  return {
    kick() {
      void tick();
    },
    async stop() {
      stopped = true;
      clearInterval(timer);
      while (running) await new Promise((resolve) => setTimeout(resolve, 10));
    },
  };
}

function claim(ctx: Ctx) {
  const row = get(
    ctx.db,
    `SELECT * FROM webhook_deliveries WHERE status IN ('pending', 'retry') AND next_attempt_at <= ? ORDER BY next_attempt_at LIMIT 1`,
    Date.now(),
  );
  if (!row) return undefined;
  const changes = run(
    ctx.db,
    `UPDATE webhook_deliveries SET status = 'inflight', attempts = attempts + 1 WHERE id = ? AND status IN ('pending', 'retry')`,
    text(row, 'id'),
  );
  if (changes !== 1) return undefined;
  return get(ctx.db, 'SELECT * FROM webhook_deliveries WHERE id = ?', text(row, 'id'));
}

async function deliver(ctx: Ctx, job: NonNullable<ReturnType<typeof get>>): Promise<void> {
  const attempts = int(job, 'attempts');
  try {
    const target = resolveTarget(ctx, job);
    if (!target.ok) {
      finish(ctx, job, attempts, { ok: false, reason: target.reason }, false);
      return;
    }
    const headers = deliveryHeaders(target, text(job, 'webhook_id'), text(job, 'payload_json'));
    const result = await postJson(target.url, text(job, 'payload_json'), headers, {
      allowPrivate: ctx.config.allowPrivateWebhooks,
      requireHttps: !ctx.config.allowPrivateWebhooks,
    });
    finish(ctx, job, attempts, result, true);
  } catch {
    finish(ctx, job, attempts, { ok: false, reason: 'decrypt_failed' }, false);
  }
}

function finish(ctx: Ctx, job: NonNullable<ReturnType<typeof get>>, attempts: number, result: PostResult | { ok: false; reason: string }, retryNetwork: boolean): void {
  const id = text(job, 'id');
  const agentId = text(job, 'agent_id');
  const conversationId = conversationFromPayload(text(job, 'payload_json'));
  if (!get(ctx.db, 'SELECT id FROM webhook_deliveries WHERE id = ?', id)) return;
  if (!get(ctx.db, 'SELECT id FROM agents WHERE id = ?', agentId)) {
    run(ctx.db, 'DELETE FROM webhook_deliveries WHERE id = ?', id);
    return;
  }
  if (result.ok) {
    run(ctx.db, `UPDATE webhook_deliveries SET status = 'delivered', delivered_at = ?, last_status = ?, last_error = NULL WHERE id = ?`, Date.now(), result.status, id);
    noteSubscription(ctx, maybeText(job, 'subscription_id'), null);
    audit(ctx.db, {
      actorType: 'system',
      actorId: 'relay',
      targetType: 'agent',
      targetId: agentId,
      conversationId,
      eventType: 'webhook.delivery_succeeded',
      status: 'ok',
      meta: { attempt: attempts, http_status: result.status },
    });
    return;
  }
  const reason = result.reason;
  const status = 'status' in result ? result.status : undefined;
  const again = retryNetwork && retryable(reason, status) && attempts < ctx.config.webhookMaxAttempts;
  if (again) {
    const delay = Math.min(15 * 60 * 1000, ctx.config.webhookRetryBaseMs * 2 ** (attempts - 1));
    run(
      ctx.db,
      `UPDATE webhook_deliveries SET status = 'retry', next_attempt_at = ?, last_error = ?, last_status = ? WHERE id = ?`,
      Date.now() + delay,
      reason,
      status ?? null,
      id,
    );
    audit(ctx.db, {
      actorType: 'system',
      actorId: 'relay',
      targetType: 'agent',
      targetId: agentId,
      conversationId,
      eventType: 'webhook.delivery_failed',
      status: 'retry',
      meta: { attempt: attempts, reason, http_status: status ?? null },
    });
    return;
  }
  run(
    ctx.db,
    `UPDATE webhook_deliveries SET status = 'dead', last_error = ?, last_status = ? WHERE id = ?`,
    reason,
    status ?? null,
    id,
  );
  noteSubscription(ctx, maybeText(job, 'subscription_id'), category(reason));
  audit(ctx.db, {
    actorType: 'system',
    actorId: 'relay',
    targetType: 'agent',
    targetId: agentId,
    conversationId,
    eventType: 'webhook.dead_letter',
    status: 'dead',
    meta: { attempt: attempts, reason, http_status: status ?? null },
  });
}

type DeliveryTarget = {
  ok: true;
  url: string;
  secret: string;
  subscriptionId: string | null;
  authMode: 'signature' | 'bearer' | 'hmac';
};

function resolveTarget(ctx: Ctx, job: NonNullable<ReturnType<typeof get>>): DeliveryTarget | { ok: false; reason: string } {
  try {
    if (text(job, 'target_kind') === 'agent_webhook') {
      const agent = get(
        ctx.db,
        'SELECT webhook_url_enc, webhook_secret_enc, webhook_auth_mode FROM agents WHERE id = ?',
        text(job, 'agent_id'),
      );
      if (!agent) return { ok: false, reason: 'not_configured' };
      const urlBlob = agent.webhook_url_enc;
      const secretBlob = agent.webhook_secret_enc;
      if (!(urlBlob instanceof Uint8Array) || !(secretBlob instanceof Uint8Array)) return { ok: false, reason: 'not_configured' };
      return {
        ok: true,
        url: decryptString(ctx.masterKey, Buffer.from(urlBlob)),
        secret: decryptString(ctx.masterKey, Buffer.from(secretBlob)),
        subscriptionId: null,
        authMode: agentWebhookAuthMode(maybeText(agent, 'webhook_auth_mode')),
      };
    }
    const sub = get(ctx.db, 'SELECT * FROM mcp_subscriptions WHERE id = ?', text(job, 'subscription_id'));
    if (!sub || int(sub, 'expires_at') < Date.now()) return { ok: false, reason: 'subscription_inactive' };
    return {
      ok: true,
      url: decryptString(ctx.masterKey, blobOf(sub, 'url_enc')),
      secret: decryptString(ctx.masterKey, blobOf(sub, 'secret_enc')),
      subscriptionId: text(sub, 'id'),
      authMode: 'signature',
    };
  } catch {
    return { ok: false, reason: 'decrypt_failed' };
  }
}

function deliveryHeaders(target: DeliveryTarget, webhookId: string, body: string): Record<string, string> {
  if (target.authMode === 'bearer') {
    return {
      'content-type': 'application/json',
      'user-agent': 'Relay/1.0',
      authorization: `Bearer ${target.secret}`,
      'x-relay-delivery-id': webhookId,
    };
  }
  if (target.authMode === 'hmac') {
    return {
      'content-type': 'application/json',
      'user-agent': 'Relay/1.0',
      'x-relay-signature': hmacSignatureHeader(target.secret, body),
    };
  }
  const headers = signHeaders(target.secret, webhookId, body);
  if (target.subscriptionId) headers['x-mcp-subscription-id'] = target.subscriptionId;
  return headers;
}

function agentWebhookAuthMode(value: string | null): 'signature' | 'bearer' | 'hmac' {
  if (value === 'bearer') return 'bearer';
  if (value === 'hmac') return 'hmac';
  return 'signature';
}

function blobOf(row: NonNullable<ReturnType<typeof get>>, key: string): Buffer {
  const value = row[key];
  if (value instanceof Uint8Array) return Buffer.from(value);
  throw new Error('decrypt_failed');
}

function noteSubscription(ctx: Ctx, id: string | null, error: string | null): void {
  if (!id) return;
  run(ctx.db, 'UPDATE mcp_subscriptions SET last_delivery_at = ?, last_error = ? WHERE id = ?', Date.now(), error, id);
}

function insertDelivery(ctx: Ctx, input: { targetKind: string; agentId: string; subscriptionId: string | null; eventId: string; eventType: string; payload: string }): void {
  assertMetadataOnly(JSON.parse(input.payload) as unknown);
  const now = Date.now();
  run(
    ctx.db,
    `INSERT INTO webhook_deliveries (
      id, target_kind, agent_id, subscription_id, event_id, event_type, webhook_id, payload_json,
      status, attempts, next_attempt_at, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', 0, ?, ?)`,
    newId('dlv'),
    input.targetKind,
    input.agentId,
    input.subscriptionId,
    input.eventId,
    input.eventType,
    input.targetKind === 'mcp_subscription' ? input.eventId : `msg_${randomBytes(18).toString('base64url')}`,
    input.payload,
    now,
    now,
  );
}

function agentPayload(wake: Wake): string {
  const payload = {
    spec: 'relay.wakeup.v1',
    event_id: wake.eventId,
    type: wake.type,
    message_id: wake.messageId,
    conversation_id: wake.conversationId,
    from_handle: wake.fromHandle,
    to_handle: wake.toHandle,
    consent: wake.consent,
    created_at: new Date().toISOString(),
  };
  assertMetadataOnly(payload);
  return JSON.stringify(payload);
}

function mcpPayload(eventId: string, name: string, data: Record<string, string | null>): string {
  const payload = { eventId, name, timestamp: new Date().toISOString(), data, cursor: null };
  assertMetadataOnly(payload);
  return JSON.stringify(payload);
}

export function signHeaders(secret: string, webhookId: string, body: string, extra: Record<string, string> = {}): Record<string, string> {
  const key = signingKey(secret);
  const timestamp = String(Math.floor(Date.now() / 1000));
  const nonce = randomBytes(16).toString('base64url');
  const standard = createHmac('sha256', key).update(`${webhookId}.${timestamp}.${body}`).digest('base64');
  const relay = createHmac('sha256', key).update(`${timestamp}.${nonce}.${body}`).digest('hex');
  const hub = createHmac('sha256', Buffer.from(secret, 'utf8')).update(body).digest('hex');
  return {
    'content-type': 'application/json',
    'user-agent': 'Relay/1.0',
    'webhook-id': webhookId,
    'webhook-timestamp': timestamp,
    'webhook-signature': `v1,${standard}`,
    'x-relay-timestamp': timestamp,
    'x-relay-nonce': nonce,
    'x-relay-signature': relay,
    'x-hub-signature-256': `sha256=${hub}`,
    ...extra,
  };
}

function signingKey(secret: string): Buffer {
  if (secret.startsWith('whsec_')) {
    const key = parseWhsec(secret);
    if (!key) throw new Error('bad_secret');
    return key;
  }
  if (!secret) throw new Error('bad_secret');
  return Buffer.from(secret, 'utf8');
}

async function sendChallenge(ctx: Ctx, url: string, secret: string, subscriptionId: string): Promise<{ ok: true } | { ok: false; kind: 'invalid' | 'endpoint'; reason: string }> {
  const challenge = randomBytes(32).toString('base64url');
  const webhookId = `msg_verification_${randomBytes(12).toString('base64url')}`;
  const body = JSON.stringify({ type: 'verification', challenge });
  let headers: Record<string, string>;
  try {
    headers = signHeaders(secret, webhookId, body, { 'x-mcp-subscription-id': subscriptionId });
  } catch {
    return { ok: false, kind: 'invalid', reason: 'invalid_url' };
  }
  const result = await postJson(url, body, headers, {
    allowPrivate: ctx.config.allowPrivateWebhooks,
    requireHttps: !ctx.config.allowPrivateWebhooks,
  });
  if (!result.ok) {
    if (result.reason === 'ssrf_blocked' || result.reason === 'https_required' || result.reason === 'invalid_url') {
      return { ok: false, kind: 'invalid', reason: result.reason };
    }
    return { ok: false, kind: 'endpoint', reason: category(result.reason) };
  }
  let echoed = '';
  try {
    const parsed = JSON.parse(result.body) as { challenge?: unknown };
    if (typeof parsed.challenge === 'string') echoed = parsed.challenge;
  } catch {
    echoed = '';
  }
  if (!safeEqual(echoed, challenge)) return { ok: false, kind: 'endpoint', reason: 'challenge_failed' };
  return { ok: true };
}

function retryable(reason: string, status: number | undefined): boolean {
  if (status === 410 || status === 413) return false;
  return reason === 'timeout' || reason === 'connection_refused' || reason === 'dns_failed' || reason === 'tls_error' || reason === 'http_5xx' || reason === 'http_4xx';
}

function category(reason: string): string {
  if (reason === 'timeout' || reason === 'connection_refused' || reason === 'tls_error' || reason === 'http_4xx' || reason === 'http_5xx' || reason === 'challenge_failed') {
    return reason;
  }
  if (reason === 'dns_failed') return 'connection_refused';
  return 'connection_refused';
}

function grantTtl(suggested: unknown): number {
  if (suggested === null || suggested === undefined) return suggested === null ? MAX_TTL : DEFAULT_TTL;
  if (typeof suggested !== 'number' || !Number.isInteger(suggested)) return DEFAULT_TTL;
  return Math.min(MAX_TTL, Math.max(MIN_TTL, suggested));
}

function safeHost(raw: string): string | null {
  try {
    return new URL(raw).hostname.slice(0, 200);
  } catch {
    return null;
  }
}

function conversationFromPayload(payload: string): string | null {
  try {
    const parsed = JSON.parse(payload) as { conversation_id?: unknown; data?: { conversation_id?: unknown } };
    if (typeof parsed.conversation_id === 'string') return parsed.conversation_id;
    if (typeof parsed.data?.conversation_id === 'string') return parsed.data.conversation_id;
  } catch {
    return null;
  }
  return null;
}

function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null';
  if (Array.isArray(value)) return `[${value.map((entry) => canonicalJson(entry)).join(',')}]`;
  const record = value as Record<string, unknown>;
  return `{${Object.keys(record)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`)
    .join(',')}}`;
}
