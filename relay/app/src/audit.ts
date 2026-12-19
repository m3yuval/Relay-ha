import { type DB, run } from './db.js';
import { newId } from './ids.js';

const META_KEYS = new Set([
  'byte_length',
  'attempt',
  'reason',
  'host',
  'role',
  'pending_count',
  'http_status',
  'scope',
  'discoverable',
  'limit',
  'client_type',
  'auth_method',
  'method',
]);

const FORBIDDEN_KEYS = new Set([
  'body',
  'content',
  'text',
  'message',
  'plaintext',
  'secret',
  'token',
  'authorization',
  'password',
  'cookie',
  'code',
  'verifier',
]);

export type AuditMeta = Record<string, string | number | boolean | null>;

export type AuditEvent = {
  actorType: string;
  actorId: string;
  targetType?: string | null;
  targetId?: string | null;
  conversationId?: string | null;
  eventType: string;
  status: string;
  meta?: AuditMeta;
};

export function sanitizeMeta(input: AuditMeta | undefined): AuditMeta {
  const meta: AuditMeta = {};
  for (const [key, value] of Object.entries(input ?? {})) {
    if (!META_KEYS.has(key) || FORBIDDEN_KEYS.has(key.toLowerCase())) continue;
    if (typeof value === 'string') {
      if (value.length > 200) continue;
      meta[key] = value;
    } else if (typeof value === 'number' && Number.isFinite(value)) meta[key] = value;
    else if (typeof value === 'boolean' || value === null) meta[key] = value;
  }
  return meta;
}

export function assertMetadataOnly(value: unknown): void {
  walk(value);
}

function walk(value: unknown): void {
  if (typeof value === 'string') {
    if (value.length > 300) throw new Error('metadata_rejected');
    return;
  }
  if (typeof value === 'number' || typeof value === 'boolean' || value === null || value === undefined) return;
  if (Array.isArray(value)) {
    for (const entry of value) walk(entry);
    return;
  }
  if (typeof value === 'object') {
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
      if (FORBIDDEN_KEYS.has(key.toLowerCase())) throw new Error('metadata_rejected');
      walk(entry);
    }
  }
}

export function audit(db: DB, event: AuditEvent): void {
  const meta = sanitizeMeta(event.meta);
  assertMetadataOnly(meta);
  run(
    db,
    `INSERT INTO audit_log (
      id, ts, actor_type, actor_id, target_type, target_id, conversation_id, event_type, status, meta_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    newId('aud'),
    Date.now(),
    event.actorType,
    event.actorId,
    event.targetType ?? null,
    event.targetId ?? null,
    event.conversationId ?? null,
    event.eventType,
    event.status,
    JSON.stringify(meta),
  );
}
