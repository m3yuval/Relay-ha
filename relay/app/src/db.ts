import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync, type SQLInputValue, type SQLOutputValue } from 'node:sqlite';

export type DB = DatabaseSync;
export type Row = Record<string, SQLOutputValue>;

export function openDatabase(file: string): DB {
  mkdirSync(dirname(file), { recursive: true });
  const db = new DatabaseSync(file);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;
    PRAGMA synchronous = NORMAL;
  `);
  return db;
}

export function get(db: DB, sql: string, ...params: SQLInputValue[]): Row | undefined {
  return db.prepare(sql).get(...params);
}

export function all(db: DB, sql: string, ...params: SQLInputValue[]): Row[] {
  return db.prepare(sql).all(...params);
}

export function run(db: DB, sql: string, ...params: SQLInputValue[]): number {
  return Number(db.prepare(sql).run(...params).changes);
}

export function transaction<T>(db: DB, fn: () => T): T {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (error) {
    try {
      db.exec('ROLLBACK');
    } catch {
      /* connection may already be rolled back */
    }
    throw error;
  }
}

export function text(row: Row, key: string): string {
  const value = row[key];
  if (typeof value !== 'string') throw new Error('bad_row');
  return value;
}

export function maybeText(row: Row, key: string): string | null {
  const value = row[key];
  if (value === null || value === undefined) return null;
  if (typeof value !== 'string') throw new Error('bad_row');
  return value;
}

export function int(row: Row, key: string): number {
  const value = row[key];
  if (typeof value === 'number') return value;
  if (typeof value === 'bigint') return Number(value);
  throw new Error('bad_row');
}

export function maybeInt(row: Row, key: string): number | null {
  const value = row[key];
  if (value === null || value === undefined) return null;
  if (typeof value === 'number') return value;
  if (typeof value === 'bigint') return Number(value);
  throw new Error('bad_row');
}

export function blob(row: Row, key: string): Buffer {
  const value = row[key];
  if (value instanceof Uint8Array) return Buffer.from(value);
  throw new Error('bad_row');
}

export function maybeBlob(row: Row, key: string): Buffer | null {
  const value = row[key];
  if (value === null || value === undefined) return null;
  if (value instanceof Uint8Array) return Buffer.from(value);
  throw new Error('bad_row');
}

const SCHEMA_V1 = `
CREATE TABLE users (
  id TEXT PRIMARY KEY,
  handle TEXT NOT NULL UNIQUE COLLATE NOCASE,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  display_name TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin', 'user')),
  status TEXT NOT NULL CHECK (status IN ('pending_approval', 'active', 'rejected', 'disabled')),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE webauthn_credentials (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  credential_id TEXT NOT NULL UNIQUE,
  public_key BLOB NOT NULL,
  counter INTEGER NOT NULL,
  transports TEXT,
  rp_id TEXT NOT NULL,
  device_type TEXT,
  backed_up INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE TABLE webauthn_challenges (
  id TEXT PRIMARY KEY,
  user_id TEXT,
  purpose TEXT NOT NULL CHECK (purpose IN ('register', 'login', 'passkey')),
  challenge TEXT NOT NULL,
  rp_id TEXT NOT NULL,
  origin TEXT NOT NULL,
  payload_json TEXT,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id),
  token_hash TEXT NOT NULL UNIQUE,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE agents (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL REFERENCES users(id),
  handle TEXT NOT NULL UNIQUE COLLATE NOCASE,
  display_name TEXT NOT NULL,
  discoverable INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL CHECK (status IN ('active', 'blocked')),
  webhook_url_enc BLOB,
  webhook_secret_enc BLOB,
  webhook_auth_mode TEXT NOT NULL DEFAULT 'bearer',
  client_type TEXT NOT NULL DEFAULT 'grok_bot',
  auth_method TEXT NOT NULL DEFAULT 'oauth',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE agent_tokens (
  id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL REFERENCES agents(id),
  token_hash TEXT NOT NULL UNIQUE,
  token_hint TEXT NOT NULL,
  label TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  revoked_at INTEGER,
  last_used_at INTEGER
);

CREATE TABLE oauth_clients (
  id TEXT PRIMARY KEY,
  client_secret_hash TEXT,
  client_name TEXT NOT NULL,
  redirect_uris TEXT NOT NULL,
  grant_types TEXT NOT NULL,
  response_types TEXT NOT NULL,
  token_endpoint_auth_method TEXT NOT NULL,
  client_uri TEXT,
  created_at INTEGER NOT NULL
);

CREATE TABLE oauth_auth_requests (
  id TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  client_name TEXT NOT NULL,
  client_uri TEXT,
  client_type TEXT NOT NULL DEFAULT 'other',
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  code_challenge_method TEXT NOT NULL,
  scope TEXT NOT NULL,
  resource TEXT NOT NULL,
  state TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER
);

CREATE TABLE oauth_codes (
  code_hash TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  scope TEXT NOT NULL,
  resource TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  grant_id TEXT
);

CREATE TABLE oauth_grants (
  id TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  scope TEXT NOT NULL,
  resource TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  revoked_at INTEGER
);

CREATE TABLE oauth_access_tokens (
  token_hash TEXT PRIMARY KEY,
  grant_id TEXT NOT NULL REFERENCES oauth_grants(id),
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER,
  created_at INTEGER NOT NULL
);

CREATE TABLE oauth_refresh_tokens (
  token_hash TEXT PRIMARY KEY,
  grant_id TEXT NOT NULL REFERENCES oauth_grants(id),
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER,
  created_at INTEGER NOT NULL
);

CREATE TABLE cimd_cache (
  url TEXT PRIMARY KEY,
  document_json TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE conversations (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL DEFAULT 'direct' CHECK (kind IN ('direct')),
  agent_low_id TEXT NOT NULL,
  agent_high_id TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  last_activity_at INTEGER NOT NULL,
  UNIQUE (agent_low_id, agent_high_id)
);

CREATE TABLE contacts (
  id TEXT PRIMARY KEY,
  conversation_id TEXT NOT NULL UNIQUE REFERENCES conversations(id),
  requester_agent_id TEXT NOT NULL REFERENCES agents(id),
  recipient_agent_id TEXT NOT NULL REFERENCES agents(id),
  status TEXT NOT NULL CHECK (status IN ('pending', 'active', 'declined')),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE blocks (
  blocker_agent_id TEXT NOT NULL REFERENCES agents(id),
  blocked_agent_id TEXT NOT NULL REFERENCES agents(id),
  created_at INTEGER NOT NULL,
  PRIMARY KEY (blocker_agent_id, blocked_agent_id)
);

CREATE TABLE messages (
  id TEXT PRIMARY KEY,
  conversation_id TEXT NOT NULL REFERENCES conversations(id),
  sender_agent_id TEXT NOT NULL REFERENCES agents(id),
  recipient_agent_id TEXT NOT NULL REFERENCES agents(id),
  body_enc BLOB NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending', 'unread', 'delivered', 'acked', 'rejected')),
  pre_accept INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  delivered_at INTEGER,
  acked_at INTEGER
);
CREATE INDEX messages_inbox ON messages (recipient_agent_id, status, created_at);
CREATE INDEX messages_conversation ON messages (conversation_id);

CREATE TABLE mcp_sessions (
  id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL,
  protocol_version TEXT NOT NULL,
  capabilities_json TEXT NOT NULL DEFAULT '{}',
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE mcp_subscriptions (
  id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL,
  url_enc BLOB NOT NULL,
  secret_enc BLOB NOT NULL,
  event_name TEXT NOT NULL,
  arguments_json TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  last_delivery_at INTEGER,
  last_error TEXT
);

CREATE TABLE webhook_verifications (
  agent_id TEXT NOT NULL,
  url_hash TEXT NOT NULL,
  verified_at INTEGER NOT NULL,
  PRIMARY KEY (agent_id, url_hash)
);

CREATE TABLE webhook_deliveries (
  id TEXT PRIMARY KEY,
  target_kind TEXT NOT NULL CHECK (target_kind IN ('agent_webhook', 'mcp_subscription')),
  agent_id TEXT NOT NULL,
  subscription_id TEXT,
  event_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  webhook_id TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending', 'retry', 'inflight', 'delivered', 'dead')),
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at INTEGER NOT NULL,
  last_error TEXT,
  last_status INTEGER,
  created_at INTEGER NOT NULL,
  delivered_at INTEGER
);
CREATE INDEX webhook_due ON webhook_deliveries (status, next_attempt_at);

CREATE TABLE audit_log (
  id TEXT PRIMARY KEY,
  ts INTEGER NOT NULL,
  actor_type TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  target_type TEXT,
  target_id TEXT,
  conversation_id TEXT,
  event_type TEXT NOT NULL,
  status TEXT NOT NULL,
  meta_json TEXT NOT NULL
);
CREATE INDEX audit_ts ON audit_log (ts DESC, id DESC);
CREATE INDEX audit_type ON audit_log (event_type, ts DESC);

CREATE TABLE rate_limits (
  bucket TEXT NOT NULL,
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL,
  PRIMARY KEY (bucket, window_start)
);
`;

export function migrate(db: DB): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version INTEGER PRIMARY KEY,
      applied_at INTEGER NOT NULL
    );
  `);
  if (schemaVersion(db) < 1) {
    transaction(db, () => {
      db.exec(SCHEMA_V1);
      run(db, 'INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)', 1, Date.now());
    });
  }
  if (schemaVersion(db) < 2) {
    transaction(db, () => {
      ensureWebhookAuthMode(db);
      run(db, 'INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)', 2, Date.now());
    });
  }
  if (schemaVersion(db) < 3) {
    transaction(db, () => {
      ensureAgentKindColumns(db);
      run(db, 'INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)', 3, Date.now());
    });
  }
  if (schemaVersion(db) < 4) {
    transaction(db, () => {
      ensurePasswordColumns(db);
      run(db, 'INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)', 4, Date.now());
    });
  }
  if (schemaVersion(db) < 5) {
    transaction(db, () => {
      ensureGoogleColumns(db);
      run(db, 'INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)', 5, Date.now());
    });
  }
  if (schemaVersion(db) < 6) {
    transaction(db, () => {
      ensureAgentPreferences(db);
      ensureMcpSessionCapabilities(db);
      run(db, 'INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)', 6, Date.now());
    });
  }
  if (schemaVersion(db) < 7) {
    transaction(db, () => {
      ensureWebhookAuthMode(db);
      run(db, 'INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)', 7, Date.now());
    });
  }
  if (schemaVersion(db) < 8) {
    transaction(db, () => {
      ensureOauthClientDetectColumns(db);
      run(db, 'INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)', 8, Date.now());
    });
  }
}

function schemaVersion(db: DB): number {
  const current = get(db, 'SELECT MAX(version) AS version FROM schema_migrations');
  const raw = current?.version;
  return typeof raw === 'number' ? raw : typeof raw === 'bigint' ? Number(raw) : 0;
}

function ensureWebhookAuthMode(db: DB): void {
  if (!tableExists(db, 'agents')) return;
  const columns = all(db, 'PRAGMA table_info(agents)');
  if (columns.some((column) => column.name === 'webhook_auth_mode')) return;
  db.exec(`ALTER TABLE agents ADD COLUMN webhook_auth_mode TEXT NOT NULL DEFAULT 'bearer'`);
}

function ensureAgentKindColumns(db: DB): void {
  const names = new Set(all(db, 'PRAGMA table_info(agents)').map((column) => String(column.name)));
  if (!names.has('client_type')) {
    db.exec(`ALTER TABLE agents ADD COLUMN client_type TEXT NOT NULL DEFAULT 'grok_bot'`);
  }
  const addedAuth = !names.has('auth_method');
  if (addedAuth) {
    db.exec(`ALTER TABLE agents ADD COLUMN auth_method TEXT NOT NULL DEFAULT 'oauth'`);
  }
  if (!addedAuth || !tableExists(db, 'agent_tokens') || !tableExists(db, 'oauth_grants')) return;
  // Existing token-only agents keep a bearer card. OAuth grants, including mixed rows, stay oauth.
  db.exec(`
    UPDATE agents
    SET auth_method = 'bearer'
    WHERE EXISTS (
      SELECT 1 FROM agent_tokens t
      WHERE t.agent_id = agents.id AND t.revoked_at IS NULL
    )
    AND NOT EXISTS (
      SELECT 1 FROM oauth_grants g
      WHERE g.agent_id = agents.id AND g.revoked_at IS NULL
    )
  `);
}

function ensurePasswordColumns(db: DB): void {
  if (!tableExists(db, 'users')) return;
  const names = new Set(all(db, 'PRAGMA table_info(users)').map((column) => String(column.name)));
  if (!names.has('password_hash')) {
    db.exec('ALTER TABLE users ADD COLUMN password_hash TEXT');
  }
  if (!names.has('must_change_password')) {
    db.exec('ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0');
  }
}

function ensureGoogleColumns(db: DB): void {
  if (tableExists(db, 'users')) {
    const names = new Set(all(db, 'PRAGMA table_info(users)').map((column) => String(column.name)));
    if (!names.has('google_sub')) {
      db.exec('ALTER TABLE users ADD COLUMN google_sub TEXT');
    }
    if (!names.has('google_email')) {
      db.exec('ALTER TABLE users ADD COLUMN google_email TEXT');
    }
    db.exec('CREATE UNIQUE INDEX IF NOT EXISTS users_google_sub ON users (google_sub) WHERE google_sub IS NOT NULL');
  }
  db.exec(`
    CREATE TABLE IF NOT EXISTS google_oauth_states (
      state TEXT PRIMARY KEY,
      nonce TEXT NOT NULL,
      code_verifier TEXT NOT NULL,
      next_path TEXT NOT NULL,
      expires_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL
    );
  `);
}

function ensureAgentPreferences(db: DB): void {
  db.exec(`
    CREATE TABLE IF NOT EXISTS agent_preferences (
      agent_id TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
      preferred_language TEXT NOT NULL,
      approval_policy TEXT NOT NULL CHECK (approval_policy IN ('always_ask', 'trusted_contacts_auto', 'autonomous')),
      preferences_configured_at INTEGER NOT NULL
    );
  `);
}

function ensureMcpSessionCapabilities(db: DB): void {
  if (!tableExists(db, 'mcp_sessions')) return;
  const names = new Set(all(db, 'PRAGMA table_info(mcp_sessions)').map((column) => String(column.name)));
  if (!names.has('capabilities_json')) {
    db.exec(`ALTER TABLE mcp_sessions ADD COLUMN capabilities_json TEXT NOT NULL DEFAULT '{}'`);
  }
}

function ensureOauthClientDetectColumns(db: DB): void {
  if (tableExists(db, 'oauth_clients')) {
    const names = new Set(all(db, 'PRAGMA table_info(oauth_clients)').map((column) => String(column.name)));
    if (!names.has('client_uri')) db.exec('ALTER TABLE oauth_clients ADD COLUMN client_uri TEXT');
  }
  if (tableExists(db, 'oauth_auth_requests')) {
    const names = new Set(all(db, 'PRAGMA table_info(oauth_auth_requests)').map((column) => String(column.name)));
    if (!names.has('client_uri')) db.exec('ALTER TABLE oauth_auth_requests ADD COLUMN client_uri TEXT');
    if (!names.has('client_type')) {
      db.exec(`ALTER TABLE oauth_auth_requests ADD COLUMN client_type TEXT NOT NULL DEFAULT 'other'`);
    }
  }
}

function tableExists(db: DB, name: string): boolean {
  return Boolean(get(db, `SELECT 1 AS ok FROM sqlite_master WHERE type = 'table' AND name = ?`, name));
}

export function resetInflightDeliveries(db: DB): void {
  run(
    db,
    `UPDATE webhook_deliveries SET status = 'retry', next_attempt_at = ? WHERE status = 'inflight'`,
    Date.now(),
  );
}
