import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { all, get, migrate, openDatabase, type DB } from '../src/db.js';

const dirs: string[] = [];

function tempDb(): DB {
  const dir = mkdtempSync(join(tmpdir(), 'relay-db-'));
  dirs.push(dir);
  return openDatabase(join(dir, 'relay.sqlite'));
}

function column(db: DB, name: string) {
  return all(db, 'PRAGMA table_info(agents)').find((row) => row.name === name);
}

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe('webhook_auth_mode migration', () => {
  it('adds webhook_auth_mode on a fresh database', () => {
    const db = tempDb();
    migrate(db);
    const auth = column(db, 'webhook_auth_mode');
    expect(auth).toBeTruthy();
    expect(String(auth?.type).toUpperCase()).toBe('TEXT');
    expect(Number(auth?.notnull)).toBe(1);
    expect(String(auth?.dflt_value ?? '')).toContain('bearer');
    const clientType = column(db, 'client_type');
    const authMethod = column(db, 'auth_method');
    expect(String(clientType?.type).toUpperCase()).toBe('TEXT');
    expect(Number(clientType?.notnull)).toBe(1);
    expect(String(clientType?.dflt_value ?? '')).toContain('grok_bot');
    expect(String(authMethod?.type).toUpperCase()).toBe('TEXT');
    expect(Number(authMethod?.notnull)).toBe(1);
    expect(String(authMethod?.dflt_value ?? '')).toContain('oauth');
    expect(Number(get(db, 'SELECT MAX(version) AS version FROM schema_migrations')?.version)).toBe(8);
    migrate(db);
    expect(all(db, 'SELECT version FROM schema_migrations ORDER BY version').map((row) => Number(row.version))).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
    db.close();
  });

  it('adds webhook_auth_mode to an existing v1 database', () => {
    const db = tempDb();
    db.exec(`
      CREATE TABLE schema_migrations (
        version INTEGER PRIMARY KEY,
        applied_at INTEGER NOT NULL
      );
      INSERT INTO schema_migrations (version, applied_at) VALUES (1, 1);
      CREATE TABLE agents (
        id TEXT PRIMARY KEY,
        owner_user_id TEXT NOT NULL,
        handle TEXT NOT NULL,
        display_name TEXT NOT NULL,
        discoverable INTEGER NOT NULL DEFAULT 1,
        status TEXT NOT NULL,
        webhook_url_enc BLOB,
        webhook_secret_enc BLOB,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );
      INSERT INTO agents (id, owner_user_id, handle, display_name, discoverable, status, created_at, updated_at)
      VALUES ('agt_existing', 'usr_existing', 'existing-bot', 'Existing', 1, 'active', 1, 1);
    `);
    migrate(db);
    expect(get(db, 'SELECT webhook_auth_mode FROM agents WHERE id = ?', 'agt_existing')?.webhook_auth_mode).toBe('bearer');
    expect(get(db, 'SELECT client_type, auth_method FROM agents WHERE id = ?', 'agt_existing')).toMatchObject({
      client_type: 'grok_bot',
      auth_method: 'oauth',
    });
    migrate(db);
    expect(all(db, 'SELECT version FROM schema_migrations ORDER BY version').map((row) => Number(row.version))).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
    db.close();
  });

  it('skips the alter when webhook_auth_mode is already present', () => {
    const db = tempDb();
    db.exec(`
      CREATE TABLE schema_migrations (
        version INTEGER PRIMARY KEY,
        applied_at INTEGER NOT NULL
      );
      INSERT INTO schema_migrations (version, applied_at) VALUES (1, 1);
      CREATE TABLE agents (
        id TEXT PRIMARY KEY,
        webhook_auth_mode TEXT NOT NULL DEFAULT 'signature'
      );
      INSERT INTO agents (id) VALUES ('agt_ready');
    `);
    expect(() => migrate(db)).not.toThrow();
    expect(get(db, 'SELECT webhook_auth_mode FROM agents WHERE id = ?', 'agt_ready')?.webhook_auth_mode).toBe('signature');
    expect(all(db, 'SELECT version FROM schema_migrations ORDER BY version').map((row) => Number(row.version))).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
    db.close();
  });

  it('adds webhook_auth_mode with a bearer default on a v6 database that lacks the column', () => {
    const db = tempDb();
    db.exec(`
      CREATE TABLE schema_migrations (
        version INTEGER PRIMARY KEY,
        applied_at INTEGER NOT NULL
      );
      INSERT INTO schema_migrations (version, applied_at) VALUES (1, 1), (2, 2), (3, 3), (4, 4), (5, 5), (6, 6);
      CREATE TABLE agents (
        id TEXT PRIMARY KEY,
        owner_user_id TEXT NOT NULL,
        handle TEXT NOT NULL,
        display_name TEXT NOT NULL,
        discoverable INTEGER NOT NULL DEFAULT 1,
        status TEXT NOT NULL,
        webhook_url_enc BLOB,
        webhook_secret_enc BLOB,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );
      INSERT INTO agents (id, owner_user_id, handle, display_name, discoverable, status, created_at, updated_at)
      VALUES ('agt_legacy', 'usr_legacy', 'legacy-bot', 'Legacy', 1, 'active', 1, 1);
    `);
    migrate(db);
    const auth = column(db, 'webhook_auth_mode');
    expect(auth).toBeTruthy();
    expect(String(auth?.dflt_value ?? '')).toContain('bearer');
    expect(get(db, 'SELECT webhook_auth_mode FROM agents WHERE id = ?', 'agt_legacy')?.webhook_auth_mode).toBe('bearer');
    migrate(db);
    expect(all(db, 'SELECT version FROM schema_migrations ORDER BY version').map((row) => Number(row.version))).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
    db.close();
  });
});

describe('client_type and auth_method migration', () => {
  it('adds the columns to an existing database and keeps token-only agents on bearer', () => {
    const db = tempDb();
    db.exec(`
      CREATE TABLE schema_migrations (
        version INTEGER PRIMARY KEY,
        applied_at INTEGER NOT NULL
      );
      INSERT INTO schema_migrations (version, applied_at) VALUES (1, 1), (2, 2);
      CREATE TABLE agents (
        id TEXT PRIMARY KEY,
        owner_user_id TEXT NOT NULL,
        handle TEXT NOT NULL,
        display_name TEXT NOT NULL,
        discoverable INTEGER NOT NULL DEFAULT 1,
        status TEXT NOT NULL,
        webhook_auth_mode TEXT NOT NULL DEFAULT 'signature',
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );
      CREATE TABLE agent_tokens (
        id TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL,
        revoked_at INTEGER
      );
      CREATE TABLE oauth_grants (
        id TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL,
        revoked_at INTEGER
      );
      INSERT INTO agents (id, owner_user_id, handle, display_name, discoverable, status, created_at, updated_at) VALUES
        ('agt_token', 'usr_a', 'token-bot', 'Token', 1, 'active', 1, 1),
        ('agt_grant', 'usr_a', 'grant-bot', 'Grant', 1, 'active', 2, 2),
        ('agt_both', 'usr_a', 'both-bot', 'Both', 1, 'active', 3, 3),
        ('agt_revoked', 'usr_a', 'revoked-bot', 'Revoked', 1, 'active', 4, 4),
        ('agt_plain', 'usr_a', 'plain-bot', 'Plain', 1, 'active', 5, 5);
      INSERT INTO agent_tokens (id, agent_id, revoked_at) VALUES
        ('atk_token', 'agt_token', NULL),
        ('atk_both', 'agt_both', NULL),
        ('atk_revoked', 'agt_revoked', 9);
      INSERT INTO oauth_grants (id, agent_id, revoked_at) VALUES
        ('grn_grant', 'agt_grant', NULL),
        ('grn_both', 'agt_both', NULL);
    `);
    migrate(db);
    const kind = (id: string) => get(db, 'SELECT client_type, auth_method FROM agents WHERE id = ?', id);
    expect(kind('agt_token')).toMatchObject({ client_type: 'grok_bot', auth_method: 'bearer' });
    expect(kind('agt_grant')).toMatchObject({ client_type: 'grok_bot', auth_method: 'oauth' });
    expect(kind('agt_both')).toMatchObject({ client_type: 'grok_bot', auth_method: 'oauth' });
    expect(kind('agt_revoked')).toMatchObject({ client_type: 'grok_bot', auth_method: 'oauth' });
    expect(kind('agt_plain')).toMatchObject({ client_type: 'grok_bot', auth_method: 'oauth' });
    db.exec(`UPDATE agents SET auth_method = 'oauth' WHERE id = 'agt_token'`);
    migrate(db);
    expect(kind('agt_token')).toMatchObject({ auth_method: 'oauth' });
    expect(all(db, 'SELECT version FROM schema_migrations ORDER BY version').map((row) => Number(row.version))).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
    db.close();
  });

  it('leaves an existing auth_method value in place', () => {
    const db = tempDb();
    db.exec(`
      CREATE TABLE schema_migrations (
        version INTEGER PRIMARY KEY,
        applied_at INTEGER NOT NULL
      );
      INSERT INTO schema_migrations (version, applied_at) VALUES (1, 1), (2, 2);
      CREATE TABLE agents (
        id TEXT PRIMARY KEY,
        client_type TEXT NOT NULL DEFAULT 'grok_bot',
        auth_method TEXT NOT NULL DEFAULT 'oauth'
      );
      CREATE TABLE agent_tokens (
        id TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL,
        revoked_at INTEGER
      );
      CREATE TABLE oauth_grants (
        id TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL,
        revoked_at INTEGER
      );
      INSERT INTO agents (id, client_type, auth_method) VALUES ('agt_keep', 'other', 'oauth');
      INSERT INTO agent_tokens (id, agent_id, revoked_at) VALUES ('atk_keep', 'agt_keep', NULL);
    `);
    migrate(db);
    expect(get(db, 'SELECT client_type, auth_method FROM agents WHERE id = ?', 'agt_keep')).toMatchObject({
      client_type: 'other',
      auth_method: 'oauth',
    });
    db.close();
  });
});

describe('password columns migration', () => {
  it('adds nullable password_hash and must_change_password on a fresh database', () => {
    const db = tempDb();
    migrate(db);
    const columns = all(db, 'PRAGMA table_info(users)');
    const password = columns.find((column) => column.name === 'password_hash');
    const mustChange = columns.find((column) => column.name === 'must_change_password');
    expect(String(password?.type).toUpperCase()).toBe('TEXT');
    expect(Number(password?.notnull)).toBe(0);
    expect(String(mustChange?.type).toUpperCase()).toBe('INTEGER');
    expect(Number(mustChange?.notnull)).toBe(1);
    expect(String(mustChange?.dflt_value ?? '')).toContain('0');
    db.close();
  });

  it('adds the columns to an existing database without touching passkey accounts', () => {
    const db = tempDb();
    db.exec(`
      CREATE TABLE schema_migrations (
        version INTEGER PRIMARY KEY,
        applied_at INTEGER NOT NULL
      );
      INSERT INTO schema_migrations (version, applied_at) VALUES (1, 1), (2, 2), (3, 3);
      CREATE TABLE users (
        id TEXT PRIMARY KEY,
        handle TEXT NOT NULL UNIQUE COLLATE NOCASE,
        email TEXT NOT NULL UNIQUE COLLATE NOCASE,
        display_name TEXT NOT NULL,
        role TEXT NOT NULL,
        status TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );
      INSERT INTO users (id, handle, email, display_name, role, status, created_at, updated_at)
      VALUES ('usr_alice', 'alice', 'alice@example.com', 'Alice', 'admin', 'active', 1, 1);
    `);
    migrate(db);
    const row = get(db, 'SELECT handle, role, password_hash, must_change_password FROM users WHERE id = ?', 'usr_alice');
    expect(row).toMatchObject({ handle: 'alice', role: 'admin', password_hash: null, must_change_password: 0 });
    migrate(db);
    expect(get(db, 'SELECT password_hash FROM users WHERE id = ?', 'usr_alice')?.password_hash).toBeNull();
    expect(all(db, 'SELECT version FROM schema_migrations ORDER BY version').map((item) => Number(item.version))).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
    db.close();
  });
});

describe('google columns migration', () => {
  it('adds google_sub, google_email, and a unique partial index', () => {
    const db = tempDb();
    migrate(db);
    const columns = all(db, 'PRAGMA table_info(users)');
    expect(columns.some((column) => column.name === 'google_sub')).toBe(true);
    expect(columns.some((column) => column.name === 'google_email')).toBe(true);
    const indexes = all(db, `SELECT name, sql FROM sqlite_master WHERE type = 'index' AND tbl_name = 'users'`);
    const google = indexes.find((row) => row.name === 'users_google_sub');
    expect(String(google?.sql ?? '')).toMatch(/google_sub/);
    expect(String(google?.sql ?? '')).toMatch(/WHERE google_sub IS NOT NULL/);
    migrate(db);
    expect(all(db, 'SELECT version FROM schema_migrations ORDER BY version').map((item) => Number(item.version))).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
    db.close();
  });
});

describe('agent preferences migration', () => {
  it('creates agent_preferences and session capabilities on a fresh database', () => {
    const db = tempDb();
    migrate(db);
    const columns = all(db, 'PRAGMA table_info(agent_preferences)').map((row) => String(row.name));
    expect(columns).toEqual(['agent_id', 'preferred_language', 'approval_policy', 'preferences_configured_at']);
    const sessionColumns = all(db, 'PRAGMA table_info(mcp_sessions)').map((row) => String(row.name));
    expect(sessionColumns).toContain('capabilities_json');
    db.close();
  });

  it('keeps an existing v1.0.21 agent_preferences table and its rows', () => {
    const db = tempDb();
    migrate(db);
    db.exec(`
      INSERT INTO users (id, handle, email, display_name, role, status, created_at, updated_at)
      VALUES ('usr_pref', 'pref-owner', 'pref-owner@example.com', 'Pref Owner', 'user', 'active', 1, 1);
      INSERT INTO agents (id, owner_user_id, handle, display_name, discoverable, status, created_at, updated_at)
      VALUES ('agt_pref', 'usr_pref', 'pref-bot', 'Pref Bot', 1, 'active', 1, 1);
    `);
    db.prepare(
      'INSERT INTO agent_preferences (agent_id, preferred_language, approval_policy, preferences_configured_at) VALUES (?, ?, ?, ?)',
    ).run('agt_pref', 'English', 'always_ask', 1);
    migrate(db);
    expect(get(db, 'SELECT preferred_language, approval_policy FROM agent_preferences WHERE agent_id = ?', 'agt_pref')).toMatchObject({
      preferred_language: 'English',
      approval_policy: 'always_ask',
    });
    db.close();
  });
});
