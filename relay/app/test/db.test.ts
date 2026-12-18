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
    expect(String(auth?.dflt_value ?? '')).toContain('signature');
    expect(Number(get(db, 'SELECT MAX(version) AS version FROM schema_migrations')?.version)).toBe(2);
    migrate(db);
    expect(all(db, 'SELECT version FROM schema_migrations ORDER BY version').map((row) => Number(row.version))).toEqual([1, 2]);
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
    expect(get(db, 'SELECT webhook_auth_mode FROM agents WHERE id = ?', 'agt_existing')?.webhook_auth_mode).toBe('signature');
    migrate(db);
    expect(all(db, 'SELECT version FROM schema_migrations ORDER BY version').map((row) => Number(row.version))).toEqual([1, 2]);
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
    expect(all(db, 'SELECT version FROM schema_migrations ORDER BY version').map((row) => Number(row.version))).toEqual([1, 2]);
    db.close();
  });
});
