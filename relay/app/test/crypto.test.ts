import { mkdtempSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { decryptString, encryptString, loadOrCreateMasterKey, masterKeyPath } from '../src/crypto.js';

describe('encryption at rest', () => {
  it('round-trips a message and rejects tampering', () => {
    const dir = mkdtempSync(join(tmpdir(), 'relay-key-'));
    try {
      const key = loadOrCreateMasterKey(dir);
      expect(statSync(masterKeyPath(dir)).mode & 0o777).toBe(0o600);
      expect(loadOrCreateMasterKey(dir).equals(key)).toBe(true);
      const plaintext = 'a private note';
      const sealed = encryptString(key, plaintext);
      expect(sealed.toString('utf8')).not.toContain(plaintext);
      expect(decryptString(key, sealed)).toBe(plaintext);
      const tampered = Buffer.from(sealed);
      tampered[tampered.length - 1] ^= 1;
      expect(() => decryptString(key, tampered)).toThrow(/decrypt_failed/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});