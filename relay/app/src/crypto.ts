import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

const VERSION = 1;

export function loadOrCreateMasterKey(dataDir: string): Buffer {
  const dir = join(dataDir, 'keys');
  const file = join(dir, 'master.key');
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  chmodSync(dir, 0o700);
  if (existsSync(file)) {
    const key = readFileSync(file);
    if (key.length !== 32) throw new Error('master_key_invalid');
    chmodSync(file, 0o600);
    return key;
  }
  const key = randomBytes(32);
  writeFileSync(file, key, { mode: 0o600 });
  chmodSync(file, 0o600);
  return key;
}

export function masterKeyPath(dataDir: string): string {
  return join(dataDir, 'keys', 'master.key');
}

export function encryptString(key: Buffer, plaintext: string): Buffer {
  return encryptBytes(key, Buffer.from(plaintext, 'utf8'));
}

export function encryptBytes(key: Buffer, plaintext: Buffer): Buffer {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([Buffer.from([VERSION]), iv, tag, ciphertext]);
}

export function decryptString(key: Buffer, blob: Buffer): string {
  return decryptBytes(key, blob).toString('utf8');
}

export function decryptBytes(key: Buffer, blob: Buffer): Buffer {
  const bytes = Buffer.from(blob);
  if (bytes.length < 1 + 12 + 16 || bytes[0] !== VERSION) throw new Error('decrypt_failed');
  const iv = bytes.subarray(1, 13);
  const tag = bytes.subarray(13, 29);
  const ciphertext = bytes.subarray(29);
  const decipher = createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  try {
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new Error('decrypt_failed');
  }
}

export function keysDirectory(dataDir: string): string {
  return dirname(masterKeyPath(dataDir));
}
