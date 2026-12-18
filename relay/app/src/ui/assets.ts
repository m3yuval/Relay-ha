import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const dir = dirname(fileURLToPath(import.meta.url));

export function readAsset(name: 'app.js' | 'app.css'): string {
  return readFileSync(join(dir, name), 'utf8');
}

export function readBinaryAsset(name: 'logo.png' | 'favicon.png'): Buffer {
  return readFileSync(join(dir, name));
}
