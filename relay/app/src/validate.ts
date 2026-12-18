const HANDLE = /^[a-z0-9][a-z0-9_-]{0,30}[a-z0-9]$/;
const EMAIL = /^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/;
const RESERVED = new Set(['admin', 'relay', 'system', 'support', 'root', 'owner', 'null', 'undefined']);

export function normalizeHandle(input: string): string | undefined {
  const value = input.trim().toLowerCase().replace(/^@/, '');
  if (!HANDLE.test(value) || RESERVED.has(value)) return undefined;
  return value;
}

export function normalizeEmail(input: string): string | undefined {
  const value = input.trim().toLowerCase();
  if (value.length > 254 || !EMAIL.test(value)) return undefined;
  return value;
}

export function normalizeDisplayName(input: string): string | undefined {
  const value = input.trim().replace(/\s+/g, ' ');
  if (value.length < 1 || value.length > 80) return undefined;
  if (/[\u0000-\u001F\u007F]/.test(value)) return undefined;
  return value;
}

export function normalizeBody(input: unknown): string | undefined {
  if (typeof input !== 'string') return undefined;
  if (input.length < 1 || input.length > 8192) return undefined;
  if (Buffer.byteLength(input, 'utf8') > 32_768) return undefined;
  if (input.trim().length === 0) return undefined;
  if (/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/.test(input)) return undefined;
  return input;
}

export function normalizeLabel(input: unknown): string | undefined {
  if (typeof input !== 'string') return undefined;
  const value = input.trim().replace(/\s+/g, ' ');
  if (value.length < 1 || value.length > 40) return undefined;
  if (/[\u0000-\u001F\u007F]/.test(value)) return undefined;
  return value;
}

export function asObject(value: unknown): Record<string, unknown> | undefined {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined;
  return value as Record<string, unknown>;
}

export function strField(obj: Record<string, unknown>, key: string): string | undefined {
  const value = obj[key];
  return typeof value === 'string' ? value : undefined;
}

export function boolField(obj: Record<string, unknown>, key: string): boolean | undefined {
  const value = obj[key];
  return typeof value === 'boolean' ? value : undefined;
}

export function intField(obj: Record<string, unknown>, key: string, min: number, max: number): number | undefined {
  const value = obj[key];
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) return undefined;
  return value;
}

export function clampLimit(value: unknown, fallback: number, max: number): number {
  if (typeof value !== 'number' || !Number.isInteger(value)) return fallback;
  return Math.min(max, Math.max(1, value));
}
