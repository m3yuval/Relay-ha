import type { ClientType } from './agents.js';

const DOT_HOSTS = ['openai.com', 'chatgpt.com'];
const GROK_HOSTS = ['x.ai', 'grok.com', 'cursor.com', 'cursor.sh'];

export type ClientDetectInput = {
  clientId?: string | null;
  clientName?: string | null;
  clientUri?: string | null;
  redirectUri?: string | null;
};

export function detectClientType(input: ClientDetectInput): ClientType {
  const hosts = [input.clientId, input.clientUri, input.redirectUri]
    .map((value) => hostnameOf(value))
    .filter((host): host is string => Boolean(host));
  const grokHost = hosts.some((host) => hostMatches(host, GROK_HOSTS));
  const dotHost = hosts.some((host) => hostMatches(host, DOT_HOSTS));
  if (grokHost && !dotHost) return 'grok_bot';
  if (dotHost && !grokHost) return 'dot';
  if (grokHost && dotHost) return 'other';

  const name = (input.clientName ?? '').trim().toLowerCase();
  const grokName = nameMatches(name, [/\bgrok(?:\s*bot)?\b/, /\bgrokbot\b/, /\bxai\b/, /\bx\.ai\b/, /\bcursor\b/]);
  const dotName = nameMatches(name, [/\bchatgpt\b/, /\bopenai\b/, /\bcodex\b/, /\bdot\b/]);
  if (grokName && !dotName) return 'grok_bot';
  if (dotName && !grokName) return 'dot';
  return 'other';
}

export function clientTypeLabel(clientType: ClientType): string {
  if (clientType === 'dot') return 'Dot';
  if (clientType === 'other') return 'Other';
  return 'Grok Bot';
}

function hostnameOf(value: string | null | undefined): string | undefined {
  if (!value) return undefined;
  const trimmed = value.trim();
  if (!trimmed) return undefined;
  try {
    if (trimmed.includes('://')) return new URL(trimmed).hostname.toLowerCase();
  } catch {
    return undefined;
  }
  return undefined;
}

function hostMatches(host: string, suffixes: string[]): boolean {
  return suffixes.some((suffix) => host === suffix || host.endsWith(`.${suffix}`));
}

function nameMatches(name: string, patterns: RegExp[]): boolean {
  return Boolean(name) && patterns.some((pattern) => pattern.test(name));
}
