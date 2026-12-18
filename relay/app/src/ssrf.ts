import { lookup } from 'node:dns/promises';
import { BlockList, isIP } from 'node:net';

const blocked = new BlockList();

function block4(address: string, prefix: number): void {
  blocked.addSubnet(address, prefix, 'ipv4');
}

block4('0.0.0.0', 8);
block4('10.0.0.0', 8);
block4('100.64.0.0', 10);
block4('127.0.0.0', 8);
block4('169.254.0.0', 16);
block4('172.16.0.0', 12);
block4('192.0.0.0', 24);
block4('192.0.2.0', 24);
block4('192.168.0.0', 16);
block4('198.18.0.0', 15);
block4('198.51.100.0', 24);
block4('203.0.113.0', 24);
block4('224.0.0.0', 4);
block4('240.0.0.0', 4);
blocked.addAddress('255.255.255.255', 'ipv4');
blocked.addAddress('::', 'ipv6');
blocked.addAddress('::1', 'ipv6');
blocked.addSubnet('fc00::', 7, 'ipv6');
blocked.addSubnet('fe80::', 10, 'ipv6');
blocked.addSubnet('ff00::', 8, 'ipv6');
blocked.addSubnet('2001:db8::', 32, 'ipv6');
blocked.addSubnet('64:ff9b::', 96, 'ipv6');
blocked.addSubnet('64:ff9b:1::', 48, 'ipv6');

export type FailureReason =
  | 'invalid_url'
  | 'https_required'
  | 'ssrf_blocked'
  | 'dns_failed';

export type PinnedAddress = { address: string; family: 4 | 6 };

export type Assessment =
  | { ok: true; url: URL; pinned: PinnedAddress }
  | { ok: false; reason: FailureReason };

export function isBlockedIp(address: string): boolean {
  const mapped = address.toLowerCase().match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  const normalized = mapped?.[1] ?? address;
  const family = isIP(normalized);
  if (family === 4) return blocked.check(normalized, 'ipv4');
  if (family === 6) return blocked.check(normalized.toLowerCase(), 'ipv6');
  return true;
}

export function isBlockedHostname(hostname: string, allowPrivate: boolean): boolean {
  const host = hostname.toLowerCase().replace(/\.$/, '');
  if (!host || host.includes('%')) return true;
  if (/^\d+$/.test(host)) return true;
  if (allowPrivate) return false;
  if (
    host === 'localhost' ||
    host === 'localhost.localdomain' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.localdomain')
  ) {
    return true;
  }
  if (host === 'metadata.google.internal' || host === 'metadata.goog' || host.endsWith('.metadata.google.internal')) {
    return true;
  }
  return false;
}

export async function assessDestination(
  raw: string,
  options: { allowPrivate: boolean; requireHttps: boolean },
): Promise<Assessment> {
  if (typeof raw !== 'string' || raw.length < 8 || raw.length > 2048) return { ok: false, reason: 'invalid_url' };
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return { ok: false, reason: 'invalid_url' };
  }
  if (url.username || url.password || url.hash) return { ok: false, reason: 'invalid_url' };
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return { ok: false, reason: 'invalid_url' };
  if (options.requireHttps && url.protocol !== 'https:') return { ok: false, reason: 'https_required' };
  const hostname = url.hostname;
  if (!hostname || isBlockedHostname(hostname, options.allowPrivate)) return { ok: false, reason: 'ssrf_blocked' };
  const literal = isIP(hostname);
  if (literal === 4 || literal === 6) {
    if (!options.allowPrivate && isBlockedIp(hostname)) return { ok: false, reason: 'ssrf_blocked' };
    return { ok: true, url, pinned: { address: hostname, family: literal } };
  }
  let records: { address: string; family: number }[];
  try {
    records = await lookup(hostname, { all: true, verbatim: true });
  } catch {
    return { ok: false, reason: 'dns_failed' };
  }
  if (records.length === 0) return { ok: false, reason: 'dns_failed' };
  if (!options.allowPrivate && records.some((record) => isBlockedIp(record.address))) {
    return { ok: false, reason: 'ssrf_blocked' };
  }
  const chosen = records[0];
  if (!chosen) return { ok: false, reason: 'dns_failed' };
  return {
    ok: true,
    url,
    pinned: { address: chosen.address, family: chosen.family === 6 ? 6 : 4 },
  };
}
