import { run } from './db.js';
import type { Ctx } from './context.js';
import { sha256Hex } from './ids.js';

export function clientKey(ip: string): string {
  return sha256Hex(ip || 'unknown').slice(0, 16);
}

export function consume(ctx: Ctx, bucket: string, limit: number, windowMs: number): boolean {
  const windowStart = Math.floor(Date.now() / windowMs) * windowMs;
  const changes = run(
    ctx.db,
    `INSERT INTO rate_limits (bucket, window_start, count) VALUES (?, ?, 1)
     ON CONFLICT (bucket, window_start) DO UPDATE SET count = count + 1
     WHERE count < ?`,
    bucket,
    windowStart,
    limit,
  );
  if (Math.random() < 0.02) {
    run(ctx.db, 'DELETE FROM rate_limits WHERE window_start < ?', Date.now() - 48 * 60 * 60 * 1000);
  }
  return changes > 0;
}
