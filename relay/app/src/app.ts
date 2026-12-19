import cookie from '@fastify/cookie';
import Fastify, { LogController, type FastifyInstance } from 'fastify';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import type { Config } from './config.js';
import { contentSecurityPolicyForRequest } from './csp.js';
import type { Ctx } from './context.js';
import { loadOrCreateMasterKey } from './crypto.js';
import { migrate, openDatabase, resetInflightDeliveries } from './db.js';
import { isAppError } from './errors.js';
import { registerHuman } from './human.js';
import { registerMcp } from './mcp.js';
import { registerPages } from './pages.js';
import { applyBootstrapAdminPassword } from './password.js';
import { startWorker } from './webhooks.js';

export async function createRelay(config: Config, startup: { bootstrapAdminPassword?: string } = {}): Promise<FastifyInstance> {
  mkdirSync(config.dataDir, { recursive: true });
  const db = openDatabase(join(config.dataDir, 'relay.sqlite'));
  migrate(db);
  resetInflightDeliveries(db);
  const masterKey = loadOrCreateMasterKey(config.dataDir);
  const app = Fastify({
    bodyLimit: 262_144,
    trustProxy: true,
    logController: new LogController({ disableRequestLogging: true }),
    logger: {
      level: config.logLevel,
      redact: [
        'req.headers.authorization',
        'req.headers.cookie',
        'res.headers["set-cookie"]',
        'googleClientSecret',
        'google_client_secret',
        'RELAY_GOOGLE_CLIENT_SECRET',
      ],
      stream: config.captureLog
        ? { write: (line: string) => config.captureLog?.(line) }
        : process.stdout,
    },
  });
  const ctx: Ctx = {
    app,
    db,
    config,
    masterKey,
    log: app.log,
    worker: { kick() {}, async stop() {} },
  };
  ctx.worker = startWorker(ctx);
  await app.register(cookie);
  app.addContentTypeParser('application/x-www-form-urlencoded', { parseAs: 'string' }, (_req, body, done) => {
    const parsed: Record<string, string> = {};
    const params = new URLSearchParams(String(body));
    for (const [key, value] of params) parsed[key] = value;
    done(null, parsed);
  });
  app.addHook('onRequest', async (req, reply) => {
    reply.header('x-content-type-options', 'nosniff');
    reply.header('referrer-policy', 'strict-origin-when-cross-origin');
    reply.header('x-frame-options', 'SAMEORIGIN');
    reply.header('content-security-policy', contentSecurityPolicyForRequest(req.url));
    reply.header('x-robots-tag', 'noindex');
    if (!req.url.includes('?')) return;
    const query = new URL(req.url, 'http://relay.local').searchParams;
    for (const key of ['access_token', 'refresh_token', 'token', 'code_verifier']) {
      if (query.has(key)) return reply.code(400).send({ error: 'token_in_query', message: 'Tokens are not accepted in URLs.' });
    }
  });
  registerPages(ctx);
  registerHuman(ctx);
  registerMcp(ctx);
  app.setNotFoundHandler(async (_req, reply) => reply.code(404).send({ error: 'not_found', message: 'Not found.' }));
  app.setErrorHandler((error, _req, reply) => {
    if (isAppError(error)) return reply.code(error.status).send({ error: error.code, message: error.message });
    const status = typeof error === 'object' && error && 'statusCode' in error ? Number(error.statusCode) : 500;
    const code = typeof error === 'object' && error && 'code' in error ? String(error.code) : '';
    if (code === 'FST_ERR_CTP_INVALID_JSON_BODY' || code === 'FST_ERR_CTP_INVALID_MEDIA_TYPE') {
      return reply.code(400).send({ error: 'invalid_json', message: 'Request body is not valid JSON.' });
    }
    if (status === 413) return reply.code(413).send({ error: 'too_large', message: 'Request is too large.' });
    app.log.error({ name: error instanceof Error ? error.name : 'error' }, 'request failed');
    return reply.code(status >= 400 && status < 600 ? status : 500).send({ error: 'internal_error', message: 'Something went wrong.' });
  });
  app.addHook('onClose', async () => {
    await ctx.worker.stop();
    db.close();
  });
  try {
    await applyBootstrapAdminPassword(db, startup.bootstrapAdminPassword ?? '', app.log);
  } catch (error) {
    await app.close();
    throw error;
  }
  return app;
}
