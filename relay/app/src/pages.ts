import type { FastifyReply, FastifyRequest } from 'fastify';
import { readUser, requireUser } from './auth.js';
import type { Ctx } from './context.js';
import { AppError } from './errors.js';
import { contentSecurityPolicyForRedirect } from './csp.js';
import { formOriginAllowed, uiBase, wantsJson } from './origin.js';
import { approveAuthorization, authorizationServerMetadata, beginAuthorization, protectedResourceMetadata, registerClient, revokeToken, token } from './oauth.js';
import { asObject } from './validate.js';
import { readAsset } from './ui/assets.js';
import { appPage, consentPage, loginPage, registerPage } from './ui/html.js';

export function registerPages(ctx: Ctx): void {
  const html = (reply: FastifyReply, body: string) => reply.type('text/html; charset=utf-8').header('cache-control', 'no-store').send(body);
  ctx.app.get('/healthz', async () => {
    ctx.db.prepare('SELECT 1 AS ok').get();
    return { ok: true, service: 'relay' };
  });
  ctx.app.get('/.well-known/oauth-protected-resource', async (req) => protectedResourceMetadata(ctx, req));
  ctx.app.get('/.well-known/oauth-protected-resource/mcp', async (req) => protectedResourceMetadata(ctx, req));
  ctx.app.get('/.well-known/oauth-authorization-server', async (req) => authorizationServerMetadata(ctx, req));
  ctx.app.get('/.well-known/openid-configuration', async (req) => authorizationServerMetadata(ctx, req));
  ctx.app.post('/oauth/register', async (req, reply) => {
    const body = asObject(req.body);
    if (!body) throw new AppError(400, 'invalid_client_metadata', 'Client metadata must be a JSON object.');
    return reply.header('cache-control', 'no-store').send(await registerClient(ctx, req, body));
  });
  ctx.app.get('/oauth/authorize', async (req, reply) => authorizeGet(ctx, req, reply));
  ctx.app.post('/oauth/authorize', async (req, reply) => authorizePost(ctx, req, reply));
  ctx.app.post('/oauth/token', async (req, reply) => {
    const body = asObject(req.body);
    if (!body) throw new AppError(400, 'invalid_request', 'Token request is invalid.');
    const issued = await token(ctx, req, body);
    return reply.header('cache-control', 'no-store').send(issued);
  });
  ctx.app.post('/oauth/revoke', async (req, reply) => {
    const body = asObject(req.body);
    if (!body) throw new AppError(400, 'invalid_request', 'Revocation request is invalid.');
    await revokeToken(ctx, req, body);
    return reply.code(200).header('cache-control', 'no-store').send({});
  });
  ctx.app.get('/', async (req, reply) => reply.redirect(located(req, ctx, '/app')));
  ctx.app.get('/login', async (req, reply) => html(reply, loginPage(req, ctx.config)));
  ctx.app.get('/register', async (req, reply) => html(reply, registerPage(req, ctx.config)));
  ctx.app.get('/app', async (req, reply) => html(reply, appPage(req, ctx.config)));
  ctx.app.get('/assets/app.js', async (_req, reply) => reply.type('text/javascript; charset=utf-8').header('cache-control', 'no-store').send(readAsset('app.js')));
  ctx.app.get('/assets/app.css', async (_req, reply) => reply.type('text/css; charset=utf-8').header('cache-control', 'no-store').send(readAsset('app.css')));
}

async function authorizeGet(ctx: Ctx, req: FastifyRequest, reply: FastifyReply) {
  const begun = await beginAuthorization(ctx, req, readUser(ctx, req));
  if (begun.type === 'redirect') return reply.redirect(begun.to.startsWith('http') ? begun.to : located(req, ctx, begun.to));
  allowValidatedFormRedirect(reply, begun.redirectUri);
  if (wantsJson(req)) {
    return {
      request_id: begun.requestId,
      client_name: begun.clientName,
      redirect_host: begun.redirectHost,
      agents: begun.agents,
    };
  }
  return reply.type('text/html; charset=utf-8').send(
    consentPage(req, ctx.config, {
      requestId: begun.requestId,
      clientName: begun.clientName,
      redirectHost: begun.redirectHost,
      localhost: begun.localhost,
      agents: begun.agents,
    }),
  );
}

async function authorizePost(ctx: Ctx, req: FastifyRequest, reply: FastifyReply) {
  if (!formOriginAllowed(req, ctx.config)) throw new AppError(403, 'origin_not_allowed', 'Origin is not allowed.');
  const user = requireUser(ctx, req);
  const body = asObject(req.body);
  if (!body) throw new AppError(400, 'invalid_request', 'Authorization approval is invalid.');
  const result = approveAuthorization(ctx, user, body);
  allowValidatedFormRedirect(reply, result.redirect_to);
  if (wantsJson(req)) return result;
  return reply.redirect(result.redirect_to);
}

function allowValidatedFormRedirect(reply: FastifyReply, redirectUri: string): void {
  const policy = contentSecurityPolicyForRedirect(redirectUri);
  if (!policy) return;
  reply.header('content-security-policy', policy);
}

function located(req: FastifyRequest, ctx: Ctx, path: string): string {
  const base = uiBase(req, ctx.config);
  return `${base}${path.startsWith('/') ? path : `/${path}`}`;
}
