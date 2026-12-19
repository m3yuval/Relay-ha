import type { FastifyReply, FastifyRequest } from 'fastify';
import { createAgent } from './agents.js';
import { readUser, requireUser } from './auth.js';
import type { Ctx } from './context.js';
import { AppError, isAppError } from './errors.js';
import { finishGoogleLogin, googleEnabled, startGoogleLogin } from './google.js';
import { formOriginAllowed, uiBase, wantsJson } from './origin.js';
import { approveAuthorization, authorizationServerMetadata, beginAuthorization, pendingConsentView, protectedResourceMetadata, registerClient, revokeToken, token } from './oauth.js';
import { asObject } from './validate.js';
import { readAsset, readBinaryAsset } from './ui/assets.js';
import { appPage, consentPage, loginPage, onboardingPage, privacyPage, registerPage, termsPage } from './ui/html.js';

export function registerPages(ctx: Ctx): void {
  const html = (reply: FastifyReply, body: string) => reply.type('text/html; charset=utf-8').header('cache-control', 'no-store').send(body);
  ctx.app.get('/healthz', async () => {
    ctx.db.prepare('SELECT 1 AS ok').get();
    return { ok: true, service: 'relay' };
  });
  ctx.app.get('/privacy', async (req, reply) => html(reply, privacyPage(req, ctx.config)));
  ctx.app.get('/terms', async (req, reply) => html(reply, termsPage(req, ctx.config)));
  ctx.app.get('/.well-known/openai-apps-challenge', async (_req, reply) => {
    const token = ctx.config.openaiAppsChallenge.trim();
    if (!token) return reply.code(404).send({ error: 'not_found', message: 'Not found.' });
    return reply.type('text/plain; charset=utf-8').header('cache-control', 'no-store').send(token);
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
  ctx.app.get('/api/auth/config', async () => ({ google_sso: googleEnabled(ctx), googleSso: googleEnabled(ctx) }));
  ctx.app.get('/api/auth/google/start', async (req, reply) => startGoogleLogin(ctx, req, reply));
  ctx.app.get('/api/auth/google/callback', async (req, reply) => finishGoogleLogin(ctx, req, reply));
  ctx.app.get('/register', async (req, reply) => html(reply, registerPage(req, ctx.config)));
  ctx.app.get('/app', async (req, reply) => html(reply, appPage(req, ctx.config)));
  ctx.app.get('/onboarding', async (req, reply) => {
    if (!readUser(ctx, req)) {
      if (wantsJson(req)) throw new AppError(401, 'login_required', 'Sign in with your passkey.');
      return reply.redirect(located(req, ctx, '/login?return=/onboarding'));
    }
    return html(reply, onboardingPage(req, ctx.config));
  });
  ctx.app.get('/assets/app.js', async (_req, reply) => reply.type('text/javascript; charset=utf-8').header('cache-control', 'no-store').send(readAsset('app.js')));
  ctx.app.get('/assets/app.css', async (_req, reply) => reply.type('text/css; charset=utf-8').header('cache-control', 'no-store').send(readAsset('app.css')));
  ctx.app.get('/logo.png', async (_req, reply) => reply.type('image/png').header('cache-control', 'public, max-age=86400').send(readBinaryAsset('logo.png')));
  ctx.app.get('/favicon.png', async (_req, reply) => reply.type('image/png').header('cache-control', 'public, max-age=86400').send(readBinaryAsset('favicon.png')));
}

async function authorizeGet(ctx: Ctx, req: FastifyRequest, reply: FastifyReply) {
  const begun = await beginAuthorization(ctx, req, readUser(ctx, req));
  if (begun.type === 'redirect') return reply.redirect(begun.to.startsWith('http') ? begun.to : located(req, ctx, begun.to));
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
  if (body.create_agent === '1' || body.create_agent === 'true' || body.create_agent === true) {
    const requestId = typeof body.request_id === 'string' ? body.request_id : '';
    try {
      createAgent(ctx, user, {
        handle: typeof body.handle === 'string' ? body.handle : '',
        displayName: typeof body.display_name === 'string' ? body.display_name : '',
        discoverable: true,
        clientType: body.client_type,
        authMethod: 'oauth',
      });
    } catch (error) {
      if (!wantsJson(req) && isAppError(error)) {
        const view = pendingConsentView(ctx, user, requestId);
        if (view) {
          return reply
            .code(error.status)
            .type('text/html; charset=utf-8')
            .header('cache-control', 'no-store')
            .send(consentPage(req, ctx.config, { ...view, error: error.message }));
        }
      }
      throw error;
    }
    const view = pendingConsentView(ctx, user, requestId);
    if (!view) throw new AppError(400, 'invalid_request', 'That authorization request expired.');
    if (wantsJson(req)) {
      return {
        request_id: view.requestId,
        client_name: view.clientName,
        redirect_host: view.redirectHost,
        agents: view.agents,
      };
    }
    return reply.type('text/html; charset=utf-8').header('cache-control', 'no-store').send(consentPage(req, ctx.config, view));
  }
  try {
    const result = approveAuthorization(ctx, user, body);
    if (wantsJson(req)) return result;
    return reply.redirect(result.redirect_to);
  } catch (error) {
    if (!wantsJson(req) && isAppError(error) && (error.code === 'already_connected' || error.code === 'invalid_target')) {
      const requestId = typeof body.request_id === 'string' ? body.request_id : '';
      const view = pendingConsentView(ctx, user, requestId);
      if (view) {
        return reply
          .code(error.status)
          .type('text/html; charset=utf-8')
          .header('cache-control', 'no-store')
          .send(consentPage(req, ctx.config, { ...view, error: error.message }));
      }
    }
    throw error;
  }
}

function located(req: FastifyRequest, ctx: Ctx, path: string): string {
  const base = uiBase(req, ctx.config);
  return `${base}${path.startsWith('/') ? path : `/${path}`}`;
}
