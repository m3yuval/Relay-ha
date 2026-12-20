import { createHash, timingSafeEqual } from 'node:crypto';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { createAgent, setAgentClientType, type ClientType } from './agents.js';
import { audit } from './audit.js';
import type { SessionUser } from './auth.js';
import { detectClientType } from './client-detect.js';
import type { Ctx } from './context.js';
import { all, get, int, maybeText, run, text, transaction } from './db.js';
import { AppError } from './errors.js';
import { atHandle, iso, newId, newToken, sha256Hex } from './ids.js';
import { canonicalResource, header, issuer, wantsJson } from './origin.js';
import { getLimited } from './outbound.js';
import { clientKey, consume } from './rate.js';
import type { Principal } from './messaging.js';

export type ConsentAgent = {
  id: string;
  handle: string;
  display_name: string;
  connected: boolean;
  client_id: string | null;
  client_name: string | null;
};

const CODE_TTL = 60 * 1000;
const ACCESS_TTL = 60 * 60 * 1000;
const REFRESH_TTL = 30 * 24 * 60 * 60 * 1000;
const AUTH_TTL = 10 * 60 * 1000;
const SCOPE = 'relay';
const OFFLINE_SCOPE = 'offline_access';
const SUPPORTED_SCOPES = [SCOPE, OFFLINE_SCOPE] as const;

type Client = {
  id: string;
  name: string;
  uri: string | null;
  redirectUris: string[];
  authMethod: string;
  secretHash: string | null;
  source: 'dcr' | 'cimd';
};

export function protectedResourceMetadata(ctx: Ctx, req: FastifyRequest) {
  const resource = canonicalResource(ctx.config, req);
  return {
    resource,
    authorization_servers: [issuer(ctx.config, req)],
    bearer_methods_supported: ['header'],
    scopes_supported: [...SUPPORTED_SCOPES],
    resource_name: ctx.config.rpName,
  };
}

export function authorizationServerMetadata(ctx: Ctx, req: FastifyRequest) {
  const base = issuer(ctx.config, req);
  return {
    issuer: base,
    authorization_endpoint: `${base}/oauth/authorize`,
    token_endpoint: `${base}/oauth/token`,
    registration_endpoint: `${base}/oauth/register`,
    revocation_endpoint: `${base}/oauth/revoke`,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    code_challenge_methods_supported: ['S256'],
    token_endpoint_auth_methods_supported: ['none', 'client_secret_basic', 'client_secret_post'],
    revocation_endpoint_auth_methods_supported: ['none', 'client_secret_basic', 'client_secret_post'],
    client_id_metadata_document_supported: true,
    scopes_supported: [...SUPPORTED_SCOPES],
  };
}

export function wwwAuthenticate(ctx: Ctx, req: FastifyRequest, error?: string): string {
  const metadata = `${issuer(ctx.config, req)}/.well-known/oauth-protected-resource`;
  const parts = [`realm="relay"`, `resource_metadata="${metadata}"`, `scope="${SCOPE}"`];
  if (error) parts.push(`error="${error}"`);
  return `Bearer ${parts.join(', ')}`;
}

export function sendUnauthorized(ctx: Ctx, req: FastifyRequest, reply: FastifyReply, error = 'invalid_token'): FastifyReply {
  return reply.header('www-authenticate', wwwAuthenticate(ctx, req, error)).code(401).send({
    error,
    message: 'Authentication is required.',
  });
}

export async function registerClient(ctx: Ctx, req: FastifyRequest, body: Record<string, unknown>) {
  if (!consume(ctx, `dcr:${clientKey(req.ip)}`, ctx.config.limits.oauthRegisterPerHour, 60 * 60 * 1000)) {
    throw new AppError(429, 'rate_limited', 'Too many client registrations.');
  }
  const name = cleanName(body.client_name);
  const redirects = stringList(body.redirect_uris);
  const clientUri = cleanUri(body.client_uri);
  if (!name || !redirects || redirects.length === 0 || redirects.length > 10 || redirects.some((uri) => !validRedirect(uri))) {
    throw new AppError(400, 'invalid_client_metadata', 'client_name and https redirect_uris are required.');
  }
  const method = typeof body.token_endpoint_auth_method === 'string' ? body.token_endpoint_auth_method : 'none';
  if (!['none', 'client_secret_basic', 'client_secret_post'].includes(method)) {
    throw new AppError(400, 'invalid_client_metadata', 'Unsupported token endpoint authentication method.');
  }
  const id = newId('rly_client');
  let secret: string | undefined;
  let secretHash: string | null = null;
  if (method !== 'none') {
    secret = newToken('rly_cs_');
    secretHash = sha256Hex(secret);
  }
  const now = Date.now();
  run(
    ctx.db,
    `INSERT INTO oauth_clients (
      id, client_secret_hash, client_name, redirect_uris, grant_types, response_types, token_endpoint_auth_method, client_uri, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    id,
    secretHash,
    name,
    JSON.stringify(redirects),
    JSON.stringify(['authorization_code', 'refresh_token']),
    JSON.stringify(['code']),
    method,
    clientUri,
    now,
  );
  audit(ctx.db, { actorType: 'system', actorId: 'relay', targetType: 'oauth_client', targetId: id, eventType: 'oauth.client_registered', status: 'ok' });
  return {
    client_id: id,
    client_secret: secret,
    client_name: name,
    client_uri: clientUri,
    redirect_uris: redirects,
    grant_types: ['authorization_code', 'refresh_token'],
    response_types: ['code'],
    token_endpoint_auth_method: method,
    client_id_issued_at: Math.floor(now / 1000),
  };
}

export async function beginAuthorization(ctx: Ctx, req: FastifyRequest, user: SessionUser | undefined) {
  const query = req.query as Record<string, unknown>;
  const clientId = typeof query.client_id === 'string' ? query.client_id : '';
  const redirectUri = typeof query.redirect_uri === 'string' ? query.redirect_uri : '';
  const client = await resolveClient(ctx, clientId);
  const redirectOk = client && validRedirect(redirectUri) && redirectUriAllowed(redirectUri, client.redirectUris);
  if (!client || !redirectOk) throw new AppError(400, 'invalid_request', 'Unknown client or redirect URI.');
  const challenge = typeof query.code_challenge === 'string' ? query.code_challenge : '';
  const method = typeof query.code_challenge_method === 'string' ? query.code_challenge_method : '';
  const resource = typeof query.resource === 'string' ? query.resource : '';
  const responseType = query.response_type;
  const state = typeof query.state === 'string' ? query.state : '';
  if (responseType !== 'code' || method !== 'S256' || !/^[A-Za-z0-9_-]{43}$/.test(challenge) || !sameResource(resource, canonicalResource(ctx.config, req))) {
    return redirectError(redirectUri, state, 'invalid_request');
  }
  if (state && !/^[\x20-\x7E]{0,512}$/.test(state)) return redirectError(redirectUri, '', 'invalid_request');
  const scope = grantedScope(query.scope);
  if (!user) {
    if (wantsJson(req)) throw new AppError(401, 'login_required', 'Sign in to approve access.');
    return { type: 'redirect' as const, to: `/login?return=${encodeURIComponent(req.url)}` };
  }
  const agents = listConsentAgents(ctx, user.id);
  const requestId = newId('oar');
  const now = Date.now();
  const clientType = detectClientType({
    clientId: client.id,
    clientName: client.name,
    clientUri: client.uri,
    redirectUri,
  });
  run(
    ctx.db,
    `INSERT INTO oauth_auth_requests (
      id, client_id, client_name, client_uri, client_type, redirect_uri, code_challenge, code_challenge_method, scope, resource, state, created_at, expires_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'S256', ?, ?, ?, ?, ?)`,
    requestId,
    client.id,
    client.name,
    client.uri,
    clientType,
    redirectUri,
    challenge,
    scope,
    canonicalResource(ctx.config, req),
    state || null,
    now,
    now + AUTH_TTL,
  );
  const redirectHost = new URL(redirectUri).host;
  return {
    type: 'consent' as const,
    requestId,
    clientName: client.name,
    clientType,
    redirectUri,
    redirectHost,
    localhost: isLocalRedirect(redirectUri),
    agents,
  };
}

export function approveAuthorization(ctx: Ctx, user: SessionUser, body: Record<string, unknown>) {
  const requestId = typeof body.request_id === 'string' ? body.request_id : '';
  const creating = isCreateAgent(body);
  const agentIdInput = typeof body.agent_id === 'string' ? body.agent_id : '';
  const replace = confirmedReplace(body);
  const row = get(ctx.db, 'SELECT * FROM oauth_auth_requests WHERE id = ?', requestId);
  if (!row || int(row, 'expires_at') < Date.now() || row.consumed_at) {
    throw new AppError(400, 'invalid_request', 'That authorization request expired.');
  }
  const clientType = requestClientType(row);
  const code = newToken('rly_ac_');
  const now = Date.now();
  let handle = '';
  transaction(ctx.db, () => {
    const changed = run(ctx.db, 'UPDATE oauth_auth_requests SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL', now, requestId);
    if (changed !== 1) throw new AppError(400, 'invalid_request', 'That authorization request expired.');
    let agentId = agentIdInput;
    if (creating) {
      const created = createAgent(ctx, user, {
        handle: typeof body.handle === 'string' ? body.handle : '',
        displayName: typeof body.display_name === 'string' ? body.display_name : '',
        discoverable: true,
        clientType,
        authMethod: 'oauth',
      });
      agentId = created.id;
      handle = created.handle;
    } else {
      if (!replace) {
        throw new AppError(
          400,
          'replace_required',
          'Create a new agent, or choose Replace to connect this client to an existing handle.',
        );
      }
      const agent = get(
        ctx.db,
        `SELECT id, handle FROM agents WHERE id = ? AND owner_user_id = ? AND status = 'active'`,
        agentId,
        user.id,
      );
      if (!agent) throw new AppError(400, 'invalid_target', 'Choose one of your active agents.');
      handle = text(agent, 'handle');
      const active = get(ctx.db, 'SELECT id FROM oauth_grants WHERE agent_id = ? AND revoked_at IS NULL LIMIT 1', agentId);
      if (active) revokeAgentGrants(ctx, agentId, user.id, now);
      setAgentClientType(ctx, user.id, agentId, clientType);
    }
    run(
      ctx.db,
      `INSERT INTO oauth_codes (
        code_hash, client_id, user_id, agent_id, redirect_uri, code_challenge, scope, resource, expires_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      sha256Hex(code),
      text(row, 'client_id'),
      user.id,
      agentId,
      text(row, 'redirect_uri'),
      text(row, 'code_challenge'),
      text(row, 'scope'),
      text(row, 'resource'),
      now + CODE_TTL,
    );
  });
  const redirect = new URL(text(row, 'redirect_uri'));
  redirect.searchParams.set('code', code);
  const state = row.state;
  if (typeof state === 'string' && state) redirect.searchParams.set('state', state);
  return { redirect_to: redirect.toString(), handle: atHandle(handle) };
}

export async function token(ctx: Ctx, req: FastifyRequest, body: Record<string, unknown>) {
  const client = await authenticateClient(ctx, req, body);
  const grantType = body.grant_type;
  const resource = canonicalResource(ctx.config, req);
  if (typeof body.resource !== 'string' || !sameResource(body.resource, resource)) {
    throw new AppError(400, 'invalid_target', 'resource does not match this server.');
  }
  if (grantType === 'authorization_code') return exchangeCode(ctx, client, body, resource);
  if (grantType === 'refresh_token') return exchangeRefresh(ctx, client, body, resource);
  throw new AppError(400, 'unsupported_grant_type', 'Unsupported grant_type.');
}

export async function revokeToken(ctx: Ctx, req: FastifyRequest, body: Record<string, unknown>) {
  const client = await authenticateClient(ctx, req, body);
  const tokenValue = typeof body.token === 'string' ? body.token : '';
  if (!tokenValue) return;
  const hash = sha256Hex(tokenValue);
  const refresh = get(ctx.db, 'SELECT grant_id FROM oauth_refresh_tokens WHERE token_hash = ?', hash);
  const access = refresh ? undefined : get(ctx.db, 'SELECT grant_id FROM oauth_access_tokens WHERE token_hash = ?', hash);
  const grantId = refresh ? text(refresh, 'grant_id') : access ? text(access, 'grant_id') : undefined;
  if (!grantId) return;
  const grant = get(ctx.db, 'SELECT client_id, user_id FROM oauth_grants WHERE id = ?', grantId);
  if (!grant || text(grant, 'client_id') !== client.id) return;
  revokeGrant(ctx, grantId, text(grant, 'user_id'));
}

export function listGrants(ctx: Ctx, userId: string) {
  return all(
    ctx.db,
    `SELECT g.id, g.client_id, g.agent_id, g.scope, g.created_at, a.handle
     FROM oauth_grants g JOIN agents a ON a.id = g.agent_id
     WHERE g.user_id = ? AND g.revoked_at IS NULL ORDER BY g.created_at DESC`,
    userId,
  ).map((row) => ({
    id: text(row, 'id'),
    client_id: text(row, 'client_id'),
    agent_id: text(row, 'agent_id'),
    handle: atHandle(text(row, 'handle')),
    scope: text(row, 'scope'),
    created_at: iso(int(row, 'created_at')),
  }));
}

export function revokeOwnedGrant(ctx: Ctx, user: SessionUser, grantId: string): void {
  const grant = get(ctx.db, 'SELECT id, user_id, revoked_at FROM oauth_grants WHERE id = ? AND user_id = ?', grantId, user.id);
  if (!grant) throw new AppError(404, 'not_found', 'Grant not found.');
  if (!grant.revoked_at) revokeGrant(ctx, grantId, user.id);
}

export function resolveBearer(ctx: Ctx, raw: string, resource: string): Principal | undefined {
  if (raw.startsWith('rly_ag_')) return bearerAgent(ctx, raw);
  if (!raw.startsWith('rly_at_')) return undefined;
  const row = get(
    ctx.db,
    `SELECT t.expires_at, t.revoked_at AS token_revoked, g.id AS grant_id, g.revoked_at AS grant_revoked,
            g.resource, g.agent_id, a.handle, a.status AS agent_status, a.owner_user_id, u.status AS user_status
     FROM oauth_access_tokens t
     JOIN oauth_grants g ON g.id = t.grant_id
     JOIN agents a ON a.id = g.agent_id
     JOIN users u ON u.id = a.owner_user_id
     WHERE t.token_hash = ?`,
    sha256Hex(raw),
  );
  if (!row) return undefined;
  if (row.token_revoked || row.grant_revoked) return undefined;
  if (int(row, 'expires_at') < Date.now()) return undefined;
  if (text(row, 'agent_status') !== 'active' || text(row, 'user_status') !== 'active') return undefined;
  if (!sameResource(text(row, 'resource'), resource)) return undefined;
  return { agentId: text(row, 'agent_id'), handle: text(row, 'handle'), ownerUserId: text(row, 'owner_user_id'), method: 'oauth' };
}

async function exchangeCode(ctx: Ctx, client: Client, body: Record<string, unknown>, resource: string) {
  const code = typeof body.code === 'string' ? body.code : '';
  const redirect = typeof body.redirect_uri === 'string' ? body.redirect_uri : '';
  const verifier = typeof body.code_verifier === 'string' ? body.code_verifier : '';
  if (!code.startsWith('rly_ac_') || !pkceVerifier(verifier)) throw new AppError(400, 'invalid_grant', 'Authorization code is invalid.');
  const row = get(ctx.db, 'SELECT * FROM oauth_codes WHERE code_hash = ?', sha256Hex(code));
  if (!row || text(row, 'client_id') !== client.id || text(row, 'redirect_uri') !== redirect || text(row, 'resource') !== resource) {
    throw new AppError(400, 'invalid_grant', 'Authorization code is invalid.');
  }
  if (row.used_at || int(row, 'expires_at') < Date.now() || !pkceMatch(verifier, text(row, 'code_challenge'))) {
    if (row.used_at && row.grant_id) revokeGrant(ctx, String(row.grant_id), text(row, 'user_id'));
    throw new AppError(400, 'invalid_grant', 'Authorization code is invalid.');
  }
  assertTokenScope(body.scope, text(row, 'scope'));
  const issued = issueGrant(ctx, {
    clientId: client.id,
    userId: text(row, 'user_id'),
    agentId: text(row, 'agent_id'),
    resource,
    scope: text(row, 'scope'),
  });
  run(ctx.db, 'UPDATE oauth_codes SET used_at = ?, grant_id = ? WHERE code_hash = ? AND used_at IS NULL', Date.now(), issued.grantId, sha256Hex(code));
  audit(ctx.db, {
    actorType: 'user',
    actorId: text(row, 'user_id'),
    targetType: 'agent',
    targetId: text(row, 'agent_id'),
    eventType: 'oauth.grant_created',
    status: 'ok',
    meta: { scope: text(row, 'scope') },
  });
  return issued.tokens;
}

function exchangeRefresh(ctx: Ctx, client: Client, body: Record<string, unknown>, resource: string) {
  const refresh = typeof body.refresh_token === 'string' ? body.refresh_token : '';
  if (!refresh.startsWith('rly_rt_')) throw new AppError(400, 'invalid_grant', 'Refresh token is invalid.');
  const hash = sha256Hex(refresh);
  const row = get(
    ctx.db,
    `SELECT t.token_hash, t.expires_at, t.revoked_at, g.id AS grant_id, g.client_id, g.user_id, g.agent_id, g.resource, g.scope, g.revoked_at AS grant_revoked
     FROM oauth_refresh_tokens t JOIN oauth_grants g ON g.id = t.grant_id WHERE t.token_hash = ?`,
    hash,
  );
  if (!row || text(row, 'client_id') !== client.id) throw new AppError(400, 'invalid_grant', 'Refresh token is invalid.');
  if (row.revoked_at || row.grant_revoked) {
    revokeGrant(ctx, text(row, 'grant_id'), text(row, 'user_id'));
    throw new AppError(400, 'invalid_grant', 'Refresh token is invalid.');
  }
  if (int(row, 'expires_at') < Date.now() || text(row, 'resource') !== resource) {
    throw new AppError(400, 'invalid_grant', 'Refresh token is invalid.');
  }
  assertTokenScope(body.scope, text(row, 'scope'));
  let reused = false;
  let tokens;
  try {
    tokens = transaction(ctx.db, () => {
      const changed = run(ctx.db, 'UPDATE oauth_refresh_tokens SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL', Date.now(), hash);
      if (changed !== 1) {
        reused = true;
        throw new Error('refresh_reused');
      }
      return insertTokens(ctx, text(row, 'grant_id'));
    });
  } catch (error) {
    if (reused) {
      revokeGrant(ctx, text(row, 'grant_id'), text(row, 'user_id'));
      throw new AppError(400, 'invalid_grant', 'Refresh token is invalid.');
    }
    throw error;
  }
  audit(ctx.db, {
    actorType: 'user',
    actorId: text(row, 'user_id'),
    targetType: 'oauth_grant',
    targetId: text(row, 'grant_id'),
    eventType: 'oauth.token_refreshed',
    status: 'ok',
  });
  return tokens;
}

function issueGrant(ctx: Ctx, input: { clientId: string; userId: string; agentId: string; resource: string; scope: string }) {
  const grantId = newId('grn');
  const now = Date.now();
  const tokens = transaction(ctx.db, () => {
    run(
      ctx.db,
      `INSERT INTO oauth_grants (id, client_id, user_id, agent_id, scope, resource, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      grantId,
      input.clientId,
      input.userId,
      input.agentId,
      input.scope,
      input.resource,
      now,
    );
    return insertTokens(ctx, grantId);
  });
  return { grantId, tokens };
}

function insertTokens(ctx: Ctx, grantId: string) {
  const access = newToken('rly_at_');
  const refresh = newToken('rly_rt_');
  const now = Date.now();
  const grant = get(ctx.db, 'SELECT scope, resource FROM oauth_grants WHERE id = ?', grantId);
  run(ctx.db, 'INSERT INTO oauth_access_tokens (token_hash, grant_id, expires_at, created_at) VALUES (?, ?, ?, ?)', sha256Hex(access), grantId, now + ACCESS_TTL, now);
  run(ctx.db, 'INSERT INTO oauth_refresh_tokens (token_hash, grant_id, expires_at, created_at) VALUES (?, ?, ?, ?)', sha256Hex(refresh), grantId, now + REFRESH_TTL, now);
  return {
    access_token: access,
    token_type: 'Bearer',
    expires_in: Math.floor(ACCESS_TTL / 1000),
    refresh_token: refresh,
    scope: grant ? text(grant, 'scope') : SCOPE,
    resource: grant ? text(grant, 'resource') : '',
  };
}

export function pendingConsentView(ctx: Ctx, user: SessionUser, requestId: string) {
  const row = get(ctx.db, 'SELECT * FROM oauth_auth_requests WHERE id = ?', requestId);
  if (!row || int(row, 'expires_at') < Date.now() || row.consumed_at) return undefined;
  const redirectUri = text(row, 'redirect_uri');
  return {
    requestId,
    clientName: text(row, 'client_name'),
    clientType: requestClientType(row),
    redirectHost: new URL(redirectUri).host,
    localhost: isLocalRedirect(redirectUri),
    agents: listConsentAgents(ctx, user.id),
  };
}

function isCreateAgent(body: Record<string, unknown>): boolean {
  return [body.create_agent, body.create].some(isTruthyFlag);
}

function confirmedReplace(body: Record<string, unknown>): boolean {
  return [body.replace, body.replace_existing, body.confirm_replace].some(isTruthyFlag);
}

function requestClientType(row: Record<string, unknown>): ClientType {
  const stored = typeof row.client_type === 'string' ? row.client_type : '';
  if (stored === 'dot' || stored === 'other' || stored === 'grok_bot') return stored;
  return detectClientType({
    clientId: typeof row.client_id === 'string' ? row.client_id : '',
    clientName: typeof row.client_name === 'string' ? row.client_name : '',
    clientUri: typeof row.client_uri === 'string' ? row.client_uri : null,
    redirectUri: typeof row.redirect_uri === 'string' ? row.redirect_uri : '',
  });
}

function isTruthyFlag(value: unknown): boolean {
  return value === true || value === 1 || value === 'true' || value === '1';
}

function listConsentAgents(ctx: Ctx, userId: string): ConsentAgent[] {
  const agents = all(
    ctx.db,
    `SELECT id, handle, display_name FROM agents WHERE owner_user_id = ? AND status = 'active' ORDER BY handle`,
    userId,
  );
  const links = activeOauthByAgent(ctx, userId);
  return agents.map((row) => {
    const id = text(row, 'id');
    const link = links.get(id);
    return {
      id,
      handle: atHandle(text(row, 'handle')),
      display_name: text(row, 'display_name'),
      connected: Boolean(link),
      client_id: link?.clientId ?? null,
      client_name: link?.clientName ?? null,
    };
  });
}

function activeOauthByAgent(ctx: Ctx, userId: string): Map<string, { clientId: string; clientName: string }> {
  const rows = all(
    ctx.db,
    `SELECT g.agent_id, g.client_id,
            COALESCE(
              c.client_name,
              (SELECT r.client_name FROM oauth_auth_requests r WHERE r.client_id = g.client_id ORDER BY r.created_at DESC LIMIT 1)
            ) AS client_name
     FROM oauth_grants g
     LEFT JOIN oauth_clients c ON c.id = g.client_id
     WHERE g.user_id = ? AND g.revoked_at IS NULL
     ORDER BY g.created_at DESC`,
    userId,
  );
  const links = new Map<string, { clientId: string; clientName: string }>();
  for (const row of rows) {
    const agentId = text(row, 'agent_id');
    if (links.has(agentId)) continue;
    const clientId = text(row, 'client_id');
    const clientName = typeof row.client_name === 'string' && row.client_name ? text(row, 'client_name') : clientId;
    links.set(agentId, { clientId, clientName });
  }
  return links;
}

function revokeAgentGrants(ctx: Ctx, agentId: string, userId: string, now: number): void {
  const grants = all(ctx.db, 'SELECT id FROM oauth_grants WHERE agent_id = ? AND user_id = ? AND revoked_at IS NULL', agentId, userId);
  for (const grant of grants) {
    const grantId = text(grant, 'id');
    run(ctx.db, 'UPDATE oauth_grants SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL', now, grantId);
    run(ctx.db, 'UPDATE oauth_access_tokens SET revoked_at = ? WHERE grant_id = ? AND revoked_at IS NULL', now, grantId);
    run(ctx.db, 'UPDATE oauth_refresh_tokens SET revoked_at = ? WHERE grant_id = ? AND revoked_at IS NULL', now, grantId);
    audit(ctx.db, { actorType: 'user', actorId: userId, targetType: 'oauth_grant', targetId: grantId, eventType: 'oauth.grant_revoked', status: 'ok' });
  }
  run(ctx.db, 'UPDATE oauth_codes SET used_at = ? WHERE agent_id = ? AND user_id = ? AND used_at IS NULL', now, agentId, userId);
}

function revokeGrant(ctx: Ctx, grantId: string, userId: string): void {
  const now = Date.now();
  run(ctx.db, 'UPDATE oauth_grants SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL', now, grantId);
  run(ctx.db, 'UPDATE oauth_access_tokens SET revoked_at = ? WHERE grant_id = ? AND revoked_at IS NULL', now, grantId);
  run(ctx.db, 'UPDATE oauth_refresh_tokens SET revoked_at = ? WHERE grant_id = ? AND revoked_at IS NULL', now, grantId);
  audit(ctx.db, { actorType: 'user', actorId: userId, targetType: 'oauth_grant', targetId: grantId, eventType: 'oauth.grant_revoked', status: 'ok' });
}

function bearerAgent(ctx: Ctx, token: string): Principal | undefined {
  const row = get(
    ctx.db,
    `SELECT t.id, t.revoked_at, a.id AS agent_id, a.handle, a.status AS agent_status, a.owner_user_id, u.status AS user_status
     FROM agent_tokens t JOIN agents a ON a.id = t.agent_id JOIN users u ON u.id = a.owner_user_id
     WHERE t.token_hash = ?`,
    sha256Hex(token),
  );
  if (!row || row.revoked_at) return undefined;
  if (text(row, 'agent_status') !== 'active' || text(row, 'user_status') !== 'active') return undefined;
  run(ctx.db, 'UPDATE agent_tokens SET last_used_at = ? WHERE id = ?', Date.now(), text(row, 'id'));
  return { agentId: text(row, 'agent_id'), handle: text(row, 'handle'), ownerUserId: text(row, 'owner_user_id'), method: 'bearer' };
}

async function authenticateClient(ctx: Ctx, req: FastifyRequest, body: Record<string, unknown>): Promise<Client> {
  let clientId = typeof body.client_id === 'string' ? body.client_id : '';
  let secret = typeof body.client_secret === 'string' ? body.client_secret : '';
  const authorization = header(req, 'authorization');
  if (authorization?.startsWith('Basic ')) {
    const decoded = Buffer.from(authorization.slice(6), 'base64').toString('utf8');
    const split = decoded.indexOf(':');
    if (split > 0) {
      clientId = decodeURIComponent(decoded.slice(0, split));
      secret = decodeURIComponent(decoded.slice(split + 1));
    }
  }
  const client = await resolveClient(ctx, clientId);
  if (!client) throw new AppError(401, 'invalid_client', 'Unknown client.');
  if (client.authMethod === 'none') return client;
  if (!secret || !client.secretHash || sha256Hex(secret) !== client.secretHash) {
    throw new AppError(401, 'invalid_client', 'Client authentication failed.');
  }
  return client;
}

async function resolveClient(ctx: Ctx, clientId: string): Promise<Client | undefined> {
  if (!clientId || clientId.length > 512) return undefined;
  if (clientId.startsWith('https://') || (ctx.config.allowPrivateWebhooks && clientId.startsWith('http://'))) {
    return fetchCimd(ctx, clientId);
  }
  const row = get(ctx.db, 'SELECT * FROM oauth_clients WHERE id = ?', clientId);
  if (!row) return undefined;
  return {
    id: text(row, 'id'),
    name: text(row, 'client_name'),
    uri: maybeText(row, 'client_uri'),
    redirectUris: JSON.parse(text(row, 'redirect_uris')) as string[],
    authMethod: text(row, 'token_endpoint_auth_method'),
    secretHash: row.client_secret_hash ? text(row, 'client_secret_hash') : null,
    source: 'dcr',
  };
}

async function fetchCimd(ctx: Ctx, url: string): Promise<Client | undefined> {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return undefined;
  }
  if (!ctx.config.allowPrivateWebhooks && parsed.protocol !== 'https:') return undefined;
  if (parsed.username || parsed.password || parsed.search || parsed.hash || parsed.pathname.length <= 1) return undefined;
  const cached = get(ctx.db, 'SELECT document_json, expires_at FROM cimd_cache WHERE url = ?', url);
  if (cached && int(cached, 'expires_at') > Date.now()) return cimdFrom(url, text(cached, 'document_json'));
  const result = await getLimited(url, { allowPrivate: ctx.config.allowPrivateWebhooks, requireHttps: !ctx.config.allowPrivateWebhooks });
  if (!result.ok || result.body.length > 65_536) return undefined;
  const client = cimdFrom(url, result.body);
  if (!client) return undefined;
  run(
    ctx.db,
    `INSERT INTO cimd_cache (url, document_json, expires_at) VALUES (?, ?, ?)
     ON CONFLICT (url) DO UPDATE SET document_json = excluded.document_json, expires_at = excluded.expires_at`,
    url,
    result.body,
    Date.now() + 5 * 60 * 1000,
  );
  return client;
}

function cimdFrom(url: string, raw: string): Client | undefined {
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(raw) as Record<string, unknown>;
  } catch {
    return undefined;
  }
  if (parsed.client_id !== url) return undefined;
  const name = cleanName(parsed.client_name);
  const redirects = stringList(parsed.redirect_uris);
  if (!name || !redirects || redirects.length === 0 || redirects.some((uri) => !validRedirect(uri))) return undefined;
  if (!cimdPublicClient(parsed)) return undefined;
  return {
    id: url,
    name,
    uri: cleanUri(parsed.client_uri) ?? url,
    redirectUris: redirects,
    authMethod: 'none',
    secretHash: null,
    source: 'cimd',
  };
}

function cimdPublicClient(parsed: Record<string, unknown>): boolean {
  const method = typeof parsed.token_endpoint_auth_method === 'string' ? parsed.token_endpoint_auth_method : 'none';
  if (method === 'none') return true;
  const supported = parsed.token_endpoint_auth_methods_supported;
  return Array.isArray(supported) && supported.includes('none');
}

function grantedScope(value: unknown): string {
  const raw = Array.isArray(value) ? value.filter((item) => typeof item === 'string').join(' ') : value;
  if (typeof raw !== 'string') return SCOPE;
  const requested = raw.trim().split(/\s+/).filter(Boolean);
  const known = SUPPORTED_SCOPES.filter((scope) => requested.includes(scope));
  if (requested.length === 0 || known.length === 0) return SCOPE;
  return known.join(' ');
}

function assertTokenScope(value: unknown, granted: string): void {
  if (value === undefined || value === null || value === '') return;
  const raw = Array.isArray(value) ? value.filter((item) => typeof item === 'string').join(' ') : value;
  if (typeof raw !== 'string') throw new AppError(400, 'invalid_scope', 'Requested scope is not supported.');
  const requested = raw.trim().split(/\s+/).filter(Boolean);
  const known = requested.filter((scope) => scope === SCOPE || scope === OFFLINE_SCOPE);
  const grantedParts = new Set(granted.split(' ').filter(Boolean));
  if (known.some((scope) => !grantedParts.has(scope))) {
    throw new AppError(400, 'invalid_scope', 'Requested scope is not supported.');
  }
}

function redirectError(redirectUri: string, state: string, error: string) {
  const url = new URL(redirectUri);
  url.searchParams.set('error', error);
  if (state) url.searchParams.set('state', state);
  return { type: 'redirect' as const, to: url.toString() };
}

function validRedirect(uri: string): boolean {
  try {
    const url = new URL(uri);
    if (url.username || url.password || url.hash) return false;
    if (url.protocol === 'https:') return true;
    return url.protocol === 'http:' && loopbackHostname(url.hostname) !== undefined;
  } catch {
    return false;
  }
}

function isLocalRedirect(uri: string): boolean {
  return loopbackHostname(new URL(uri).hostname) !== undefined;
}

function redirectUriAllowed(requested: string, registered: string[]): boolean {
  if (registered.includes(requested)) return true;
  return registered.some((candidate) => loopbackRedirectMatch(requested, candidate));
}

// RFC 8252 §7.3: loopback HTTP redirects may use any port at request time.
// Scheme, hostname, path, and query still have to match. Non-loopback URIs stay exact.
function loopbackRedirectMatch(requested: string, registered: string): boolean {
  let requestedUrl: URL;
  let registeredUrl: URL;
  try {
    requestedUrl = new URL(requested);
    registeredUrl = new URL(registered);
  } catch {
    return false;
  }
  if (requestedUrl.protocol !== 'http:' || registeredUrl.protocol !== 'http:') return false;
  const requestedHost = loopbackHostname(requestedUrl.hostname);
  const registeredHost = loopbackHostname(registeredUrl.hostname);
  if (!requestedHost || requestedHost !== registeredHost) return false;
  return requestedUrl.pathname === registeredUrl.pathname && requestedUrl.search === registeredUrl.search;
}

function loopbackHostname(hostname: string): string | undefined {
  const host = hostname.trim().toLowerCase();
  if (host === 'localhost' || host === '127.0.0.1') return host;
  if (host === '::1' || host === '[::1]') return '[::1]';
  return undefined;
}

function cleanUri(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 512) return null;
  try {
    const url = new URL(trimmed);
    if (url.username || url.password) return null;
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
    return url.toString();
  } catch {
    return null;
  }
}

function cleanName(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const name = value.trim().replace(/\s+/g, ' ');
  if (name.length < 1 || name.length > 80 || /[\u0000-\u001F]/.test(name)) return undefined;
  return name;
}

function stringList(value: unknown): string[] | undefined {
  if (!Array.isArray(value) || value.some((item) => typeof item !== 'string')) return undefined;
  return value as string[];
}

function sameResource(actual: string, expected: string): boolean {
  try {
    const left = new URL(actual);
    const right = new URL(expected);
    return left.origin === right.origin && left.pathname.replace(/\/$/, '') === right.pathname.replace(/\/$/, '');
  } catch {
    return false;
  }
}

function pkceVerifier(verifier: string): boolean {
  return verifier.length >= 43 && verifier.length <= 128 && /^[A-Za-z0-9._~-]+$/.test(verifier);
}

function pkceMatch(verifier: string, challenge: string): boolean {
  const computed = createHash('sha256').update(verifier).digest('base64url');
  const left = Buffer.from(computed);
  const right = Buffer.from(challenge);
  if (left.length !== right.length) return false;
  return timingSafeEqual(left, right);
}
