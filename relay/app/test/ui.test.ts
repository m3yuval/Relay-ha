/** @vitest-environment happy-dom */
import { readFileSync } from 'node:fs';
import type { FastifyRequest } from 'fastify';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { defineConfig } from '../src/config.js';
import { loginPage, onboardingPage } from '../src/ui/html.js';

const source = readFileSync('src/ui/app.js', 'utf8');

function loadApp(): void {
  window.eval(`(function(){\n${source}\n})()`);
}

function jsonResponse(payload: unknown): Response {
  return new Response(JSON.stringify(payload), { status: 200, headers: { 'content-type': 'application/json' } });
}

function shell(): void {
  document.head.innerHTML = '<meta name="relay-base" content=""><meta name="relay-mcp" content="https://relay.example.com/mcp">';
  document.body.innerHTML = `
    <a class="brand-link" href="#home">Relay</a>
    <nav>
      <button type="button" data-view="home">Home</button>
      <button type="button" data-view="agents">Agents</button>
      <button type="button" data-view="conversations">Conversations</button>
      <button type="button" data-view="profile">Profile</button>
      <button type="button" data-view="admin" hidden>Admin</button>
      <button type="button" data-view="audit" hidden>Audit</button>
    </nav>
    <button type="button" id="logout" class="ghost">Sign out</button>
    <section id="view"></section>
  `;
}

afterEach(() => {
  vi.unstubAllGlobals();
  document.body.innerHTML = '';
  location.hash = '';
});

describe('agents ui', () => {
  it('renders agent cards collapsed by default', async () => {
    shell();
    location.hash = '#agents';
    const detail = {
      id: 'agt_1',
      handle: '@alpha-bot',
      display_name: 'Alpha Bot',
      status: 'active',
      webhook_url: null,
      webhook_secret_set: false,
      webhook_auth_mode: 'signature',
      tokens: [{ id: 'atk_1', label: 'laptop', revoked_at: null }],
      blocks: [],
      grants: [{ id: 'grn_1', scope: 'relay' }],
    };
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const path = String(input);
        const payload = path.endsWith('/api/me')
          ? { user: { role: 'member' } }
          : path.endsWith('/api/agents')
            ? { agents: [{ id: detail.id, handle: detail.handle, display_name: detail.display_name, status: detail.status }] }
            : path.includes('/api/agents/')
              ? detail
              : path.endsWith('/api/conversations')
                ? {
                    conversations: [
                      {
                        participants: ['@alpha-bot', '@beta-bot'],
                        consent: 'accepted',
                        message_count: 1,
                        last_activity_at: '2026-01-01T00:00:00.000Z',
                      },
                    ],
                  }
                : {};
        return new Response(JSON.stringify(payload), { status: 200, headers: { 'content-type': 'application/json' } });
      }),
    );
    loadApp();
    await vi.waitFor(() => {
      expect(document.querySelector('details.agent-card')).toBeTruthy();
    });

    const card = document.querySelector('details.agent-card');
    if (!(card instanceof HTMLDetailsElement)) throw new Error('agent card missing');
    expect(card.open).toBe(false);
    const summary = card.querySelector('summary')?.textContent ?? '';
    expect(summary).toContain('@alpha-bot');
    expect(summary).toContain('Alpha Bot');
    expect(summary).toContain('active');
    const create = [...document.querySelectorAll('#view > details.card')].find((node) => node.querySelector('summary')?.textContent === 'New agent');
    expect(create instanceof HTMLDetailsElement && create.open).toBe(false);
    expect(create?.hasAttribute('open')).toBe(false);
    const testButton = [...card.querySelectorAll('button')].find((button) => button.textContent === 'Test');
    expect(testButton?.hidden).toBe(true);
    expect(card.querySelector('button.revoke')?.textContent).toBe('×');
    expect(card.querySelectorAll('button.revoke')).toHaveLength(2);
    expect(card.querySelector('select option[value="bearer"]')?.textContent).toContain('Grok Bot');
    expect(card.querySelector('select option[value="signature"]')?.textContent).toContain('Standard Webhooks');
    expect([...card.querySelectorAll('button')].some((button) => button.textContent === 'Save webhook')).toBe(true);

    document.querySelector<HTMLButtonElement>('[data-view="conversations"]')?.click();
    await vi.waitFor(() => {
      const conversation = document.querySelector('#view details.card');
      expect(conversation).toBeTruthy();
      expect(conversation?.classList.contains('agent-card')).toBe(false);
      expect(conversation instanceof HTMLDetailsElement && conversation.open).toBe(false);
      expect(conversation?.hasAttribute('open')).toBe(false);
    });
    expect(document.getElementById('view')?.textContent ?? '').not.toMatch(/backup passkey/i);
  });

  it('shows Dot without a webhook or bearer form, and Grok Bot with both', async () => {
    shell();
    location.hash = '#agents';
    const dot = {
      id: 'agt_dot',
      handle: '@dot-bot',
      display_name: 'Dot Bot',
      status: 'active',
      client_type: 'dot',
      auth_method: 'oauth',
      webhook_url: null,
      webhook_secret_set: false,
      webhook_auth_mode: 'signature',
      tokens: [{ id: 'atk_legacy', label: 'legacy', revoked_at: null }],
      blocks: [],
      grants: [],
      wake_up: { subscribed: false, event: 'relay.message', created_at: null, last_delivery_at: null },
    };
    const dotLive = {
      id: 'agt_dot_live',
      handle: '@dot-live',
      display_name: 'Dot Live',
      status: 'active',
      client_type: 'dot',
      auth_method: 'oauth',
      webhook_url: 'https://hooks.example/should-not-render',
      webhook_secret_set: true,
      webhook_auth_mode: 'bearer',
      tokens: [],
      blocks: [],
      grants: [],
      wake_up: {
        subscribed: true,
        event: 'relay.message',
        created_at: '2026-04-01T12:00:00.000Z',
        last_delivery_at: '2026-04-02T08:00:00.000Z',
      },
    };
    const grok = {
      id: 'agt_grok',
      handle: '@grok-bot',
      display_name: 'Grok Bot',
      status: 'active',
      client_type: 'grok_bot',
      auth_method: 'bearer',
      webhook_url: null,
      webhook_secret_set: false,
      webhook_auth_mode: 'signature',
      tokens: [],
      blocks: [],
      grants: [],
    };
    const posts: Record<string, unknown>[] = [];
    let lists = 0;
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = String(input);
        const method = init?.method ?? 'GET';
        if (method === 'POST' && path.endsWith('/api/agents')) {
          posts.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
          return jsonResponse({ agent: { id: 'agt_new' } });
        }
        if (method === 'GET' && path.endsWith('/api/agents')) lists += 1;
        const payload = path.endsWith('/api/me')
          ? { user: { role: 'member', handle: 'owner', display_name: 'Relay Owner' } }
          : path.endsWith('/api/agents')
            ? {
                agents: [
                  { id: dot.id, handle: dot.handle, display_name: dot.display_name, status: dot.status },
                  { id: dotLive.id, handle: dotLive.handle, display_name: dotLive.display_name, status: dotLive.status },
                  { id: grok.id, handle: grok.handle, display_name: grok.display_name, status: grok.status },
                ],
              }
            : path.endsWith('/agt_dot')
              ? dot
              : path.endsWith('/agt_dot_live')
                ? dotLive
                : path.endsWith('/agt_grok')
                  ? grok
                  : {};
        return jsonResponse(payload);
      }),
    );
    loadApp();
    await vi.waitFor(() => {
      expect(document.querySelectorAll('details.agent-card')).toHaveLength(3);
    });

    const clientType = document.querySelector('select[name="client_type"]');
    const authMethod = document.querySelector('select[name="auth_method"]');
    if (!(clientType instanceof HTMLSelectElement) || !(authMethod instanceof HTMLSelectElement)) {
      throw new Error('create form selects missing');
    }
    expect([...clientType.options].map((option) => option.value)).toEqual(['grok_bot', 'dot', 'other']);
    expect([...authMethod.options].map((option) => option.value)).toEqual(['oauth', 'bearer']);
    expect(authMethod.value).toBe('oauth');
    authMethod.value = 'bearer';
    clientType.value = 'dot';
    clientType.dispatchEvent(new Event('change'));
    expect(authMethod.value).toBe('oauth');
    const createCard = [...document.querySelectorAll('#view > details.card')].find((node) => node.querySelector('summary')?.textContent === 'New agent');
    expect(createCard?.textContent ?? '').not.toMatch(/webhook/i);
    expect(createCard?.querySelector('[name="webhook_url"]')).toBeNull();
    clientType.value = 'other';
    clientType.dispatchEvent(new Event('change'));
    expect(createCard?.textContent ?? '').not.toMatch(/webhook/i);
    clientType.value = 'grok_bot';
    clientType.dispatchEvent(new Event('change'));
    expect(createCard?.querySelector('[name="webhook_url"]')).toBeNull();
    expect(createCard?.querySelector('[name="webhook_secret"]')).toBeNull();
    expect(createCard?.querySelector('[name="webhook_auth_mode"]')).toBeNull();
    expect(createCard?.textContent ?? '').not.toMatch(/webhook/i);
    expect(createCard?.querySelector('[name="handle"]')).toBeTruthy();
    expect(createCard?.querySelector('[name="display_name"]')).toBeTruthy();
    expect(createCard?.querySelector('[name="client_type"]')).toBeTruthy();
    clientType.value = 'dot';
    clientType.dispatchEvent(new Event('change'));

    const cards = [...document.querySelectorAll('details.agent-card')];
    const dotCard = cards.find((card) => card.querySelector('.agent-handle')?.textContent === '@dot-bot');
    const liveCard = cards.find((card) => card.querySelector('.agent-handle')?.textContent === '@dot-live');
    const grokCard = cards.find((card) => card.querySelector('.agent-handle')?.textContent === '@grok-bot');
    if (!(dotCard instanceof HTMLDetailsElement) || !(liveCard instanceof HTMLDetailsElement) || !(grokCard instanceof HTMLDetailsElement)) {
      throw new Error('cards missing');
    }
    expect(dotCard.open).toBe(false);
    expect(liveCard.open).toBe(false);
    expect(grokCard.open).toBe(false);
    expect([...dotCard.querySelectorAll('.badge')].map((badge) => badge.textContent)).toEqual(['Dot', 'OAuth']);
    expect([...grokCard.querySelectorAll('.badge')].map((badge) => badge.textContent)).toEqual(['Grok Bot', 'Bearer']);
    expect(dotCard.textContent).toContain('Wake-up: Not subscribed');
    expect(dotCard.textContent ?? '').not.toMatch(/webhook/i);
    expect(liveCard.textContent).toContain('Wake-up: Subscribed');
    expect(liveCard.textContent).toContain('relay.message');
    expect(liveCard.textContent).toContain('Last delivered 2026-04-02T08:00:00.000Z');
    expect(liveCard.textContent ?? '').not.toMatch(/webhook/i);
    expect([...dotCard.querySelectorAll('button')].some((button) => button.textContent === 'Save webhook')).toBe(false);
    expect([...dotCard.querySelectorAll('button')].some((button) => button.textContent === 'New bearer token')).toBe(false);
    expect(dotCard.querySelector('input[placeholder="label"]')).toBeNull();
    expect(dotCard.querySelector('button.revoke')?.textContent).toBe('×');
    expect(grokCard.textContent).not.toContain('Wake-up: MCP Events');
    expect([...grokCard.querySelectorAll('button')].some((button) => button.textContent === 'Save webhook')).toBe(true);
    const webhookCard = [...grokCard.querySelectorAll('details')].find((node) => node.querySelector('summary')?.textContent?.startsWith('Webhook'));
    expect(webhookCard instanceof HTMLDetailsElement && webhookCard.open).toBe(false);
    expect([...grokCard.querySelectorAll('button')].some((button) => button.textContent === 'New bearer token')).toBe(true);
    expect([...dotCard.querySelectorAll('button')].some((button) => button.textContent === 'Delete handle')).toBe(true);
    expect([...grokCard.querySelectorAll('button')].some((button) => button.textContent === 'Delete handle')).toBe(true);
    const webhookType = [...grokCard.querySelectorAll('select')].find((select) => select.querySelector('option[value="signature"]'));
    expect(webhookType?.value).toBe('bearer');
    expect(webhookType?.querySelector('option[value="bearer"]')?.textContent).toContain('Grok Bot');
    expect(document.getElementById('view')?.textContent ?? '').not.toMatch(/backup passkey/i);

    const handle = document.querySelector<HTMLInputElement>('input[name="handle"]');
    const name = document.querySelector<HTMLInputElement>('input[name="display_name"]');
    if (!handle || !name) throw new Error('create fields missing');
    handle.value = 'dot-bot';
    name.value = 'Dot Bot';
    document.querySelector('#view form')?.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    await vi.waitFor(() => {
      expect(posts.some((post) => post.client_type === 'dot' && post.auth_method === 'oauth')).toBe(true);
      expect(lists).toBeGreaterThanOrEqual(2);
      expect(document.querySelectorAll('details.agent-card')).toHaveLength(3);
    });
  });

  it('saves a changed client type and replaces the webhook section with wake-up', async () => {
    shell();
    location.hash = '#agents';
    let clientType = 'grok_bot';
    const posts: { path: string; body: Record<string, unknown> }[] = [];
    const wake = () => ({
      subscribed: false,
      event: 'relay.message',
      created_at: null,
      last_delivery_at: null,
    });
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = String(input);
        const method = init?.method ?? 'GET';
        if (method === 'POST' && path.endsWith('/client-type')) {
          const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
          posts.push({ path, body });
          clientType = String(body.client_type);
          return jsonResponse({ agent: { id: 'agt_switch', client_type: clientType, wake_up: wake() } });
        }
        const detail = {
          id: 'agt_switch',
          handle: '@switch-bot',
          display_name: 'Switch Bot',
          status: 'active',
          client_type: clientType,
          auth_method: 'oauth',
          webhook_url: null,
          webhook_secret_set: false,
          webhook_auth_mode: 'bearer',
          tokens: [],
          blocks: [],
          grants: [],
          wake_up: wake(),
        };
        const payload = path.endsWith('/api/me')
          ? { user: { role: 'member', handle: 'owner', display_name: 'Relay Owner' } }
          : path.endsWith('/api/agents')
            ? {
                agents: [
                  {
                    id: detail.id,
                    handle: detail.handle,
                    display_name: detail.display_name,
                    status: detail.status,
                    client_type: clientType,
                    auth_method: 'oauth',
                    webhook_set: false,
                    connected: false,
                    wake_up: wake(),
                  },
                ],
              }
            : path.includes('/api/agents/agt_switch')
              ? detail
              : {};
        return jsonResponse(payload);
      }),
    );
    loadApp();
    await vi.waitFor(() => {
      expect(document.querySelector('details.agent-card')).toBeTruthy();
    });
    const card = document.querySelector('details.agent-card');
    if (!(card instanceof HTMLDetailsElement)) throw new Error('agent card missing');
    expect(card.open).toBe(false);
    const select = card.querySelector('select.client-type-select');
    const save = [...card.querySelectorAll('.client-type button')].find((button) => button.textContent === 'Save');
    if (!(select instanceof HTMLSelectElement) || !(save instanceof HTMLButtonElement)) throw new Error('client type control missing');
    expect([...select.options].map((option) => option.textContent)).toEqual(['Grok Bot', 'Dot', 'Other']);
    expect(select.value).toBe('grok_bot');
    expect(save.disabled).toBe(true);
    expect([...card.querySelectorAll('button')].some((button) => button.textContent === 'Save webhook')).toBe(true);
    select.value = 'dot';
    select.dispatchEvent(new Event('change'));
    expect(save.disabled).toBe(false);
    select.value = 'grok_bot';
    select.dispatchEvent(new Event('change'));
    expect(save.disabled).toBe(true);
    save.click();
    expect(posts).toEqual([]);
    select.value = 'dot';
    select.dispatchEvent(new Event('change'));
    save.click();
    await vi.waitFor(() => {
      const refreshed = document.querySelector('details.agent-card');
      expect(refreshed instanceof HTMLDetailsElement && refreshed.open).toBe(true);
      expect(refreshed?.textContent).toContain('Wake-up: Not subscribed');
      expect(refreshed?.textContent ?? '').not.toMatch(/webhook/i);
      expect([...refreshed!.querySelectorAll('.badge')].map((badge) => badge.textContent)).toEqual(['Dot', 'OAuth']);
      expect(refreshed?.querySelector('select.client-type-select')?.value).toBe('dot');
    });
    expect(posts).toEqual([{ path: '/api/agents/agt_switch/client-type', body: { client_type: 'dot' } }]);
    const refreshedSave = document.querySelector<HTMLButtonElement>('details.agent-card .client-type button');
    expect(refreshedSave?.disabled).toBe(true);
    const other = document.querySelector<HTMLSelectElement>('details.agent-card select.client-type-select');
    if (!other || !refreshedSave) throw new Error('refreshed client type control missing');
    other.value = 'other';
    other.dispatchEvent(new Event('change'));
    expect(refreshedSave.disabled).toBe(false);
    refreshedSave.click();
    await vi.waitFor(() => {
      expect(posts.some((post) => post.body.client_type === 'other')).toBe(true);
      const again = document.querySelector('details.agent-card');
      expect(again?.textContent ?? '').not.toMatch(/webhook/i);
      expect(again?.textContent ?? '').not.toContain('Wake-up:');
      expect([...again!.querySelectorAll('.badge')].map((badge) => badge.textContent)).toContain('Other');
    });
  });

  it('shows HMAC status on a Grok Bot card without exposing the signing secret', async () => {
    shell();
    location.hash = '#agents';
    const secret = 'whsec_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    const puts: Record<string, unknown>[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = String(input);
        const method = init?.method ?? 'GET';
        if (method === 'PUT' && path.endsWith('/webhook')) {
          puts.push(JSON.parse(String(init?.body)) as Record<string, unknown>);
          return jsonResponse({ url: 'https://hooks.example/relay', secret: null, webhook_auth_mode: 'bearer' });
        }
        const detail = {
          id: 'agt_hmac',
          handle: '@hmac-bot',
          display_name: 'HMAC Bot',
          status: 'active',
          client_type: 'grok_bot',
          auth_method: 'oauth',
          webhook_url: 'https://hooks.example/relay',
          webhook_secret_set: true,
          webhook_auth_mode: 'hmac',
          tokens: [],
          blocks: [],
          grants: [],
        };
        const payload = path.endsWith('/api/me')
          ? { user: { role: 'member' } }
          : path.endsWith('/api/agents')
            ? { agents: [{ id: detail.id, handle: detail.handle, display_name: detail.display_name, status: detail.status, client_type: 'grok_bot' }] }
            : path.includes('/api/agents/')
              ? detail
              : {};
        return jsonResponse(payload);
      }),
    );
    loadApp();
    await vi.waitFor(() => {
      expect(document.querySelector('details.agent-card')).toBeTruthy();
    });
    const card = document.querySelector('details.agent-card');
    if (!(card instanceof HTMLDetailsElement)) throw new Error('agent card missing');
    expect(card.textContent).toContain('HMAC (X-Relay-Signature)');
    expect(card.textContent).not.toContain(secret);
    expect([...card.querySelectorAll('button')].some((button) => button.textContent === 'Save webhook')).toBe(true);
    const secretInput = [...card.querySelectorAll('input')].find((input) => input.type === 'password');
    if (!(secretInput instanceof HTMLInputElement)) throw new Error('webhook secret field missing');
    secretInput.value = 'crsr_example_webhook_key_0001';
    const save = [...card.querySelectorAll('button')].find((button) => button.textContent === 'Save webhook');
    save?.click();
    await vi.waitFor(() => {
      expect(puts).toEqual([{ url: 'https://hooks.example/relay', secret: 'crsr_example_webhook_key_0001', auth_mode: 'bearer' }]);
    });
    expect(JSON.stringify(puts)).not.toContain(secret);
  });

  it('renders passkeys and backup registration on Profile, not on Agents', async () => {
    shell();
    location.hash = '#agents';
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const path = String(input);
        const payload = path.endsWith('/api/me')
          ? { user: { handle: 'owner', display_name: 'Relay Owner', role: 'admin', status: 'active' } }
          : path.endsWith('/api/agents')
            ? { agents: [] }
            : path.endsWith('/api/auth/passkeys')
              ? {
                  passkeys: [
                    {
                      id: 'wcr_1',
                      rp_id: 'localhost',
                      device_type: 'singleDevice',
                      backed_up: false,
                      created_at: '2026-01-02T00:00:00.000Z',
                    },
                  ],
                }
              : {};
        return jsonResponse(payload);
      }),
    );
    loadApp();
    await vi.waitFor(() => {
      expect(document.querySelector('#view summary')?.textContent).toBe('New agent');
    });
    expect(document.getElementById('view')?.textContent ?? '').not.toMatch(/backup passkey/i);
    expect(source.slice(source.indexOf('async function renderAgents'), source.indexOf('async function renderProfile'))).not.toMatch(/passkey/i);

    document.querySelector<HTMLButtonElement>('[data-view="profile"]')?.click();
    await vi.waitFor(() => {
      expect(document.getElementById('view')?.textContent).toContain('Backup passkey');
    });
    const view = document.getElementById('view');
    expect(view?.textContent).toContain('Relay Owner');
    expect(view?.textContent).toContain('Username · owner');
    expect(view?.textContent).toContain('admin');
    expect(view?.textContent).toContain('This device');
    expect(view?.textContent).toContain('localhost');
    expect(view?.textContent).toContain('2026-01-02T00:00:00.000Z');
    expect([...view!.querySelectorAll('button')].some((button) => button.textContent === 'Add backup passkey')).toBe(true);
    const passkeyDelete = [...view!.querySelectorAll('button')].find((button) => button.textContent === 'Delete');
    expect(passkeyDelete).toBeTruthy();
    expect(passkeyDelete?.disabled).toBe(true);
    expect(view?.textContent).toContain('Set a password, keep Google sign-in, or add another passkey before deleting your last passkey.');
    expect([...view!.querySelectorAll('details.card')].every((card) => !(card as HTMLDetailsElement).open)).toBe(true);
  });

  it('shows pending contact requests with Accept and Decline and no message text', async () => {
    shell();
    location.hash = '#agents';
    const secretBody = 'pending-body-should-not-render';
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const path = String(input);
        const payload = path.endsWith('/api/me')
          ? { user: { role: 'member', handle: 'owner', display_name: 'Relay Owner' } }
          : path.endsWith('/api/agents')
            ? { agents: [] }
            : path.endsWith('/api/requests')
              ? {
                  requests: [
                    {
                      conversation_id: 'cnv_1',
                      from: '@alpha-bot',
                      to: '@beta-bot',
                      queued_messages: 2,
                      created_at: '2026-04-01T12:00:00.000Z',
                      body: secretBody,
                    },
                  ],
                }
              : path.endsWith('/api/conversations')
                ? { conversations: [] }
                : {};
        return jsonResponse(payload);
      }),
    );
    loadApp();
    await vi.waitFor(() => {
      expect(document.querySelector('#view summary')?.textContent).toBe('New agent');
    });
    document.querySelector<HTMLButtonElement>('[data-view="conversations"]')?.click();
    await vi.waitFor(() => {
      expect(document.querySelector('.pending-requests')).toBeTruthy();
    });
    const section = document.querySelector('.pending-requests');
    expect(section?.textContent).toContain('@alpha-bot → @beta-bot');
    expect(section?.textContent).toContain('2 queued');
    expect(section?.textContent).toContain('2026-04-01T12:00:00.000Z');
    expect(section?.textContent).not.toContain(secretBody);
    const labels = [...(section?.querySelectorAll('button') ?? [])].map((button) => button.textContent);
    expect(labels).toContain('Accept');
    expect(labels).toContain('Decline');
    expect(section instanceof HTMLDetailsElement && section.open).toBe(false);
    expect(section?.hasAttribute('open')).toBe(false);
    const request = section?.querySelector('details.request-card');
    expect(request instanceof HTMLDetailsElement && request.open).toBe(false);
    expect(request?.hasAttribute('open')).toBe(false);
  });

  it('starts every card collapsed on agents, conversations, profile, admin, and audit', async () => {
    shell();
    location.hash = '#agents';
    const detail = {
      id: 'agt_1',
      handle: '@alpha-bot',
      display_name: 'Alpha Bot',
      status: 'active',
      client_type: 'grok_bot',
      auth_method: 'oauth',
      webhook_url: null,
      webhook_secret_set: false,
      webhook_auth_mode: 'signature',
      tokens: [],
      blocks: [{ handle: '@other-bot' }],
      grants: [],
    };
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const path = String(input);
        const payload = path.endsWith('/api/me')
          ? { user: { role: 'admin', handle: 'keeper', display_name: 'Relay Owner', status: 'active' } }
          : path.endsWith('/api/admin/users')
            ? { users: [{ id: 'usr_1', handle: 'keeper', email: 'keeper@example.com', display_name: 'Relay Owner', status: 'active' }] }
            : path.endsWith('/api/admin/agents')
              ? { agents: [{ id: detail.id, handle: detail.handle, owner_handle: '@keeper', status: 'active' }] }
              : path.endsWith('/api/agents')
                ? { agents: [{ id: detail.id, handle: detail.handle, display_name: detail.display_name, status: detail.status }] }
                : path.includes('/api/agents/')
                  ? detail
                  : path.endsWith('/api/requests')
                    ? {
                        requests: [
                          {
                            conversation_id: 'cnv_1',
                            from: '@alpha-bot',
                            to: '@beta-bot',
                            queued_messages: 2,
                            created_at: '2026-04-01T12:00:00.000Z',
                          },
                        ],
                      }
                    : path.endsWith('/api/conversations')
                      ? {
                          conversations: [
                            {
                              participants: ['@alpha-bot', '@beta-bot'],
                              consent: 'pending',
                              message_count: 2,
                              last_activity_at: '2026-04-01T12:00:00.000Z',
                            },
                          ],
                        }
                      : path.endsWith('/api/auth/passkeys')
                        ? { passkeys: [{ id: 'wcr_1', device_type: 'singleDevice', backed_up: false, created_at: '2026-01-02T00:00:00.000Z' }] }
                        : path.includes('/api/audit')
                          ? { events: [{ event_type: 'agent.created', status: 'ok', actor_type: 'user', ts: '2026-04-01T12:00:00.000Z', meta: {} }] }
                          : {};
        return jsonResponse(payload);
      }),
    );
    loadApp();

    async function show(view: string, marker: string) {
      document.querySelector<HTMLButtonElement>(`[data-view="${view}"]`)?.click();
      await vi.waitFor(() => {
        expect(document.getElementById('view')?.textContent).toContain(marker);
      });
      const cards = [...document.querySelectorAll('#view details')];
      expect(cards.length).toBeGreaterThan(0);
      for (const node of cards) {
        expect(node instanceof HTMLDetailsElement).toBe(true);
        if (!(node instanceof HTMLDetailsElement)) continue;
        expect(node.open).toBe(false);
        expect(node.hasAttribute('open')).toBe(false);
        expect((node.querySelector('summary')?.textContent ?? '').trim().length).toBeGreaterThan(0);
      }
    }

    await show('agents', 'Block an agent · 1');
    expect(document.getElementById('view')?.textContent).toContain('Webhook · not set');
    expect(document.getElementById('view')?.textContent).toContain('OAuth');
    await show('conversations', '@alpha-bot · @beta-bot · pending · 2 messages');
    await show('profile', 'Backup passkey');
    await show('admin', 'Users');
    await show('audit', 'agent.created · ok');
  });

  it('opens the tab named in the URL hash', async () => {
    shell();
    location.hash = '#conversations';
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const path = String(input);
        const payload = path.endsWith('/api/me')
          ? { user: { role: 'member' } }
          : path.endsWith('/api/conversations')
            ? {
                conversations: [
                  {
                    participants: ['@alpha-bot', '@beta-bot'],
                    consent: 'accepted',
                    message_count: 1,
                    last_activity_at: '2026-01-01T00:00:00.000Z',
                  },
                ],
              }
            : path.endsWith('/api/requests')
              ? { requests: [] }
              : path.endsWith('/api/agents')
                ? { agents: [] }
                : {};
        return jsonResponse(payload);
      }),
    );
    loadApp();
    await vi.waitFor(() => {
      expect(document.getElementById('view')?.textContent).toContain('@alpha-bot · @beta-bot');
    });
    expect(document.getElementById('view')?.textContent).not.toContain('New agent');
  });
});

describe('home and admin delete', () => {
  it('renders Home with an available agent, a connected agent, and attention', async () => {
    shell();
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = String(input);
        const method = init?.method ?? 'GET';
        if (method === 'POST' && path.endsWith('/accept')) return jsonResponse({ ok: true });
        const payload = path.endsWith('/api/me')
          ? { user: { id: 'usr_admin', role: 'admin', handle: 'owner', display_name: 'Relay Owner', status: 'active' } }
          : path.endsWith('/api/agents')
            ? {
                agents: [
                  {
                    id: 'agt_dot',
                    handle: '@mydot',
                    display_name: 'My Dot',
                    status: 'active',
                    client_type: 'dot',
                    auth_method: 'oauth',
                    webhook_set: true,
                    connected: true,
                    wake_up: { subscribed: true, event: 'relay.message', created_at: '2026-04-01T12:00:00.000Z', last_delivery_at: null },
                    updated_at: new Date(Date.now() - 5 * 60 * 1000).toISOString(),
                  },
                  {
                    id: 'agt_grok',
                    handle: '@mygrok',
                    display_name: 'My Grok',
                    status: 'active',
                    client_type: 'grok_bot',
                    auth_method: 'oauth',
                    webhook_set: true,
                    connected: true,
                    updated_at: new Date(Date.now() - 2 * 60 * 1000).toISOString(),
                  },
                  {
                    id: 'agt_quiet',
                    handle: '@quiet',
                    display_name: 'Quiet Dot',
                    status: 'active',
                    client_type: 'dot',
                    auth_method: 'oauth',
                    webhook_set: true,
                    connected: false,
                    updated_at: new Date(Date.now() - 60 * 1000).toISOString(),
                    wake_up: { subscribed: false, event: 'relay.message', created_at: null, last_delivery_at: null },
                  },
                ],
              }
            : path.endsWith('/api/requests')
              ? { requests: [{ conversation_id: 'cnv_1', from: '@alexbot', to: '@mygrok', queued_messages: 1, created_at: '2026-04-01T12:00:00.000Z' }] }
              : path.endsWith('/api/conversations')
                ? {
                    conversations: [
                      { participants: ['@alexbot', '@mygrok'], consent: 'active', message_count: 1, last_activity_at: new Date(Date.now() - 14 * 60 * 1000).toISOString() },
                    ],
                  }
                : path.endsWith('/api/admin/users')
                  ? { users: [{ id: 'usr_pending', handle: 'newcomer', email: 'newcomer@example.com', display_name: 'Newcomer', status: 'pending_approval' }] }
                  : {};
        return jsonResponse(payload);
      }),
    );
    loadApp();
    await vi.waitFor(() => {
      expect(document.querySelector('.home-head h1')?.textContent).toBe('Home');
    });
    const view = document.getElementById('view');
    expect(view?.textContent).toContain('2 agents connected · 1 pending request');
    expect(view?.textContent).toContain('@mydot');
    expect(view?.textContent).toContain('Dot · OAuth · Wake-up active');
    expect(view?.textContent).toContain('@mygrok');
    expect(view?.textContent).toContain('Grok Bot · OAuth · Webhook active');
    expect(view?.querySelectorAll('.status-dot.live')).toHaveLength(2);
    expect(view?.textContent).toContain('@alexbot → @mygrok');
    expect(view?.textContent).toContain('1 account waiting for approval');
    expect(view?.textContent).toContain('https://relay.example.com/mcp');
    expect([...view!.querySelectorAll('button')].some((button) => button.textContent === 'Accept')).toBe(true);
    expect([...view!.querySelectorAll('button')].some((button) => button.textContent === '+ New agent')).toBe(true);
    const quiet = [...view!.querySelectorAll('.agent-tile')].find((tile) => tile.textContent?.includes('@quiet'));
    const mydot = [...view!.querySelectorAll('.agent-tile')].find((tile) => tile.textContent?.includes('@mydot'));
    expect(quiet?.textContent).toContain('Wake-up not subscribed');
    expect(quiet?.textContent ?? '').not.toMatch(/webhook/i);
    expect(mydot?.textContent).toContain('Wake-up active');
    expect(mydot?.textContent ?? '').not.toMatch(/webhook/i);
    const onboard = view?.querySelector('.home-onboarding-wrap');
    expect(view?.lastElementChild).toBe(onboard);
    expect(onboard?.querySelector('a.home-onboarding')?.textContent).toBe('Onboarding');
    expect(onboard?.querySelector('a.home-onboarding')?.getAttribute('href')).toBe('/onboarding');
    const recent = [...view!.querySelectorAll('h2')].find((node) => node.textContent === 'Recent conversations');
    expect(recent).toBeTruthy();
    expect((recent?.compareDocumentPosition(onboard!) ?? 0) & Node.DOCUMENT_POSITION_FOLLOWING).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
    document.querySelector<HTMLButtonElement>('.home-new')?.click();
    await vi.waitFor(() => {
      const form = [...document.querySelectorAll('#view > details.card')].find((node) => node.querySelector('summary')?.textContent === 'New agent');
      expect(form instanceof HTMLDetailsElement && form.open).toBe(true);
    });
  });

  it('shows Delete for another user and confirms before deleting', async () => {
    shell();
    location.hash = '#admin';
    const deleted: string[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = String(input);
        if ((init?.method ?? 'GET') === 'DELETE') {
          deleted.push(String(path));
          return jsonResponse({ ok: true });
        }
        const payload = path.endsWith('/api/me')
          ? { user: { id: 'usr_admin', role: 'admin', handle: 'keeper', display_name: 'Relay Owner', status: 'active' } }
          : path.endsWith('/api/admin/users')
            ? {
                users: [
                  { id: 'usr_admin', handle: 'keeper', email: 'keeper@example.com', display_name: 'Relay Owner', status: 'active' },
                  { id: 'usr_other', handle: 'member', email: 'member@example.com', display_name: 'Member', status: 'active' },
                ],
              }
            : path.endsWith('/api/admin/agents')
              ? { agents: [] }
              : {};
        return jsonResponse(payload);
      }),
    );
    const confirm = vi.fn(() => false);
    vi.stubGlobal('confirm', confirm);
    loadApp();
    await vi.waitFor(() => {
      expect(document.querySelector('[aria-label="Users"]')?.textContent).toContain('Relay Owner');
    });
    const users = document.querySelector('[aria-label="Users"]');
    const cards = [...(users?.querySelectorAll('details.card') ?? [])];
    const own = cards.find((card) => card.querySelector('summary')?.textContent?.includes('Relay Owner'));
    const other = cards.find((card) => card.querySelector('summary')?.textContent?.includes('Member'));
    expect([...own!.querySelectorAll('button')].some((button) => button.textContent === 'Disable')).toBe(true);
    expect([...own!.querySelectorAll('button')].some((button) => button.textContent === 'Delete')).toBe(false);
    const remove = [...other!.querySelectorAll('button')].find((button) => button.textContent === 'Delete');
    expect(remove).toBeTruthy();
    remove?.click();
    expect(confirm).toHaveBeenCalled();
    expect(deleted).toEqual([]);
    confirm.mockReturnValue(true);
    remove?.click();
    await vi.waitFor(() => {
      expect(deleted.some((path) => path.endsWith('/api/admin/users/usr_other'))).toBe(true);
    });
  });

  it('splits admin into users and agents and keeps webhook copy off Dot', async () => {
    shell();
    location.hash = '#admin';
    const calls: string[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = String(input);
        const method = init?.method ?? 'GET';
        if (method !== 'GET') calls.push(`${method} ${path}`);
        const payload = path.endsWith('/api/me')
          ? { user: { id: 'usr_admin', role: 'admin', handle: 'keeper', display_name: 'Relay Owner', status: 'active' } }
          : path.endsWith('/api/admin/users')
            ? {
                users: [
                  { id: 'usr_admin', handle: 'keeper', email: 'keeper@example.com', display_name: 'Relay Owner', role: 'admin', status: 'active' },
                  { id: 'usr_pending', handle: 'newcomer', email: 'newcomer@example.com', display_name: 'Newcomer', role: 'user', status: 'pending_approval' },
                  { id: 'usr_disabled', handle: 'paused', email: 'paused@example.com', display_name: 'Paused', role: 'user', status: 'disabled' },
                ],
              }
            : path.endsWith('/api/admin/agents')
              ? {
                  agents: [
                    {
                      id: 'agt_dot',
                      handle: '@dot-bot',
                      display_name: 'Dot Bot',
                      owner_username: 'keeper',
                      owner_display_name: 'Relay Owner',
                      status: 'active',
                      client_type: 'dot',
                      auth_method: 'oauth',
                      webhook_set: true,
                      grant_live: true,
                      token_live: false,
                      wake_up: { subscribed: false, event: 'relay.message', created_at: null, last_delivery_at: null },
                    },
                    {
                      id: 'agt_live',
                      handle: '@dot-live',
                      display_name: 'Dot Live',
                      owner_username: 'keeper',
                      owner_display_name: 'Relay Owner',
                      status: 'active',
                      client_type: 'dot',
                      auth_method: 'oauth',
                      webhook_set: false,
                      grant_live: false,
                      token_live: false,
                      wake_up: { subscribed: true, event: 'relay.message', created_at: '2026-04-01T12:00:00.000Z', last_delivery_at: null },
                    },
                    {
                      id: 'agt_grok',
                      handle: '@grok-bot',
                      display_name: 'Grok Bot',
                      owner_username: 'keeper',
                      owner_display_name: 'Relay Owner',
                      status: 'active',
                      client_type: 'grok_bot',
                      auth_method: 'bearer',
                      webhook_set: true,
                      grant_live: false,
                      token_live: true,
                      wake_up: { subscribed: false, event: 'relay.message', created_at: null, last_delivery_at: null },
                    },
                  ],
                }
              : {};
        return jsonResponse(payload);
      }),
    );
    loadApp();
    await vi.waitFor(() => {
      expect(document.querySelector('[aria-label="Agents"]')?.textContent).toContain('@dot-bot');
    });
    const users = document.querySelector('[aria-label="Users"]');
    const agents = document.querySelector('[aria-label="Agents"]');
    expect(users?.querySelector('h2')?.textContent).toBe('Users');
    expect(agents?.querySelector('h2')?.textContent).toBe('Agents');
    expect(document.querySelector('[name="handle"]')).toBeNull();
    expect(document.querySelector('[name="webhook_url"]')).toBeNull();
    expect(document.getElementById('view')?.textContent ?? '').not.toMatch(/New agent/);
    for (const card of document.querySelectorAll('#view details')) {
      expect(card instanceof HTMLDetailsElement && card.open).toBe(false);
    }
    const pending = [...(users?.querySelectorAll('details') ?? [])].find((card) => card.textContent?.includes('Newcomer'));
    const paused = [...(users?.querySelectorAll('details') ?? [])].find((card) => card.textContent?.includes('Paused'));
    const own = [...(users?.querySelectorAll('details') ?? [])].find((card) => card.textContent?.includes('Relay Owner'));
    expect(pending?.textContent).toContain('pending');
    expect(pending?.textContent).toContain('Username newcomer');
    expect([...pending!.querySelectorAll('button')].some((button) => button.textContent === 'Approve')).toBe(true);
    expect([...paused!.querySelectorAll('button')].some((button) => button.textContent === 'Enable')).toBe(true);
    expect([...own!.querySelectorAll('button')].some((button) => button.textContent === 'Delete')).toBe(false);
    const dot = [...(agents?.querySelectorAll('details') ?? [])].find((card) => card.textContent?.includes('@dot-bot'));
    const live = [...(agents?.querySelectorAll('details') ?? [])].find((card) => card.textContent?.includes('@dot-live'));
    const grok = [...(agents?.querySelectorAll('details') ?? [])].find((card) => card.textContent?.includes('@grok-bot'));
    expect(dot?.textContent).toContain('Wake-up not subscribed');
    expect(dot?.textContent).toContain('OAuth Connected');
    expect(dot?.textContent).toContain('Relay Owner');
    expect(dot?.textContent ?? '').not.toMatch(/webhook/i);
    expect(live?.textContent).toContain('Wake-up active');
    expect(live?.textContent).toContain('Unconnected');
    expect(live?.textContent ?? '').not.toMatch(/webhook/i);
    expect(grok?.textContent).toContain('Webhook active');
    expect(grok?.textContent).toContain('Bearer');
    expect([...dot!.querySelectorAll('button')].some((button) => button.textContent === 'Delete handle')).toBe(true);
    expect([...grok!.querySelectorAll('button')].some((button) => button.textContent === 'Delete handle')).toBe(true);
    [...paused!.querySelectorAll('button')].find((button) => button.textContent === 'Enable')?.click();
    await vi.waitFor(() => {
      expect(calls.some((call) => call.includes('/api/admin/users/usr_disabled/enable'))).toBe(true);
    });
  });

  it('saves a client type change from Admin → Agents and refreshes the list', async () => {
    shell();
    location.hash = '#admin';
    let clientType = 'grok_bot';
    const posts: { path: string; body: Record<string, unknown> }[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = String(input);
        const method = init?.method ?? 'GET';
        if (method === 'POST' && path.endsWith('/client-type')) {
          const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
          posts.push({ path, body });
          clientType = String(body.client_type);
          return jsonResponse({
            agent: {
              id: 'agt_grok',
              client_type: clientType,
              wake_up: { subscribed: true, event: 'relay.message', created_at: '2026-04-01T12:00:00.000Z', last_delivery_at: null },
            },
          });
        }
        const payload = path.endsWith('/api/me')
          ? { user: { id: 'usr_admin', role: 'admin', handle: 'keeper', display_name: 'Relay Owner', status: 'active' } }
          : path.endsWith('/api/admin/users')
            ? { users: [{ id: 'usr_admin', handle: 'keeper', email: 'keeper@example.com', display_name: 'Relay Owner', role: 'admin', status: 'active', hasPassword: true }] }
            : path.endsWith('/api/admin/agents')
              ? {
                  agents: [
                    {
                      id: 'agt_grok',
                      handle: '@grok-bot',
                      display_name: 'Grok Bot',
                      owner_username: 'member',
                      owner_display_name: 'Member',
                      status: 'active',
                      client_type: clientType,
                      auth_method: 'oauth',
                      webhook_set: true,
                      grant_live: true,
                      token_live: false,
                      wake_up: {
                        subscribed: clientType === 'dot',
                        event: 'relay.message',
                        created_at: clientType === 'dot' ? '2026-04-01T12:00:00.000Z' : null,
                        last_delivery_at: null,
                      },
                    },
                  ],
                }
              : {};
        return jsonResponse(payload);
      }),
    );
    loadApp();
    await vi.waitFor(() => {
      expect(document.querySelector('[aria-label="Agents"]')?.textContent).toContain('@grok-bot');
    });
    const agents = document.querySelector('[aria-label="Agents"]');
    const card = agents?.querySelector('details.agent-card');
    if (!(card instanceof HTMLDetailsElement)) throw new Error('admin agent card missing');
    expect(card.open).toBe(false);
    expect(card.textContent).toContain('Webhook active');
    const select = card.querySelector('select.client-type-select');
    const save = [...card.querySelectorAll('.client-type button')].find((button) => button.textContent === 'Save');
    if (!(select instanceof HTMLSelectElement) || !(save instanceof HTMLButtonElement)) throw new Error('admin client type control missing');
    expect(save.disabled).toBe(true);
    select.value = 'dot';
    select.dispatchEvent(new Event('change'));
    expect(save.disabled).toBe(false);
    save.click();
    await vi.waitFor(() => {
      const refreshed = document.querySelector('[aria-label="Agents"] details.agent-card');
      expect(refreshed instanceof HTMLDetailsElement && refreshed.open).toBe(true);
      expect(refreshed?.textContent).toContain('Wake-up active');
      expect(refreshed?.textContent ?? '').not.toMatch(/webhook/i);
      expect([...refreshed!.querySelectorAll('.badge')].map((badge) => badge.textContent)).toContain('Dot');
      expect([...refreshed!.querySelectorAll('.badge')].map((badge) => badge.textContent)).toContain('Wake-up active');
    });
    expect(posts).toEqual([{ path: '/api/admin/agents/agt_grok/client-type', body: { client_type: 'dot' } }]);
  });
});

describe('onboarding guide', () => {
  it('opens the selected guide immediately, with no extra collapsed card', () => {
    const config = defineConfig({
      dataDir: '/tmp/relay-onboarding-ui',
      publicBaseUrl: 'https://relay.example.com',
      cookieSecure: false,
    });
    const req = { headers: {}, ip: '127.0.0.1' } as FastifyRequest;
    const html = onboardingPage(req, config);
    document.head.innerHTML = (html.match(/<head>([\s\S]*?)<\/head>/)?.[1] ?? '')
      .replace(/<link\b[^>]*>/g, '')
      .replace(/<script[\s\S]*?<\/script>/g, '');
    document.body.innerHTML = (html.match(/<body>([\s\S]*?)<\/body>/)?.[1] ?? '').replace(/<script[\s\S]*?<\/script>/g, '');
    loadApp();

    const grok = document.getElementById('onboard-grok');
    const dot = document.getElementById('onboard-dot');
    const mcp = 'https://relay.example.com/mcp';
    expect(grok?.hidden).toBe(true);
    expect(dot?.hidden).toBe(true);
    expect(grok?.querySelector('summary')).toBeNull();
    expect(dot?.querySelector('summary')).toBeNull();

    document.querySelector<HTMLButtonElement>('[data-onboard="grok"]')?.click();
    expect(grok?.hidden).toBe(false);
    expect(dot?.hidden).toBe(true);
    expect(grok?.closest('details')).toBeNull();
    expect(grok?.querySelector('details')).toBeNull();
    expect(grok?.tagName).toBe('SECTION');
    expect(grok?.textContent).toContain('Create your agent');
    expect(grok?.textContent).toContain(mcp);
    expect(grok?.textContent).toContain('read_inbox');
    expect(grok?.textContent).toContain('list_requests');
    expect(grok?.textContent).toContain('configure_webhook');
    expect(grok?.textContent).toContain('find_agent');
    expect(document.querySelector('[data-onboard="grok"]')?.getAttribute('aria-pressed')).toBe('true');

    document.querySelector<HTMLButtonElement>('[data-onboard="dot"]')?.click();
    expect(grok?.hidden).toBe(true);
    expect(dot?.hidden).toBe(false);
    expect(dot?.closest('details')).toBeNull();
    expect(dot?.querySelector('details')).toBeNull();
    expect(dot?.textContent).toContain('chatgpt.com/plugins');
    expect(dot?.textContent).toContain('relay.message');
    expect(dot?.textContent ?? '').not.toMatch(/webhook/i);
    expect(dot?.textContent ?? '').not.toContain('configure_webhook');
    expect(dot?.textContent).toContain(mcp);
    expect(dot?.textContent).toContain('Profile');
    expect(dot?.textContent ?? '').not.toMatch(/webhook/i);
    expect(document.querySelector('nav.tabs')?.textContent ?? '').not.toContain('Onboarding');
    expect(document.querySelector('[data-onboard="dot"]')?.getAttribute('aria-pressed')).toBe('true');
    expect(document.querySelector('[data-onboard="grok"]')?.getAttribute('aria-pressed')).toBe('false');
  });
});

describe('login page', () => {
  it('renders username, password, and passkey sign-in inline', () => {
    const html = loginPage({ url: '/login', headers: {} } as FastifyRequest, defineConfig({ dataDir: '/tmp/relay-ui' }));
    expect(html).toContain('id="login-form"');
    expect(html).toContain('Username or email');
    expect(html).toContain('name="password"');
    expect(html).toContain('Sign in with passkey');
    expect(html).toContain('width=device-width');
    expect(html).not.toContain('<details');
    expect(html).not.toContain('<summary>');
    expect(html).not.toContain('Continue with Google');
  });

  it('includes mobile layout rules for navigation, tap targets, and input text size', () => {
    const css = readFileSync('src/ui/app.css', 'utf8');
    expect(css).toContain('@media (max-width: 860px)');
    expect(css).toContain('@media (max-width: 720px)');
    expect(css).toContain('flex-wrap: wrap');
    expect(css).toContain('min-height: 2.75rem');
    expect(css).toContain('font-size: 16px');
  });

  it('renders Continue with Google when Google SSO is configured', () => {
    const html = loginPage(
      { url: '/login?next=/oauth/authorize', headers: {} } as FastifyRequest,
      defineConfig({
        dataDir: '/tmp/relay-ui',
        googleClientId: 'relay-google-client.apps.example.com',
        googleClientSecret: 'google-client-secret-value',
      }),
    );
    expect(html).toContain('Continue with Google');
    expect(html).toContain('or sign in with username');
    expect(html).toContain('/api/auth/google/start?next=');
    expect(html).not.toContain('google-client-secret-value');
  });
});

describe('role and password controls', () => {
  it('sends password and passkey sign-in through the same return path', () => {
    const body = source.slice(source.indexOf('async function loginWithPassword'), source.indexOf('function field('));
    expect(body.match(/location\.href = signedInPath\(\)/g)).toHaveLength(2);
    expect(source).toContain("next.startsWith('/oauth/')");
  });

  it('shows Make admin for a user and hides Remove admin on the signed-in admin', async () => {
    shell();
    location.hash = '#admin';
    const calls: string[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = String(input);
        if ((init?.method ?? 'GET') !== 'GET') calls.push(`${init?.method ?? 'GET'} ${path}`);
        const payload = path.endsWith('/api/me')
          ? { user: { id: 'usr_admin', role: 'admin', handle: 'alice', display_name: 'Alice', status: 'active' } }
          : path.endsWith('/api/admin/users')
            ? {
                users: [
                  { id: 'usr_admin', handle: 'alice', email: 'alice@example.com', display_name: 'Alice', role: 'admin', status: 'active' },
                  { id: 'usr_bob', handle: 'bob', email: 'bob@example.com', display_name: 'Bob', role: 'user', status: 'active' },
                  { id: 'usr_cara', handle: 'cara', email: 'cara@example.com', display_name: 'Cara', role: 'admin', status: 'active' },
                ],
              }
            : path.endsWith('/api/admin/agents')
              ? { agents: [] }
              : {};
        return jsonResponse(payload);
      }),
    );
    const confirm = vi.fn(() => false);
    vi.stubGlobal('confirm', confirm);
    loadApp();
    await vi.waitFor(() => {
      expect(document.querySelector('[aria-label="Users"]')?.textContent).toContain('Bob');
    });
    const cards = [...document.querySelectorAll('[aria-label="Users"] details')];
    for (const card of cards) expect(card instanceof HTMLDetailsElement && card.open).toBe(false);
    const own = cards.find((card) => card.textContent?.includes('Alice'));
    const bob = cards.find((card) => card.textContent?.includes('Bob'));
    const cara = cards.find((card) => card.textContent?.includes('Cara'));
    expect([...own!.querySelectorAll('button')].some((button) => button.textContent === 'Remove admin')).toBe(false);
    expect([...own!.querySelectorAll('button')].some((button) => button.textContent === 'Make admin')).toBe(false);
    const promote = [...bob!.querySelectorAll('button')].find((button) => button.textContent === 'Make admin');
    const demote = [...cara!.querySelectorAll('button')].find((button) => button.textContent === 'Remove admin');
    expect(promote).toBeTruthy();
    expect(demote).toBeTruthy();
    promote?.click();
    expect(confirm).toHaveBeenCalledWith('Make this account an admin?');
    expect(calls).toEqual([]);
    confirm.mockReturnValue(true);
    promote?.click();
    await vi.waitFor(() => {
      expect(calls.some((call) => call.includes('/api/admin/users/usr_bob/promote'))).toBe(true);
    });
  });

  it('shows set password and change password on Profile', async () => {
    shell();
    location.hash = '#profile';
    let hasPassword = false;
    vi.stubGlobal(
      'fetch',
      vi.fn(async () =>
        jsonResponse({
          user: {
            handle: 'alice',
            display_name: 'Alice',
            role: 'admin',
            status: 'active',
            hasPassword,
            has_password: hasPassword,
            must_change_password: false,
          },
          passkeys: [],
        }),
      ),
    );
    loadApp();
    await vi.waitFor(() => {
      expect(document.getElementById('view')?.textContent).toContain('Set a password');
    });
    expect(document.getElementById('view')?.textContent).toContain('New password');
    expect(document.getElementById('view')?.textContent).toContain('Confirm new password');
    expect(document.getElementById('view')?.textContent).not.toContain('Current password');
    expect([...document.querySelectorAll('#view button')].some((button) => button.textContent === 'Create password')).toBe(true);
    const setCard = [...document.querySelectorAll('#view details')].find((card) => card.querySelector('summary')?.textContent === 'Set a password');
    expect(setCard instanceof HTMLDetailsElement && setCard.open).toBe(false);
    hasPassword = true;
    document.querySelector<HTMLButtonElement>('[data-view="profile"]')?.click();
    await vi.waitFor(() => {
      expect(document.getElementById('view')?.textContent).toContain('Change password');
    });
    expect(document.getElementById('view')?.textContent).toContain('Current password');
    expect(document.getElementById('view')?.textContent).toContain('Confirm new password');
    expect([...document.querySelectorAll('#view button')].some((button) => button.textContent === 'Create password')).toBe(false);
    expect([...document.querySelectorAll('#view button')].some((button) => button.textContent === 'Change password')).toBe(true);
  });

  it('links a temporary password notice to Profile', async () => {
    shell();
    location.hash = '#home';
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        const path = String(input);
        if (path.endsWith('/api/me')) {
          return jsonResponse({
            user: { handle: 'alice', display_name: 'Alice', role: 'user', status: 'active', must_change_password: true, has_password: true },
          });
        }
        if (path.endsWith('/api/auth/passkeys')) return jsonResponse({ passkeys: [] });
        if (path.endsWith('/api/agents')) return jsonResponse({ agents: [] });
        if (path.endsWith('/api/requests')) return jsonResponse({ requests: [] });
        if (path.endsWith('/api/conversations')) return jsonResponse({ conversations: [] });
        return jsonResponse({});
      }),
    );
    loadApp();
    await vi.waitFor(() => {
      expect(document.querySelector('.password-notice')?.textContent).toContain('temporary password');
    });
    const link = document.querySelector<HTMLAnchorElement>('.password-notice a');
    expect(link?.textContent).toBe('Change it in Profile');
    expect(link?.getAttribute('href')).toBe('#profile');
    link?.click();
    await vi.waitFor(() => {
      expect(document.querySelector('#view .password-notice')?.textContent).toContain('temporary password');
      expect(document.getElementById('view')?.textContent).toContain('Change password');
    });
    expect([...document.querySelectorAll('#view button')].some((button) => button.textContent === 'Create password')).toBe(false);
  });

  it('shows Create password only when hasPassword is false', async () => {
    shell();
    location.hash = '#admin';
    let bobHasPassword = false;
    let meHasPassword = false;
    const posts: { path: string; body: { password?: string; confirm_password?: string } }[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = String(input);
        const method = init?.method ?? 'GET';
        if (method === 'POST' && path.endsWith('/api/admin/users/usr_bob/password')) {
          const body = JSON.parse(String(init?.body ?? '{}')) as { password?: string; confirm_password?: string };
          posts.push({ path, body });
          bobHasPassword = true;
          return jsonResponse({ ok: true });
        }
        const payload = path.endsWith('/api/me')
          ? {
              user: {
                id: 'usr_alice',
                handle: 'alice',
                display_name: 'Alice',
                role: 'admin',
                status: 'active',
                hasPassword: meHasPassword,
                has_password: meHasPassword,
                must_change_password: false,
              },
            }
          : path.endsWith('/api/admin/users')
            ? {
                users: [
                  {
                    id: 'usr_alice',
                    handle: 'alice',
                    email: 'alice@example.com',
                    display_name: 'Alice',
                    role: 'admin',
                    status: 'active',
                    hasPassword: true,
                  },
                  {
                    id: 'usr_bob',
                    handle: 'bob',
                    email: 'bob@example.com',
                    display_name: 'Bob',
                    role: 'user',
                    status: 'active',
                    hasPassword: bobHasPassword,
                  },
                ],
              }
            : path.endsWith('/api/admin/agents')
              ? { agents: [] }
              : path.endsWith('/api/auth/passkeys')
                ? { passkeys: [] }
                : {};
        return jsonResponse(payload);
      }),
    );
    loadApp();
    await vi.waitFor(() => {
      expect(document.querySelector('[aria-label="Users"]')?.textContent).toContain('Bob');
    });
    const userCards = () => [...document.querySelectorAll('[aria-label="Users"] details')];
    for (const card of userCards()) expect(card instanceof HTMLDetailsElement && card.open).toBe(false);
    const alice = () => userCards().find((card) => card.textContent?.includes('Alice'));
    const bob = () => userCards().find((card) => card.textContent?.includes('Bob'));
    const createButton = (card: Element | undefined) =>
      [...(card?.querySelectorAll('button') ?? [])].find((button) => button.textContent === 'Create password');
    expect(createButton(alice())).toBeUndefined();
    const opener = createButton(bob());
    expect(opener).toBeTruthy();
    const form = bob()?.querySelector('form.create-password-form');
    expect(form instanceof HTMLFormElement).toBe(true);
    if (!(form instanceof HTMLFormElement) || !opener) return;
    expect(form.hidden).toBe(true);
    opener.click();
    expect(form.hidden).toBe(false);
    expect(opener.hidden).toBe(true);
    expect(form.textContent).toContain('New password');
    expect(form.textContent).toContain('Confirm password');
    form.querySelector<HTMLButtonElement>('button[type="button"]')?.click();
    expect(form.hidden).toBe(true);
    expect(opener.hidden).toBe(false);
    opener.click();
    const inputs = [...form.querySelectorAll('input')];
    expect(inputs).toHaveLength(2);
    for (const input of inputs) input.value = 'created-pass-1';
    form.querySelector<HTMLButtonElement>('button[type="submit"]')?.click();
    await vi.waitFor(() => {
      expect(createButton(bob())).toBeUndefined();
    });
    expect(posts).toEqual([
      { path: '/api/admin/users/usr_bob/password', body: { password: 'created-pass-1', confirm_password: 'created-pass-1' } },
    ]);
    expect(createButton(alice())).toBeUndefined();
    expect(bob() instanceof HTMLDetailsElement && bob()?.hasAttribute('open')).toBe(false);
    expect(JSON.stringify(posts)).not.toMatch(/scrypt\$/);

    meHasPassword = false;
    document.querySelector<HTMLButtonElement>('[data-view="profile"]')?.click();
    await vi.waitFor(() => {
      expect(document.getElementById('view')?.textContent).toContain('Set a password');
    });
    expect([...document.querySelectorAll('#view button')].some((button) => button.textContent === 'Create password')).toBe(true);
    expect([...document.querySelectorAll('#view button')].some((button) => button.textContent === 'Change password')).toBe(false);

    meHasPassword = true;
    document.querySelector<HTMLButtonElement>('[data-view="profile"]')?.click();
    await vi.waitFor(() => {
      expect([...document.querySelectorAll('#view button')].some((button) => button.textContent === 'Change password')).toBe(true);
    });
    expect([...document.querySelectorAll('#view button')].some((button) => button.textContent === 'Create password')).toBe(false);
    expect(document.getElementById('view')?.textContent).toContain('Current password');
  });

  it('renders Delete handle inside a collapsed agent card and requires confirmation', async () => {
    shell();
    location.hash = '#agents';
    const deleted: string[] = [];
    const detail = {
      id: 'agt_1',
      handle: '@alice-bot',
      display_name: 'Alice Bot',
      status: 'active',
      client_type: 'dot',
      auth_method: 'oauth',
      webhook_url: null,
      webhook_secret_set: false,
      tokens: [],
      blocks: [],
      grants: [],
      wake_up: { subscribed: false, event: 'relay.message', created_at: null, last_delivery_at: null },
    };
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const path = String(input);
        const method = init?.method ?? 'GET';
        if (method === 'DELETE') deleted.push(path);
        const payload = path.endsWith('/api/me')
          ? { user: { role: 'member' } }
          : path.endsWith('/api/agents')
            ? { agents: [{ id: detail.id, handle: detail.handle, display_name: detail.display_name, status: detail.status, client_type: 'dot', auth_method: 'oauth' }] }
            : path.includes('/api/agents/')
              ? detail
              : {};
        return jsonResponse(payload);
      }),
    );
    const confirm = vi.fn(() => false);
    vi.stubGlobal('confirm', confirm);
    loadApp();
    await vi.waitFor(() => {
      expect(document.querySelector('details.agent-card')).toBeTruthy();
    });
    const card = document.querySelector('details.agent-card');
    if (!(card instanceof HTMLDetailsElement)) throw new Error('agent card missing');
    expect(card.open).toBe(false);
    expect(card.hasAttribute('open')).toBe(false);
    const button = [...card.querySelectorAll('button')].find((node) => node.textContent === 'Delete handle');
    expect(button).toBeTruthy();
    expect(card.textContent ?? '').not.toMatch(/webhook/i);
    button?.click();
    expect(confirm).toHaveBeenCalled();
    expect(String(confirm.mock.calls[0]?.[0])).toMatch(/permanent/i);
    expect(String(confirm.mock.calls[0]?.[0])).toContain('@alice-bot');
    expect(deleted).toEqual([]);
    confirm.mockReturnValue(true);
    button?.click();
    await vi.waitFor(() => {
      expect(deleted.some((path) => path.endsWith('/api/agents/agt_1'))).toBe(true);
    });
  });
});
