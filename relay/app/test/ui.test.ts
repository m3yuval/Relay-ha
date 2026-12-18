/** @vitest-environment happy-dom */
import { readFileSync } from 'node:fs';
import { describe, expect, it, vi } from 'vitest';

describe('agents ui', () => {
  it('renders agent cards collapsed by default', async () => {
    document.head.innerHTML = '<meta name="relay-base" content="">';
    document.body.innerHTML = `
      <nav>
        <button type="button" data-view="agents">Agents</button>
        <button type="button" data-view="conversations">Conversations</button>
        <button type="button" data-view="admin" hidden>Admin</button>
        <button type="button" data-view="audit" hidden>Audit</button>
      </nav>
      <button type="button" id="logout" class="ghost">Sign out</button>
      <section id="view"></section>
    `;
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
    const source = readFileSync('src/ui/app.js', 'utf8');
    window.eval(source);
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
    expect(document.querySelector('#view form.card')).toBeTruthy();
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
      expect(conversation instanceof HTMLDetailsElement && conversation.open).toBe(true);
    });
  });
});
