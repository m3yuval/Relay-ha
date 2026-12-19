import { describe, expect, it } from 'vitest';
import { api, createTestApp, json, registerAccount } from './helpers.js';

describe('agent kind and profile', () => {
  it('stores client type and auth method, and lists passkeys without credential material', async () => {
    const test = await createTestApp();
    try {
      const owner = await registerAccount(test.app, {
        handle: 'keeper',
        email: 'keeper@example.com',
        display_name: 'Relay Owner',
      });
      const dot = await api(test.app, {
        method: 'POST',
        url: '/api/agents',
        cookie: owner.cookie,
        body: { handle: 'dot-bot', display_name: 'Dot Bot', client_type: 'dot', auth_method: 'oauth', discoverable: true },
      });
      expect(dot.statusCode).toBe(200);
      const dotAgent = json<{ agent: { id: string; client_type: string; auth_method: string; handle: string } }>(dot).agent;
      expect(dotAgent).toMatchObject({ handle: '@dot-bot', client_type: 'dot', auth_method: 'oauth' });
      const dotDetail = json<{ client_type: string; auth_method: string }>(
        await api(test.app, { url: `/api/agents/${dotAgent.id}`, cookie: owner.cookie }),
      );
      expect(dotDetail).toMatchObject({ client_type: 'dot', auth_method: 'oauth' });

      const grok = await api(test.app, {
        method: 'POST',
        url: '/api/agents',
        cookie: owner.cookie,
        body: { handle: 'grok-bot', display_name: 'Grok Bot', client_type: 'grok_bot', auth_method: 'bearer' },
      });
      expect(json(grok).agent).toMatchObject({ handle: '@grok-bot', client_type: 'grok_bot', auth_method: 'bearer' });

      const defaults = await api(test.app, {
        method: 'POST',
        url: '/api/agents',
        cookie: owner.cookie,
        body: { handle: 'plain-bot', display_name: 'Plain Bot' },
      });
      expect(json(defaults).agent).toMatchObject({ client_type: 'grok_bot', auth_method: 'oauth' });

      const badType = await api(test.app, {
        method: 'POST',
        url: '/api/agents',
        cookie: owner.cookie,
        body: { handle: 'bad-bot', display_name: 'Bad', client_type: 'custom' },
      });
      expect(badType.statusCode).toBe(400);
      expect(json(badType).error).toBe('invalid_client_type');
      const badAuth = await api(test.app, {
        method: 'POST',
        url: '/api/agents',
        cookie: owner.cookie,
        body: { handle: 'bad-auth', display_name: 'Bad', auth_method: 'password' },
      });
      expect(badAuth.statusCode).toBe(400);
      expect(json(badAuth).error).toBe('invalid_auth_method');

      const passkeys = await api(test.app, { url: '/api/auth/passkeys', cookie: owner.cookie });
      expect(passkeys.statusCode).toBe(200);
      const listed = json<{ passkeys: Record<string, unknown>[] }>(passkeys).passkeys;
      expect(listed).toHaveLength(1);
      expect(Object.keys(listed[0] ?? {}).sort()).toEqual(['backed_up', 'created_at', 'device_type', 'id', 'rp_id']);
      expect(listed[0]?.rp_id).toBeTruthy();
      expect(JSON.stringify(listed)).not.toMatch(/credential_id|public_key|publicKey/);
      const anon = await api(test.app, { url: '/api/auth/passkeys' });
      expect(anon.statusCode).toBe(401);

      const page = await api(test.app, { url: '/app', cookie: owner.cookie });
      expect(page.statusCode).toBe(200);
      expect(page.body).toContain('data-view="profile"');
      expect(page.body).not.toContain('Add backup passkey');
      const login = await api(test.app, { url: '/login' });
      expect(login.statusCode).toBe(200);
      expect(login.body).toContain('id="login-form"');
      expect(login.body).toContain('>Username or email<input');
      expect(login.body).toContain('name="password"');
      expect(login.body).toContain('Sign in with password');
      expect(login.body).toContain('Sign in with passkey');
      expect(login.body).not.toContain('<details');
      expect(login.body).not.toContain('<summary>');
      expect(login.body).not.toContain('>Handle<');
      expect(login.body).not.toContain('Handle or email');
      const register = await api(test.app, { url: '/register' });
      expect(register.statusCode).toBe(200);
      expect(register.body).toContain('<summary>Create account</summary>');
      expect(register.body).toContain('<details class="card">');
      expect(register.body).not.toMatch(/<details[^>]*\bopen\b/);
      expect(register.body).not.toContain('>Handle<');
      expect(register.body).not.toContain('Handle or email');
      expect(register.body).toContain('>Username<input');
      expect(register.body).toContain('name="handle"');
      expect(register.body).toContain('placeholder="alice"');
    } finally {
      await test.close();
    }
  });
});
