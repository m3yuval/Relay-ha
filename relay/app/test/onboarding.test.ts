import { describe, expect, it } from 'vitest';
import { SoftwareAuthenticator } from './authenticator.js';
import { api, createTestApp, json, sessionCookie } from './helpers.js';

const MCP = 'https://relay.example.com/mcp';

describe('onboarding page', () => {
  it('redirects signed-out visitors and shows both guides to a signed-in owner', async () => {
    const test = await createTestApp({ publicBaseUrl: 'https://relay.example.com' });
    try {
      for (const path of ['/logo.png', '/favicon.png']) {
        const image = await api(test.app, { url: path });
        expect(image.statusCode).toBe(200);
        expect(String(image.headers['content-type'])).toContain('image/png');
        expect(image.rawPayload[0]).toBe(0x89);
        expect(image.rawPayload[1]).toBe(0x50);
        expect(image.rawPayload.length).toBeGreaterThan(100);
      }
      const login = await api(test.app, { url: '/login' });
      expect(login.statusCode).toBe(200);
      expect(login.body).toContain('rel="icon" type="image/png" href="/favicon.png"');
      expect(login.body).toContain('class="logo logo-hero" src="/logo.png"');
      expect(login.body).toContain('width="64"');

      const anon = await api(test.app, { url: '/onboarding' });
      expect(anon.statusCode).toBe(302);
      expect(decodeURIComponent(String(anon.headers.location))).toContain('/login?return=/onboarding');

      const jsonAnon = await api(test.app, { url: '/onboarding', headers: { accept: 'application/json' } });
      expect(jsonAnon.statusCode).toBe(401);
      expect(json(jsonAnon).error).toBe('login_required');

      const origin = 'https://relay.example.com';
      const authenticator = new SoftwareAuthenticator();
      const options = await api(test.app, {
        method: 'POST',
        url: '/api/auth/register/options',
        headers: { origin },
        body: { handle: 'keeper', email: 'keeper@example.com', display_name: 'Relay Owner' },
      });
      expect(options.statusCode).toBe(200);
      const start = json<{ challenge_id: string; publicKey: { challenge: string } }>(options);
      const credential = authenticator.register(start.publicKey, origin);
      const verified = await api(test.app, {
        method: 'POST',
        url: '/api/auth/register/verify',
        headers: { origin },
        body: { challenge_id: start.challenge_id, credential },
      });
      expect(verified.statusCode).toBe(200);
      const cookie = sessionCookie(verified);
      const home = await api(test.app, { url: '/app', cookie, headers: { origin } });
      expect(home.statusCode).toBe(200);
      const homeNav = home.body.match(/<nav class="tabs"[\s\S]*?<\/nav>/)?.[0] ?? '';
      expect(homeNav).not.toContain('Onboarding');
      expect(homeNav).toContain('>Home</a>');
      expect(homeNav).toContain('>Agents</a>');
      expect(homeNav).toContain('>Conversations</a>');
      expect(homeNav).toContain('>Profile</a>');
      expect(home.body).not.toContain('href="/onboarding"');
      expect(home.body).toContain('Sign out');
      expect(home.body).toContain('class="logo logo-mark" src="/logo.png"');
      expect(home.body).toContain('width="36"');
      expect(home.body).toContain('href="/favicon.png"');

      const page = await api(test.app, { url: '/onboarding', cookie, headers: { origin } });
      expect(page.statusCode).toBe(200);
      const pageNav = page.body.match(/<nav class="tabs"[\s\S]*?<\/nav>/)?.[0] ?? '';
      expect(pageNav).not.toContain('Onboarding');
      expect(page.body).toContain('<h1>Onboarding</h1>');
      expect(page.body).not.toContain('No webhook');
      expect(page.body).toContain(MCP);
      expect(page.body).not.toContain('http://localhost/mcp');
      expect(page.body.split(MCP).length - 1).toBeGreaterThanOrEqual(2);
      expect(page.body).toContain('data-onboard="grok"');
      expect(page.body).toContain('data-onboard="dot"');
      expect(page.body).toContain('<section id="onboard-grok"');
      expect(page.body).toContain('<section id="onboard-dot"');
      expect(page.body).not.toContain('<details');
      expect(page.body).toContain('/app#agents');
      expect(page.body).toContain('/app#conversations');
      expect(page.body).toContain('/app#profile');
      expect(page.body).toContain('read_inbox');
      expect(page.body).toContain('list_requests');
      expect(page.body).toContain('configure_webhook');
      expect(page.body).toContain('relay.message');
      expect(page.body).toContain('relay.contact_request');
      expect(page.body).toContain('advertises wake-up instructions');
      expect(page.body).not.toContain('configure_preferences');
      expect(page.body).toContain('language and approval policy');
      expect(page.body).toContain('verify that by hand');
      expect(page.body).toContain('chatgpt.com/plugins');
      expect(page.body).toContain('no client secret');
      expect(page.body).toContain('find_agent');
      expect(page.body).toContain('send_message');
      expect(page.body).toContain('ack_message');
      expect(page.body).toContain('block_agent');
      expect(page.body).toContain('consent screen');
      expect(page.body).not.toContain('New agent');
    } finally {
      await test.close();
    }
  });
});
