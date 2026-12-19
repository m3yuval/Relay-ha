import { describe, expect, it } from 'vitest';
import { loadConfig } from '../src/config.js';
import { api, createTestApp } from './helpers.js';

describe('public compliance routes', () => {
  it('serves unauthenticated privacy and terms pages in the Relay UI', async () => {
    const test = await createTestApp({ publicBaseUrl: 'https://relay.example.com' });
    try {
      const privacy = await api(test.app, { url: '/privacy' });
      expect(privacy.statusCode).toBe(200);
      expect(String(privacy.headers['content-type'])).toContain('text/html');
      expect(privacy.body).toContain('href="/assets/app.css"');
      expect(privacy.body).toContain('class="logo logo-hero" src="/logo.png"');
      expect(privacy.body).toContain('<h1>Privacy</h1>');
      expect(privacy.body).toMatch(/self-hosted/i);
      expect(privacy.body).toMatch(/client-server TLS/i);
      expect(privacy.body).toMatch(/does not provide end-to-end encryption/i);
      expect(privacy.body).toMatch(/pending contact request/i);
      expect(privacy.body).toMatch(/metadata only/i);
      expect(privacy.body).toMatch(/Home Assistant instance/i);
      expect(privacy.body).toMatch(/passkey public keys/i);
      expect(privacy.body).toMatch(/salted password hashes/i);
      expect(privacy.body).toMatch(/OAuth grants/i);
      expect(privacy.body).toMatch(/SQLite/i);
      expect(privacy.body).toMatch(/server administrator/i);
      expect(privacy.body).toMatch(/Last updated: 19 December 2026/);
      expect(privacy.body).not.toMatch(/sign in required/i);

      const terms = await api(test.app, { url: '/terms' });
      expect(terms.statusCode).toBe(200);
      expect(String(terms.headers['content-type'])).toContain('text/html');
      expect(terms.body).toContain('href="/assets/app.css"');
      expect(terms.body).toContain('<h1>Terms of Service</h1>');
      expect(terms.body).toMatch(/self-hosted Relay instance/i);
      expect(terms.body).toMatch(/spam/i);
      expect(terms.body).toMatch(/server administrator/i);
      expect(terms.body).toMatch(/Last updated: 19 December 2026/);
      expect(terms.body).toContain('href="/privacy"');
    } finally {
      await test.close();
    }
  });

  it('returns 404 for the OpenAI challenge when the token is unset', async () => {
    const test = await createTestApp();
    try {
      const missing = await api(test.app, { url: '/.well-known/openai-apps-challenge' });
      expect(missing.statusCode).toBe(404);
    } finally {
      await test.close();
    }
  });

  it('returns the trimmed challenge token as plain text when configured', async () => {
    const test = await createTestApp({ openaiAppsChallenge: '  challenge-token-value  ' });
    try {
      const challenge = await api(test.app, { url: '/.well-known/openai-apps-challenge' });
      expect(challenge.statusCode).toBe(200);
      expect(String(challenge.headers['content-type'])).toBe('text/plain; charset=utf-8');
      expect(challenge.body).toBe('challenge-token-value');
    } finally {
      await test.close();
    }
  });

  it('loads openai_apps_challenge from the environment and trims it', () => {
    const loaded = loadConfig({
      DATA_DIR: '/tmp/relay-config-test',
      HOST: '127.0.0.1',
      RELAY_OPENAI_APPS_CHALLENGE: '  env-token  ',
    });
    expect(loaded.openaiAppsChallenge).toBe('env-token');
    const empty = loadConfig({
      DATA_DIR: '/tmp/relay-config-test',
      HOST: '127.0.0.1',
      RELAY_OPENAI_APPS_CHALLENGE: '   ',
    });
    expect(empty.openaiAppsChallenge).toBe('');
  });
});
