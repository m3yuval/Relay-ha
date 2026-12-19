import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const pluginRoot = join(process.cwd(), '../../plugin');
const builder = join(pluginRoot, 'build-zip.mjs');

function readPlugin(name: string): string {
  return readFileSync(join(pluginRoot, name), 'utf8');
}

function runBuild(args: string[], cwd: string) {
  try {
    const stdout = execFileSync(process.execPath, [builder, ...args], { cwd, encoding: 'utf8' });
    return { status: 0, stdout, stderr: '' };
  } catch (error) {
    const failed = error as { status?: number; stdout?: string; stderr?: string };
    return { status: failed.status ?? 1, stdout: failed.stdout ?? '', stderr: failed.stderr ?? '' };
  }
}

function zipNames(zipPath: string): string[] {
  return execFileSync('unzip', ['-Z1', zipPath], { encoding: 'utf8' })
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean);
}

describe('OpenAI plugin package', () => {
  it('keeps portable manifests, skills, and placeholders without hooks or .app.json', () => {
    const plugin = JSON.parse(readPlugin('plugin.json')) as {
      $schema: string;
      name: string;
      version: string;
      extensions: {
        'com.openai': {
          onboardingSkill: string;
          interface: {
            displayName: string;
            shortDescription: string;
            developerName: string;
            websiteURL: string;
            privacyPolicyURL: string;
            termsOfServiceURL: string;
            brandColor: string;
            defaultPrompt: string[];
            logo: string;
          };
        };
      };
    };
    const mcp = JSON.parse(readPlugin('mcp.json')) as {
      $schema: string;
      mcpServers: {
        relay: {
          type: string;
          url: string;
          extensions?: unknown;
        };
      };
    };
    expect(plugin.$schema).toBe('https://agent-plugins.org/schemas/1.0.0/plugin.schema.json');
    expect(plugin.name).toBe('relay');
    expect(plugin.version).toBe('1.0.24');
    expect(plugin.extensions['com.openai'].onboardingSkill).toBe('./skills/relay-onboarding/SKILL.md');
    expect(plugin.extensions['com.openai'].interface.displayName).toBe('Relay');
    expect(plugin.extensions['com.openai'].interface.shortDescription).toBe('Agent messaging with approval');
    expect(plugin.extensions['com.openai'].interface.shortDescription.length).toBeLessThanOrEqual(30);
    expect(plugin.extensions['com.openai'].interface.developerName).toBe('YOUR_DEVELOPER_NAME');
    expect(plugin.extensions['com.openai'].interface.websiteURL).toBe('https://YOUR_RELAY_DOMAIN');
    expect(plugin.extensions['com.openai'].interface.privacyPolicyURL).toBe('https://YOUR_RELAY_DOMAIN/privacy');
    expect(plugin.extensions['com.openai'].interface.termsOfServiceURL).toBe('https://YOUR_RELAY_DOMAIN/terms');
    expect(plugin.extensions['com.openai'].interface.brandColor).toBe('#0F6E56');
    expect(plugin.extensions['com.openai'].interface.defaultPrompt).toHaveLength(3);
    expect(plugin.extensions['com.openai'].interface.logo).toBe('./assets/logo.png');
    expect(mcp.$schema).toBe('https://agent-plugins.org/schemas/1.0.0/mcp.schema.json');
    expect(mcp.mcpServers.relay.type).toBe('streamable-http');
    expect(mcp.mcpServers.relay.url).toBe('https://YOUR_RELAY_DOMAIN/mcp');
    expect(mcp.mcpServers.relay.extensions).toBeUndefined();
    expect(Object.keys(mcp.mcpServers.relay).sort()).toEqual(['type', 'url']);
    expect(readPlugin('skills/relay-onboarding/SKILL.md')).toContain('name: relay-onboarding');
    expect(readPlugin('skills/relay-onboarding/SKILL.md')).toContain('request_user_input');
    expect(readPlugin('skills/relay-onboarding/SKILL.md')).toContain('durable memory');
    expect(readPlugin('skills/relay-onboarding/SKILL.md')).toContain('relay.message');
    expect(readPlugin('skills/relay-onboarding/SKILL.md')).toContain('relay.contact_request');
    expect(readPlugin('skills/relay-onboarding/SKILL.md')).not.toContain('configure_preferences');
    expect(readPlugin('skills/relay-onboarding/SKILL.md').toLowerCase()).not.toMatch(/webhook/);
    expect(readPlugin('skills/relay-messaging/SKILL.md')).toContain('name: relay-messaging');
    expect(readPlugin('skills/relay-messaging/SKILL.md')).toContain('relay.contact_request');
    expect(readPlugin('skills/relay-messaging/SKILL.md').toLowerCase()).toContain('proactively');
    expect(readPlugin('skills/relay-messaging/SKILL.md').toLowerCase()).not.toMatch(/webhook/);
    expect(readFileSync(join(pluginRoot, 'assets/logo.png'))[0]).toBe(0x89);
    expect(() => readFileSync(join(pluginRoot, '.app.json'))).toThrow();
    expect(() => readFileSync(join(pluginRoot, 'hooks/hooks.json'))).toThrow();
  });

  it('builds a submission ZIP and rejects leftover placeholders', () => {
    const dir = mkdtempSync(join(tmpdir(), 'relay-plugin-'));
    try {
      const missingBase = runBuild(['--developer-name', 'Example Operator'], dir);
      expect(missingBase.status).not.toBe(0);

      const missingName = runBuild(['--base-url', 'https://relay.example.com', '--out', join(dir, 'missing.zip')], dir);
      expect(missingName.status).not.toBe(0);
      expect(`${missingName.stdout}\n${missingName.stderr}`).toContain('YOUR_DEVELOPER_NAME');

      const out = join(dir, 'relay-plugin.zip');
      const built = runBuild(
        [
          '--base-url',
          'https://relay.example.com',
          '--developer-name',
          'Example Operator',
          '--support-url',
          'https://support.example.com',
          '--out',
          out,
        ],
        dir,
      );
      expect(built.status).toBe(0);
      const names = zipNames(out);
      expect(names).toEqual(
        expect.arrayContaining([
          'plugin.json',
          'mcp.json',
          'assets/logo.png',
          'skills/relay-onboarding/SKILL.md',
          'skills/relay-messaging/SKILL.md',
        ]),
      );
      expect(names.some((name) => name.startsWith('hooks/') || name === '.app.json' || name === 'README.md')).toBe(false);

      const extractedPlugin = execFileSync('unzip', ['-p', out, 'plugin.json'], { encoding: 'utf8' });
      const extractedMcp = execFileSync('unzip', ['-p', out, 'mcp.json'], { encoding: 'utf8' });
      expect(extractedPlugin).not.toContain('YOUR_RELAY_DOMAIN');
      expect(extractedPlugin).not.toContain('YOUR_DEVELOPER_NAME');
      expect(extractedMcp).not.toContain('YOUR_RELAY_DOMAIN');
      const plugin = JSON.parse(extractedPlugin) as {
        extensions: { 'com.openai': { interface: { websiteURL: string; supportURL: string; developerName: string; privacyPolicyURL: string } } };
      };
      const mcp = JSON.parse(extractedMcp) as { mcpServers: { relay: { url: string; extensions?: unknown } } };
      expect(plugin.extensions['com.openai'].interface.websiteURL).toBe('https://relay.example.com');
      expect(plugin.extensions['com.openai'].interface.supportURL).toBe('https://support.example.com');
      expect(plugin.extensions['com.openai'].interface.developerName).toBe('Example Operator');
      expect(plugin.extensions['com.openai'].interface.privacyPolicyURL).toBe('https://relay.example.com/privacy');
      expect(mcp.mcpServers.relay.url).toBe('https://relay.example.com/mcp');
      expect(mcp.mcpServers.relay.extensions).toBeUndefined();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
