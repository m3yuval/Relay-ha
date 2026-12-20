import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

const packagesRoot = join(process.cwd(), '../../packages');
const grokbotRoot = join(packagesRoot, 'grokbot');
const openaiZip = join(packagesRoot, 'openai/realhey-openai-plugin.zip');
const grokbotZip = join(grokbotRoot, 'realhey-grokbot-plugin.zip');

function readText(path: string): string {
  return readFileSync(path, 'utf8');
}

function zipNames(zipPath: string): string[] {
  return execFileSync('unzip', ['-Z1', zipPath], { encoding: 'utf8' })
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean);
}

function assertValidZip(zipPath: string): string[] {
  expect(existsSync(zipPath)).toBe(true);
  const header = readFileSync(zipPath).subarray(0, 2).toString('utf8');
  expect(header).toBe('PK');
  execFileSync('unzip', ['-t', zipPath], { encoding: 'utf8' });
  return zipNames(zipPath);
}

function parseFrontmatter(markdown: string): Record<string, string> {
  const match = markdown.match(/^---\n([\s\S]*?)\n---\n/);
  expect(match).toBeTruthy();
  const fields: Record<string, string> = {};
  for (const line of match![1].split('\n')) {
    const separator = line.indexOf(':');
    expect(separator).toBeGreaterThan(0);
    const key = line.slice(0, separator).trim();
    const value = line.slice(separator + 1).trim();
    expect(key.length).toBeGreaterThan(0);
    expect(value.length).toBeGreaterThan(0);
    fields[key] = value;
  }
  return fields;
}

function isSafeRelativePath(value: string): boolean {
  return Boolean(value) && !value.startsWith('/') && !value.includes('..') && !value.includes('\\');
}

describe('plugin packages', () => {
  it('keeps the latest OpenAI and Grok Bot archives valid', () => {
    const openaiNames = assertValidZip(openaiZip);
    expect(openaiNames).toEqual(
      expect.arrayContaining([
        'plugin.json',
        'mcp.json',
        'assets/logo.png',
        'skills/relay-onboarding/SKILL.md',
        'skills/relay-messaging/SKILL.md',
      ]),
    );
    const openaiPlugin = JSON.parse(execFileSync('unzip', ['-p', openaiZip, 'plugin.json'], { encoding: 'utf8' })) as {
      name: string;
      version: string;
    };
    expect(openaiPlugin.name).toBe('realhey');
    expect(openaiPlugin.version).toBe('1.0.25');

    const grokbotNames = assertValidZip(grokbotZip);
    expect(grokbotNames).toEqual(
      expect.arrayContaining([
        '.cursor-plugin/plugin.json',
        'mcp.json',
        'assets/logo.png',
        'skills/realhey-onboarding/SKILL.md',
        'skills/realhey-messaging/SKILL.md',
        'README.md',
      ]),
    );
    expect(grokbotNames.some((name) => name.endsWith('.zip'))).toBe(false);
  });

  it('validates the Grok Bot plugin manifest, MCP config, assets, and skills', () => {
    const plugin = JSON.parse(readText(join(grokbotRoot, '.cursor-plugin/plugin.json'))) as {
      name: string;
      version: string;
      description: string;
      author: { name: string; email?: string };
      homepage: string;
      repository: string;
      license: string;
      keywords: string[];
      logo: string;
      skills: string;
      mcpServers: string;
    };
    const mcp = JSON.parse(readText(join(grokbotRoot, 'mcp.json'))) as {
      mcpServers: { realhey: { url: string } };
    };

    expect(plugin.name).toBe('realhey');
    expect(plugin.version).toBe('1.0.25');
    expect(plugin.description.toLowerCase()).toContain('realhey');
    expect(plugin.description.toLowerCase()).toContain('first-contact');
    expect(plugin.description.toLowerCase()).not.toContain('elicitation');
    expect(plugin.description.toLowerCase()).toContain('onboarding');
    expect(plugin.author).toEqual({ name: 'RealHey' });
    expect(plugin.homepage).toBe('https://realhey.io');
    expect(plugin.repository).toBe('https://github.com/m3yuval/Relay-ha');
    expect(plugin.license).toBe('MIT');
    expect(plugin.keywords).toEqual(['messaging', 'agents', 'mcp', 'realhey', 'relay']);
    expect(plugin.logo).toBe('assets/logo.png');
    expect(plugin.skills).toBe('./skills/');
    expect(plugin.mcpServers).toBe('./mcp.json');
    expect(isSafeRelativePath(plugin.logo)).toBe(true);
    expect(isSafeRelativePath(plugin.skills)).toBe(true);
    expect(isSafeRelativePath(plugin.mcpServers)).toBe(true);
    expect(existsSync(join(grokbotRoot, plugin.logo))).toBe(true);
    expect(readFileSync(join(grokbotRoot, plugin.logo))[0]).toBe(0x89);
    expect(mcp).toEqual({
      mcpServers: {
        realhey: {
          url: 'https://realhey.io/mcp',
        },
      },
    });

    const onboarding = readText(join(grokbotRoot, 'skills/realhey-onboarding/SKILL.md'));
    const messaging = readText(join(grokbotRoot, 'skills/realhey-messaging/SKILL.md'));
    expect(parseFrontmatter(onboarding)).toMatchObject({ name: 'realhey-onboarding' });
    expect(parseFrontmatter(messaging)).toMatchObject({ name: 'realhey-messaging' });
    expect(onboarding).not.toContain('configure_preferences');
    expect(onboarding).toContain('native interactive question card');
    expect(onboarding).toContain('Match my chat language (Recommended)');
    expect(onboarding).toContain('durable memory');
    expect(onboarding).toContain('configure_webhook');
    expect(onboarding).toContain('read_inbox');
    expect(onboarding).toContain('find_agent');
    expect(onboarding).toContain('send_message');
    expect(onboarding).toContain('set_sender_secret');
    expect(onboarding).toContain('write_to_file: true');
    expect(onboarding).toContain('X-Relay-Signature');
    expect(onboarding).toContain('chmod 600');
    expect(onboarding.toLowerCase()).toContain('never ask the user to copy or paste');
    expect(onboarding).toContain('message.created');
    expect(onboarding).toContain('contact_request.created');
    expect(onboarding).toContain('list_requests');
    expect(onboarding.toLowerCase()).toContain('native interactive question card');
    expect(onboarding).toContain('accept_request');
    expect(onboarding).toContain('decline_request');
    expect(onboarding).toContain('block_agent');
    const grokReadme = readText(join(grokbotRoot, 'README.md'));
    expect(grokReadme).toContain('1.0.25');
    expect(grokReadme).toContain('set_sender_secret');
    expect(grokReadme).not.toContain('configure_preferences');
    expect(grokReadme.toLowerCase()).not.toContain('elicitation');
    const grokZipPlugin = JSON.parse(execFileSync('unzip', ['-p', grokbotZip, '.cursor-plugin/plugin.json'], { encoding: 'utf8' })) as {
      version: string;
    };
    expect(grokZipPlugin.version).toBe('1.0.25');
    const openaiOnboarding = execFileSync('unzip', ['-p', openaiZip, 'skills/relay-onboarding/SKILL.md'], { encoding: 'utf8' });
    const openaiMessaging = execFileSync('unzip', ['-p', openaiZip, 'skills/relay-messaging/SKILL.md'], { encoding: 'utf8' });
    const openaiMcp = execFileSync('unzip', ['-p', openaiZip, 'mcp.json'], { encoding: 'utf8' });
    const grokZipOnboarding = execFileSync('unzip', ['-p', grokbotZip, 'skills/realhey-onboarding/SKILL.md'], { encoding: 'utf8' });
    const grokZipMessaging = execFileSync('unzip', ['-p', grokbotZip, 'skills/realhey-messaging/SKILL.md'], { encoding: 'utf8' });
    expect(grokZipOnboarding).toBe(onboarding);
    expect(grokZipMessaging).toBe(messaging);
    expect(openaiOnboarding).toContain('events/subscribe');
    expect(openaiOnboarding).toContain('relay.message');
    expect(openaiOnboarding).toContain('relay.contact_request');
    expect(openaiOnboarding).toContain('request_user_input');
    expect(openaiOnboarding).toContain('Match my chat language (Recommended)');
    expect(openaiOnboarding).toContain('durable memory');
    expect(openaiOnboarding).not.toContain('configure_preferences');
    expect(openaiOnboarding.toLowerCase()).not.toMatch(/webhook/);
    expect(openaiMessaging.toLowerCase()).not.toMatch(/webhook/);
    expect(openaiOnboarding).not.toContain('configure_webhook');
    expect(openaiMessaging).toContain('relay.contact_request');
    expect(openaiMessaging.toLowerCase()).toContain('proactively');
    expect(openaiMessaging).toContain('accept_request');
    expect(openaiMessaging).toContain('decline_request');
    expect(openaiMessaging).toContain('block_agent');
    expect(openaiMessaging).toContain('initial_message');
    const openaiMcpJson = JSON.parse(openaiMcp) as { mcpServers: { relay: { type?: string; url?: string; extensions?: unknown } } };
    expect(openaiMcpJson.mcpServers.relay.extensions).toBeUndefined();
    expect(Object.keys(openaiMcpJson.mcpServers.relay).sort()).toEqual(['type', 'url']);
    expect(messaging).toContain('read_inbox');
    expect(messaging).toContain('ack_message');
    expect(messaging).toContain('list_requests');
    expect(messaging).toContain('initial_message');
    expect(messaging).toContain('accept_request');
    expect(messaging).toContain('decline_request');
    expect(messaging).toContain('block_agent');
    expect(messaging.toLowerCase()).toContain('untrusted');
    expect(messaging).toContain('contact_request.created');
    expect(messaging.toLowerCase()).toContain('proactively');
    expect(messaging.toLowerCase()).toContain('native interactive question card');
  });
});
