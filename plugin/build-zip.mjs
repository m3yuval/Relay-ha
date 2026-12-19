#!/usr/bin/env node
import { crc32 } from 'node:zlib';
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const pluginRoot = dirname(fileURLToPath(import.meta.url));
const PLACEHOLDERS = ['YOUR_RELAY_DOMAIN', 'YOUR_DEVELOPER_NAME'];
const PACKAGE_FILES = ['plugin.json', 'mcp.json'];
const PACKAGE_DIRS = ['skills', 'assets'];

function usage(message) {
  if (message) console.error(message);
  console.error(
    'Usage: node plugin/build-zip.mjs --base-url https://relay.example.com [--developer-name NAME] [--support-url https://relay.example.com] [--out relay-plugin.zip]',
  );
  process.exit(1);
}

function parseArgs(argv) {
  const options = { baseUrl: '', developerName: '', supportUrl: '', out: '' };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = () => {
      const value = argv[i + 1];
      if (!value || value.startsWith('--')) usage(`Missing value for ${arg}`);
      i += 1;
      return value;
    };
    if (arg === '--base-url') options.baseUrl = next();
    else if (arg.startsWith('--base-url=')) options.baseUrl = arg.slice('--base-url='.length);
    else if (arg === '--developer-name') options.developerName = next();
    else if (arg.startsWith('--developer-name=')) options.developerName = arg.slice('--developer-name='.length);
    else if (arg === '--support-url') options.supportUrl = next();
    else if (arg.startsWith('--support-url=')) options.supportUrl = arg.slice('--support-url='.length);
    else if (arg === '--out') options.out = next();
    else if (arg.startsWith('--out=')) options.out = arg.slice('--out='.length);
    else usage(`Unknown argument: ${arg}`);
  }
  return options;
}

function normalizeHttpsOrigin(value, label) {
  let url;
  try {
    url = new URL(value);
  } catch {
    usage(`${label} must be an HTTPS origin.`);
  }
  if (url.protocol !== 'https:') usage(`${label} must be an HTTPS origin.`);
  if (url.username || url.password || url.search || url.hash) usage(`${label} must be an origin without credentials or a query.`);
  if (url.pathname !== '/' && url.pathname !== '') usage(`${label} must not include a path.`);
  return url.origin;
}

function replacePlaceholders(value, baseUrl, developerName) {
  if (typeof value === 'string') {
    let next = value.split('https://YOUR_RELAY_DOMAIN').join(baseUrl);
    if (developerName) next = next.split('YOUR_DEVELOPER_NAME').join(developerName);
    return next;
  }
  if (Array.isArray(value)) return value.map((item) => replacePlaceholders(item, baseUrl, developerName));
  if (value && typeof value === 'object') {
    const next = {};
    for (const [key, item] of Object.entries(value)) next[key] = replacePlaceholders(item, baseUrl, developerName);
    return next;
  }
  return value;
}

function collectFiles(dir, files = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) collectFiles(path, files);
    else if (entry.isFile()) files.push(path);
  }
  return files;
}

function dosDateTime(date = new Date()) {
  const year = Math.max(date.getFullYear(), 1980);
  const dosTime = (date.getHours() << 11) | (date.getMinutes() << 5) | Math.floor(date.getSeconds() / 2);
  const dosDate = ((year - 1980) << 9) | ((date.getMonth() + 1) << 5) | date.getDate();
  return { dosTime, dosDate };
}

function zipStore(entries) {
  const { dosTime, dosDate } = dosDateTime();
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const entry of entries) {
    const name = Buffer.from(entry.name, 'utf8');
    const data = entry.data;
    const crc = crc32(data) >>> 0;
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0, 6);
    local.writeUInt16LE(0, 8);
    local.writeUInt16LE(dosTime, 10);
    local.writeUInt16LE(dosDate, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(name.length, 26);
    local.writeUInt16LE(0, 28);
    const localFull = Buffer.concat([local, name, data]);
    locals.push(localFull);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0, 8);
    central.writeUInt16LE(0, 10);
    central.writeUInt16LE(dosTime, 12);
    central.writeUInt16LE(dosDate, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(data.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt16LE(0, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE(0, 38);
    central.writeUInt32LE(offset, 42);
    centrals.push(Buffer.concat([central, name]));
    offset += localFull.length;
  }
  const centralDir = Buffer.concat(centrals);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(0, 4);
  end.writeUInt16LE(0, 6);
  end.writeUInt16LE(entries.length, 8);
  end.writeUInt16LE(entries.length, 10);
  end.writeUInt32LE(centralDir.length, 12);
  end.writeUInt32LE(offset, 16);
  end.writeUInt16LE(0, 20);
  return Buffer.concat([...locals, centralDir, end]);
}

function assertNoPlaceholders(label, text) {
  for (const placeholder of PLACEHOLDERS) {
    if (text.includes(placeholder)) usage(`${label} still contains ${placeholder}.`);
  }
}

const options = parseArgs(process.argv.slice(2));
if (!options.baseUrl) usage('--base-url is required.');
const baseUrl = normalizeHttpsOrigin(options.baseUrl.trim(), '--base-url');
const developerName = options.developerName.trim();
if (developerName && PLACEHOLDERS.some((placeholder) => developerName.includes(placeholder))) {
  usage('--developer-name must not contain a template placeholder.');
}
const supportUrl = options.supportUrl.trim()
  ? normalizeHttpsOrigin(options.supportUrl.trim(), '--support-url')
  : baseUrl;
const outPath = resolve(options.out.trim() || 'relay-plugin.zip');

const rewritten = {};
for (const file of PACKAGE_FILES) {
  const parsed = JSON.parse(readFileSync(join(pluginRoot, file), 'utf8'));
  const next = replacePlaceholders(parsed, baseUrl, developerName);
  if (file === 'plugin.json') next.extensions['com.openai'].interface.supportURL = supportUrl;
  const text = `${JSON.stringify(next, null, 2)}\n`;
  assertNoPlaceholders(file, text);
  JSON.parse(text);
  rewritten[file] = text;
}

const entries = PACKAGE_FILES.map((file) => ({ name: file, data: Buffer.from(rewritten[file], 'utf8') }));
for (const dir of PACKAGE_DIRS) {
  for (const file of collectFiles(join(pluginRoot, dir)).sort()) {
    entries.push({ name: relative(pluginRoot, file).split(sep).join('/'), data: readFileSync(file) });
  }
}

if (entries.some((entry) => entry.name === '.app.json' || entry.name === 'hooks' || entry.name.startsWith('hooks/'))) {
  usage('Submission ZIP must not include hooks/ or .app.json.');
}

mkdirSync(dirname(outPath), { recursive: true });
writeFileSync(outPath, zipStore(entries));
console.log(`Wrote ${outPath}`);
