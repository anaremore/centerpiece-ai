#!/usr/bin/env node
// Release artifact helper for .github/workflows/release.yml (Issue #87). No dependencies.
//
//   node scripts/release-artifacts.mjs info [--tag v0.1.0]
//       Prints `slug=`, `daemon_name=` and `version=` lines (for $GITHUB_OUTPUT). The version is
//       read from apps/desktop-agent/tauri.conf.json; with --tag it must equal the tag minus `v`.
//   node scripts/release-artifacts.mjs collect --bundle-dir <target>/release/bundle
//       --platform windows-x86_64 --out dist/release
//       Copies the installers Tauri produced (and their `.sig` files, when signing ran) into --out
//       as `<slug>_<version>_<platform>[-<kind>].<ext>`, so names never depend on the runner.
//   node scripts/release-artifacts.mjs checksums --dir dist/release
//       Writes SHA256SUMS.txt (`sha256sum -c` format) over every other file in --dir.
//   node scripts/release-artifacts.mjs manifest --dir dist/release --base-url <url> [--notes <text>]
//       Writes latest.json, the tauri-plugin-updater static manifest, from the `.sig` files.
//       Exits non-zero if no signed updater artifact is present: it is only run when signing is on.
//
// Product names come from brand.toml, never from this script.

import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

/** Installer kinds Tauri can produce: bundle sub-folder, file suffix, and the name suffix we use. */
export const KINDS = [
  { dir: 'nsis', suffix: '-setup.exe', out: '-setup.exe', updater: 'nsis' },
  { dir: 'msi', suffix: '.msi', out: '.msi', updater: 'msi' },
  { dir: 'dmg', suffix: '.dmg', out: '.dmg', updater: null },
  { dir: 'macos', suffix: '.app.tar.gz', out: '.app.tar.gz', updater: 'app' },
  { dir: 'appimage', suffix: '.AppImage', out: '.AppImage', updater: 'appimage' },
  { dir: 'deb', suffix: '.deb', out: '.deb', updater: 'deb' },
  { dir: 'rpm', suffix: '.rpm', out: '.rpm', updater: 'rpm' },
];

/** `os-arch` keys tauri-plugin-updater looks up, e.g. `windows-x86_64`, `darwin-aarch64`. */
const PLATFORM_RE = /^(windows|darwin|linux)-(x86_64|aarch64|i686|armv7)$/;

/** The default updater artifact per OS (the plain `os-arch` key); others get `os-arch-kind`. */
const DEFAULT_UPDATER = { windows: 'nsis', darwin: 'app', linux: 'appimage' };

const SAFE_NAME_RE = /^[a-z0-9][a-z0-9._-]*$/i;

export function readBrand(root = ROOT) {
  const text = readFileSync(join(root, 'brand.toml'), 'utf8');
  const value = (key) => {
    const match = text.match(new RegExp(`^\\s*${key}\\s*=\\s*"([^"]*)"`, 'm'));
    if (!match) throw new Error(`brand.toml has no '${key}'`);
    if (!SAFE_NAME_RE.test(match[1])) {
      throw new Error(`brand.toml '${key}' has unsafe characters: ${JSON.stringify(match[1])}`);
    }
    return match[1];
  };
  return { slug: value('slug'), daemonName: value('daemon_name') };
}

export function readVersion(root = ROOT, tag) {
  const config = JSON.parse(readFileSync(join(root, 'apps/desktop-agent/tauri.conf.json'), 'utf8'));
  const version = config.version;
  if (typeof version !== 'string' || !/^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$/.test(version)) {
    throw new Error(`tauri.conf.json has no semver version: ${JSON.stringify(version)}`);
  }
  if (tag !== undefined && tag !== `v${version}`) {
    throw new Error(`tag ${tag} does not match tauri.conf.json version ${version} (expected v${version})`);
  }
  return version;
}

function walk(dir) {
  if (!existsSync(dir)) return [];
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    if (entry.isSymbolicLink()) return [];
    const path = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name.endsWith('.app') || entry.name.endsWith('.AppDir')) return [];
      return walk(path);
    }
    return entry.isFile() ? [path] : [];
  });
}

/** Copies installers (+ `.sig`) from a Tauri bundle dir; returns the new file names. */
export function collect({ bundleDir, platform, outDir, slug, version }) {
  if (!PLATFORM_RE.test(platform)) throw new Error(`unknown platform key ${platform}`);
  mkdirSync(outDir, { recursive: true });
  const written = [];
  for (const kind of KINDS) {
    const files = walk(join(bundleDir, kind.dir)).filter((file) => file.endsWith(kind.suffix));
    if (files.length > 1) {
      throw new Error(`more than one ${kind.dir} artifact in ${bundleDir}: ${files.map((f) => basename(f)).join(', ')}`);
    }
    for (const file of files) {
      const name = `${slug}_${version}_${platform}${kind.out}`;
      copyFileSync(file, join(outDir, name));
      written.push(name);
      if (existsSync(`${file}.sig`)) {
        copyFileSync(`${file}.sig`, join(outDir, `${name}.sig`));
        written.push(`${name}.sig`);
      }
    }
  }
  if (written.length === 0) throw new Error(`no installers found under ${bundleDir}`);
  return written;
}

export function checksums(dir) {
  const lines = readdirSync(dir)
    .filter((name) => name !== 'SHA256SUMS.txt' && statSync(join(dir, name)).isFile())
    .sort()
    .map((name) => `${createHash('sha256').update(readFileSync(join(dir, name))).digest('hex')}  ${name}`);
  writeFileSync(join(dir, 'SHA256SUMS.txt'), `${lines.join('\n')}\n`);
  return lines;
}

/** The tauri-plugin-updater static `latest.json` for the signed artifacts in `dir`. */
export function manifest({ dir, baseUrl, version, notes = '', pubDate = new Date().toISOString() }) {
  const base = baseUrl.replace(/\/+$/, '');
  if (!/^https:\/\//.test(base)) throw new Error('--base-url must be https:// (the updater enforces TLS)');
  const platforms = {};
  for (const name of readdirSync(dir).sort()) {
    const kind = KINDS.find((k) => k.updater && name.endsWith(k.out));
    if (!kind || !existsSync(join(dir, `${name}.sig`))) continue;
    const match = name.match(/_((?:windows|darwin|linux)-[a-z0-9_]+?)(?:-setup\.exe|\.[A-Za-z.]+)$/);
    if (!match || !PLATFORM_RE.test(match[1])) continue;
    const key = match[1];
    const entry = {
      signature: readFileSync(join(dir, `${name}.sig`), 'utf8').trim(),
      url: `${base}/${encodeURIComponent(name)}`,
    };
    platforms[`${key}-${kind.updater}`] = entry;
    if (DEFAULT_UPDATER[key.split('-')[0]] === kind.updater) platforms[key] = entry;
  }
  if (Object.keys(platforms).length === 0) {
    throw new Error(`no signed updater artifacts (*.sig) in ${dir}`);
  }
  const doc = { version, notes, pub_date: pubDate, platforms };
  writeFileSync(join(dir, 'latest.json'), `${JSON.stringify(doc, null, 2)}\n`);
  return doc;
}

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    if (!argv[i].startsWith('--')) throw new Error(`unexpected argument ${argv[i]}`);
    const value = argv[i + 1];
    if (value === undefined || value.startsWith('--')) throw new Error(`${argv[i]} needs a value`);
    args[argv[i].slice(2)] = value;
    i += 1;
  }
  return args;
}

function need(args, key) {
  if (!args[key]) throw new Error(`--${key} is required`);
  return args[key];
}

function main([command, ...rest]) {
  const args = parseArgs(rest);
  const { slug, daemonName } = readBrand();
  switch (command) {
    case 'info': {
      const version = readVersion(ROOT, args.tag);
      process.stdout.write(`slug=${slug}\ndaemon_name=${daemonName}\nversion=${version}\n`);
      break;
    }
    case 'collect': {
      const written = collect({
        bundleDir: need(args, 'bundle-dir'),
        platform: need(args, 'platform'),
        outDir: need(args, 'out'),
        slug,
        version: readVersion(),
      });
      process.stdout.write(`${written.join('\n')}\n`);
      break;
    }
    case 'checksums':
      process.stdout.write(`${checksums(need(args, 'dir')).join('\n')}\n`);
      break;
    case 'manifest': {
      const doc = manifest({
        dir: need(args, 'dir'),
        baseUrl: need(args, 'base-url'),
        version: readVersion(),
        notes: args.notes ?? '',
      });
      process.stdout.write(`latest.json: ${Object.keys(doc.platforms).join(', ')}\n`);
      break;
    }
    default:
      throw new Error('usage: release-artifacts.mjs info|collect|checksums|manifest [--options]');
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    main(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`release-artifacts: ${err.message}\n`);
    process.exit(1);
  }
}
