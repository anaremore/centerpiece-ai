// node --test scripts/release-artifacts.test.mjs (Issue #87)
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

import { checksums, collect, manifest, readBrand, readVersion } from './release-artifacts.mjs';

function scratch(t) {
  const dir = mkdtempSync(join(tmpdir(), 'release-artifacts-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function put(path, text) {
  mkdirSync(join(path, '..'), { recursive: true });
  writeFileSync(path, text);
}

test('brand and version come from brand.toml and tauri.conf.json', () => {
  const { slug, daemonName } = readBrand();
  assert.match(slug, /^[a-z0-9-]+$/);
  assert.ok(daemonName.length > 0);
  const version = readVersion();
  assert.equal(readVersion(undefined, `v${version}`), version);
  assert.throws(() => readVersion(undefined, `v${version}-other`), /does not match/);
  assert.throws(() => readVersion(undefined, version), /does not match/);
});

test('collect renames installers and their signatures by platform', (t) => {
  const dir = scratch(t);
  const bundle = join(dir, 'bundle');
  put(join(bundle, 'nsis', 'Some App_0.1.0_x64-setup.exe'), 'nsis');
  put(join(bundle, 'nsis', 'Some App_0.1.0_x64-setup.exe.sig'), 'sig-nsis');
  put(join(bundle, 'msi', 'Some App_0.1.0_x64_en-US.msi'), 'msi');
  put(join(bundle, 'msi', 'ignored.wixobj'), 'x');
  const out = join(dir, 'out');
  const written = collect({ bundleDir: bundle, platform: 'windows-x86_64', outDir: out, slug: 'app', version: '0.1.0' });
  assert.deepEqual(written.sort(), [
    'app_0.1.0_windows-x86_64-setup.exe',
    'app_0.1.0_windows-x86_64-setup.exe.sig',
    'app_0.1.0_windows-x86_64.msi',
  ]);
  assert.equal(readFileSync(join(out, 'app_0.1.0_windows-x86_64-setup.exe'), 'utf8'), 'nsis');
  assert.throws(() => collect({ bundleDir: bundle, platform: 'windows', outDir: out, slug: 'app', version: '0.1.0' }), /unknown platform/);
  assert.throws(() => collect({ bundleDir: join(dir, 'empty'), platform: 'linux-x86_64', outDir: out, slug: 'app', version: '0.1.0' }), /no installers/);
});

test('checksums match sha256sum format and skip themselves', (t) => {
  const dir = scratch(t);
  writeFileSync(join(dir, 'b.deb'), 'bbb');
  writeFileSync(join(dir, 'a.AppImage'), 'aaa');
  checksums(dir);
  checksums(dir); // idempotent: never hashes SHA256SUMS.txt itself
  const sha = (text) => createHash('sha256').update(text).digest('hex');
  assert.equal(readFileSync(join(dir, 'SHA256SUMS.txt'), 'utf8'), `${sha('aaa')}  a.AppImage\n${sha('bbb')}  b.deb\n`);
});

test('manifest lists only signed updater artifacts, with default keys per OS', (t) => {
  const dir = scratch(t);
  for (const [name, sig] of [
    ['app_0.1.0_windows-x86_64-setup.exe', 'SIG-NSIS'],
    ['app_0.1.0_windows-x86_64.msi', 'SIG-MSI'],
    ['app_0.1.0_darwin-aarch64.app.tar.gz', 'SIG-MAC'],
    ['app_0.1.0_linux-x86_64.AppImage', 'SIG-APPIMAGE'],
    ['app_0.1.0_linux-x86_64.deb', null],
    ['app_0.1.0_darwin-aarch64.dmg', null],
  ]) {
    writeFileSync(join(dir, name), 'x');
    if (sig) writeFileSync(join(dir, `${name}.sig`), `${sig}\n`);
  }
  const doc = manifest({ dir, baseUrl: 'https://example.test/rel/v0.1.0/', version: '0.1.0', pubDate: '2026-01-01T00:00:00.000Z' });
  assert.deepEqual(Object.keys(doc.platforms).sort(), [
    'darwin-aarch64',
    'darwin-aarch64-app',
    'linux-x86_64',
    'linux-x86_64-appimage',
    'windows-x86_64',
    'windows-x86_64-msi',
    'windows-x86_64-nsis',
  ]);
  assert.deepEqual(doc.platforms['windows-x86_64'], {
    signature: 'SIG-NSIS',
    url: 'https://example.test/rel/v0.1.0/app_0.1.0_windows-x86_64-setup.exe',
  });
  assert.equal(doc.platforms['darwin-aarch64'].signature, 'SIG-MAC');
  assert.deepEqual(JSON.parse(readFileSync(join(dir, 'latest.json'), 'utf8')), doc);
  assert.ok(!readdirSync(dir).includes('SHA256SUMS.txt'));
});

test('manifest refuses plain http and an unsigned directory', (t) => {
  const dir = scratch(t);
  writeFileSync(join(dir, 'app_0.1.0_linux-x86_64.AppImage'), 'x');
  assert.throws(() => manifest({ dir, baseUrl: 'http://example.test', version: '0.1.0' }), /https/);
  assert.throws(() => manifest({ dir, baseUrl: 'https://example.test', version: '0.1.0' }), /no signed updater/);
});

test('collect skips unpacked .AppDir and .app bundles and readBrand rejects unsafe names', (t) => {
  const dir = scratch(t);
  const bundle = join(dir, 'bundle');
  put(join(bundle, 'appimage', 'App_0.1.0_amd64.AppImage'), 'img');
  put(join(bundle, 'appimage', 'App.AppDir', 'nested.AppImage'), 'should-be-ignored');
  put(join(bundle, 'macos', 'App.app', 'Contents', 'nested.app.tar.gz'), 'should-be-ignored');
  const out = join(dir, 'out');
  const written = collect({ bundleDir: bundle, platform: 'linux-x86_64', outDir: out, slug: 'app', version: '0.1.0' });
  assert.deepEqual(written, ['app_0.1.0_linux-x86_64.AppImage']);

  const badRoot = join(dir, 'bad-brand');
  put(join(badRoot, 'brand.toml'), 'slug = "app"\ndaemon_name = "bad\'name"\n');
  assert.throws(() => readBrand(badRoot), /unsafe characters/);
});
