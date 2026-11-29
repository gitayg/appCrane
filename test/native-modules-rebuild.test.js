import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, existsSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ensureNativeModules, probeNativeModules } from '../server/services/nativeModules.js';

// After a Node major upgrade `npm install` keeps the old better-sqlite3 binary
// and every boot stops at ERR_DLOPEN_FAILED (seen on a real host moving 22 -> 24).
// The update must rebuild it, and must refuse to restart if it still fails.

const ROOT = mkdtempSync(join(tmpdir(), 'native-mods-'));
test.after(() => rmSync(ROOT, { recursive: true, force: true }));

function project(name) {
  const dir = join(ROOT, name);
  const pkg = join(dir, 'node_modules', 'better-sqlite3');
  mkdirSync(pkg, { recursive: true });
  writeFileSync(join(pkg, 'package.json'), '{"name":"better-sqlite3","main":"index.js"}');
  writeFileSync(join(pkg, 'index.js'), `
const fs = require('fs');
if (!fs.existsSync(__dirname + '/built')) {
  const e = new Error('was compiled against a different Node.js version using NODE_MODULE_VERSION 127');
  e.code = 'ERR_DLOPEN_FAILED';
  throw e;
}
module.exports = class Database {};
`);
  return { dir, built: join(pkg, 'built') };
}

test('a module built for another Node is rebuilt once and then loads', () => {
  const { dir, built } = project('stale');
  assert.equal(probeNativeModules(dir).ok, false);
  let calls = 0;
  const r = ensureNativeModules(dir, { rebuild: () => { calls++; writeFileSync(built, ''); } });
  assert.deepEqual(r, { ok: true, rebuilt: true });
  assert.equal(calls, 1);
});

test('a module that loads is left alone', () => {
  const { dir, built } = project('fresh');
  writeFileSync(built, '');
  let calls = 0;
  const r = ensureNativeModules(dir, { rebuild: () => { calls++; } });
  assert.deepEqual(r, { ok: true, rebuilt: false });
  assert.equal(calls, 0);
});

test('a rebuild that does not fix it is not ok, with the loader error', () => {
  const { dir } = project('broken');
  const r = ensureNativeModules(dir, { rebuild: () => {} });
  assert.equal(r.ok, false);
  assert.match(r.error, /still does not load after a rebuild/);
  assert.match(r.error, /NODE_MODULE_VERSION 127/);
});

test('crane update rebuilds native modules and does not restart onto a tree that fails', () => {
  const src = readFileSync(new URL('../cli/index.js', import.meta.url), 'utf8');
  const update = src.slice(src.indexOf(".command('update')"), src.indexOf("// ── Caddy"));
  const ensure = update.indexOf('ensureNativeModules(projectDir');
  const restart = update.indexOf("execFileSync('systemctl', ['restart', 'appcrane']");
  assert.ok(ensure > 0 && restart > ensure, 'native check must run before the restart');
  assert.match(update.slice(ensure, restart), /if \(!native\.ok\)[\s\S]*process\.exit\(1\)/);
  assert.ok(update.indexOf('planNodeUpgrade(') < update.indexOf("git reset --hard origin/main"), 'runtime decided before the tree moves');
  assert.ok(existsSync(new URL('../server/services/nodeUpgrade.js', import.meta.url)));
});

// A host can carry a second Node earlier on PATH: production had /usr/local/bin/node
// 22 ahead of the unit's /usr/bin/node 24, so `node` built and checked for the wrong one.
test('the service Node comes from the unit, not from PATH', async () => {
  const { serviceNodeFrom, serviceNode, pathFor } = await import('../server/services/nativeModules.js');
  const real = '{ path=/usr/bin/node ; argv[]=/usr/bin/node server/index.js ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }';
  assert.equal(serviceNodeFrom(real), '/usr/bin/node');
  assert.equal(serviceNodeFrom('{ path=/bin/bash ; argv[]=/bin/bash scripts/safe-boot.sh ; }'), null);
  assert.equal(serviceNode({ read: () => real }), '/usr/bin/node');
  assert.equal(serviceNode({ read: () => { throw new Error('no systemctl'); } }), 'node');
  assert.equal(pathFor('/usr/bin/node', '/usr/local/bin:/usr/bin'), '/usr/bin:/usr/local/bin:/usr/bin');
  assert.equal(pathFor('node', '/usr/local/bin'), '/usr/local/bin');
});

test('the load check runs on the Node it is given', () => {
  const { dir, built } = project('which-node');
  writeFileSync(built, '');
  const fake = join(ROOT, 'fake-node');
  writeFileSync(fake, '#!/bin/sh\necho "NODE_MODULE_VERSION 127 from the other node" >&2\nexit 1\n', { mode: 0o755 });
  assert.equal(probeNativeModules(dir).ok, true);
  const r = probeNativeModules(dir, { node: fake });
  assert.equal(r.ok, false);
  assert.match(r.error, /from the other node/);
});

test('self-update and crane update check and build with the service Node', () => {
  const idx = readFileSync(new URL('../server/index.js', import.meta.url), 'utf8');
  assert.match(idx, /const runNode = process\.env\.APPCRANE_SAFE_BOOT === '1' \? 'node' : process\.execPath;\n\s+const pathNode = execFileSync\(runNode, \['-v'\]/);
  assert.match(idx, /nodeVersion: pathNode, nodeBin: runNode/);
  const su = readFileSync(new URL('../server/services/selfUpdate.js', import.meta.url), 'utf8');
  assert.match(su, /env: \{ \.\.\.process\.env, PATH: pathFor\(nodeBin\) \}/);
  assert.match(su, /probeNativeModules\(staging, \{ node: nodeBin \}\)/);
  const cli = readFileSync(new URL('../cli/index.js', import.meta.url), 'utf8');
  assert.match(cli, /ensureNativeModules\(projectDir, \{ node: svcNode/);
  assert.match(cli, /npm install --omit=dev --prefer-offline', \{ cwd: projectDir, stdio: 'pipe', timeout: 600000, env: svcEnv \}/);
});
