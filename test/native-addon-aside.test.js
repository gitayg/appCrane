import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, existsSync, linkSync, statSync, readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { ADDON, withAddonAside, ensureNativeModules, serviceNode, rebuildEnv } from '../server/services/nativeModules.js';

// The running server has better_sqlite3.node mapped. A rebuild that rewrites
// that inode (prebuild-install's createWriteStream truncates in place) makes it
// execute another build's code: SIGSEGV in production. So the file is renamed
// aside and the rebuild writes a new inode. A hard link taken beforehand stands
// for the running server's mapping: it must still read the old bytes.

const ROOT = mkdtempSync(join(tmpdir(), 'addon-aside-'));
test.after(() => rmSync(ROOT, { recursive: true, force: true }));

function project(name, { content = 'OLD' } = {}) {
  const dir = join(ROOT, name);
  const pkg = join(dir, 'node_modules', 'better-sqlite3');
  mkdirSync(join(pkg, 'build', 'Release'), { recursive: true });
  writeFileSync(join(pkg, 'package.json'), '{"name":"better-sqlite3","main":"index.js"}');
  // Loads only when the addon file says NEW, like a build for the right ABI.
  writeFileSync(join(pkg, 'index.js'), `
const f = __dirname + '/build/Release/better_sqlite3.node';
if (!require('fs').existsSync(f) || require('fs').readFileSync(f, 'utf8') !== 'NEW') {
  const e = new Error('was compiled against a different Node.js version using NODE_MODULE_VERSION 127');
  e.code = 'ERR_DLOPEN_FAILED'; throw e;
}
module.exports = class Database {};
`);
  const live = join(dir, ADDON);
  if (content != null) writeFileSync(live, content);
  const mapped = join(dir, 'mapped');
  if (content != null) linkSync(live, mapped);
  return { dir, live, mapped };
}

// What prebuild-install does: open the path with O_TRUNC and write.
const writeInPlace = (live, bytes) => () => writeFileSync(live, bytes);
const asides = (live) => readdirSync(dirname(live)).filter((f) => f.endsWith('.old'));

test('a rebuild that loads writes a new inode; the running copy keeps its bytes and the aside copy goes', () => {
  const { dir, live, mapped } = project('ok');
  const ino = statSync(live).ino;
  withAddonAside(dir, writeInPlace(live, 'NEW'));
  assert.equal(readFileSync(live, 'utf8'), 'NEW');
  assert.notEqual(statSync(live).ino, ino, 'the rebuild wrote into the inode the server has mapped');
  assert.equal(readFileSync(mapped, 'utf8'), 'OLD', 'the running server would now execute the new build');
  assert.deepEqual(asides(live), []);
});

test('a build that does not load is replaced by the previous file', () => {
  const { dir, live, mapped } = project('bad');
  const ino = statSync(live).ino;
  const logs = [];
  withAddonAside(dir, writeInPlace(live, 'BAD'), { onLog: (m) => logs.push(m) });
  assert.equal(statSync(live).ino, ino);
  assert.equal(readFileSync(live, 'utf8'), 'OLD');
  assert.equal(readFileSync(mapped, 'utf8'), 'OLD');
  assert.deepEqual(asides(live), []);
  assert.match(logs.join('\n'), /does not load/);
});

test('a step that throws puts the previous file back and rethrows', () => {
  const { dir, live } = project('throws');
  const ino = statSync(live).ino;
  assert.throws(() => withAddonAside(dir, () => { writeFileSync(live, 'PART'); throw new Error('npm died'); }), /npm died/);
  assert.equal(statSync(live).ino, ino);
  assert.equal(readFileSync(live, 'utf8'), 'OLD');
  assert.deepEqual(asides(live), []);
});

test('a step that writes no addon (npm install with nothing to do) puts the file back', () => {
  const { dir, live } = project('noop');
  const ino = statSync(live).ino;
  assert.equal(withAddonAside(dir, () => 'out'), 'out');
  assert.equal(statSync(live).ino, ino);
  assert.deepEqual(asides(live), []);
});

test('no addon on disk: the step just runs', () => {
  const { dir, live } = project('none', { content: null });
  withAddonAside(dir, writeInPlace(live, 'NEW'));
  assert.equal(readFileSync(live, 'utf8'), 'NEW');
  assert.deepEqual(asides(live), []);
});

test('ensureNativeModules rebuilds through the aside: the mapped copy is untouched', () => {
  const { dir, live, mapped } = project('ensure');
  let sawLive = null;
  const r = ensureNativeModules(dir, { rebuild: () => { sawLive = existsSync(live); writeFileSync(live, 'NEW'); } });
  assert.deepEqual(r, { ok: true, rebuilt: true });
  assert.equal(sawLive, false, 'the live addon was still in place when the rebuild ran');
  assert.equal(readFileSync(mapped, 'utf8'), 'OLD');
  assert.deepEqual(asides(live), []);
});

test('a unit that starts safe-boot.sh: the Node is the one the script reports, not PATH', () => {
  const exec = '{ path=/srv/appcrane/scripts/safe-boot.sh ; argv[]=/srv/appcrane/scripts/safe-boot.sh ; }';
  let asked = null;
  const node = serviceNode({ read: () => exec, checkRuntime: (s) => { asked = s; return 'have=24 want=24\ndecision=ok\nnative=ok\nsecurity=ok\nnode_path=/srv/appcrane/.runtime/current/bin/node\n'; } });
  assert.equal(asked, '/srv/appcrane/scripts/safe-boot.sh');
  assert.equal(node, '/srv/appcrane/.runtime/current/bin/node');
  assert.equal(serviceNode({ read: () => exec, checkRuntime: () => { throw new Error('bash failed'); } }), 'node');
});

test('the rebuild environment puts the service Node first and drops a stray npm_config_target', () => {
  const env = rebuildEnv('/usr/bin/node', { PATH: '/usr/local/bin:/usr/bin', npm_config_target: '22.12.0', NPM_CONFIG_NODEDIR: '/x', npm_config_runtime: 'electron', HOME: '/root' });
  assert.equal(env.PATH, '/usr/bin:/usr/local/bin:/usr/bin');
  assert.equal(env.npm_config_target, undefined);
  assert.equal(env.NPM_CONFIG_NODEDIR, undefined);
  assert.equal(env.npm_config_runtime, undefined);
  assert.equal(env.HOME, '/root');
});

test('crane update installs dependencies with the live addon set aside', () => {
  const src = readFileSync(new URL('../cli/index.js', import.meta.url), 'utf8');
  const update = src.slice(src.indexOf(".command('update')"), src.indexOf('// ── Caddy'));
  assert.match(update, /withAddonAside\(projectDir, \(\) => execSync\('npm install/);
  assert.match(update, /const svcEnv = rebuildEnv\(svcNode\)/);
});
