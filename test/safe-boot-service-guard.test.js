import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, existsSync, chmodSync, linkSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

// scripts/safe-boot.sh is appcrane.service's ExecStart. Run by hand from a root
// shell whose first `node` was v22 (the service runs v24), it judged the addon
// broken, ran `npm rebuild better-sqlite3` under v22 over the running server's
// mapped better_sqlite3.node (prebuild-install rewrites it in place), and went
// on to start a second server; the live one died of SIGSEGV twice. Now it:
//   - refuses to run beside an active service unless systemd started it as that unit,
//   - picks Node the way the unit does (its PATH), not the calling shell's PATH,
//   - renames the addon aside before rebuilding it.
// systemctl, npm, apt-get, curl and sudo are stubs that record their calls.

const SCRIPT = fileURLToPath(new URL('../scripts/safe-boot.sh', import.meta.url));
const ROOT = mkdtempSync(join(tmpdir(), 'sb-guard-'));
test.after(() => rmSync(ROOT, { recursive: true, force: true }));
let n = 0;

function exe(path, body) { writeFileSync(path, `#!/bin/bash\n${body}\n`); chmodSync(path, 0o755); }

function setup({ addon = 'OLD', npmWrites = 'NEW' } = {}) {
  const dir = join(ROOT, `c${n++}`);
  const app = join(dir, 'app');
  const stubs = join(dir, 'stubs');
  const calls = join(dir, 'calls');
  mkdirSync(join(app, 'server'), { recursive: true });
  mkdirSync(stubs, { recursive: true });
  writeFileSync(calls, '');
  writeFileSync(join(app, 'package.json'), '{"name":"appcrane","version":"0.0.0"}');
  writeFileSync(join(app, 'server', 'index.js'), `require('fs').appendFileSync(${JSON.stringify(calls)}, 'server ' + process.execPath + '\\n');`);
  const pkg = join(app, 'node_modules', 'better-sqlite3');
  mkdirSync(join(pkg, 'build', 'Release'), { recursive: true });
  writeFileSync(join(pkg, 'package.json'), '{"name":"better-sqlite3","main":"index.js"}');
  writeFileSync(join(pkg, 'index.js'), `
const f = __dirname + '/build/Release/better_sqlite3.node';
if (!require('fs').existsSync(f) || require('fs').readFileSync(f, 'utf8') !== 'NEW') throw new Error('NODE_MODULE_VERSION 127');
module.exports = class { prepare() { return { get() { return 1; } }; } };
`);
  const live = join(pkg, 'build', 'Release', 'better_sqlite3.node');
  if (addon != null) { writeFileSync(live, addon); linkSync(live, join(dir, 'mapped')); }
  // systemctl answers from STUB_* variables.
  exe(join(stubs, 'systemctl'), `echo "systemctl $*" >> ${calls}
case "$*" in
  "is-active --quiet appcrane") [ "$STUB_ACTIVE" = 1 ];;
  "show -p MainPID --value appcrane") echo "\${STUB_MAINPID:-4242}";;
  "show -p InvocationID --value appcrane") echo "\${STUB_INVOCATION:-}";;
  "show -p LoadState --value appcrane") echo "\${STUB_LOADSTATE:-loaded}";;
  "show -p Environment --value appcrane") echo "\${STUB_ENVIRONMENT:-}";;
  "show -p ExecStart --value appcrane") echo "\${STUB_EXECSTART:-}";;
  "show-environment") echo "PATH=\${STUB_MANAGER_PATH:-}";;
esac`);
  // npm records the node it would run and any npm_config_target, then writes the
  // addon the way prebuild-install does: O_TRUNC on the path, same inode if it exists.
  exe(join(stubs, 'npm'), `echo "npm $* node=$(command -v node) target=\${npm_config_target-unset}" >> ${calls}
[ "$1" = rebuild ] && printf '%s' '${npmWrites}' > ${live}
exit 0`);
  for (const b of ['apt-get', 'curl', 'sudo']) exe(join(stubs, b), `echo "${b} $*" >> ${calls}; exit 1`);
  // Two Nodes: "shellnode" is first on the caller's PATH, "unitnode" is on the unit's.
  for (const d of ['shellnode', 'unitnode']) {
    mkdirSync(join(dir, d), { recursive: true });
    exe(join(dir, d, 'node'), `echo "node[${d}] $*" >> ${calls}; exec ${JSON.stringify(process.execPath)} "$@"`);
  }
  return { dir, app, stubs, calls, live };
}

function boot(c, env = {}, args = []) {
  const base = { HOME: c.dir, APPCRANE_DIR: c.app, DATA_DIR: join(c.app, 'data'), BOOT_GRACE_SECONDS: '0' };
  const r = spawnSync('bash', [SCRIPT, ...args], {
    env: { ...base, PATH: `${join(c.dir, 'shellnode')}:${c.stubs}:/usr/bin:/bin`, ...env },
    encoding: 'utf8', timeout: 60000,
  });
  return { ...r, calls: readFileSync(c.calls, 'utf8') };
}

test('run by hand while appcrane.service is active: refuses before any apt, npm or node step', () => {
  const c = setup();
  const r = boot(c, { STUB_ACTIVE: '1', STUB_MAINPID: '4242', STUB_INVOCATION: 'abc' });
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /safe-boot\.sh is run by appcrane\.service; it is already running \(PID 4242\)\. Use `crane update` or `systemctl restart appcrane`\./);
  assert.doesNotMatch(r.calls, /^(npm|apt-get|curl|sudo|node\[|server)/m, `ran before refusing:\n${r.calls}`);
  assert.equal(readFileSync(c.live, 'utf8'), 'OLD');
});

test('INVOCATION_ID of another unit is still refused', () => {
  const c = setup();
  const r = boot(c, { STUB_ACTIVE: '1', STUB_INVOCATION: 'abc', INVOCATION_ID: 'other' });
  assert.notEqual(r.status, 0);
  assert.doesNotMatch(r.calls, /^(npm|node\[|server)/m);
});

test('started by systemd as appcrane.service (INVOCATION_ID is the unit\'s): boots', () => {
  const c = setup();
  const r = boot(c, { STUB_ACTIVE: '1', STUB_INVOCATION: 'abc', INVOCATION_ID: 'abc' });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.calls, /^server /m, 'the server was not started');
});

test('unit not active, or no systemctl at all: boots', () => {
  const c = setup();
  assert.equal(boot(c, { STUB_ACTIVE: '0' }).status, 0);
  const d = setup();
  rmSync(join(d.stubs, 'systemctl'));
  const r = boot(d, { PATH: `${join(d.dir, 'shellnode')}:${d.stubs}:/bin` });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.calls, /^server /m);
});

test('by hand with the unit installed: Node comes from the unit\'s PATH, not the shell\'s', () => {
  const c = setup();
  const unitPath = `${join(c.dir, 'unitnode')}:${c.stubs}:/usr/bin:/bin`;
  const r = boot(c, { STUB_ACTIVE: '0', STUB_ENVIRONMENT: `LANG=C PATH=${unitPath}` }, ['--check-runtime']);
  assert.match(r.stdout, new RegExp(`node_path=${join(c.dir, 'unitnode', 'node')}$`, 'm'), r.stdout + r.stderr);
  // Unit without Environment=PATH: systemd's manager PATH.
  const m = boot(c, { STUB_ACTIVE: '0', STUB_MANAGER_PATH: unitPath }, ['--check-runtime']);
  assert.match(m.stdout, new RegExp(`node_path=${join(c.dir, 'unitnode', 'node')}$`, 'm'));
  // A unit that runs node directly: that node's directory.
  const x = boot(c, { STUB_ACTIVE: '0', STUB_EXECSTART: `{ path=${join(c.dir, 'unitnode', 'node')} ; argv[]=node server/index.js ; }`, STUB_MANAGER_PATH: '/usr/bin:/bin' }, ['--check-runtime']);
  assert.match(x.stdout, new RegExp(`node_path=${join(c.dir, 'unitnode', 'node')}$`, 'm'));
  // Under systemd the PATH already is the unit's and is kept.
  const s = boot(c, { STUB_ACTIVE: '0', INVOCATION_ID: 'abc', STUB_ENVIRONMENT: `PATH=${unitPath}` }, ['--check-runtime']);
  assert.match(s.stdout, new RegExp(`node_path=${join(c.dir, 'shellnode', 'node')}$`, 'm'));
});

test('the rebuild runs on the chosen Node, without the caller\'s npm_config_target, and never in place', () => {
  const c = setup();
  const ino = statSync(c.live).ino;
  const unitPath = `${join(c.dir, 'unitnode')}:${c.stubs}:/usr/bin:/bin`;
  const r = boot(c, { STUB_ACTIVE: '0', STUB_ENVIRONMENT: `PATH=${unitPath}`, npm_config_target: '22.12.0' });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.calls, new RegExp(`^npm rebuild better-sqlite3 node=${join(c.dir, 'unitnode', 'node')} target=unset$`, 'm'), r.calls);
  assert.doesNotMatch(r.calls, /^node\[shellnode\]/m, 'the shell\'s Node was used');
  assert.match(r.stderr, /native addon rebuilt/);
  assert.equal(readFileSync(c.live, 'utf8'), 'NEW');
  assert.notEqual(statSync(c.live).ino, ino, 'the rebuild wrote into the inode the running server has mapped');
  assert.equal(readFileSync(join(c.dir, 'mapped'), 'utf8'), 'OLD');
  assert.ok(!existsSync(`${c.live}.old`));
});

test('a rebuild that does not load puts the previous addon back', () => {
  const c = setup({ npmWrites: 'BAD' });
  const ino = statSync(c.live).ino;
  const r = boot(c, { STUB_ACTIVE: '0' });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stderr, /rebuild did not fix better-sqlite3/);
  assert.equal(statSync(c.live).ino, ino);
  assert.equal(readFileSync(c.live, 'utf8'), 'OLD');
});
