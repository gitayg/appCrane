import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

// scripts/fips-caddy.sh install run against temp paths, with shims for the
// commands that need root or systemd. The fake Caddy's `healthy` stands for
// "systemd keeps it running": systemctl is-active runs it.

const SCRIPT = fileURLToPath(new URL('../scripts/fips-caddy.sh', import.meta.url));
const sha = (p) => createHash('sha256').update(readFileSync(p)).digest('hex');

function exe(path, body) { writeFileSync(path, `#!/bin/sh\n${body}\n`); chmodSync(path, 0o755); }

function fakeCaddy(path, { name, validates = true, healthy = true, calls }) {
  exe(path, `echo "$1 GODEBUG=$GODEBUG $*" >> '${calls}'
case "$1" in
  version) echo "v${name} h1:fake" ;;
  validate) ${validates ? 'exit 0' : 'echo "Error: adapting config: unrecognized directive: foo" >&2; exit 1'} ;;
  healthy) exit ${healthy ? 0 : 1} ;;
esac`);
}

function box({ newValidates = true, newHealthy = true, previous = 'apt' } = {}) {
  const d = mkdtempSync(join(tmpdir(), 'fips-caddy-'));
  const shims = join(d, 'shims');
  const usrbin = join(d, 'usr', 'bin');
  const state = join(d, 'state');
  const dropin = join(d, 'caddy.service.d');
  const run = join(d, 'run-systemd');
  for (const p of [shims, usrbin, run]) mkdirSync(p, { recursive: true });
  const calls = join(d, 'calls.log');
  writeFileSync(calls, '');
  const bin = join(usrbin, 'caddy');
  const caddyfile = join(d, 'Caddyfile');
  writeFileSync(caddyfile, ':80 {\n\trespond "ok"\n}\n');

  fakeCaddy(bin, { name: previous === 'apt' ? '2.11.4' : '2.11.8-fips', calls });
  if (previous === 'fips') {
    // An earlier install: diverted, marker and drop-in in place.
    fakeCaddy(`${bin}.apt`, { name: '2.11.4', calls });
    writeFileSync(join(d, 'divert'), '');
    mkdirSync(state); writeFileSync(join(state, 'caddy.sha256'), `${sha(bin)}\n`);
    mkdirSync(dropin); writeFileSync(join(dropin, 'fips.conf'), 'old drop-in\n');
  }
  const newBin = join(d, 'caddy-new');
  fakeCaddy(newBin, { name: '2.12.0', validates: newValidates, healthy: newHealthy, calls });

  exe(join(shims, 'id'), 'echo 0');
  exe(join(shims, 'runuser'), `echo "runuser $*" >> '${calls}'; shift 3; exec "$@"`);
  exe(join(shims, 'install'), `mode=755; while [ $# -gt 2 ]; do case "$1" in -m) mode=$2; shift 2;; -o|-g) shift 2;; *) shift;; esac; done
cp "$1" "$2" && chmod "$mode" "$2"`);
  exe(join(shims, 'dpkg-divert'), `f='${join(d, 'divert')}'
echo "dpkg-divert $*" >> '${calls}'
case " $* " in
  *" --list "*) [ -e "$f" ] && echo "local diversion of ${bin} to ${bin}.apt"; exit 0 ;;
  *" --add "*) mv '${bin}' '${bin}.apt'; touch "$f" ;;
  *" --remove "*) mv '${bin}.apt' '${bin}'; rm -f "$f" ;;
esac`);
  exe(join(shims, 'systemctl'), `echo "systemctl $*" >> '${calls}'
case "$1" in
  is-active) exec '${bin}' healthy ;;
  show) echo 0 ;;
esac`);

  const env = {
    ...process.env,
    PATH: `${shims}:${process.env.PATH}`,
    FIPS_CADDY_BIN: bin, FIPS_CADDY_DROPIN_DIR: dropin, FIPS_CADDY_STATE_DIR: state,
    FIPS_CADDY_CONFIG: caddyfile, FIPS_CADDY_SYSTEMCTL: join(shims, 'systemctl'), FIPS_CADDY_SYSTEMD_RUN: run,
  };
  const before = readFileSync(bin, 'utf8');
  const install = () => spawnSync('bash', [SCRIPT, 'install', '--binary', newBin, '--sha256', sha(newBin)], { env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  return {
    d, bin, newBin, calls: () => readFileSync(calls, 'utf8'), before, install,
    marker: () => (existsSync(join(state, 'caddy.sha256')) ? readFileSync(join(state, 'caddy.sha256'), 'utf8').trim() : null),
    dropin: () => (existsSync(join(dropin, 'fips.conf')) ? readFileSync(join(dropin, 'fips.conf'), 'utf8') : null),
    diverted: () => existsSync(join(d, 'divert')),
  };
}

test('install: a Caddyfile the new binary rejects changes nothing and restarts nothing', () => {
  const b = box({ newValidates: false });
  const r = b.install();
  assert.notEqual(r.status, 0, r.stdout);
  assert.match(r.stderr, /does not accept .*Caddyfile, so nothing was changed: Error: adapting config: unrecognized directive/);
  assert.equal(readFileSync(b.bin, 'utf8'), b.before);
  assert.equal(b.diverted(), false);
  assert.equal(b.marker(), null);
  assert.equal(b.dropin(), null);
  assert.doesNotMatch(b.calls(), /systemctl restart/);
  assert.match(b.calls(), /runuser -u caddy -- env GODEBUG=fips140=on .*caddy validate --config .*Caddyfile --adapter caddyfile/);
  assert.match(b.calls(), /^validate GODEBUG=fips140=on /m);
});

test('install over the apt binary: Caddy not active after the restart puts the package binary, diversion, marker and drop-in back', () => {
  const b = box({ newHealthy: false });
  const r = b.install();
  assert.notEqual(r.status, 0, r.stdout);
  assert.match(r.stderr, /did not stay up after the restart; the previous binary was put back and Caddy is running/);
  assert.equal(readFileSync(b.bin, 'utf8'), b.before);
  assert.equal(b.diverted(), false);
  assert.equal(b.marker(), null);
  assert.equal(b.dropin(), null);
  assert.equal((b.calls().match(/systemctl restart caddy/g) || []).length, 2);
});

test('install over an older FIPS build: Caddy not active after the restart puts that build and its marker back', () => {
  const b = box({ newHealthy: false, previous: 'fips' });
  const oldSha = sha(b.bin);
  const r = b.install();
  assert.notEqual(r.status, 0, r.stdout);
  assert.match(r.stderr, /previous binary was put back and Caddy is running/);
  assert.equal(readFileSync(b.bin, 'utf8'), b.before);
  assert.equal(b.diverted(), true);
  assert.equal(b.marker(), oldSha);
  assert.equal(b.dropin(), 'old drop-in\n');
});

test('install that comes up keeps the new binary; a second run changes nothing and does not restart', () => {
  const b = box({ previous: 'fips' });
  const r = b.install();
  assert.equal(r.status, 0, r.stderr);
  assert.equal(sha(b.bin), sha(b.newBin));
  assert.equal(b.marker(), sha(b.newBin));
  assert.match(b.dropin(), /Environment=GODEBUG=fips140=on/);
  const restarts = (b.calls().match(/systemctl restart caddy/g) || []).length;
  assert.equal(restarts, 1);
  const again = b.install();
  assert.equal(again.status, 0, again.stderr);
  assert.match(again.stdout, /already installed/);
  assert.equal((b.calls().match(/systemctl restart caddy/g) || []).length, restarts);
});

test('pinned prints the version and a 64-hex SHA-256 for this architecture', () => {
  const r = spawnSync('bash', [SCRIPT, 'pinned'], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /^version=\d+\.\d+\.\d+\nsha256=[0-9a-f]{64}\n$/);
});
