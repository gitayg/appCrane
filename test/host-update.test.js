import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runHostUpdate, rebootStatus, reportHostUpdate } from '../server/services/hostUpdate.js';
import { FIPS_CADDY_SCRIPT, compareCaddyVersions } from '../server/services/fipsCaddyUpdate.js';
import { nodeSecurityStatus, latestSecurityRelease } from '../server/services/nodeSecurity.js';
import { planNodeUpgrade, verifySecurityUpgrade } from '../server/services/nodeUpgrade.js';
import { buildPendingRecord } from '../server/services/selfUpdate.js';
import { afterSelfUpdate } from '../server/services/hostUpdateJob.js';

// 2026-12-12: app.opswat.com ran Caddy 2.11.4 and apphub 2.11.2, below the
// forward_auth fix in 2.11.5 and the 2.11.8 fixes, because install.sh installed
// Caddy once and nothing upgraded it. Node sat on 24.22.3 / 24.23.0 after the
// December security release because the built-in advisory list ended at
// October. app.opswat.com had waited ten days for a kernel and libc6 reboot.

const silent = { info() {}, warn() {}, error() {} };

// A host in a box: each command answered by the first matching rule, every call recorded.
const PIN = 'a'.repeat(64);
function host({ installed = '2.11.4', candidate = '2.11.9', diverted = false, validates = true, installs = true,
  activeAfter = true, units = {}, sudo = true, truename = '/usr/bin/caddy.apt', fipsSha = 'b'.repeat(64),
  fipsInstalls = true, pinned = '2.11.9' } = {}) {
  const calls = [];
  let upgraded = false;
  let sha = fipsSha;
  const run = async (bin, args) => {
    const line = [bin, ...args].join(' ');
    calls.push(line);
    const cmd = line.replace(/^sudo -n /, '');
    const ok = (out = '') => ({ ok: true, out, err: '' });
    const no = (err = 'failed') => ({ ok: false, out: '', err });
    if (line === 'sudo -n true') return sudo ? ok() : no('a password is required');
    if (cmd === 'sh -c command -v apt-get') return ok('/usr/bin/apt-get');
    if (cmd.startsWith('dpkg-divert --listpackage')) return ok(diverted ? 'LOCAL\n' : '');
    if (cmd.startsWith('dpkg-divert --truename')) return ok(`${diverted ? truename : '/usr/bin/caddy'}\n`);
    if (cmd === `bash ${FIPS_CADDY_SCRIPT} pinned`) return ok(`version=${pinned}\nsha256=${PIN}\n`);
    if (cmd === 'sha256sum /usr/bin/caddy') return ok(`${sha}  /usr/bin/caddy\n`);
    if (cmd === 'env GODEBUG=fips140=on /usr/bin/caddy version') return ok('v2.11.8 h1:x\n');
    if (cmd === `bash ${FIPS_CADDY_SCRIPT} install`) {
      if (!fipsInstalls) return no('[fips-caddy] ERROR: the new Caddy does not accept /etc/caddy/Caddyfile, so nothing was changed: Error: unrecognized directive: foo');
      sha = PIN; return ok();
    }
    if (cmd.startsWith('dpkg -S')) return ok('caddy: /usr/bin/caddy');
    if (cmd.includes('apt-get update')) return ok();
    if (cmd === 'apt-cache policy caddy') return ok(`caddy:\n  Installed: ${upgraded ? candidate : installed}\n  Candidate: ${candidate}\n`);
    if (cmd.startsWith('dpkg --compare-versions')) {
      const [, , a, , b] = args.length === 4 ? ['', ...args] : args;
      return a.localeCompare(b, undefined, { numeric: true }) < 0 ? ok() : no('');
    }
    if (cmd.startsWith('mktemp')) return ok('/var/tmp/appcrane-caddy-T\n');
    if (cmd.startsWith('sh -c cd "$1" && apt-get download')) return ok();
    if (cmd.includes(' validate --config')) return validates ? ok() : no('Error: adapting config: unrecognized directive: foo');
    if (cmd.includes('apt-get install')) { if (installs) upgraded = true; return installs ? ok() : no('E: dpkg was interrupted'); }
    if (cmd === 'systemctl is-active caddy') return ok(upgraded && !activeAfter ? 'failed' : 'active');
    if (cmd.startsWith('systemctl is-enabled')) return ok(units[args[1]] ?? 'enabled');
    if (cmd.startsWith('shutdown -r')) return ok();
    return ok();
  };
  return { run, calls, sudoed: () => calls.filter((c) => c.startsWith('sudo -n ') && c !== 'sudo -n true') };
}
const fs = ({ reboot = false, pkgs = 'linux-image-7.0.0-1021-aws\nlibc6\nlibc6\n', caddy = true, marker = false } = {}) => ({
  exists: (p) => (p === '/usr/bin/caddy' || p === '/etc/caddy/Caddyfile' ? caddy
    : p === '/var/lib/appcrane-fips/caddy.sha256' ? marker : p === FIPS_CADDY_SCRIPT ? true : reboot && p === '/run/reboot-required'),
  read: () => pkgs,
});
const base = { platform: 'linux', isRoot: false, env: {}, log: silent };

test('Caddy is upgraded to the repository\'s candidate, after the new binary validated the live config as the caddy user', async () => {
  const h = host();
  const r = await runHostUpdate({ ...base, run: h.run, ...fs() });
  assert.deepEqual([r.caddy.status, r.caddy.from, r.caddy.to], ['upgraded', '2.11.4', '2.11.9']);
  const i = (re) => h.calls.findIndex((c) => re.test(c));
  const validate = i(/runuser -u caddy -- \/var\/tmp\/appcrane-caddy-T\/new\/usr\/bin\/caddy validate --config \/etc\/caddy\/Caddyfile/);
  const backup = i(/^sudo -n cp -p \/usr\/bin\/caddy /);
  const install = i(/apt-get install -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold \/var\/tmp\/appcrane-caddy-T\/caddy\.deb$/);
  assert.ok(validate > 0 && backup > validate && install > backup, h.calls.join('\n'));
  assert.match(h.calls[install], /^sudo -n env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get/, 'needrestart must not restart Docker or AppCrane');
  assert.equal(r.reboot.status, 'not_needed');
});

test('a config the new Caddy rejects keeps the old one: nothing is installed', async () => {
  const h = host({ validates: false });
  const r = await runHostUpdate({ ...base, run: h.run, ...fs() });
  assert.equal(r.caddy.status, 'failed');
  assert.match(r.caddy.message, /does not accept this server's config, so 2\.11\.4 was kept: .*unrecognized directive/);
  assert.equal(h.calls.some((c) => c.includes('apt-get install')), false);
});

test('an upgrade that does not come up puts the previous binary back', async () => {
  const h = host({ activeAfter: false });
  const r = await runHostUpdate({ ...base, run: h.run, ...fs() });
  assert.equal(r.caddy.status, 'failed');
  assert.ok(h.calls.includes('sudo -n install -m 0755 -o root -g root /var/tmp/appcrane-caddy-T/caddy.previous /usr/bin/caddy'));
  assert.ok(h.calls.includes('sudo -n systemctl restart caddy'));
  assert.equal(h.calls.includes('sudo -n rm -rf /var/tmp/appcrane-caddy-T'), false, 'the failed copy is kept for a look');
});

test('nothing to do, the FIPS build, opt-out, no sudo: Caddy is left alone', async () => {
  const cur = host({ installed: '2.11.9' });
  assert.equal((await runHostUpdate({ ...base, run: cur.run, ...fs() })).caddy.status, 'current');
  assert.equal(cur.calls.some((c) => c.includes('apt-get download')), false);
  const other = host({ diverted: true });
  const o = (await runHostUpdate({ ...base, run: other.run, ...fs() })).caddy;
  assert.equal(o.status, 'skipped');
  assert.match(o.message, /not by scripts\/fips-caddy\.sh/);
  assert.equal(other.calls.some((c) => /apt-get (update|download|install)|fips-caddy\.sh install/.test(c)), false);
  const off = host();
  assert.equal((await runHostUpdate({ ...base, env: { APPCRANE_SKIP_CADDY_UPGRADE: '1' }, run: off.run, ...fs() })).caddy.status, 'skipped');
  assert.equal(off.sudoed().length, 0);
  const user = host({ sudo: false });
  const r = await runHostUpdate({ ...base, run: user.run, ...fs({ reboot: true }) });
  assert.equal(r.caddy.status, 'skipped');
  assert.equal(r.reboot.status, 'needed');
  assert.equal(user.sudoed().length, 0);
});

test('reboot: only when allowed, every service comes back by itself, and nothing holds it', async () => {
  const flagged = fs({ reboot: true });
  assert.deepEqual(rebootStatus(flagged), { required: true, packages: ['libc6', 'linux-image-7.0.0-1021-aws'] });

  const asked = host({ installed: '2.11.9' });
  const r = await runHostUpdate({ ...base, allowReboot: true, run: asked.run, ...flagged });
  assert.equal(r.reboot.status, 'scheduled');
  assert.ok(asked.calls.includes('sudo -n shutdown -r +1 AppCrane: finishing installed system updates'));

  const notAsked = host({ installed: '2.11.9' });
  assert.equal((await runHostUpdate({ ...base, run: notAsked.run, ...flagged })).reboot.status, 'needed');
  assert.equal(notAsked.calls.some((c) => c.includes('shutdown')), false);

  const optOut = host({ installed: '2.11.9' });
  assert.equal((await runHostUpdate({ ...base, allowReboot: true, env: { APPCRANE_SKIP_HOST_REBOOT: '1' }, run: optOut.run, ...flagged })).reboot.status, 'needed');

  const disabled = host({ installed: '2.11.9', units: { docker: 'disabled' } });
  const d = await runHostUpdate({ ...base, allowReboot: true, run: disabled.run, ...flagged });
  assert.equal(d.reboot.status, 'refused');
  assert.match(d.reboot.message, /docker\.service is not enabled/);
  assert.equal(disabled.calls.some((c) => c.includes('shutdown')), false);

  const busy = host({ installed: '2.11.9' });
  const b = await runHostUpdate({ ...base, allowReboot: true, beforeReboot: async () => 'a deployment is still running', run: busy.run, ...flagged });
  assert.equal(b.reboot.status, 'held');
  assert.equal(busy.calls.some((c) => c.includes('shutdown')), false);

  const none = host({ installed: '2.11.9' });
  assert.equal((await runHostUpdate({ ...base, allowReboot: true, run: none.run, ...fs() })).reboot.status, 'not_needed');
  assert.equal(none.calls.some((c) => c.includes('shutdown')), false);
});

const noSweep = async () => ({ rows: [], results: [], checked: 0 });

test('a self-update reboots only when the admin who started it said so', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'host-update-job-'));
  const file = join(dir, 'pending.json');
  const pre = { targetVersion: '9.9.9', sha: 'abc', pendingMigrations: [], spa: {} };
  const rec = (o) => buildPendingRecord({ cwd: dir, previousVersion: '9.9.8', previousSha: 'old', preflight: pre, snapshot: { ok: false }, healthUrl: 'x', dbPath: 'y', pid: 1, ...o });
  const db = { prepare: () => ({ all: () => [] }) };
  const seen = [];
  const run = async (o) => { seen.push(o.allowReboot); return { caddy: { status: 'current', message: '' }, reboot: { status: 'not_needed', message: '' } }; };
  for (const [record, want] of [[rec({ hostReboot: true }), true], [rec({}), false], [{ target_version: '9.9.9' }, false]]) {
    writeFileSync(file, JSON.stringify(record));
    const audits = [];
    await afterSelfUpdate({ file, db, audit: (a, d) => audits.push([a, d]), run, sweep: noSweep });
    assert.equal(seen.at(-1), want, JSON.stringify(record).slice(0, 80));
    assert.equal(audits[0][0], 'host-update');
  }
  const src = readFileSync(new URL('../server/index.js', import.meta.url), 'utf8');
  assert.match(src, /hostReboot: req\.query\.reboot === '1'/);
});

test('a self-update holds the reboot while a deployment runs, and gives up after the wait', async () => {
  const file = join(mkdtempSync(join(tmpdir(), 'host-update-hold-')), 'p.json');
  writeFileSync(file, JSON.stringify({ host_reboot: true }));
  const db = { prepare: () => ({ all: () => [{ id: 1, status: 'building', age_seconds: 30 }] }) };
  let hold;
  await afterSelfUpdate({
    file, db, audit() {}, sweep: noSweep, waitMs: 30, pollMs: 10,
    run: async (o) => { hold = await o.beforeReboot(); return { caddy: { status: 'current', message: '' }, reboot: { status: 'held', message: '' } }; },
  });
  assert.equal(hold, 'a deployment is still running');
});

test('Node: a runtime older than the latest security release of its line is vulnerable, whatever the built-in list says', async () => {
  assert.equal(nodeSecurityStatus('24.23.0').status, 'ok', 'the October list alone');
  const s = nodeSecurityStatus('24.23.0', undefined, '24.24.0');
  assert.deepEqual([s.status, s.minimum], ['vulnerable', '24.24.0']);
  assert.match(s.message, /older than 24\.24\.0, the latest Node 24 security release/);
  assert.equal(nodeSecurityStatus('24.24.0', undefined, '24.24.0').status, 'ok');
  assert.equal(nodeSecurityStatus('26.15.0', undefined, '24.24.0').status, 'ok', 'another line\'s release is ignored');
  assert.equal(nodeSecurityStatus('22.22.0', undefined, '22.23.0').minimum, '22.23.4', 'the list wins when it asks for more');
  assert.equal(verifySecurityUpgrade('24.23.0', '24.24.0').ok, false);
  assert.equal(verifySecurityUpgrade('24.24.0', '24.24.0').ok, true);

  const index = [
    { version: 'v26.15.0', security: true }, { version: 'v24.24.1', security: false },
    { version: 'v24.24.0', security: true }, { version: 'v24.23.0', security: false }, { version: 'v24.22.1', security: true },
  ];
  const fetchImpl = async () => ({ ok: true, json: async () => index });
  assert.equal(await latestSecurityRelease(24, { fetchImpl }), '24.24.0');
  assert.equal(await latestSecurityRelease(20, { fetchImpl }), null);
  assert.equal(await latestSecurityRelease(24, { fetchImpl: async () => { throw new Error('offline'); } }), null);
});

test('Node: a host with passwordless sudo patches through apt with sudo, as safe-boot does', () => {
  const p = planNodeUpgrade({ floor: 22, currentMajor: 24, currentVersion: '24.23.0', securityRelease: '24.24.0', platform: 'linux',
    isRoot: false, hasSudo: true, hasApt: true, nodePath: '/usr/bin/node', arch: 'x64' });
  assert.deepEqual([p.upgrade, p.security, p.targetMajor], [true, true, 24]);
  assert.match(p.commands[0][1][1], /setup_24\.x \| sudo -n bash -$/);
  assert.deepEqual(p.commands[1], ['sudo', ['-n', 'env', 'DEBIAN_FRONTEND=noninteractive', 'NEEDRESTART_MODE=l', 'apt-get', 'install', '-y', 'nodejs']]);
});

test('crane update patches the host after the restart, and --no-reboot keeps it to a report', () => {
  const src = readFileSync(new URL('../cli/index.js', import.meta.url), 'utf8');
  const update = src.slice(src.indexOf(".command('update')"), src.indexOf(".command('host-update')"));
  const restart = update.indexOf("restartService('appcrane'");
  const host = update.indexOf('await updateHost({ projectDir, allowReboot: restarted && opts.reboot })');
  assert.ok(restart > 0 && host > restart, 'the host step runs after AppCrane restarted, and reboots only then');
  assert.match(update, /\.option\('--no-reboot'/);
  assert.match(update, /latestSecurityRelease\(pathMajor\(\)\)/);
});

// The FIPS Caddy (scripts/fips-caddy.sh) was skipped by every update, so a release
// that moved its pin never reached a host, and nobody heard when apt offered a
// newer Caddy than the pinned FIPS build.
const fipsInstall = (h) => h.calls.filter((c) => c.endsWith(`fips-caddy.sh install`));

test('FIPS Caddy: a host without the script\'s marker and its own diversion is never handed to fips-caddy.sh', async () => {
  for (const [opts, files] of [[{}, fs({ marker: true })], [{ diverted: true, truename: '/usr/local/bin/caddy.custom' }, fs({ marker: true })], [{ diverted: true }, fs()]]) {
    const h = host(opts);
    await runHostUpdate({ ...base, run: h.run, ...files });
    assert.equal(fipsInstall(h).length, 0, JSON.stringify(opts));
    assert.equal(h.calls.some((c) => c.includes('fips-caddy.sh')), false, JSON.stringify(opts));
  }
  const apt = host();
  assert.equal((await runHostUpdate({ ...base, run: apt.run, ...fs({ marker: true }) })).caddy.status, 'upgraded', 'a marker alone leaves the apt path in charge');
});

test('FIPS Caddy at the pin is current and the script is not run', async () => {
  const h = host({ diverted: true, fipsSha: PIN });
  const r = await runHostUpdate({ ...base, run: h.run, ...fs({ marker: true }) });
  assert.equal(r.caddy.status, 'current');
  assert.match(r.caddy.message, /FIPS Caddy 2\.11\.9 is installed, the build this AppCrane release pins\.$/);
  assert.equal(fipsInstall(h).length, 0);
  assert.equal(r.caddy.warning, undefined);
});

test('FIPS Caddy off the pin: the shipped script installs it as root', async () => {
  const h = host({ diverted: true });
  const r = await runHostUpdate({ ...base, run: h.run, ...fs({ marker: true }) });
  assert.deepEqual([r.caddy.status, r.caddy.from, r.caddy.to], ['upgraded', '2.11.8', '2.11.9']);
  assert.deepEqual(fipsInstall(h), [`sudo -n bash ${FIPS_CADDY_SCRIPT} install`]);
  assert.ok(FIPS_CADDY_SCRIPT.endsWith('/scripts/fips-caddy.sh'));
  assert.equal(h.calls.some((c) => /apt-get (download|install)/.test(c)), false);
});

test('FIPS Caddy install that fails is reported failed with the script\'s reason and whether Caddy runs', async () => {
  const h = host({ diverted: true, fipsInstalls: false });
  const r = await runHostUpdate({ ...base, run: h.run, ...fs({ marker: true }) });
  assert.equal(r.caddy.status, 'failed');
  assert.match(r.caddy.message, /FIPS Caddy 2\.11\.9 was not installed \(\[fips-caddy\] ERROR: the new Caddy does not accept .*unrecognized directive: foo\); Caddy is running\./);
});

test('FIPS Caddy behind apt: the result says so and the report logs it as a warning', async () => {
  const h = host({ diverted: true, fipsSha: PIN, candidate: '2.12.0-1' });
  const r = await runHostUpdate({ ...base, run: h.run, ...fs({ marker: true }) });
  assert.equal(r.caddy.status, 'current');
  assert.match(r.caddy.message, /FIPS Caddy 2\.11\.9 is pinned; Caddy 2\.12\.0 is available from apt: AppCrane needs a new FIPS build \(fips-go tag\) before this host can move\./);
  const warned = [];
  reportHostUpdate(r, { info() {}, warn: (m) => warned.push(m), error() {} });
  assert.ok(warned.includes(r.caddy.message), warned.join('\n'));
  assert.equal(fipsInstall(h).length, 0);

  for (const candidate of ['2.11.9', '2.11.9-1', '2.11.8', '2.11.9~beta.1-1']) {
    const same = host({ diverted: true, fipsSha: PIN, candidate });
    const s = await runHostUpdate({ ...base, run: same.run, ...fs({ marker: true }) });
    assert.equal(s.caddy.warning, undefined, candidate);
    const info = [];
    reportHostUpdate(s, { info: (m) => info.push(m), warn() {}, error() {} });
    assert.ok(info.includes(s.caddy.message), candidate);
  }
  assert.ok(compareCaddyVersions('1:2.12.0-1', '2.11.9') > 0);
  assert.ok(compareCaddyVersions('2.11.10', '2.11.9') > 0);
  assert.equal(compareCaddyVersions('2.11.9-3', 'v2.11.9'), 0);
});

test('FIPS Caddy: APPCRANE_SKIP_CADDY_UPGRADE=1 leaves it alone', async () => {
  const h = host({ diverted: true });
  const r = await runHostUpdate({ ...base, env: { APPCRANE_SKIP_CADDY_UPGRADE: '1' }, run: h.run, ...fs({ marker: true }) });
  assert.equal(r.caddy.status, 'skipped');
  assert.equal(h.calls.some((c) => c.includes('fips-caddy.sh')), false);
});
