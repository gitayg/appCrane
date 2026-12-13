import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runHostUpdate, reportHostUpdate } from '../server/services/hostUpdate.js';
import Database from 'better-sqlite3';
import { deployHold } from '../cli/hostUpdate.js';
import { afterSelfUpdate } from '../server/services/hostUpdateJob.js';

// 2026-12-13: the three production hosts ran Ubuntu's docker.io 29.1.3 with
// containerd 2.2.1/2.2.2 and runc 1.3.4/1.4.0 and no live-restore, so a
// containerd or runc fix from Ubuntu would have needed a Docker restart that
// stops every app, and nothing applied one anyway.

const silent = { info() {}, warn() {}, error() {} };
const DJSON = '/etc/docker/daemon.json';

function dockerHost({
  liveRestore = false, swarm = 'inactive', version = '29.10.1', daemon = '{"log-opts":{"max-size":"10m"},"runtimes":{"runsc":{"path":"/usr/local/bin/runsc"}}}\n',
  validates = true, reloadApplies = true, sudo = true, images = 'busybox:latest\n',
  pkgs = { 'docker.io': ['29.10.1-0ubuntu1', '29.10.1-0ubuntu1'], containerd: ['2.2.1-0ubuntu1~24.04.3', '2.2.1-0ubuntu1~24.04.4'], runc: ['1.3.4-0ubuntu1~24.04.1', '1.3.4-0ubuntu1~24.04.2'] },
  running = 7, dropTo = null, installs = true, answersAfter = true, restartApplies = true, appcraneBack = true,
} = {}) {
  const calls = [];
  const files = { [DJSON]: daemon };
  const state = { liveRestore, installed: false, server: version, appcrane: true };
  const run = async (bin, args) => {
    const line = [bin, ...args].join(' ');
    calls.push(line);
    const sudoed = bin === 'sudo' && args[0] === '-n';
    const b = sudoed ? args[1] : bin;
    const a = sudoed ? args.slice(2) : args;
    const cmd = [b, ...a].join(' ');
    const ok = (out = '') => ({ ok: true, out, err: '' });
    const no = (err = 'failed') => ({ ok: false, out: '', err });
    if (line === 'sudo -n true') return sudo ? ok() : no('a password is required');
    if (cmd === 'sh -c command -v apt-get') return ok('/usr/bin/apt-get');
    if (cmd.startsWith('docker info') && state.installed && !answersAfter) return no('Cannot connect to the Docker daemon');
    if (cmd.startsWith('docker info')) return ok(JSON.stringify({ ServerVersion: state.server, LiveRestoreEnabled: state.liveRestore, Swarm: { LocalNodeState: swarm } }));
    if (b === 'cat') return files[a[0]] !== undefined ? ok(files[a[0]]) : no('No such file');
    if (b === 'sh' && a[1].includes('printf')) { files[a[4]] = a[3]; return ok(); }
    if (b === 'dockerd') return validates ? ok() : no('unable to configure the Docker daemon with file /etc/docker/daemon.json.new: the following directives don\'t match any configuration option: live-restor');
    if (b === 'mv') { files[a[2]] = files[a[1]]; delete files[a[1]]; return ok(); }
    if (cmd === 'systemctl reload docker') { if (reloadApplies) state.liveRestore = JSON.parse(files[DJSON])['live-restore'] === true; return ok(); }
    if (cmd.startsWith('docker images')) return ok(images);
    if (cmd.startsWith('docker run')) return ok('127.0.0.1\tlocalhost\n172.17.0.1\tprobe.test\n');
    if (cmd.startsWith('apt-cache policy')) {
      const want = a.slice(1);
      return ok(Object.entries(pkgs).filter(([n]) => want.includes(n)).map(([n, [i, c]]) =>
        `${n}:\n  Installed: ${state.installed && installs ? c : i}\n  Candidate: ${c}\n  Version table:\n *** ${i} 500\n        500 http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages\n`).join(''));
    }
    if (b === 'dpkg' && a[0] === '--compare-versions') return a[1].localeCompare(a[3], undefined, { numeric: true }) < 0 ? ok() : no('');
    if (cmd.includes('apt-get install')) { state.installed = true; return installs ? ok() : no('E: Sub-process /usr/bin/dpkg returned an error code (1)'); }
    if (cmd === 'systemctl restart docker') { if (restartApplies) state.server = pkgs['docker.io'][1].split('-')[0]; state.appcrane = appcraneBack; return ok(); }
    if (cmd === 'systemctl start appcrane') { state.appcrane = true; return ok(); }
    if (cmd === 'systemctl is-active appcrane') return state.appcrane ? ok('active\n') : { ok: false, out: 'inactive\n', err: '' };
    if (cmd.startsWith('docker ps')) return ok(Array.from({ length: running }, (_, i) => `id${i} app${i}\n`).join(''));
    if (b === 'docker' && a[0] === 'top') return state.installed && dropTo !== null && Number(a[1].slice(2)) >= dropTo ? no('task not found') : ok('PID');
    return ok();
  };
  return { run, calls, files, state, idx: (re) => calls.findIndex((c) => re.test(c)) };
}
const fsFor = (h) => ({ exists: (p) => h.files[p] !== undefined, read: () => '' });
const base = { platform: 'linux', isRoot: false, env: { APPCRANE_SKIP_CADDY_UPGRADE: '1' }, log: silent, dockerPollMs: 1 };

test('live-restore: added to daemon.json with every other key kept, validated as .new, moved in, reloaded, confirmed by docker info', async () => {
  const h = dockerHost({ pkgs: {} });
  const r = await runHostUpdate({ ...base, run: h.run, ...fsFor(h) });
  assert.equal(r.liveRestore.status, 'enabled', r.liveRestore.message);
  assert.deepEqual(JSON.parse(h.files[DJSON]), { 'log-opts': { 'max-size': '10m' }, runtimes: { runsc: { path: '/usr/local/bin/runsc' } }, 'live-restore': true });
  const write = h.idx(/^sudo -n sh -c [\s\S]* \/etc\/docker\/daemon\.json\.new$/);
  const validate = h.idx(/^sudo -n dockerd --validate --config-file \/etc\/docker\/daemon\.json\.new$/);
  const backup = h.idx(/^sudo -n cp -p \/etc\/docker\/daemon\.json \/etc\/docker\/daemon\.json\.appcrane-bak\.\d+$/);
  const move = h.idx(/^sudo -n mv -f \/etc\/docker\/daemon\.json\.new \/etc\/docker\/daemon\.json$/);
  const reload = h.idx(/^sudo -n systemctl reload docker$/);
  assert.ok(write >= 0 && validate > write && backup > validate && move > backup && reload > move, h.calls.join('\n'));
  assert.ok(h.idx(/docker run --rm .*--network bridge --add-host probe\.test:host-gateway/) > reload, 'host-gateway is probed after the reload');
  assert.equal(h.state.liveRestore, true);
});

test('live-restore: a config dockerd --validate refuses is never moved in, and nothing is reloaded', async () => {
  const h = dockerHost({ validates: false, pkgs: {} });
  const before = h.files[DJSON];
  const r = await runHostUpdate({ ...base, run: h.run, ...fsFor(h) });
  assert.equal(r.liveRestore.status, 'failed');
  assert.match(r.liveRestore.message, /dockerd --validate refused/);
  assert.equal(h.files[DJSON], before);
  assert.equal(h.idx(/mv -f|systemctl reload/), -1, h.calls.join('\n'));
});

test('live-restore: Docker 28.x and 29.0-29.2 get the file but no reload, since a reload breaks host-gateway there', async () => {
  for (const version of ['29.1.3', '28.5.2', '29.2.0']) {
    const h = dockerHost({ version, pkgs: {} });
    const r = await runHostUpdate({ ...base, run: h.run, ...fsFor(h) });
    assert.equal(r.liveRestore.status, 'pending', version);
    assert.match(r.liveRestore.message, new RegExp(`Docker ${version.replace(/\./g, '\\.')} was not reloaded`));
    assert.equal(JSON.parse(h.files[DJSON])['live-restore'], true);
    assert.equal(h.idx(/systemctl reload/), -1, version);
  }
});

test('live-restore: left alone when already on, under swarm, set false by the operator, or without root', async () => {
  const on = dockerHost({ liveRestore: true, pkgs: {} });
  assert.equal((await runHostUpdate({ ...base, run: on.run, ...fsFor(on) })).liveRestore.status, 'current');
  const swarm = dockerHost({ swarm: 'active', pkgs: {} });
  assert.match((await runHostUpdate({ ...base, run: swarm.run, ...fsFor(swarm) })).liveRestore.message, /swarm mode is active/);
  const off = dockerHost({ daemon: '{"live-restore": false}', pkgs: {} });
  assert.equal((await runHostUpdate({ ...base, run: off.run, ...fsFor(off) })).liveRestore.status, 'skipped');
  const user = dockerHost({ sudo: false, pkgs: {} });
  assert.equal((await runHostUpdate({ ...base, run: user.run, ...fsFor(user) })).liveRestore.status, 'skipped');
  for (const h of [on, swarm, off, user]) assert.equal(h.idx(/daemon\.json\.new|systemctl reload/), -1, h.calls.join('\n'));
});

test('runtime: with live-restore on, only the packages apt has newer are upgraded, noninteractive, old config kept, containers counted before and after', async () => {
  const h = dockerHost({ liveRestore: true });
  const r = await runHostUpdate({ ...base, run: h.run, ...fsFor(h) });
  assert.equal(r.containerRuntime.status, 'upgraded', r.containerRuntime.message);
  assert.deepEqual(r.containerRuntime.packages.map((p) => [p.name, p.from, p.installed]), [
    ['containerd', '2.2.1-0ubuntu1~24.04.3', '2.2.1-0ubuntu1~24.04.4'], ['runc', '1.3.4-0ubuntu1~24.04.1', '1.3.4-0ubuntu1~24.04.2']]);
  assert.deepEqual(r.containerRuntime.containers, { before: 7, after: 7, lost: [] });
  const install = h.calls.find((c) => c.includes('apt-get install'));
  assert.equal(install, 'sudo -n env DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l apt-get install -y --only-upgrade --no-remove -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold containerd runc');
  assert.ok(h.idx(/apt-get update/) < h.idx(/apt-get install/));
  assert.ok(h.idx(/^docker ps /) < h.idx(/apt-get install/));
});

test('runtime: never upgraded while live-restore is off, since the Docker restart would stop every app', async () => {
  const h = dockerHost({ version: '29.1.3' });
  const r = await runHostUpdate({ ...base, run: h.run, ...fsFor(h) });
  assert.equal(r.liveRestore.status, 'pending');
  assert.equal(r.containerRuntime.status, 'skipped');
  assert.match(r.containerRuntime.message, /live-restore is not on/);
  assert.equal(h.calls.some((c) => c.includes('apt-get install')), false, h.calls.join('\n'));

  const now = dockerHost({ version: '29.10.1' });
  const n = await runHostUpdate({ ...base, run: now.run, ...fsFor(now) });
  assert.deepEqual([n.liveRestore.status, n.containerRuntime.status], ['enabled', 'upgraded'], 'turned on and confirmed by docker info first');
  assert.ok(now.idx(/systemctl reload docker/) < now.idx(/apt-get install/));
});

test('runtime: a drop in running containers is reported loudly, in the result, the log and the audit', async () => {
  const h = dockerHost({ liveRestore: true, dropTo: 4 });
  const file = join(mkdtempSync(join(tmpdir(), 'host-docker-')), 'p.json');
  writeFileSync(file, JSON.stringify({}));
  const audits = [];
  const db = { prepare: () => ({ all: () => [] }) };
  const r = await afterSelfUpdate({ file, db, audit: (a, d) => audits.push([a, d]), sweep: async () => ({ rows: [], results: [], checked: 0 }),
    run: (o) => runHostUpdate({ ...base, ...o, log: silent, run: h.run, ...fsFor(h) }) });
  assert.equal(r.containerRuntime.status, 'failed');
  assert.match(r.containerRuntime.message, /CONTAINERS STOPPED: 7 were running before the container runtime upgrade and 4 after/);
  assert.deepEqual(audits[0][1].containerRuntime.containers, { before: 7, after: 4, lost: ['app4', 'app5', 'app6'] });
  assert.equal(audits[0][1].liveRestore.status, 'current');
  const said = [];
  reportHostUpdate(r, { info: () => {}, warn: () => {}, error: (m) => said.push(m) });
  assert.match(said.join('\n'), /CONTAINERS STOPPED/);
});

test('runtime: a new dockerd YY.MM line is not upgraded (live-restore only spans patch releases); a running deployment or the opt-out holds it', async () => {
  const line = dockerHost({ liveRestore: true, pkgs: { 'docker.io': ['29.1.3-0ubuntu4.1', '29.3.0-0ubuntu1'], runc: ['1.4.0-0ubuntu1', '1.4.1-0ubuntu1'] } });
  const l = await runHostUpdate({ ...base, restartDocker: true, run: line.run, ...fsFor(line) });
  assert.equal(l.containerRuntime.status, 'upgraded');
  assert.match(line.calls.find((c) => c.includes('apt-get install')), / runc$/);
  assert.match(l.containerRuntime.message, /patch releases only: docker\.io 29\.1\.3-0ubuntu4\.1 -> 29\.3\.0-0ubuntu1/);

  const busy = dockerHost({ liveRestore: true });
  const b = await runHostUpdate({ ...base, beforeReboot: async () => 'a deployment is still running', run: busy.run, ...fsFor(busy) });
  assert.equal(b.containerRuntime.status, 'held');
  assert.match(b.containerRuntime.message, /but a deployment is still running/);
  assert.equal(busy.calls.some((c) => c.includes('apt-get install')), false);

  const opt = dockerHost({ liveRestore: true });
  const o = await runHostUpdate({ ...base, env: { ...base.env, APPCRANE_SKIP_DOCKER_UPGRADE: '1' }, run: opt.run, ...fsFor(opt) });
  assert.equal(o.containerRuntime.status, 'skipped');
  assert.equal(opt.calls.some((c) => /apt-get (update|install)/.test(c)), false);
});

test('runtime: Docker not answering after the upgrade fails the step', async () => {
  const h = dockerHost({ liveRestore: true, answersAfter: false });
  const r = await runHostUpdate({ ...base, run: h.run, ...fsFor(h) });
  assert.equal(r.containerRuntime.status, 'failed');
  assert.match(r.containerRuntime.message, /DOCKER IS NOT ANSWERING/);
});

const patch = { 'docker.io': ['29.1.3-0ubuntu3~24.04.2', '29.1.4-0ubuntu1'] };

test('dockerd: the server never replaces it (the restart takes AppCrane and apt with it), it names crane host-update', async () => {
  const h = dockerHost({ liveRestore: true, version: '29.1.3', pkgs: patch });
  const r = await runHostUpdate({ ...base, run: h.run, ...fsFor(h) });
  assert.equal(r.containerRuntime.status, 'held');
  assert.match(r.containerRuntime.message, /docker\.io 29\.1\.3.* -> 29\.1\.4-0ubuntu1\. Run on this server: crane host-update/);
  assert.equal(h.idx(/apt-get install|systemctl restart docker/), -1);
});

test('dockerd: the CLI restarts Docker after docker.io (the package does not) and starts AppCrane if it stayed down', async () => {
  const h = dockerHost({ liveRestore: true, version: '29.1.3', pkgs: patch, appcraneBack: false });
  const r = await runHostUpdate({ ...base, restartDocker: true, run: h.run, ...fsFor(h) });
  assert.equal(r.containerRuntime.status, 'upgraded', r.containerRuntime.message);
  assert.ok(h.idx(/systemctl restart docker/) > h.idx(/apt-get install/));
  assert.ok(h.idx(/systemctl start appcrane/) > h.idx(/systemctl restart docker/));
  const stale = dockerHost({ liveRestore: true, version: '29.1.3', pkgs: patch, restartApplies: false });
  const s = await runHostUpdate({ ...base, restartDocker: true, run: stale.run, ...fsFor(stale) });
  assert.equal(s.containerRuntime.status, 'failed');
  assert.match(s.containerRuntime.message, /29\.1\.4-0ubuntu1 is installed, but the running Docker is still 29\.1\.3/);
});

test('live-restore: a file that already has it is not rewritten on every run', async () => {
  const h = dockerHost({ version: '29.1.3', daemon: '{"live-restore":true}', pkgs: {} });
  assert.equal((await runHostUpdate({ ...base, run: h.run, ...fsFor(h) })).liveRestore.status, 'pending');
  assert.equal(h.idx(/appcrane-bak|mv -f/), -1);
});

test('crane host-update holds the runtime upgrade while a deployment runs, or when it cannot tell', () => {
  const dir = mkdtempSync(join(tmpdir(), 'host-docker-hold-'));
  assert.match(deployHold(dir, 'd'), /could not be checked/);
  mkdirSync(join(dir, 'd'));
  const db = new Database(join(dir, 'd', 'deployhub.db'));
  db.exec("CREATE TABLE apps(id, slug, name); CREATE TABLE deployments(id, app_id, env, status, started_at)");
  assert.equal(deployHold(dir, 'd'), null);
  db.exec("INSERT INTO deployments VALUES (1, 1, 'sandbox', 'building', datetime('now'))");
  assert.match(deployHold(dir, 'd'), /a deployment is running/);
  db.close();
});
