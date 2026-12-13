// The Docker half of the host update: live-restore, then the container runtime
// packages from apt.
//
// Docker's docs (engine/daemon/live-restore): "On Linux, you can avoid a restart
// (and avoid any downtime for your containers) by reloading the Docker daemon.",
// and live restore across an upgrade "is only supported when installing patch
// releases (YY.MM.x), not for major (YY.MM) daemon upgrades". So live-restore is
// turned on with a reload, and the runtime is patched only while it is on and
// only within dockerd's YY.MM line; a jump to a new line is scripts/docker-upgrade.sh.
//
// A reload on Docker 28.x and 29.0-29.2 empties host-gateway for every new
// container (measured, see scripts/host-hardening.sh), so there the file is
// written and the reload is left to the next Docker restart.
//
// Measured on ubuntu:24.04 with systemd: the containerd and runc packages leave
// dockerd, AppCrane and running containers alone. docker.io is different: its
// package does not restart dockerd when apt runs noninteractively, and restarting
// docker.service also restarts appcrane.service (Requires=docker.service), with
// apt in its cgroup. So dockerd itself is replaced only by `crane host-update`
// (`restartDocker`), which runs outside that service.
import { OOM_APP_FLAG } from './oomPriority.js';
import { CPU_APP_FLAG } from './cpuPriority.js';

const DJSON = '/etc/docker/daemon.json';
const RUNTIME_PACKAGES = ['docker.io', 'containerd', 'runc', 'docker-ce', 'docker-ce-cli', 'containerd.io'];
const DOCKERD_PACKAGES = new Set(['docker.io', 'docker-ce', 'docker-ce-cli']);

const lastLine = (s) => s.trim().split('\n').filter(Boolean).slice(-1)[0] || 'no output';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function dockerInfo(run) {
  const r = await run('docker', ['info', '--format', '{{json .}}'], { timeout: 20000 });
  if (!r.ok) return null;
  try { return JSON.parse(r.out); } catch (_) { return null; }
}

export function reloadBreaksHostGateway(version) {
  const m = /^(\d+)\.(\d+)/.exec(version || '');
  if (!m) return false;
  const [major, minor] = [Number(m[1]), Number(m[2])];
  return major === 28 || (major === 29 && minor < 3);
}

async function hostGatewayWorks(run) {
  const images = (await run('docker', ['images', '--format', '{{.Repository}}:{{.Tag}}'], { timeout: 20000 })).out.split('\n');
  const img = images.find((i) => /^([^/]+\/)*(busybox|alpine|ubuntu|debian):/.test(i) && !i.endsWith(':<none>'));
  if (!img) return { ok: null };
  const r = await run('docker', ['run', '--rm', OOM_APP_FLAG, CPU_APP_FLAG, '--network', 'bridge', '--add-host', 'probe.test:host-gateway', '--entrypoint', 'cat', img, '/etc/hosts'], { timeout: 60000 });
  const ip = r.out.split('\n').map((l) => l.trim().split(/\s+/)).find((f) => f.at(-1) === 'probe.test')?.[0];
  return { ok: r.ok && /^\d{1,3}(\.\d{1,3}){3}$/.test(ip || ''), got: ip || lastLine(r.err) };
}

/** Turn on live-restore in daemon.json and apply it with a reload. */
export async function ensureLiveRestore({ run, root, exists, pollMs = 1000 }) {
  const info = await dockerInfo(run);
  if (!info) return { status: 'skipped', message: 'Docker is not answering, so live-restore was not checked.' };
  if (info.LiveRestoreEnabled === true) return { status: 'current', message: 'Docker live-restore is on: running apps keep running when Docker restarts.' };
  if (info.Swarm?.LocalNodeState === 'active') return { status: 'skipped', message: 'Docker swarm mode is active, and live-restore does not work with it, so it was left off.' };
  if (!root) return { status: 'skipped', message: `Docker live-restore is off and AppCrane has no root or passwordless sudo to turn it on. Add "live-restore": true to ${DJSON}, then run: sudo systemctl reload docker` };

  let cfg = {};
  if (exists(DJSON)) {
    const cur = await root('cat', [DJSON], { timeout: 10000 });
    if (!cur.ok) return { status: 'failed', message: `${DJSON} could not be read: ${lastLine(cur.err)}` };
    try { cfg = cur.out.trim() ? JSON.parse(cur.out) : {}; } catch (_) { return { status: 'failed', message: `${DJSON} is not valid JSON, so live-restore was not added and the file was left alone.` }; }
    if (cfg['live-restore'] === false) return { status: 'skipped', message: `${DJSON} sets "live-restore": false, so it was left as set.` };
  }

  if (cfg['live-restore'] !== true) {
    const fresh = `${DJSON}.new`;
    const content = `${JSON.stringify({ ...cfg, 'live-restore': true }, null, 2)}\n`;
    const wrote = await root('sh', ['-c', 'umask 022 && printf "%s" "$1" > "$2"', 'sh', content, fresh], { timeout: 10000 });
    if (!wrote.ok) return { status: 'failed', message: `${fresh} could not be written: ${lastLine(wrote.err)}` };
    const valid = await root('dockerd', ['--validate', '--config-file', fresh], { timeout: 30000 });
    if (!valid.ok) {
      await root('rm', ['-f', fresh]);
      return { status: 'failed', message: `dockerd --validate refused the config with live-restore added, so ${DJSON} was left alone: ${lastLine(valid.err || valid.out)}` };
    }
    if (exists(DJSON)) await root('cp', ['-p', DJSON, `${DJSON}.appcrane-bak.${Date.now()}`]);
    const moved = await root('mv', ['-f', fresh, DJSON]);
    if (!moved.ok) return { status: 'failed', message: `${DJSON} could not be replaced: ${lastLine(moved.err)}` };
  }

  if (reloadBreaksHostGateway(info.ServerVersion)) {
    return { status: 'pending', message: `Live-restore is set in ${DJSON} but Docker ${info.ServerVersion} was not reloaded: a reload on 28.x and 29.0-29.2 breaks host-gateway for new containers. It applies at the next Docker restart.` };
  }
  const reloaded = await root('systemctl', ['reload', 'docker'], { timeout: 60000 });
  if (!reloaded.ok) return { status: 'failed', message: `Live-restore is set in ${DJSON}, but reloading Docker failed: ${lastLine(reloaded.err)}. Run: sudo systemctl reload docker` };
  let on = false;
  for (let i = 0; i < 10 && !on; i++) {
    if (i) await sleep(pollMs);
    on = (await dockerInfo(run))?.LiveRestoreEnabled === true;
  }
  if (!on) return { status: 'failed', message: `Live-restore is set in ${DJSON} and Docker reloaded, but docker info still reports it off.` };
  const hg = await hostGatewayWorks(run);
  if (hg.ok === false) return { status: 'failed', message: `Live-restore is on, but after the Docker reload a new container got '${hg.got}' for host-gateway: new app containers cannot reach AppCrane or their databases until Docker is restarted.` };
  return { status: 'enabled', message: `Docker live-restore turned on with a reload (running containers untouched)${hg.ok === null ? '; host-gateway not probed (no local busybox/alpine/ubuntu/debian image)' : ''}.` };
}

function parsePolicy(out) {
  const pkgs = {};
  for (const block of out.split(/\n(?=\S)/)) {
    const name = /^(\S+):/.exec(block)?.[1];
    const installed = /Installed:\s*(\S+)/.exec(block)?.[1];
    const candidate = /Candidate:\s*(\S+)/.exec(block)?.[1];
    if (name && installed && installed !== '(none)' && candidate && candidate !== '(none)') pkgs[name] = { installed, candidate };
  }
  return pkgs;
}

const releaseLine = (v) => /^(?:\d+:)?(\d+\.\d+)\./.exec(v)?.[1];

async function runningContainers(run) {
  const r = await run('docker', ['ps', '--no-trunc', '--format', '{{.ID}} {{.Names}}'], { timeout: 20000 });
  if (!r.ok) return null;
  return r.out.split('\n').filter(Boolean).map((l) => { const [id, name] = l.split(' '); return { id, name }; });
}

// docker ps keeps listing a container whose task containerd has lost; docker top asks containerd.
async function unreachable(run, containers) {
  const lost = [];
  for (const c of containers) if (!(await run('docker', ['top', c.id], { timeout: 20000 })).ok) lost.push(c.name);
  return lost;
}

const describe = (list) => list.map((p) => `${p.name} ${p.from} -> ${p.to}`).join(', ');
const isActive = async (run, unit) => (await run('systemctl', ['is-active', unit], { timeout: 10000 })).out.trim() === 'active';

/**
 * Upgrade the installed container runtime packages to apt's candidate while
 * live-restore is on, within the installed YY.MM line. `restartDocker` false
 * (the server) leaves dockerd's own packages to `crane host-update`.
 */
export async function patchContainerRuntime({ run, root, refresh, hold, log, restartDocker = false, pollMs = 2000 }) {
  const info = await dockerInfo(run);
  if (!info) return { status: 'skipped', message: 'Docker is not answering, so the container runtime was not checked.' };
  if (info.LiveRestoreEnabled !== true) return { status: 'skipped', message: 'Docker live-restore is not on, so the container runtime was not upgraded: a Docker restart would stop every app.' };

  await refresh();
  const policy = parsePolicy((await run('apt-cache', ['policy', ...RUNTIME_PACKAGES], { timeout: 30000 })).out);
  const have = Object.entries(policy).map(([n, p]) => `${n} ${p.installed}`).join(', ');
  if (!have) return { status: 'skipped', message: 'Docker was not installed from apt, so AppCrane cannot upgrade it.' };
  const behind = [];
  const newLine = [];
  const dockerd = [];
  for (const [name, { installed, candidate }] of Object.entries(policy)) {
    if (!(await run('dpkg', ['--compare-versions', installed, 'lt', candidate], { timeout: 10000 })).ok) continue;
    const p = { name, from: installed, to: candidate };
    if (name !== 'runc' && releaseLine(installed) !== releaseLine(candidate)) newLine.push(p);
    else if (DOCKERD_PACKAGES.has(name) && !restartDocker) dockerd.push(p);
    else behind.push(p);
  }
  const note = (newLine.length ? ` Not upgraded, because live-restore covers patch releases only: ${describe(newLine)}. Do it in a maintenance window.` : '')
    + (dockerd.length ? ` Waiting, because it restarts AppCrane: ${describe(dockerd)}. Run on this server: crane host-update` : '');
  const waiting = [...newLine, ...dockerd];
  if (!behind.length) {
    return waiting.length ? { status: 'held', packages: waiting, message: `Container runtime updates are waiting.${note}` }
      : { status: 'current', message: `The container runtime is the latest in apt (${have}).` };
  }
  const why = await hold();
  if (why) return { status: 'held', packages: [...behind, ...waiting], message: `Container runtime updates are waiting (${describe(behind)}), but ${why}.${note}` };

  const before = await runningContainers(run);
  if (before === null) return { status: 'failed', message: 'docker ps did not answer, so the running containers could not be counted and the container runtime was not upgraded.' };
  const lostBefore = await unreachable(run, before);
  const watched = before.filter((c) => !lostBefore.includes(c.name));
  const appcraneWasActive = await isActive(run, 'appcrane');

  log.info(`Upgrading the container runtime: ${describe(behind)} (${watched.length} containers running)...`);
  const inst = await root('env', ['DEBIAN_FRONTEND=noninteractive', 'NEEDRESTART_MODE=l', 'apt-get', 'install', '-y', '--only-upgrade', '--no-remove',
    '-o', 'Dpkg::Options::=--force-confdef', '-o', 'Dpkg::Options::=--force-confold', ...behind.map((p) => p.name)], { timeout: 900000 });
  const daemon = behind.find((p) => DOCKERD_PACKAGES.has(p.name) && p.name !== 'docker-ce-cli');
  if (daemon) {
    await root('systemctl', ['restart', 'docker'], { timeout: 180000 });
    if (appcraneWasActive && !(await isActive(run, 'appcrane'))) await root('systemctl', ['start', 'appcrane'], { timeout: 60000 });
  }

  let lost = watched.map((c) => c.name);
  let server = null;
  for (let i = 0; i < 15 && lost.length + !server; i++) {
    if (i) await sleep(pollMs);
    server = (await dockerInfo(run))?.ServerVersion || null;
    if (server) lost = await unreachable(run, watched);
  }
  const now = parsePolicy((await run('apt-cache', ['policy', ...behind.map((p) => p.name)], { timeout: 30000 })).out);
  const packages = behind.map((p) => ({ ...p, installed: now[p.name]?.installed }));
  const containers = { before: watched.length, after: watched.length - lost.length, lost };
  const failed = (message) => ({ status: 'failed', packages, containers, message: message + note });
  if (!server) return failed(`DOCKER IS NOT ANSWERING after the container runtime upgrade (${describe(behind)}): run journalctl -u docker on this server.`);
  if (lost.length) return failed(`CONTAINERS STOPPED: ${containers.before} were running before the container runtime upgrade and ${containers.after} after. Lost: ${lost.join(', ')}. Upgraded: ${describe(behind)}.`);
  if (!inst.ok) return failed(`The container runtime upgrade failed: ${lastLine(inst.err)}. All ${containers.after} containers are still running.`);
  const missed = packages.filter((p) => p.installed !== p.to);
  if (missed.length) return failed(`apt reported success, but ${missed.map((p) => `${p.name} is ${p.installed}, not ${p.to}`).join(', ')}.`);
  if (daemon && !daemon.to.replace(/^\d+:/, '').startsWith(server)) return failed(`${daemon.name} ${daemon.to} is installed, but the running Docker is still ${server}.`);
  return { status: 'upgraded', packages, containers, message: `Container runtime upgraded: ${describe(behind)}. All ${containers.after} running containers kept running.${note}` };
}
