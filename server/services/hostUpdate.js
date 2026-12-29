// The host half of an AppCrane update: the web server (Caddy) and the reboot
// Ubuntu/Debian asks for after a kernel or libc6 update.
//
// install.sh installed Caddy once and nothing upgraded it again: unattended-upgrades
// covers only the distribution's own packages, so a server stayed on the Caddy it
// was provisioned with. This compares the installed package with what Caddy's apt
// repository offers, so there is no list of advisories here to fall behind.
//
// Run by the server after a self-update is confirmed healthy (server/index.js)
// and by `crane update` / `crane host-update`. Both go through runHostUpdate.
// Nothing here throws: AppCrane itself is already updated when it runs, and a
// failure is reported, not fatal.

import { execFile } from 'child_process';
import { existsSync, readFileSync } from 'fs';
import { ensureLiveRestore, patchContainerRuntime } from './hostDocker.js';
import { isFipsCaddy, updateFipsCaddy } from './fipsCaddyUpdate.js';

const CADDY = '/usr/bin/caddy';
const CADDYFILE = '/etc/caddy/Caddyfile';
const REBOOT_FLAGS = ['/run/reboot-required', '/var/run/reboot-required'];
// needrestart (apt hook) must only list services here: in automatic mode it
// would restart Docker or AppCrane in the middle of this.
const APT_ENV = ['DEBIAN_FRONTEND=noninteractive', 'NEEDRESTART_MODE=l'];

export function defaultRun(bin, args, { timeout = 300000 } = {}) {
  return new Promise((resolve) => {
    execFile(bin, args, { timeout, maxBuffer: 16 * 1024 * 1024 }, (err, stdout, stderr) => {
      resolve({ ok: !err, out: String(stdout || ''), err: String(stderr || err?.message || '') });
    });
  });
}

/** {required, packages}: the flag file apt leaves when an installed update needs a reboot. */
export function rebootStatus({ exists = existsSync, read = (p) => readFileSync(p, 'utf8') } = {}) {
  const flag = REBOOT_FLAGS.find((p) => exists(p));
  if (!flag) return { required: false, packages: [] };
  let packages = [];
  try { packages = [...new Set(read(`${flag}.pkgs`).split('\n').map((s) => s.trim()).filter(Boolean))].sort(); } catch (_) {}
  return { required: true, packages };
}

const lastLine = (s) => s.trim().split('\n').filter(Boolean).slice(-1)[0] || 'no output';

/** Root access for `run`: directly, through passwordless sudo, or not at all (null). */
export async function rootRunner(run, isRoot) {
  if (isRoot) return (bin, args, o) => run(bin, args, o);
  if ((await run('sudo', ['-n', 'true'], { timeout: 10000 })).ok) return (bin, args, o) => run('sudo', ['-n', bin, ...args], o);
  return null;
}

async function upgradeCaddy({ run, refresh, root, exists, log }) {
  const skip = (status, message) => ({ status, message });
  if (!exists(CADDY)) return skip('skipped', `Caddy is not installed at ${CADDY}, so AppCrane does not manage it.`);
  // scripts/fips-caddy.sh diverts the package's binary; an apt upgrade would not change what runs.
  const divert = await run('dpkg-divert', ['--listpackage', CADDY], { timeout: 10000 });
  if (divert.out.trim()) {
    if (await isFipsCaddy({ run, exists })) return updateFipsCaddy({ run, refresh, root, exists, log });
    return skip('skipped', 'Caddy is diverted from its package, but not by scripts/fips-caddy.sh, so AppCrane leaves it alone.');
  }
  if (!(await run('dpkg', ['-S', CADDY], { timeout: 10000 })).ok) return skip('skipped', 'Caddy was not installed from a package, so AppCrane cannot upgrade it.');

  await refresh();
  const policy = (await run('apt-cache', ['policy', 'caddy'], { timeout: 30000 })).out;
  const from = /Installed:\s*(\S+)/.exec(policy)?.[1];
  const to = /Candidate:\s*(\S+)/.exec(policy)?.[1];
  if (!from || !to || from === '(none)' || to === '(none)') return skip('failed', 'apt does not know the installed or available Caddy version.');
  if (!(await run('dpkg', ['--compare-versions', from, 'lt', to], { timeout: 10000 })).ok) {
    return { status: 'current', from, message: `Caddy ${from} is the latest in its package repository.` };
  }

  // The new binary must accept the config this server runs before it replaces
  // the old one. As the caddy user: validating as root can create log files
  // that Caddy then cannot open.
  const dir = (await run('mktemp', ['-d', '/var/tmp/appcrane-caddy-XXXXXX'], { timeout: 10000 })).out.trim();
  if (!dir) return skip('failed', 'no temporary directory for the new Caddy.');
  const deb = `${dir}/caddy.deb`;
  const backup = `${dir}/caddy.previous`;
  let keepDir = false;
  try {
    await run('chmod', ['755', dir]);
    const got = await run('sh', ['-c', 'cd "$1" && apt-get download "caddy=$2" && mv caddy_*.deb caddy.deb && dpkg-deb -x caddy.deb new', 'sh', dir, to]);
    if (!got.ok) return skip('failed', `Caddy ${to} could not be downloaded: ${lastLine(got.err)}`);
    if (exists(CADDYFILE)) {
      const valid = await root('runuser', ['-u', 'caddy', '--', `${dir}/new/usr/bin/caddy`, 'validate', '--config', CADDYFILE, '--adapter', 'caddyfile'], { timeout: 60000 });
      if (!valid.ok) return skip('failed', `Caddy ${to} does not accept this server's config, so ${from} was kept: ${lastLine(valid.err)}`);
    }
    if (!(await root('cp', ['-p', CADDY, backup])).ok) return skip('failed', 'the current Caddy binary could not be backed up, so nothing was changed.');

    log.info(`Upgrading Caddy ${from} to ${to}...`);
    const inst = await root('env', [...APT_ENV, 'apt-get', 'install', '-y',
      '-o', 'Dpkg::Options::=--force-confdef', '-o', 'Dpkg::Options::=--force-confold', deb]);
    const active = async () => (await run('systemctl', ['is-active', 'caddy'], { timeout: 10000 })).out.trim() === 'active';
    if (inst.ok && await active()) return { status: 'upgraded', from, to, message: `Caddy upgraded from ${from} to ${to}.` };

    const why = inst.ok ? 'it did not start' : lastLine(inst.err);
    keepDir = true;
    await root('install', ['-m', '0755', '-o', 'root', '-g', 'root', backup, CADDY]);
    await root('systemctl', ['restart', 'caddy'], { timeout: 60000 });
    return skip('failed', `Caddy ${to} was not kept (${why}); the ${from} binary was put back and Caddy is `
      + `${(await active()) ? 'running' : 'NOT running: run journalctl -u caddy on this server'}. Copy kept in ${dir}.`);
  } finally {
    if (!keepDir) await root('rm', ['-rf', dir]);
  }
}

/** A server that would not bring these back by itself must not be rebooted from here: the first such unit, else null. */
export async function unitNotEnabled(run) {
  for (const unit of ['docker', 'caddy', 'appcrane']) {
    const on = (await run('systemctl', ['is-enabled', unit], { timeout: 10000 })).out.trim();
    if (on !== 'enabled') return { unit, state: on || 'unknown' };
  }
  return null;
}

async function reboot({ run, root, status, log }) {
  const why = status.packages.length ? ` (${status.packages.join(', ')})` : '';
  const off = await unitNotEnabled(run);
  if (off) return { status: 'refused', message: `This server needs a reboot${why}, but ${off.unit}.service is not enabled (${off.state}) and would not start again. Enable it, then run: sudo reboot` };
  const r = await root('shutdown', ['-r', '+1', 'AppCrane: finishing installed system updates'], { timeout: 20000 });
  if (!r.ok) return { status: 'failed', message: `This server needs a reboot${why}, and scheduling it failed: ${lastLine(r.err)}. Run: sudo reboot` };
  log.warn('Reboot scheduled in 1 minute. Cancel it with: sudo shutdown -c');
  return { status: 'scheduled', packages: status.packages, message: `This server reboots in 1 minute to finish installed updates${why}. Apps are down until it is back.` };
}

/**
 * Upgrade Caddy, turn on Docker live-restore, patch the container runtime,
 * then reboot when an installed update is waiting for one.
 * `allowReboot` false only reports it. `beforeReboot` (async) may return a
 * reason to hold the reboot, e.g. a running deployment; `beforeRuntimeUpgrade`
 * does the same for the container runtime and defaults to it. `restartDocker`
 * is for a caller outside appcrane.service: that restart takes AppCrane with it.
 * @returns {Promise<{caddy:object, liveRestore:object, containerRuntime:object, reboot:object}>}
 */
export async function runHostUpdate({
  allowReboot = false, beforeReboot = async () => null, beforeRuntimeUpgrade = beforeReboot, restartDocker = false, log,
  env = process.env, platform = process.platform, isRoot = process.getuid?.() === 0,
  run = defaultRun, exists = existsSync, read, dockerPollMs = 2000,
} = {}) {
  if (platform !== 'linux') {
    const s = { status: 'skipped', message: `This host is ${platform}; AppCrane manages system packages only on Linux.` };
    return { caddy: s, liveRestore: s, containerRuntime: s, reboot: s };
  }
  const root = await rootRunner(run, isRoot);
  const hasApt = (await run('sh', ['-c', 'command -v apt-get'], { timeout: 10000 })).ok;
  let refreshed;
  const refresh = async () => {
    if (refreshed) return;
    refreshed = await root('env', [...APT_ENV, 'apt-get', 'update', '-qq']);
    if (!refreshed.ok) log.warn(`Package lists could not be fully refreshed: ${lastLine(refreshed.err)}`);
  };

  let caddy;
  if (env.APPCRANE_SKIP_CADDY_UPGRADE === '1') caddy = { status: 'skipped', message: 'APPCRANE_SKIP_CADDY_UPGRADE=1 is set, so Caddy was left alone.' };
  else if (!hasApt) caddy = { status: 'skipped', message: 'apt-get is unavailable, so Caddy was left alone.' };
  else if (!root) caddy = { status: 'skipped', message: 'No root or passwordless sudo, so Caddy was not checked. Run: sudo apt-get update && sudo apt-get install --only-upgrade caddy' };
  else {
    try { caddy = await upgradeCaddy({ run, refresh, root, exists, log }); }
    catch (e) { caddy = { status: 'failed', message: `Caddy upgrade failed: ${e.message}` }; }
  }

  let liveRestore;
  try { liveRestore = await ensureLiveRestore({ run, root, exists, pollMs: dockerPollMs }); }
  catch (e) { liveRestore = { status: 'failed', message: `Docker live-restore check failed: ${e.message}` }; }

  let containerRuntime;
  if (env.APPCRANE_SKIP_DOCKER_UPGRADE === '1') containerRuntime = { status: 'skipped', message: 'APPCRANE_SKIP_DOCKER_UPGRADE=1 is set, so the container runtime was left alone.' };
  else if (!hasApt) containerRuntime = { status: 'skipped', message: 'apt-get is unavailable, so the container runtime was left alone.' };
  else if (!root) containerRuntime = { status: 'skipped', message: 'No root or passwordless sudo, so the container runtime was not checked.' };
  else {
    try { containerRuntime = await patchContainerRuntime({ run, root, refresh, hold: beforeRuntimeUpgrade, restartDocker, log, pollMs: dockerPollMs }); }
    catch (e) { containerRuntime = { status: 'failed', message: `Container runtime upgrade failed: ${e.message}` }; }
  }

  const status = rebootStatus({ exists, ...(read ? { read } : {}) });
  const why = status.packages.length ? ` (${status.packages.join(', ')})` : '';
  let rb;
  if (!status.required) rb = { status: 'not_needed', message: 'No reboot is needed.' };
  else if (!allowReboot || env.APPCRANE_SKIP_HOST_REBOOT === '1') rb = { status: 'needed', packages: status.packages, message: `This server needs a reboot to finish installed updates${why}. Run: sudo reboot` };
  else if (!root) rb = { status: 'needed', packages: status.packages, message: `This server needs a reboot${why}, and AppCrane has no root or passwordless sudo to do it. Run: sudo reboot` };
  else {
    const hold = await beforeReboot();
    rb = hold ? { status: 'held', packages: status.packages, message: `This server needs a reboot${why}, but ${hold}. Run: sudo reboot` }
      : await reboot({ run, root, status, log });
  }
  return { caddy, liveRestore, containerRuntime, reboot: rb };
}

/** Log one result line per part; problems as warnings. */
export function reportHostUpdate({ caddy, liveRestore, containerRuntime, reboot: rb }, log) {
  (caddy.status === 'failed' || caddy.warning ? log.warn : log.info)(caddy.message);
  if (liveRestore) (['failed', 'pending'].includes(liveRestore.status) ? log.warn : log.info)(liveRestore.message);
  if (containerRuntime) (containerRuntime.status === 'failed' ? (log.error || log.warn) : containerRuntime.status === 'held' ? log.warn : log.info)(containerRuntime.message);
  (['not_needed', 'skipped'].includes(rb.status) ? log.info : log.warn)(rb.message);
}
