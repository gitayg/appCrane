// What `appcrane.service` actually runs: its install directory and the Node
// binary of the running server. `crane update` acts on the checkout the CLI
// lives in; on a host that still carried a retired checkout with the CLI on
// PATH pointing into it, an update reset that tree instead of the live one.
// So the update compares the two and refuses when they differ.
import { execFileSync } from 'child_process';
import { readlinkSync, realpathSync, statSync } from 'fs';
import { dirname } from 'path';

/** Parse `systemctl show -p LoadState -p WorkingDirectory -p ExecStart -p MainPID` output. */
export function parseUnit(text) {
  const props = {};
  for (const line of String(text || '').split('\n')) {
    const i = line.indexOf('=');
    if (i > 0) props[line.slice(0, i)] = line.slice(i + 1).trim();
  }
  if (props.LoadState && props.LoadState !== 'loaded') return null;
  const exec = /(?:^|[{;\s])path=([^\s;]+)/.exec(props.ExecStart || '')?.[1] || null;
  let dir = props.WorkingDirectory && props.WorkingDirectory !== '[not set]' ? props.WorkingDirectory : null;
  if (!dir && exec && /\/scripts\/safe-boot\.sh$/.test(exec)) dir = dirname(dirname(exec));
  const pid = Number(props.MainPID) || 0;
  if (!dir && !exec) return null;
  return { dir, exec, pid };
}

function defaultShow(unit) {
  return execFileSync('systemctl', ['show', unit, '-p', 'LoadState', '-p', 'WorkingDirectory', '-p', 'ExecStart', '-p', 'MainPID'], { stdio: 'pipe', timeout: 10000 }).toString();
}

function defaultChildren(pid) {
  try { return execFileSync('pgrep', ['-P', String(pid)], { stdio: 'pipe', timeout: 5000 }).toString().split('\n').map(Number).filter(Boolean); } catch (_) { return []; }
}

const exeOf = (pid) => { try { return readlinkSync(`/proc/${pid}/exe`); } catch (_) { return null; } };

/** {dir, node, safeBoot} for the unit, or null when there is no systemd or no such unit. node is null when it cannot be read. */
export function serviceInstall({ unit = 'appcrane', show = defaultShow, children = defaultChildren, exe = exeOf } = {}) {
  let u;
  try { u = parseUnit(show(unit)); } catch (_) { return null; }
  if (!u) return null;
  let node = u.exec && /\/node$/.test(u.exec) ? u.exec : null;
  if (!node && u.pid) {
    for (const pid of [u.pid, ...children(u.pid)]) {
      const e = exe(pid);
      if (e && /\/node$/.test(e)) { node = e; break; }
    }
  }
  return { dir: u.dir, node, safeBoot: /\/scripts\/safe-boot\.sh$/.test(u.exec || '') };
}

const real = (p) => { try { return realpathSync(p); } catch (_) { return p; } };

/** null when this checkout is the one the service runs (or there is no service to compare with); otherwise the refusal text. */
export function wrongCheckout(projectDir, svc) {
  if (!svc?.dir) return null;
  if (real(svc.dir) === real(projectDir)) return null;
  return `This crane CLI belongs to ${real(projectDir)}, but appcrane.service runs ${svc.dir}. Nothing was changed. ` +
    `Run the update from the live install (${svc.dir}/bin/deployhub.js update) and point the crane command there.`;
}

/**
 * null, or the refusal text when root updates a checkout another user owns.
 * git and npm then leave root-owned files in the checkout and in that user's
 * npm cache, and the next self-update, which runs as that user, fails with
 * EACCES (app.opswat.com, 2026-12-13).
 */
export function rootOnOthersCheckout(projectDir, { uid = process.getuid?.(), ownerOf = (p) => statSync(p).uid } = {}) {
  if (uid !== 0) return null;
  const owner = ownerOf(projectDir);
  if (owner === 0) return null;
  return `${projectDir} belongs to another user (uid ${owner}), and an update run as root leaves files that user cannot write, which breaks the next update from the dashboard. Nothing was changed. ` +
    'Run crane update as that user, without sudo; the steps that need root use sudo by themselves.';
}
