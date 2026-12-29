// Restarting the server itself from the dashboard (Settings > Job Health, platform admins).
//
// hostUpdate.js reboots only as the last step of an update. This is the same
// one-minute `shutdown -r`, asked for on its own, with the same rule: never when
// docker, caddy or appcrane would not start again by itself.
//
// Nothing is stored: systemd's own file says whether a restart is scheduled, so
// one started on the command line shows here too, and an AppCrane restart in
// between loses nothing.

import { existsSync, readFileSync } from 'fs';
import { uptime } from 'os';
import log from '../utils/logger.js';
import { AppError } from '../utils/errors.js';
import { listInflightDeploys } from './inflightDeploys.js';
import { defaultRun, rebootStatus, rootRunner, unitNotEnabled } from './hostUpdate.js';

const SCHEDULED = '/run/systemd/shutdown/scheduled';
const readText = (p) => readFileSync(p, 'utf8');

/** When systemd will restart the server (ISO), or null. A scheduled power-off is not a restart. */
export function scheduledRestart(read = readText) {
  let text;
  try { text = read(SCHEDULED); } catch (_) { return null; }
  const v = Object.fromEntries(text.split('\n').filter((l) => l.includes('=')).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));
  const ms = Number(v.USEC) / 1000;
  return v.MODE === 'reboot' && ms > 0 ? new Date(ms).toISOString() : null;
}

/** Why AppCrane cannot restart this server, in words for the admin, or null. */
async function obstacle({ run, root, platform }) {
  if (platform !== 'linux') return 'AppCrane restarts only Linux servers.';
  const off = await unitNotEnabled(run);
  if (off) return `${off.unit}.service is not set to start with the server (${off.state}), so it would stay down after a restart.`;
  if (!root) return 'AppCrane has no root access on this server (passwordless sudo), so it cannot restart it. Run: sudo reboot';
  return null;
}

const setup = async ({ run = defaultRun, isRoot = process.getuid?.() === 0, platform = process.platform, read = readText, exists = existsSync } = {}) => {
  const root = platform === 'linux' ? await rootRunner(run, isRoot) : null;
  return { run, root, platform, read, exists };
};

export async function rebootState(db, deps) {
  const d = await setup(deps);
  const why = await obstacle(d);
  return {
    needed: rebootStatus({ exists: d.exists, read: d.read }),
    scheduled_at: d.platform === 'linux' ? scheduledRestart(d.read) : null,
    started_at: new Date(Date.now() - uptime() * 1000).toISOString(),
    can_restart: !why, why_not: why,
    deploying: listInflightDeploys(db).blocking.map((x) => ({ app: x.app_name || x.app_slug, env: x.env })),
  };
}

export async function scheduleReboot(db, deps) {
  const d = await setup(deps);
  const why = await obstacle(d);
  if (why) throw new AppError(why, 409, 'REBOOT_UNAVAILABLE');
  if (scheduledRestart(d.read)) throw new AppError('A restart is already scheduled.', 409, 'REBOOT_SCHEDULED');
  const busy = listInflightDeploys(db).blocking;
  if (busy.length) {
    throw new AppError(`Not restarting: ${busy.map((x) => `${x.app_name || x.app_slug} (${x.env})`).join(', ')} ${busy.length === 1 ? 'is' : 'are'} being deployed. Try again when that has finished.`, 409, 'BUILDS_IN_FLIGHT');
  }
  const r = await d.root('shutdown', ['-r', '+1', 'AppCrane: restart asked for in the dashboard'], { timeout: 20000 });
  if (!r.ok) throw new AppError(`The restart could not be scheduled: ${r.err.trim().split('\n').pop() || 'no reason given'}`, 502, 'REBOOT_FAILED');
  log.warn('[reboot] server restart scheduled in 1 minute from the dashboard. Cancel it there, or with: sudo shutdown -c');
}

export async function cancelReboot(deps) {
  const d = await setup(deps);
  if (!scheduledRestart(d.read)) throw new AppError('No restart is scheduled.', 409, 'REBOOT_NOT_SCHEDULED');
  const r = d.root ? await d.root('shutdown', ['-c'], { timeout: 20000 }) : { ok: false, err: 'no root access' };
  if (!r.ok || scheduledRestart(d.read)) throw new AppError(`The restart could not be cancelled: ${r.err.trim().split('\n').pop() || 'it is still scheduled'}. Run: sudo shutdown -c`, 502, 'REBOOT_FAILED');
}
