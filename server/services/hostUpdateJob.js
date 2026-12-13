// Runs services/hostUpdate.js once after a self-update is confirmed healthy, in
// the NEW release's process. Whether it may reboot was decided by the admin who
// started the update (host_reboot in the pending record); a record written by an
// older release has no such field, so that update never reboots.
//
// Then the hosted apps' runtimes are checked once (the hourly runtime patch
// sweep), so an update also starts rebuilds for apps behind a security release.
// Skipped when a reboot is scheduled; a failed sweep never fails the update.

import log from '../utils/logger.js';
import { listInflightDeploys } from './inflightDeploys.js';
import { readPending } from './selfUpdate.js';
import { runHostUpdate, reportHostUpdate } from './hostUpdate.js';

const DEPLOY_WAIT_MS = 10 * 60 * 1000;

const runtimeSweep = async (db) => (await import('./autoPatch/runtimeWorker.js')).runRuntimePatchSweep(db);

async function checkRuntimes(db, sweep, reboot) {
  if (reboot?.status === 'scheduled') return { skipped: 'the server reboots in 1 minute; the hourly check runs after it' };
  try {
    const r = await sweep(db);
    if (r.skipped) return { skipped: r.skipped };
    const behind = new Set(r.rows.map((x) => x.slug)).size;
    const rebuilds = r.results.filter((x) => x.action !== 'skip').length;
    log.info(`Runtime check after self-update: ${r.checked} apps checked, ${behind} behind, ${rebuilds} rebuilds started`);
    return { checked: r.checked, behind, rebuilds };
  } catch (e) {
    log.warn(`Runtime check after self-update failed: ${e.message}`);
    return { error: e.message };
  }
}

export async function afterSelfUpdate({ file, db, audit, run = runHostUpdate, sweep = runtimeSweep, waitMs = DEPLOY_WAIT_MS, pollMs = 5000 }) {
  try {
    const beforeReboot = async () => {
      const until = Date.now() + waitMs;
      while (listInflightDeploys(db).blocking.length) {
        if (Date.now() >= until) return 'a deployment is still running';
        await new Promise((r) => setTimeout(r, pollMs));
      }
      return null;
    };
    const result = await run({ allowReboot: readPending(file)?.host_reboot === true, beforeReboot, log });
    reportHostUpdate(result, log);
    const runtimes = await checkRuntimes(db, sweep, result.reboot);
    audit('host-update', { caddy: result.caddy, reboot: result.reboot, runtimes });
    return result;
  } catch (e) {
    log.error(`Host update after self-update failed: ${e.message}`);
    return null;
  }
}
