// Runs services/hostUpdate.js once after a self-update is confirmed healthy, in
// the NEW release's process. Whether it may reboot was decided by the admin who
// started the update (host_reboot in the pending record); a record written by an
// older release has no such field, so that update never reboots.

import log from '../utils/logger.js';
import { listInflightDeploys } from './inflightDeploys.js';
import { readPending } from './selfUpdate.js';
import { runHostUpdate, reportHostUpdate } from './hostUpdate.js';

const DEPLOY_WAIT_MS = 10 * 60 * 1000;

export async function afterSelfUpdate({ file, db, audit, run = runHostUpdate, waitMs = DEPLOY_WAIT_MS, pollMs = 5000 }) {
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
    audit('host-update', { caddy: result.caddy, reboot: result.reboot });
    return result;
  } catch (e) {
    log.error(`Host update after self-update failed: ${e.message}`);
    return null;
  }
}
