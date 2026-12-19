import { has, requirePro, LICENCE_REQUEST_URL, REQUIRED_MESSAGES } from '../pro/index.js';
import { setJobDetail, clearJobDetail, getJobDetail } from './jobHealth.js';

// Backups are the one feature a licence unlocks (v2.187.0, the owner's
// decision of 2026-12-19). Without a valid licence (trial and the 14-day grace
// count as valid) a server takes no backups: the nightly local archive, the
// off-site S3 upload and per-app "Back up now" all stop, and every surface that
// configures or shows them says so with BACKUPS_LICENCE_NOTICE instead of
// failing or doing nothing silently.
//
// Restoring is free, and so are listing and downloading backups that already
// exist: a server whose licence lapses is never locked out of its own data.
//
// Internal safety copies are NOT backups in this sense and are never gated:
// auto-patch database dumps before sandbox deploys and reverts, pre-update and
// pre-import snapshots, rollback data, key-rotation copies, app-rename moves,
// and anything runWithAppStopped or a deploy/rollback path relies on. The
// manual full-data export (Settings > Backup > Export, /api/settings/config/
// export) and repository archives also stay free: they are how an operator
// takes the data off this server.

export const BACKUPS_LICENCE_NOTICE = REQUIRED_MESSAGES.backups;
export const LICENCE_PAGE_PATH = '/settings#security';

/** Whether this server may take backups now. */
export function backupsLicensed() {
  return has('backups');
}

/** The block every backup payload carries. */
export function backupsLicence() {
  const licensed = backupsLicensed();
  return { licensed, notice: licensed ? null : BACKUPS_LICENCE_NOTICE, contact_url: LICENCE_REQUEST_URL, licence_page: LICENCE_PAGE_PATH };
}

/** Throws 402 PRO_REQUIRED without a valid licence. */
export function assertBackupsLicensed() {
  requirePro('backups');
}

/**
 * Scheduler side of the licence gate, shared with the off-site scheduler:
 * true when the job may run. Without a licence it records the reason as the
 * job's detail (Job Health shows it) and returns false; it writes no
 * last_error and sends no mail. Once a licence exists the note is dropped.
 */
export function noteLicence(jobId) {
  if (backupsLicensed()) {
    if (getJobDetail(jobId)?.reason === 'needs-licence') clearJobDetail(jobId);
    return true;
  }
  setJobDetail(jobId, { reason: 'needs-licence', message: BACKUPS_LICENCE_NOTICE });
  return false;
}
