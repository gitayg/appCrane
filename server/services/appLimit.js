import { getDb } from '../db.js';
import { AppError } from '../utils/errors.js';
import { checkLicence, LICENCE_SETTING } from '../pro/index.js';

// The one limit of an install without a licence: at most FREE_APP_LIMIT apps.
// It is checked only when an app is created; apps already over it keep running
// and deploying. A valid licence lifts it (max_apps in the licence sets a
// higher limit, never a lower one). The count is the rows in `apps`: one slug
// is one app, sandbox and production together, and app delete removes the row.
//
// Every INSERT INTO apps calls assertMayCreateApp(db) right before it, with no
// await in between; test/app-limit-gate.test.js lists the sites.

export const FREE_APP_LIMIT = 5;
export const LICENCE_CONTACT_URL = 'https://appcrane.dev/contact.html#pro-licence';

let testOverride = null;

function licenceLimit(db) {
  let text = null;
  try { text = db.prepare('SELECT value FROM settings WHERE key = ?').get(LICENCE_SETTING)?.value ?? null; } catch (_) { text = null; }
  if (!text) return null;
  const v = checkLicence(text);
  if (!v.valid) return null;
  return {
    source: v.trial ? 'trial' : 'licence',
    limit: v.max_apps ? Math.max(v.max_apps, FREE_APP_LIMIT) : null,
  };
}

export function appLimitStatus(db = getDb()) {
  const count = db.prepare('SELECT COUNT(*) AS n FROM apps').get().n;
  const lic = testOverride || licenceLimit(db);
  const source = lic ? lic.source : 'free';
  const limit = lic ? lic.limit : FREE_APP_LIMIT;
  const unlimited = limit === null;
  return {
    count,
    limit,
    unlimited,
    source,
    near_limit: !unlimited && count === limit - 1,
    at_limit: !unlimited && count >= limit,
  };
}

export function assertMayCreateApp(db = getDb()) {
  const s = appLimitStatus(db);
  if (!s.at_limit) return;
  const err = new AppError(
    `This server has ${s.count} apps. ${s.source === 'free' ? 'Without a licence AppCrane allows' : "This server's licence allows"} ${s.limit}; existing apps keep running and deploying. ` +
    `To add more, start a 30-day trial or request a licence key: ${LICENCE_CONTACT_URL}`,
    402, 'APP_LIMIT',
  );
  err.publicDetails = { limit: s.limit, count: s.count, contact_url: LICENCE_CONTACT_URL };
  throw err;
}

/** Tests only: { source, limit } replaces the licence (limit null = unlimited); null resets. */
export function _setAppLimitForTests(next) {
  testOverride = next || null;
}
