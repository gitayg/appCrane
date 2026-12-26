import { getDb } from '../db.js';
import { AppError } from '../utils/errors.js';
import { checkLicence, LICENCE_SETTING } from '../pro/index.js';
import { notPreview } from './previews/store.js';

// The one limit of an install without a licence: at most FREE_APP_LIMIT apps.
// It is checked only when an app is created; apps already over it keep running
// and deploying. A valid licence lifts it (max_apps in the licence sets a
// higher limit, never a lower one). The count is the rows in `apps`: one slug
// is one app, sandbox and production together, and app delete removes the row.
//
// Every INSERT INTO apps calls assertMayCreateApp(db, user) right before it, with
// no await in between; test/app-limit-gate.test.js lists the sites.
//
// Per-person quota (v2.182.0): the protected setting apps_per_user_limit caps the
// apps one person may hold, counted as the apps they created or own (so handing
// an app to someone else does not free a slot while they still created it).
// 0 or unset is no quota, the default. Platform admins are not counted against
// it. Written for a public install (cloud.appcrane.dev) where anyone can sign up.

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
  const count = db.prepare(`SELECT COUNT(*) AS n FROM apps WHERE ${notPreview()}`).get().n;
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

export const USER_APP_LIMIT_SETTING = 'apps_per_user_limit';
export const USER_APP_LIMIT_MAX = 100_000;

/** The per-person quota, or null when there is none (0, unset or unreadable). */
export function userAppLimit(db = getDb()) {
  let raw = null;
  try { raw = db.prepare('SELECT value FROM settings WHERE key = ?').get(USER_APP_LIMIT_SETTING)?.value ?? null; } catch (_) { raw = null; }
  const n = Number(raw);
  return raw != null && raw !== '' && Number.isInteger(n) && n > 0 && n <= USER_APP_LIMIT_MAX ? n : null;
}

/** Apps the person created or owns; one slug counts once. */
export function userAppCount(db, userId) {
  return db.prepare(`
    SELECT COUNT(*) AS n FROM apps a
    WHERE ${notPreview('a')} AND (a.created_by = ?
       OR EXISTS (SELECT 1 FROM app_user_roles r WHERE r.app_id = a.id AND r.user_id = ? AND r.app_role = 'owner'))
  `).get(userId, userId).n;
}

export function userAppLimitStatus(db = getDb(), user = null) {
  const limit = userAppLimit(db);
  const exempt = !user || user.role === 'platform_admin';
  const count = user?.id != null ? userAppCount(db, user.id) : 0;
  return { count, limit, exempt, at_limit: limit !== null && !exempt && count >= limit };
}

export function assertMayCreateApp(db = getDb(), user = null) {
  const u = userAppLimitStatus(db, user);
  if (u.at_limit) {
    const err = new AppError(
      `You have ${u.count} app${u.count === 1 ? '' : 's'}, and this server allows ${u.limit} per person. ` +
      'Delete an app you no longer need, or ask a platform admin to raise the limit.',
      403, 'USER_APP_LIMIT',
    );
    err.publicDetails = { limit: u.limit, count: u.count };
    throw err;
  }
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
