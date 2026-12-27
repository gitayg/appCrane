// Per-person control of operational alert mail (migration 332).
import { notPreview } from './previews/store.js';

export const APP_FAMILIES = ['outage', 'disk', 'capacity', 'app_jobs', 'app_errors'];
export const SERVER_FAMILIES = ['server', 'jobs'];
export const PERSON_FAMILIES = ['weekly']; // about the person's own mail, not one app
export const FAMILIES = [...APP_FAMILIES, ...SERVER_FAMILIES, ...PERSON_FAMILIES];

const FAMILY_INFO = {
  outage: { label: 'Outages', description: 'Container down or recovered, restart loops, paused cron jobs, host-gateway repair.' },
  disk: { label: 'Disk', description: 'Disk and container-layer limits.' },
  capacity: { label: 'Capacity', description: 'Memory and CPU admission refused or warning.' },
  app_jobs: { label: 'Scheduled jobs', description: 'A scheduled job of the app started failing, or works again.' },
  app_errors: { label: 'App errors', description: 'New errors in the production log of the app, at most one mail an hour per app.' },
  server: { label: 'Server resources', description: 'Server CPU, memory and disk warnings.' },
  weekly: { label: 'Monday summary', description: 'Last week for the apps you own and what is waiting for you. Sent only when there is something to say.' },
  jobs: { label: 'Background jobs', description: 'Failing or late jobs, credential checks, failed mail delivery, backup and restore-drill failures, and the daily Needs attention summary.' },
};

function fail(status, message) {
  return Object.assign(new Error(message), { status });
}

function isPlatformAdmin(db, userId) {
  return !!db.prepare("SELECT 1 FROM users WHERE id = ? AND role = 'platform_admin' AND active = 1").get(userId);
}

/**
 * Apps this user may set alerts for: every app for an active platform admin,
 * otherwise apps where app_user_roles.app_role is 'owner' or 'admin'.
 * @returns {{id:number, slug:string, name:string, role:'platform_admin'|'owner'|'admin'}[]}
 */
export function eligibleApps(db, userId) {
  if (isPlatformAdmin(db, userId)) {
    return db.prepare(`SELECT id, slug, name, 'platform_admin' AS role FROM apps WHERE ${notPreview()} ORDER BY name COLLATE NOCASE, id`).all();
  }
  return db.prepare(`
    SELECT a.id, a.slug, a.name, r.app_role AS role FROM app_user_roles r
      JOIN apps a ON a.id = r.app_id
      JOIN users u ON u.id = r.user_id
     WHERE r.user_id = ? AND r.app_role IN ('owner', 'admin') AND u.active = 1
     ORDER BY a.name COLLATE NOCASE, a.id`).all(userId);
}

/**
 * The caller's settings, shaped exactly as GET /api/me/alert-prefs returns them:
 * {
 *   families: [{ key, label, scope: 'app'|'server', description }],
 *   defaults: { [app family]: bool },                             // "all my apps"
 *   server: { server: bool, jobs: bool } | null,                  // null unless platform admin
 *   person: { weekly: bool },
 *   apps: [{ id, slug, name, role, prefs: { [app family]: bool|null } }]
 * }
 * A per-app value of null means "follows the default".
 */
export function getPrefs(db, userId) {
  const rows = db.prepare('SELECT app_id, family, enabled FROM alert_prefs WHERE user_id = ?').all(userId);
  const defaultRow = new Map();
  const appRow = new Map();
  for (const r of rows) {
    if (r.app_id == null) defaultRow.set(r.family, !!r.enabled);
    else appRow.set(`${r.app_id}:${r.family}`, !!r.enabled);
  }
  const families = FAMILIES.map((key) => ({
    key, label: FAMILY_INFO[key].label, scope: APP_FAMILIES.includes(key) ? 'app' : PERSON_FAMILIES.includes(key) ? 'person' : 'server', description: FAMILY_INFO[key].description,
  }));
  const defaults = Object.fromEntries(APP_FAMILIES.map((f) => [f, defaultRow.has(f) ? defaultRow.get(f) : true]));
  const server = isPlatformAdmin(db, userId)
    ? Object.fromEntries(SERVER_FAMILIES.map((f) => [f, defaultRow.has(f) ? defaultRow.get(f) : true]))
    : null;
  const apps = eligibleApps(db, userId).map((a) => ({
    id: a.id, slug: a.slug, name: a.name, role: a.role,
    prefs: Object.fromEntries(APP_FAMILIES.map((f) => {
      const k = `${a.id}:${f}`;
      return [f, appRow.has(k) ? appRow.get(k) : null];
    })),
  }));
  const person = Object.fromEntries(PERSON_FAMILIES.map((f) => [f, defaultRow.has(f) ? defaultRow.get(f) : true]));
  return { families, defaults, server, person, apps };
}

/**
 * Set one preference. appId null = the default (app families) or the server
 * scope (server families). enabled null clears a per-app override (only valid
 * with an appId). Throws an Error with .status 400 on a bad family/combination
 * and .status 403 when the app is not in eligibleApps(db, userId) or a
 * non-admin sets a server family.
 */
export function setPref(db, userId, { appId, family, enabled }) {
  if (!FAMILIES.includes(family)) throw fail(400, `family must be one of ${FAMILIES.join(', ')}`);
  if (enabled !== true && enabled !== false && enabled !== null) throw fail(400, 'enabled must be true, false or null');
  if (appId !== null && appId !== undefined && !(Number.isInteger(appId) && appId > 0)) throw fail(400, 'app_id must be a positive integer or null');
  const app = appId ?? null;

  if (SERVER_FAMILIES.includes(family)) {
    if (!isPlatformAdmin(db, userId)) throw fail(403, 'Only a platform admin can set server alerts');
    if (app !== null) throw fail(400, `${family} alerts are about the server, not an app: app_id must be null`);
  } else if (PERSON_FAMILIES.includes(family)) {
    if (app !== null) throw fail(400, `${family} is about your own mail, not an app: app_id must be null`);
  } else if (app !== null && !eligibleApps(db, userId).some((a) => a.id === app)) {
    throw fail(403, 'You can set alerts only for apps you own or administer');
  }
  if (enabled === null && app === null) throw fail(400, 'enabled null clears a per-app setting; it needs an app_id');

  db.transaction(() => {
    if (app === null) db.prepare('DELETE FROM alert_prefs WHERE user_id = ? AND app_id IS NULL AND family = ?').run(userId, family);
    else db.prepare('DELETE FROM alert_prefs WHERE user_id = ? AND app_id = ? AND family = ?').run(userId, app, family);
    if (enabled !== null) {
      db.prepare('INSERT INTO alert_prefs (user_id, app_id, family, enabled) VALUES (?, ?, ?, ?)').run(userId, app, family, enabled ? 1 : 0);
    }
  })();
}

function resolveUserId(db, person) {
  if (typeof person === 'number') return person;
  if (typeof person === 'string') return emailUserId(db, person);
  if (person && typeof person === 'object') {
    if (Number.isInteger(person.id)) return person.id;
    if (typeof person.email === 'string') return emailUserId(db, person.email);
  }
  return null;
}

function emailUserId(db, email) {
  const row = db.prepare('SELECT id FROM users WHERE lower(trim(email)) = lower(trim(?))').get(email);
  return row ? row.id : null;
}

/**
 * Whether this person wants this alert. Per-app row, else default row, else true.
 * person: a user id (number), an e-mail (string), or an object with id and/or email.
 * A recipient that matches no user is kept (true).
 */
export function wantsAlert(db, person, appId, family) {
  const userId = resolveUserId(db, person);
  if (userId == null) return true;
  if (appId != null) {
    const own = db.prepare('SELECT enabled FROM alert_prefs WHERE user_id = ? AND app_id = ? AND family = ?').get(userId, appId, family);
    if (own) return !!own.enabled;
  }
  const def = db.prepare('SELECT enabled FROM alert_prefs WHERE user_id = ? AND app_id IS NULL AND family = ?').get(userId, family);
  return def ? !!def.enabled : true;
}

/**
 * Filter a recipient list by wantsAlert, keeping the input's element shape
 * (strings stay strings, objects stay objects) and order.
 */
export function filterRecipients(db, people, appId, family) {
  return people.filter((p) => wantsAlert(db, p, appId, family));
}
