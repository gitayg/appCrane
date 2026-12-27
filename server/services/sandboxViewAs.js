// Open an app's sandbox as another person (v2.210.0): the owner sees what the app
// shows somebody else. /api/identity/verify puts that person's identity on the
// request instead of the owner's, for the sandbox only and for an hour.
//
//   Who may     the app's owner and platform admins, re-checked on every request.
//   As whom     somebody who can open the app now, or the sample person, who has
//               no account and the role 'user'. Losing access ends it.
//   Where       the sandbox of one app, in one sign-in. Production, AppCrane's own
//               pages and API, and every other app keep the real person.
//   Changes     refused when the sandbox works on production's data, or may do so:
//               then only GET, HEAD and OPTIONS reach the app.
//   Trace       X-AppCrane-Auth-Via is 'view-as:<real user id>', covered by the v2 and
//               v3 signatures. The v1 signature does not cover it, so none is issued:
//               an app could otherwise drop the header and pass the person's identity
//               on to AppCrane as its own visit. AppCrane's gateways and app audit put
//               the real person back (realActorId). Starting and stopping are audited;
//               visits count for the real person.

import { getDb } from '../db.js';
import { AppError } from '../utils/errors.js';
import { decrypt } from './encryption.js';
import { isAppOwnerOrPlatformAdmin } from './permissions.js';
import { SANDBOX_TENANT, getSeparateSandboxDb } from './sandboxDb.js';

export const VIEW_AS_MINUTES = 60;
export const SAMPLE_PERSON = Object.freeze({ user_id: 999999999, name: 'Sam Sample', email: 'sam.sample@example.invalid', username: null, avatar_url: null, phone: null, year_of_birth: null, crane_role: 'user' });
/** The user id behind an identity AppCrane signed: the real person when it was a view-as. */
export function realActorId(who) {
  const m = /^view-as:(\d+)$/.exec(who?.authVia || '');
  return Number(m ? m[1] : who?.userId);
}

const SAFE = new Set(['GET', 'HEAD', 'OPTIONS']);
const DB_URL_RE = /^(postgres(ql)?|mysql|mariadb|mongodb(\+srv)?|rediss?|sqlserver|mssql):\/\//i;

/**
 * Why the sandbox may be working on production's data, or null. A managed database
 * is separate when the app's own deployhub.json declares it (deployer.js) or the
 * Separate sandbox database setting is on. An outside database counts as shared
 * when both environments hold the same connection string, or one AppCrane cannot read.
 */
export function sharedDataReason(db, app) {
  const dbs = db.prepare('SELECT engine, tenant FROM managed_databases WHERE app_id = ?').all(app.id);
  const sand = new Set(dbs.filter((d) => d.tenant === SANDBOX_TENANT).map((d) => d.engine));
  const prod = dbs.filter((d) => !d.tenant).map((d) => d.engine);
  if (prod.length && !getSeparateSandboxDb(db, app.id) && (app.catalog_slug || prod.some((e) => !sand.has(e)))) return "this sandbox uses production's database";
  const urls = { sandbox: new Set(), production: new Set() };
  for (const r of db.prepare('SELECT env, value_encrypted FROM env_vars WHERE app_id = ?').all(app.id)) {
    let v;
    try { v = decrypt(r.value_encrypted); } catch { return 'AppCrane cannot read one of the variables'; }
    if (DB_URL_RE.test(v) && urls[r.env]) urls[r.env].add(v);
  }
  return [...urls.sandbox].some((v) => urls.production.has(v)) ? 'sandbox and production have the same database address' : null;
}

/** People who can open the app now, for the picker. */
export function viewAsPeople(db, app) {
  return db.prepare(`SELECT u.id, u.name, u.email, r.app_role, u.kind FROM app_user_roles r JOIN users u ON u.id = r.user_id
    LEFT JOIN app_access_ends e ON e.app_id = r.app_id AND e.user_id = r.user_id
    WHERE r.app_id = ? AND r.app_role != 'none' AND u.active = 1 AND COALESCE(u.kind, 'human') IN ('human', 'guest') AND (e.ends_at IS NULL OR datetime(e.ends_at) > datetime('now'))
    ORDER BY u.name COLLATE NOCASE`).all(app.id);
}

const active = (db, sessionHash, appId) => db.prepare("SELECT * FROM sandbox_view_as WHERE session_hash = ? AND app_id = ? AND expires_at > datetime('now')").get(sessionHash, appId);

export function viewAsState(db, app, sessionHash) {
  const row = sessionHash ? active(db, sessionHash, app.id) : null;
  const who = row && (row.as_user_id ? db.prepare('SELECT id, name, email FROM users WHERE id = ?').get(row.as_user_id) : { id: 'sample', name: SAMPLE_PERSON.name, email: SAMPLE_PERSON.email });
  return {
    active: row ? { person: who, expires_at: row.expires_at } : null,
    view_only: sharedDataReason(db, app),
    people: viewAsPeople(db, app).map(({ id, name, email, app_role }) => ({ id, name, email, app_role })),
    sample: { id: 'sample', name: SAMPLE_PERSON.name },
    minutes: VIEW_AS_MINUTES,
  };
}

/** `person`: a user id, or 'sample'. The caller has checked the owner or platform admin rule. */
export function startViewAs(db, app, user, sessionHash, person) {
  if (!sessionHash) throw new AppError('Sign in to the dashboard in a browser to open a sandbox as another person', 400, 'BROWSER_SESSION_REQUIRED');
  const sample = person === 'sample';
  if (!sample && !Number.isInteger(person)) throw new AppError("person must be a user id or 'sample'", 400, 'VALIDATION');
  if (!sample && !viewAsPeople(db, app).some((p) => p.id === person)) throw new AppError('That person cannot open this app', 404, 'NOT_FOUND');
  if (person === user.id) throw new AppError('That is you', 400, 'VALIDATION');
  db.prepare("DELETE FROM sandbox_view_as WHERE expires_at <= datetime('now')").run();
  db.prepare(`INSERT OR REPLACE INTO sandbox_view_as (session_hash, app_id, user_id, as_user_id, expires_at) VALUES (?, ?, ?, ?, datetime('now', '+${VIEW_AS_MINUTES} minutes'))`)
    .run(sessionHash, app.id, user.id, sample ? null : person);
  return viewAsState(db, app, sessionHash);
}

export function stopViewAs(db, app, sessionHash) {
  return db.prepare('DELETE FROM sandbox_view_as WHERE session_hash = ? AND app_id = ?').run(sessionHash || '', app.id).changes > 0;
}

/**
 * For /verify, on a sandbox request: null, or { person, sample } to put in place of
 * the session's own identity. `session` is the identity_sessions row; an app-host
 * session answers for the platform session it came from. Throws 403 for a change
 * when the data may be production's.
 */
export function viewAsForRequest(db, app, session, { method, websocket = false } = {}) {
  if (!session?.token_hash) return null;
  const row = active(db, session.parent_token_hash || session.token_hash, app.id);
  if (!row || row.user_id !== session.user_id) return null;
  if (!isAppOwnerOrPlatformAdmin({ id: session.user_id, role: session.crane_role }, app)) return null;
  let person = SAMPLE_PERSON;
  if (row.as_user_id) {
    if (!viewAsPeople(db, app).some((p) => p.id === row.as_user_id)) return null;
    person = db.prepare('SELECT id AS user_id, name, email, username, avatar_url, phone, year_of_birth, role AS crane_role FROM users WHERE id = ?').get(row.as_user_id);
  }
  // A socket is opened with GET and can carry changes afterwards.
  if (websocket || !SAFE.has(String(method || 'GET').toUpperCase())) {
    const why = sharedDataReason(db, app);
    if (why) throw new AppError(`You are viewing this sandbox as ${person.name}, and ${why}, so changes are off. Stop viewing as them to make changes.`, 403, 'VIEW_AS_READ_ONLY');
  }
  return { person, sample: !row.as_user_id };
}

/** The platform session behind a request, or null (an API key has none). */
export function sessionHashOf(req, db = getDb()) {
  const h = req.auth_kind === 'session' ? req.auth_credential_hash : null;
  return h && db.prepare("SELECT 1 FROM identity_sessions WHERE token_hash = ? AND scope = 'platform'").get(h) ? h : null;
}
