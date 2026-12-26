// The date a person's access to an app ends (migration 362, app_access_ends).
//
// Required for guests (services/guests.js), optional for members, never for
// owners. Two things enforce it: every gate into an app reads it through
// identity.js resolveAppRole, so the app is closed at that second, and a sweep
// every minute (and at boot) takes the role away through
// applyAppRole, which is what the rest of AppCrane reads.
//
// Access that a directory group gives (services/scimGroupAccess.js) cannot have
// one: the next sync would give it back. It ends when the person leaves the group.

import { getDb } from '../db.js';
import { AppError } from '../utils/errors.js';
import { logAudit } from '../middleware/audit.js';
import { sqlUtc, parseUtc } from './sessionPolicy.js';
import { jobStarted, trackJob } from './jobHealth.js';
import log from '../utils/logger.js';

const DAY = 24 * 60 * 60_000;
const TICK_MS = 60_000;
export const WARN_MS = 3 * DAY;
export const MAX_DAYS = Object.freeze({ guest: 366, human: 1100 });
let timer = null;

export const isGuest = (db, userId) => db.prepare('SELECT kind FROM users WHERE id = ?').get(userId)?.kind === 'guest';

/** 'YYYY-MM-DD' (the end of that day, UTC) or an ISO time with a zone, as stored. Throws 400. */
export function parseEnd(value, { kind = 'human', now = Date.now() } = {}) {
  const bad = (m) => { throw new AppError(m, 400, 'BAD_END_DATE'); };
  if (typeof value !== 'string' || !value.trim()) bad('ends_at must be a date');
  const s = value.trim();
  let ms;
  if (/^\d{4}-\d{2}-\d{2}$/.test(s)) {
    ms = Date.parse(`${s}T23:59:59Z`);
    // Date.parse rolls 31 February over in some spellings; the date must read back as itself.
    if (Number.isFinite(ms) && new Date(ms).toISOString().slice(0, 10) !== s) ms = NaN;
  } else if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$/.test(s)) ms = Date.parse(s);
  if (!Number.isFinite(ms)) bad('ends_at must be a date such as 2027-03-31, or a time with a zone such as 2027-03-31T17:00:00Z');
  if (ms <= now) bad('The end date is in the past');
  const max = MAX_DAYS[kind] || MAX_DAYS.human;
  if (ms > now + (max + 1) * DAY) bad(`The end date can be at most ${max} days from now`);
  return sqlUtc(ms);
}

export function accessEnd(db, appId, userId) {
  return db.prepare('SELECT ends_at FROM app_access_ends WHERE app_id = ? AND user_id = ?').get(appId, userId)?.ends_at || null;
}

/** The directory group's own grant of this role, or undefined. */
const groupGrant = (db, appId, userId) => db.prepare('SELECT app_role FROM scim_group_access WHERE app_id = ? AND user_id = ? AND created_role = 1').get(appId, userId);

/** The write; the caller has checked the actor and parsed the date. */
export function writeAccessEnd(db, actorId, appId, userId, endsAt) {
  if (groupGrant(db, appId, userId)) {
    throw new AppError("This person's access comes from a group in your directory, which would give it back. Take them out of the group there instead.", 409, 'DIRECTORY_GROUP_ACCESS');
  }
  // Set for less than the warning period: whoever set it knows, no second mail.
  const warned = parseUtc(endsAt) - Date.now() <= WARN_MS ? sqlUtc(Date.now()) : null;
  db.prepare(`INSERT INTO app_access_ends (app_id, user_id, ends_at, set_by, warned_at) VALUES (?, ?, ?, ?, ?)
    ON CONFLICT(app_id, user_id) DO UPDATE SET ends_at = excluded.ends_at, set_by = excluded.set_by,
      set_at = datetime('now'), warned_at = excluded.warned_at`).run(appId, userId, endsAt, actorId ?? null, warned);
}

/** Set, move or (null, members only) clear the date of someone who has access. Returns what is stored. */
export function setAccessEnd(db, actorId, app, userId, value) {
  const u = db.prepare(`SELECT u.kind, r.app_role FROM users u
    LEFT JOIN app_user_roles r ON r.user_id = u.id AND r.app_id = ? WHERE u.id = ?`).get(app.id, userId);
  if (!u) throw new AppError('User not found', 404, 'NOT_FOUND');
  if (!u.app_role || u.app_role === 'none') throw new AppError('This person has no access to this app', 409, 'NO_ACCESS');
  if (u.app_role === 'owner') throw new AppError('An owner has no end date. Change their role first.', 409, 'OWNER_NO_END');
  if (value === null) {
    if (u.kind === 'guest') throw new AppError('A guest always has an end date', 400, 'GUEST_NEEDS_END');
    db.prepare('DELETE FROM app_access_ends WHERE app_id = ? AND user_id = ?').run(app.id, userId);
    return null;
  }
  const endsAt = parseEnd(value, { kind: u.kind });
  writeAccessEnd(db, actorId, app.id, userId, endsAt);
  return endsAt;
}

/** Take away every role whose date has passed. One failure does not stop the rest. */
export async function endExpiredAccess(db = getDb()) {
  const { applyAppRole } = await import('./appRoleChange.js');
  const { sendAccessEnded } = await import('./guestMail.js');
  const due = db.prepare(`SELECT e.app_id, e.user_id, e.ends_at, r.app_role, u.kind FROM app_access_ends e
    JOIN users u ON u.id = e.user_id
    LEFT JOIN app_user_roles r ON r.app_id = e.app_id AND r.user_id = e.user_id
    WHERE datetime(e.ends_at) <= datetime('now')`).all();
  let ended = 0;
  const failed = [];
  for (const d of due) {
    const app = db.prepare('SELECT * FROM apps WHERE id = ?').get(d.app_id);
    try {
      const group = db.prepare('SELECT app_role FROM scim_group_access WHERE app_id = ? AND user_id = ?').get(d.app_id, d.user_id);
      if (group) {
        // A directory group gave them the app as well since the date was set: they
        // keep what the group gives, and only the grant that had a date ends.
        db.transaction(() => {
          db.prepare('DELETE FROM app_access_ends WHERE app_id = ? AND user_id = ?').run(d.app_id, d.user_id);
          db.prepare('UPDATE app_user_roles SET app_role = ? WHERE app_id = ? AND user_id = ?').run(group.app_role, d.app_id, d.user_id);
          db.prepare('UPDATE scim_group_access SET created_role = 1, created_membership = 1 WHERE app_id = ? AND user_id = ?').run(d.app_id, d.user_id);
        })();
        logAudit(null, d.app_id, 'access-ended', { target_user_id: d.user_id, role: d.app_role, ends_at: d.ends_at, kept: group.app_role, why: 'directory group' }, 'system');
        continue;
      }
      await applyAppRole(db, null, app, d.user_id, 'none', { cause: 'access-ended' });
      // services/appAccessActor.js reads this row for the "access removed" mail.
      logAudit(null, d.app_id, 'access-ended', { target_user_id: d.user_id, role: d.app_role, ends_at: d.ends_at, guest: d.kind === 'guest' }, 'system');
      ended++;
      if (d.kind === 'guest') sendAccessEnded(db, app, d.user_id, d.ends_at);
    } catch (e) {
      failed.push(`app ${d.app_id} user ${d.user_id}: ${e.message}`);
    }
  }
  if (failed.length) throw new Error(`access not ended for ${failed.join('; ')}`);
  return ended;
}

/** Tell the person and the app's owners once, when three days are left. */
export async function warnEndingAccess(db = getDb()) {
  const { sendEndingSoon } = await import('./guestMail.js');
  const rows = db.prepare(`SELECT e.* FROM app_access_ends e
    WHERE e.warned_at IS NULL AND datetime(e.ends_at) > datetime('now') AND datetime(e.ends_at) <= datetime(?)`)
    .all(sqlUtc(Date.now() + WARN_MS));
  for (const r of rows) {
    sendEndingSoon(db, r);
    db.prepare('UPDATE app_access_ends SET warned_at = ? WHERE app_id = ? AND user_id = ? AND ends_at = ?').run(sqlUtc(Date.now()), r.app_id, r.user_id, r.ends_at);
  }
  return rows.length;
}

async function tick() {
  const db = getDb();
  db.prepare("DELETE FROM guest_signin_codes WHERE created_at < datetime('now', '-1 day')").run();
  await endExpiredAccess(db);
  await warnEndingAccess(db);
}

export function startAccessEndWorker() {
  if (timer) return null;
  jobStarted('access-ends');
  const run = () => trackJob('access-ends', tick).catch((e) => log.warn(`[access-ends] ${e.message}`));
  timer = setInterval(run, TICK_MS);
  timer.unref?.();
  return run();
}

export function stopAccessEndWorker() {
  if (timer) { clearInterval(timer); timer = null; }
}
