// Dormant-owner sweep. Each dormant spell of an app is one open row in
// app_owner_dormancy (migration 327): it is opened, audited and mailed to
// platform admins once, when the app first classifies as dormant, and resolved
// when the app is owned again (an owner acted, or a new owner arrived), loses
// its last active owner (the orphan flow takes over) or is deleted. Running it
// again changes nothing, so the ownership sweep calls it at most hourly.

import { getDb } from '../../db.js';
import { enqueueEmail } from '../emailQueue.js';
import { logAudit } from '../../middleware/audit.js';
import { OWNER_MAIL_SOURCE } from '../appOwnership.js';
import log from '../../utils/logger.js';
import { classifyApps } from './report.js';
import { dormantAfterDays } from './state.js';
import { msToIso, sqlTime } from './activity.js';
import { renderDormant } from './dormancyMail.js';

const MIN_INTERVAL_MS = 60 * 60_000;
let lastRunMs = 0;

function platformAdmins(db) {
  return db.prepare(`SELECT id, name, email FROM users
                      WHERE role = 'platform_admin' AND active = 1 AND COALESCE(kind, 'human') = 'human'
                        AND email IS NOT NULL AND trim(email) != '' ORDER BY id`).all();
}

function notify(db, rowId, c, days) {
  const owners = c.active.map((o) => ({ id: o.id, name: o.name, email: o.email, last_activity_at: msToIso(o.last_activity_ms) }));
  let sent = 0;
  for (const user of platformAdmins(db)) {
    const mail = renderDormant({ app: c.app, user, owners, days });
    try {
      enqueueEmail({ ...mail, to: user.email, appId: null, source: OWNER_MAIL_SOURCE, idempotencyKey: `${OWNER_MAIL_SOURCE}:dormant:${rowId}:${user.id}` });
      sent++;
    } catch (e) {
      if (e.code !== 'SQLITE_CONSTRAINT_UNIQUE') log.warn(`[app-owner] dormant mail for app ${c.app.id} to user ${user.id} not queued: ${e.message}`);
    }
  }
  return sent ? `mailed ${sent}` : 'no platform admin with an e-mail address';
}

/** One full sweep at `now`. Returns the app ids it marked dormant and resolved. */
export function checkDormantOwners(db = getDb(), { now = new Date() } = {}) {
  const out = { dormant: [], resolved: [] };
  const days = dormantAfterDays(db);
  db.transaction(() => {
    const at = sqlTime(now);
    const byApp = new Map(classifyApps(db, { now, days }).map((c) => [c.app.id, c]));
    const open = db.prepare('SELECT id, app_id FROM app_owner_dormancy WHERE resolved_at IS NULL').all();
    const openIds = new Set(open.map((r) => r.app_id));

    for (const c of byApp.values()) {
      if (c.state !== 'dormant' || openIds.has(c.app.id)) continue;
      const lastAt = c.last_activity_ms == null ? null : sqlTime(new Date(c.last_activity_ms));
      const id = db.prepare(`INSERT INTO app_owner_dormancy (app_id, dormant_since, last_activity_at, dormant_after_days)
                             VALUES (?, ?, ?, ?)`).run(c.app.id, at, lastAt, days).lastInsertRowid;
      logAudit(null, c.app.id, 'app-owner-dormant', {
        dormancy_id: id, dormant_after_days: days, last_owner_activity_at: msToIso(c.last_activity_ms),
        owner_ids: c.active.map((o) => o.id),
      }, 'system');
      const note = notify(db, id, c, days);
      db.prepare('UPDATE app_owner_dormancy SET notified_at = ?, notify_note = ? WHERE id = ?').run(at, note, id);
      out.dormant.push(c.app.id);
    }

    for (const row of open) {
      const c = byApp.get(row.app_id);
      if (c?.state === 'dormant') continue;
      const resolution = !c ? 'app-deleted' : c.state === 'orphaned' ? 'orphaned' : 'owner-active';
      db.prepare('UPDATE app_owner_dormancy SET resolved_at = ?, resolution = ? WHERE id = ?').run(at, resolution, row.id);
      if (c) logAudit(null, row.app_id, 'app-owner-active-again', { dormancy_id: row.id, resolution, last_owner_activity_at: msToIso(c.last_activity_ms) }, 'system');
      out.resolved.push(row.app_id);
    }
  })();
  if (out.dormant.length) log.warn(`[app-owner] ${out.dormant.length} app(s) have dormant owners (${days} days)`);
  return out;
}

/** For the ownership sweep: runs checkDormantOwners at most once an hour. */
export function checkDormantOwnersThrottled(db = getDb(), nowMs = Date.now()) {
  if (nowMs - lastRunMs < MIN_INTERVAL_MS) return null;
  lastRunMs = nowMs;
  return checkDormantOwners(db, { now: new Date(nowMs) });
}
