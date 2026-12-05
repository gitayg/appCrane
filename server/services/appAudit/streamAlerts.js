import { getDb } from '../../db.js';
import log from '../../utils/logger.js';
import { enqueueEmail } from '../emailQueue.js';
import { logAudit } from '../../middleware/audit.js';
import { activeOwners } from '../appOwnership.js';
import { streamHealth } from './streamHealth.js';
import { renderStreamAlert } from './streamAlertMail.js';

// Stuck episodes of owner audit streams (migration 328). A stream with a live
// problem (streamHealth) and no open episode opens one: stuck_since is set,
// 'app-audit-stream-stuck' is audited and the app's active owners and the
// platform admins are mailed. When the problem is gone the episode closes:
// 'app-audit-stream-recovered' is audited and the same people are mailed
// again. Each transition is a conditional UPDATE, and each mail's key names
// the stream, the episode (its stuck_since) and the recipient under a unique
// index, so neither repeats however often the tick runs. A stream that is
// turned off while stuck closes its episode without mail.

export const MAIL_SOURCE = 'app-audit-stream';

// Recovery has a margin so a stream whose lag hovers at max_lag_sec does not
// flap between stuck and recovered (a mail pair per crossing). Entering stuck
// is the sink rule unchanged; leaving it needs delivery not failing at all
// (failing_since clear, not merely under alert_after_sec) and lag at most
// RECOVER_LAG_RATIO of max_lag_sec, on RECOVER_STREAK judgements in a row.
// 80%: at the smallest max_lag_sec (60 s) that is a 12 s band, wider than the
// 10 s delivery tick, so the lag of one tick's batch cannot cross both edges;
// a stream that delivered its backlog drops to 0 and clears it at once. Two
// judgements: one tick of slack (10 s), counted in memory, so a restart only
// postpones a recovery by one tick.
export const RECOVER_LAG_RATIO = 0.8;
export const RECOVER_STREAK = 2;
const healthyStreak = new Map();

function clearlyHealthy(health) {
  return !health.problem && !health.failing_since && health.lag_seconds <= RECOVER_LAG_RATIO * health.max_lag_sec;
}


function platformAdmins(db) {
  return db.prepare(`SELECT id, name, email FROM users
                      WHERE role = 'platform_admin' AND active = 1 AND COALESCE(kind, 'human') = 'human'
                        AND email IS NOT NULL AND trim(email) != '' ORDER BY id`).all();
}

function recipients(db, appId) {
  const out = new Map();
  for (const u of activeOwners(db, appId)) if (u.email && u.email.trim()) out.set(u.id, { ...u, isOwner: true });
  for (const u of platformAdmins(db)) if (!out.has(u.id)) out.set(u.id, { ...u, isOwner: false });
  return [...out.values()];
}

function notify(db, kind, row, episode, health) {
  const app = db.prepare('SELECT id, slug, name FROM apps WHERE id = ?').get(row.app_id) || { id: row.app_id, slug: String(row.app_id) };
  let sent = 0;
  for (const user of recipients(db, row.app_id)) {
    const mail = renderStreamAlert({ kind, app, stream: row, user, health, isOwner: user.isOwner });
    try {
      enqueueEmail({ ...mail, to: user.email, appId: null, source: MAIL_SOURCE,
        idempotencyKey: `${MAIL_SOURCE}:${row.id}:${episode}:${kind}:${user.id}` });
      sent++;
    } catch (e) {
      if (e.code !== 'SQLITE_CONSTRAINT_UNIQUE') log.warn(`[app-audit] ${kind} mail for stream ${row.id} to user ${user.id} not queued: ${e.message}`);
    }
  }
  return sent;
}

const detail = (row, health, extra = {}) => ({
  stream_id: row.id, name: row.name, type: row.type, problem: health.problem, events_behind: health.events_behind,
  lag_seconds: health.lag_seconds, last_success_at: health.last_success_at, last_error: health.last_error, ...extra,
});

/**
 * Judge every stream at `now`, open and close stuck episodes. Returns the
 * streams stuck after this pass (enabled ones only) with their health.
 */
export function evaluateStreams(db = getDb(), { now = Date.now() } = {}) {
  const stuck = [];
  const rows = db.prepare(`SELECT s.*, a.slug AS app_slug FROM app_audit_streams s LEFT JOIN apps a ON a.id = s.app_id ORDER BY s.id`).all();
  for (const row of rows) {
    const health = streamHealth(row, db, now);
    if (health.problem && !row.stuck_since) {
      healthyStreak.delete(row.id);
      const since = new Date(now).toISOString();
      const opened = db.prepare('UPDATE app_audit_streams SET stuck_since = ?, stuck_reason = ? WHERE id = ? AND stuck_since IS NULL')
        .run(since, health.problem, row.id).changes;
      if (opened) {
        const mailed = notify(db, 'stuck', row, since, health);
        logAudit(null, row.app_id, 'app-audit-stream-stuck', detail(row, health, { stuck_since: since, mailed }), 'system');
        log.warn(`[app-audit] stream ${row.id} (${row.app_slug || row.app_id}) stuck: ${health.problem}`);
      }
      stuck.push({ row, health: { ...health, stuck: true, stuck_since: since } });
    } else if (health.problem) {
      healthyStreak.delete(row.id);
      if (health.problem !== row.stuck_reason) db.prepare('UPDATE app_audit_streams SET stuck_reason = ? WHERE id = ?').run(health.problem, row.id);
      stuck.push({ row, health });
    } else if (row.stuck_since) {
      if (row.enabled) {
        const streak = clearlyHealthy(health) ? (healthyStreak.get(row.id) || 0) + 1 : 0;
        healthyStreak.set(row.id, streak);
        if (streak < RECOVER_STREAK) {
          stuck.push({ row, health: { ...health, problem: `recovering, not yet clearly healthy (was: ${row.stuck_reason || 'stuck'})`, recovering: true } });
          continue;
        }
      }
      healthyStreak.delete(row.id);
      const closed = db.prepare('UPDATE app_audit_streams SET stuck_since = NULL, stuck_reason = NULL WHERE id = ? AND stuck_since = ?')
        .run(row.id, row.stuck_since).changes;
      if (!closed) continue;
      const resolution = row.enabled ? 'recovered' : 'disabled';
      const mailed = row.enabled ? notify(db, 'recovered', row, row.stuck_since, health) : 0;
      logAudit(null, row.app_id, 'app-audit-stream-recovered',
        detail(row, health, { stuck_since: row.stuck_since, resolution, mailed }), 'system');
    }
  }
  return stuck;
}

export function _resetStreamAlertsForTests() { healthyStreak.clear(); }
