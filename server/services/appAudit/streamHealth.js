import { getDb } from '../../db.js';
import { DEFAULTS } from '../siem/store.js';
import { ageMs, lagProblem } from '../siem/delivery.js';

// Backlog and lag of one owner audit stream, judged by the platform sink rule
// (siem/delivery.js lagProblem) with the stream's own config.alert_after_sec
// and config.max_lag_sec. Both queries walk idx_app_audit_events_app
// (app_id, id) from the cursor, and the count stops after SCAN_CAP rows.
//
// events_behind counts the events the stream will send (its action filter
// applied) among the first SCAN_CAP it has not passed; events_behind_capped is
// true when there are more than that. lag_seconds is the age of the oldest
// event the stream has not passed, whatever its action: the cursor waits on
// it either way. Ages use created_at, the time AppCrane received the event.

export const SCAN_CAP = 100_000;

function actionFilterSql(actions) {
  if (!actions?.length) return { sql: '1', params: [] };
  const parts = [];
  const params = [];
  for (const a of actions) {
    if (a.endsWith('.')) { parts.push('substr(action, 1, ?) = ?'); params.push(a.length, a); }
    else { parts.push('(action = ? OR substr(action, 1, ?) = ?)'); params.push(a, a.length + 1, `${a}.`); }
  }
  return { sql: parts.join(' OR '), params };
}

function parseActions(row) {
  try { return row.filter_actions ? JSON.parse(row.filter_actions) : null; } catch { return null; }
}

function thresholds(row) {
  let cfg = {};
  try { cfg = JSON.parse(row.config || '{}'); } catch { cfg = {}; }
  return { alertAfter: cfg.alert_after_sec ?? DEFAULTS.alert_after_sec, maxLag: cfg.max_lag_sec ?? DEFAULTS.max_lag_sec };
}

/** Lag, backlog and the live problem (null when healthy) for one app_audit_streams row. */
export function streamHealth(row, db = getDb(), now = Date.now()) {
  const f = actionFilterSql(parseActions(row));
  const counted = db.prepare(`SELECT COUNT(*) AS scanned, COALESCE(SUM(CASE WHEN ${f.sql} THEN 1 ELSE 0 END), 0) AS matched
      FROM (SELECT action FROM app_audit_events WHERE app_id = ? AND id > ? ORDER BY id LIMIT ${SCAN_CAP + 1})`)
    .get(...f.params, row.app_id, row.cursor_event_id);
  const oldest = db.prepare('SELECT created_at FROM app_audit_events WHERE app_id = ? AND id > ? ORDER BY id LIMIT 1')
    .get(row.app_id, row.cursor_event_id)?.created_at || null;
  const { alertAfter, maxLag } = thresholds(row);
  const lagSec = oldest ? Math.max(0, Math.round(ageMs(oldest, now) / 1000)) : 0;
  const problem = row.enabled
    ? lagProblem({ failingSince: row.failing_since, lastError: row.last_error, lagSec, alertAfter, maxLag }, now)
    : null;
  return {
    events_behind: Math.min(counted.matched, SCAN_CAP),
    events_behind_capped: counted.scanned > SCAN_CAP,
    oldest_undelivered_at: oldest,
    lag_seconds: lagSec,
    last_success_at: row.last_success_at,
    last_error: row.last_error,
    last_error_at: row.last_error_at,
    failing_since: row.failing_since,
    consecutive_failures: row.consecutive_failures,
    alert_after_sec: alertAfter,
    max_lag_sec: maxLag,
    stuck: !!row.stuck_since,
    stuck_since: row.stuck_since || null,
    problem,
  };
}
