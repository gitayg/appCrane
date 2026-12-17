import { getDb } from '../db.js';

// Sleep state of an app environment (env_sleep). Synchronous and free of Docker
// so the readers that must not react to a stopped-on-purpose container — the
// health checker, container recovery, the cron scheduler, docker.startApp — can
// ask without an import cycle.
//
// 'sleeping' and 'waking' both mean "AppCrane stopped this on purpose and owns
// starting it again". A missing row is 'awake'.

export function sleepRow(db, appId, env) {
  return db.prepare('SELECT * FROM env_sleep WHERE app_id = ? AND env = ?').get(appId, env) || null;
}

export function sleepStateOf(db, appId, env) {
  return sleepRow(db, appId, env)?.state || 'awake';
}

export function envIsSleepingById(appId, env, db = getDb()) {
  const s = sleepStateOf(db, appId, env);
  return s === 'sleeping' || s === 'waking';
}

export function envIsSleeping(slug, env, db = getDb()) {
  try {
    const row = db.prepare(`SELECT s.state FROM env_sleep s JOIN apps a ON a.id = s.app_id
                            WHERE a.slug = ? AND s.env = ?`).get(slug, env);
    return row?.state === 'sleeping' || row?.state === 'waking';
  } catch (_) {
    return false;
  }
}

/**
 * The note owners see while the days rule keeps an env stopped (Manage page,
 * sleep card, app list), or null. Built from the env_sleep row, so it says the
 * number of days that applied when it was stopped, not today's setting.
 */
export function idleReclaimNote(row) {
  if (row?.state === 'sleeping' && row.reason === 'memory') return memoryEvictionNote(row);
  if (!row || row.state !== 'sleeping' || row.reason !== 'inactive') return null;
  const days = row.inactive_days ? `${row.inactive_days} days` : 'days';
  const on = row.slept_at ? ` on ${String(row.slept_at).slice(0, 10)}` : '';
  return `Stopped after ${days} without visitors${on}. It starts again on the next visit.`;
}

/** The note for an env stopped to free memory for another start (memoryEviction.js). */
export function memoryEvictionNote(row) {
  const on = row.slept_at ? ` on ${String(row.slept_at).slice(0, 10)}` : '';
  const forWhom = row.evicted_for ? ` for ${row.evicted_for}` : ' for another app';
  const since = row.no_visits_since ? `; no visitors since ${String(row.no_visits_since).slice(0, 10)}` : '';
  return `Stopped${on} to free memory${forWhom}${since}. It starts again on the next visit.`;
}

/** The health entry /api/apps shows for a sleeping env, or null when it is not asleep. */
export function sleepingHealth(db, appId, env) {
  const row = sleepRow(db, appId, env);
  if (row?.state !== 'sleeping' && row?.state !== 'waking') return null;
  return { status: 'sleeping', reason: row.reason || null, slept_at: row.slept_at || null, note: idleReclaimNote(row) };
}

export function setSleepState(db, appId, env, fields) {
  const cols = Object.keys(fields);
  db.prepare(`INSERT INTO env_sleep (app_id, env, ${cols.join(', ')}) VALUES (?, ?, ${cols.map(() => '?').join(', ')})
              ON CONFLICT(app_id, env) DO UPDATE SET ${cols.map(c => `${c} = excluded.${c}`).join(', ')}`)
    .run(appId, env, ...cols.map(c => fields[c]));
}

/**
 * A container was (re)created or restarted by something other than a wake — a
 * deploy, a rollback, container recovery, a manual restart. Whatever slept, the
 * env is awake now.
 */
export function markAwakeBySlug(slug, env, wakeReason, db = getDb()) {
  try {
    db.prepare(`UPDATE env_sleep SET state = 'awake', woke_at = datetime('now'), wake_reason = ?, last_error = NULL
                WHERE env = ? AND state != 'awake' AND app_id = (SELECT id FROM apps WHERE slug = ?)`)
      .run(wakeReason, env, slug);
  } catch (_) { /* sleep bookkeeping never fails a container start */ }
}
