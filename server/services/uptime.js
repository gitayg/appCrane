// Uptime history (v2.213.0), from the health check that already runs. Each check
// stands for one interval and is added to its UTC day as up, down, planned
// (maintenance mode or a restore) or asleep (Idle reclaim). Uptime is
// up / (up + down): planned and asleep time count neither way, and time nothing
// was checked, such as AppCrane itself being off, is reported as not measured.
//
// An outage starts at the first failed check of a run that reached the app's
// "down" threshold, and ends at the next check that passes.

import { getDb } from '../db.js';
import { fromSqlTime, toSqlTime } from './envActivity.js';
import { maintenanceRow } from './maintenance.js';

export const DAYS = 90;
const KEEP_DAYS = 400;
const DAY = 86_400_000;
const COL = { up: 'up_sec', down: 'down_sec', planned: 'planned_sec', asleep: 'asleep_sec' };
const dayOf = (ms) => new Date(ms).toISOString().slice(0, 10);

/** One check. Never throws: history must not disturb the check it describes. */
export function noteCheck(config, kind, { now = Date.now(), isDown = false, fails = 0, db = getDb() } = {}) {
  try {
    const { app_id: appId, env } = config;
    const sec = Math.max(1, Math.round(Number(config.interval_sec) || 30));
    const planned = maintenanceRow(db, appId, env);
    const k = planned && kind !== 'asleep' ? 'planned' : kind;
    const col = COL[k];
    const first = db.prepare(`INSERT INTO app_uptime_days (app_id, env, day, ${col}) VALUES (?, ?, ?, ?)
      ON CONFLICT(app_id, env, day) DO UPDATE SET ${col} = ${col} + excluded.${col}`);
    const known = db.prepare('SELECT 1 FROM app_uptime_days WHERE app_id = ? AND env = ? AND day = ?').get(appId, env, dayOf(now));
    first.run(appId, env, dayOf(now), sec);
    if (!known) {
      db.prepare('DELETE FROM app_uptime_days WHERE app_id = ? AND env = ? AND day < ?').run(appId, env, dayOf(now - KEEP_DAYS * DAY));
      db.prepare('DELETE FROM app_outages WHERE app_id = ? AND env = ? AND started_at < ?').run(appId, env, toSqlTime(now - KEEP_DAYS * DAY));
    }
    const open = db.prepare('SELECT id FROM app_outages WHERE app_id = ? AND env = ? AND ended_at IS NULL').get(appId, env);
    if (open && k !== 'down') db.prepare('UPDATE app_outages SET ended_at = ? WHERE id = ?').run(toSqlTime(now), open.id);
    else if (!open && k === 'down' && isDown) {
      db.prepare('INSERT INTO app_outages (app_id, env, started_at) VALUES (?, ?, ?)').run(appId, env, toSqlTime(now - Math.max(0, fails - 1) * sec * 1000));
    }
  } catch (_) { /* see above */ }
}

/** Two decimals, rounded down, so 100 is shown only when no check failed. */
export const percent = (up, down) => (up + down > 0 ? Math.floor((up / (up + down)) * 10_000) / 100 : null);

export function uptimeView(db, app, now = Date.now()) {
  const out = {};
  for (const env of ['production', 'sandbox']) {
    const from = dayOf(now - (DAYS - 1) * DAY);
    const rows = new Map(db.prepare('SELECT * FROM app_uptime_days WHERE app_id = ? AND env = ? AND day >= ?').all(app.id, env, from).map((r) => [r.day, r]));
    const days = Array.from({ length: DAYS }, (_, i) => {
      const day = dayOf(now - (DAYS - 1 - i) * DAY);
      const r = rows.get(day);
      return { day, up_sec: r?.up_sec || 0, down_sec: r?.down_sec || 0, planned_sec: r?.planned_sec || 0, asleep_sec: r?.asleep_sec || 0, percent: r ? percent(r.up_sec, r.down_sec) : null };
    });
    const over = (n) => { const d = days.slice(-n); return percent(d.reduce((s, x) => s + x.up_sec, 0), d.reduce((s, x) => s + x.down_sec, 0)); };
    const outages = db.prepare('SELECT started_at, ended_at FROM app_outages WHERE app_id = ? AND env = ? AND started_at >= ? ORDER BY id DESC LIMIT 20').all(app.id, env, `${from} 00:00:00`)
      .map((o) => ({ ...o, seconds: Math.round(((fromSqlTime(o.ended_at) || now) - fromSqlTime(o.started_at)) / 1000) }));
    out[env] = {
      checked: !!db.prepare('SELECT enabled FROM health_configs WHERE app_id = ? AND env = ?').get(app.id, env)?.enabled,
      since: db.prepare('SELECT MIN(day) AS d FROM app_uptime_days WHERE app_id = ? AND env = ?').get(app.id, env)?.d ?? null,
      uptime: { d1: over(1), d7: over(7), d30: over(30), d90: over(90) },
      days, outages,
    };
  }
  return out;
}
