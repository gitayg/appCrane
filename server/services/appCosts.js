// What each app costs in a month (v2.214.0).
//
// AI is money AppCrane already estimates at the providers' list prices: calls
// the app makes through the LLM gateway, and building it here (coder sessions
// and jobs on requests). With a Claude subscription nobody is billed that sum.
//
// Hosting is measured, not billed: memory from the 5-minute sampler, disk from
// the disk sweep. It turns into money only when a platform admin enters what the
// server costs a month. That price, up to today for the running month, is then
// split over all apps: half by memory used over time, half by disk (all by one
// of them while the other has no reading). The parts always add up to the price.
// Database servers are shared, so their memory and disk are not in an app's row.

import { AppError } from '../utils/errors.js';
import { csvLine } from './ownership/csv.js';

const PRICE_KEY = 'server_monthly_usd';
export const PRICE_MAX = 1_000_000;
export const TEAM_MAX = 60;
const KEEP_MONTHS = 13;
const dayOf = (ms) => new Date(ms).toISOString().slice(0, 10);
const cents = (n) => Math.round(n * 100) / 100;

const add = (col) => `INSERT INTO app_cost_days (app_id, env, day, ${col}) VALUES (?, ?, ?, ?)
  ON CONFLICT(app_id, env, day) DO UPDATE SET ${col} = COALESCE(${col}, 0) + excluded.${col}`;

/** One sampler reading that stands for `hours`. */
export function noteMemory(db, appId, env, memMb, cpuPercent, hours, now = Date.now()) {
  db.prepare(`INSERT INTO app_cost_days (app_id, env, day, mem_mb_hours, cpu_hours) VALUES (?, ?, ?, ?, ?)
    ON CONFLICT(app_id, env, day) DO UPDATE SET mem_mb_hours = mem_mb_hours + excluded.mem_mb_hours, cpu_hours = cpu_hours + excluded.cpu_hours`)
    .run(appId, env, dayOf(now), memMb * hours, (cpuPercent / 100) * hours);
}
/** The latest disk reading of the day; a null reading leaves the last one. */
export function noteDisk(db, appId, env, bytes, now = Date.now()) {
  if (bytes == null) return;
  db.prepare(`INSERT INTO app_cost_days (app_id, env, day, disk_bytes) VALUES (?, ?, ?, ?)
    ON CONFLICT(app_id, env, day) DO UPDATE SET disk_bytes = excluded.disk_bytes`).run(appId, env, dayOf(now), Math.round(bytes));
}
/** One gateway request that was sent. costUsd null: the model has no known price. */
export function noteAi(db, appId, env, costUsd, ok, now = Date.now()) {
  if (costUsd > 0) db.prepare(add('ai_usd')).run(appId, env, dayOf(now), costUsd);
  else if (costUsd == null && ok) db.prepare(add('ai_unpriced')).run(appId, env, dayOf(now), 1);
}
export function pruneCostDays(db, now = Date.now()) {
  const d = new Date(now);
  db.prepare('DELETE FROM app_cost_days WHERE day < ?').run(dayOf(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() - KEEP_MONTHS + 1, 1)));
}

export function serverPrice(db) {
  const v = Number(db.prepare('SELECT value FROM settings WHERE key = ?').get(PRICE_KEY)?.value);
  return v > 0 ? v : null;
}
export function setServerPrice(db, usd, user) {
  if (usd === null) { db.prepare('DELETE FROM settings WHERE key = ?').run(PRICE_KEY); return null; }
  if (typeof usd !== 'number' || !Number.isFinite(usd) || usd <= 0 || usd > PRICE_MAX) throw new AppError(`server_monthly_usd must be a number above 0 and at most ${PRICE_MAX}, or null`, 400, 'VALIDATION');
  db.prepare(`INSERT INTO settings (key, value, updated_by, updated_at) VALUES (?, ?, ?, datetime('now'))
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at`).run(PRICE_KEY, String(usd), user?.id ?? null);
  return usd;
}
export function setTeam(db, app, team) {
  if (team !== null && (typeof team !== 'string' || team.length > TEAM_MAX)) throw new AppError(`team must be text of at most ${TEAM_MAX} characters, or null`, 400, 'VALIDATION');
  const t = team?.trim();
  if (t) db.prepare('INSERT INTO app_teams (app_id, team) VALUES (?, ?) ON CONFLICT(app_id) DO UPDATE SET team = excluded.team').run(app.id, t);
  else db.prepare('DELETE FROM app_teams WHERE app_id = ?').run(app.id);
}

const MONTH_RE = /^\d{4}-(0[1-9]|1[0-2])$/;
function monthSpan(month, now) {
  const m = month || dayOf(now).slice(0, 7);
  if (!MONTH_RE.test(m)) throw new AppError('month must look like 2026-12', 400, 'VALIDATION');
  const [y, mo] = m.split('-').map(Number);
  const start = Date.UTC(y, mo - 1, 1), end = Date.UTC(y, mo, 1);
  if (start > now) throw new AppError('That month has not started yet', 400, 'VALIDATION');
  return { month: m, from: dayOf(start), to: dayOf(end), part: Math.min(1, (now - start) / (end - start)), running: end > now };
}

export function monthCosts(db, month = null, now = Date.now()) {
  const s = monthSpan(month, now);
  const range = [s.from, s.to];
  const by = (sql, ...args) => new Map(db.prepare(sql).all(...args).map((r) => [r.app_id, r]));
  // Disk is the mean of each env's daily readings, then summed over the envs.
  const use = by(`SELECT app_id, SUM(mem) AS mem, SUM(cpu) AS cpu, SUM(disk) AS disk, SUM(ai) AS ai, SUM(unpriced) AS unpriced FROM (
      SELECT app_id, env, SUM(mem_mb_hours) AS mem, SUM(cpu_hours) AS cpu, AVG(disk_bytes) AS disk, SUM(ai_usd) AS ai, SUM(ai_unpriced) AS unpriced
      FROM app_cost_days WHERE day >= ? AND day < ? GROUP BY app_id, env) GROUP BY app_id`, ...range);
  // Their app is a slug: only rows since this app was created are its own.
  const coder = by(`SELECT a.id AS app_id, SUM(c.cost_usd_cents) AS c FROM coder_sessions c JOIN apps a ON a.slug = c.app_slug
    WHERE c.created_at >= ? AND c.created_at < ? AND datetime(c.created_at) >= datetime(a.created_at) GROUP BY a.id`, ...range);
  const jobs = by(`SELECT a.id AS app_id, SUM(j.cost_usd_cents) AS c FROM enhancement_jobs j JOIN enhancement_requests e ON e.id = j.enhancement_id JOIN apps a ON a.slug = e.app_slug
    WHERE j.created_at >= ? AND j.created_at < ? AND datetime(j.created_at) >= datetime(a.created_at) GROUP BY a.id`, ...range);
  const teams = by('SELECT app_id, team FROM app_teams');
  const depts = new Map();
  for (const r of db.prepare(`SELECT r.app_id, u.name, u.department FROM app_user_roles r JOIN users u ON u.id = r.user_id
    WHERE r.app_role = 'owner' AND u.active = 1 ORDER BY u.id`).all()) {
    const d = depts.get(r.app_id) || { owner: r.name, team: null };
    d.team ||= r.department?.trim() || null;
    depts.set(r.app_id, d);
  }

  const price = serverPrice(db);
  const apps = db.prepare('SELECT id, slug, name FROM apps WHERE date(created_at) < ? ORDER BY name COLLATE NOCASE').all(s.to);
  const memAll = apps.reduce((n, a) => n + (use.get(a.id)?.mem || 0), 0);
  const diskAll = apps.reduce((n, a) => n + (use.get(a.id)?.disk || 0), 0);
  const kinds = (memAll > 0) + (diskAll > 0);
  const hours = Math.max(1, s.part * (Date.parse(s.to) - Date.parse(s.from)) / 3_600_000);
  const rows = apps.map((a) => {
    const u = use.get(a.id);
    const share = kinds ? ((memAll > 0 ? (u?.mem || 0) / memAll : 0) + (diskAll > 0 ? (u?.disk || 0) / diskAll : 0)) / kinds : 0;
    const aiApp = u?.ai || 0;
    const aiBuild = ((coder.get(a.id)?.c || 0) + (jobs.get(a.id)?.c || 0)) / 100;
    const hosting = price && kinds ? price * s.part * share : null;
    return {
      slug: a.slug, name: a.name || a.slug, owner: depts.get(a.id)?.owner ?? null,
      team: teams.get(a.id)?.team ?? depts.get(a.id)?.team ?? null, team_set: teams.has(a.id),
      ai_app_usd: cents(aiApp), ai_build_usd: cents(aiBuild), ai_unpriced: u?.unpriced || 0,
      mem_gb_hours: cents((u?.mem || 0) / 1024), cpu_hours: cents(u?.cpu || 0), disk_bytes: u?.disk == null ? null : Math.round(u.disk),
      // Memory over the whole month so far, so a week of 1 GB is not shown as 1 GB.
      mem_avg_mb: Math.round((u?.mem || 0) / hours),
      hosting_usd: hosting === null ? null : cents(hosting), total_usd: cents(aiApp + aiBuild + (hosting || 0)),
    };
  }).sort((x, y) => y.total_usd - x.total_usd || y.mem_gb_hours - x.mem_gb_hours);

  const sum = (list, k) => cents(list.reduce((n, r) => n + (r[k] || 0), 0));
  const totals = (list) => ({ ai_app_usd: sum(list, 'ai_app_usd'), ai_build_usd: sum(list, 'ai_build_usd'), hosting_usd: price && kinds ? sum(list, 'hosting_usd') : null, total_usd: sum(list, 'total_usd') });
  const groups = Map.groupBy(rows, (r) => r.team);
  return {
    month: s.month, running: s.running, server_monthly_usd: price,
    measured_since: db.prepare('SELECT MIN(day) AS d FROM app_cost_days WHERE mem_mb_hours > 0').get().d,
    apps: rows, totals: totals(rows),
    teams: [...groups].map(([team, list]) => ({ team, apps: list.length, ...totals(list) })).sort((x, y) => y.total_usd - x.total_usd),
  };
}

const monthBefore = (m) => { const [y, mo] = m.split('-').map(Number); return dayOf(Date.UTC(y, mo - 2, 1)).slice(0, 7); };

/** Months with anything on record, newest first, at most KEEP_MONTHS. */
export function costMonths(db, now = Date.now()) {
  const first = (db.prepare('SELECT MIN(day) AS d FROM app_cost_days').get().d || dayOf(now)).slice(0, 7);
  const out = [];
  for (let m = dayOf(now).slice(0, 7); m >= first && out.length < KEEP_MONTHS; m = monthBefore(m)) out.push(m);
  return out;
}

/** One app, this month and the ones before: what its owner sees. */
export function appCosts(db, app, months = 6, now = Date.now()) {
  return costMonths(db, now).slice(0, months).map((m) => {
    const c = monthCosts(db, m, now);
    const r = c.apps.find((x) => x.slug === app.slug);
    return r ? { month: m, running: c.running, ...r } : null;
  }).filter(Boolean);
}

export function costsCsv(c) {
  return `${[
    csvLine(['month', 'slug', 'name', 'team', 'owner', 'ai_app_usd', 'ai_build_usd', 'hosting_usd', 'total_usd', 'memory_gb_hours', 'cpu_hours', 'disk_bytes']),
    ...c.apps.map((r) => csvLine([c.month, r.slug, r.name, r.team, r.owner, r.ai_app_usd, r.ai_build_usd, r.hosting_usd, r.total_usd, r.mem_gb_hours, r.cpu_hours, r.disk_bytes])),
  ].join('\r\n')}\r\n`;
}

