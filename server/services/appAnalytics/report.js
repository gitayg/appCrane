import { AppError } from '../../utils/errors.js';
import { aggregatesOnly } from '../usageAnalytics.js';
import { flushAnalytics, retentionDays, dayOf } from './collect.js';
import { METRICS, VITALS, summarize } from './vitals.js';
import { DEVICES, OTHER } from './normalize.js';

// What the Analytics tab and appcrane_app_analytics show: totals per UTC day
// and per page, referring host and device, and p75 per page speed metric.
// Nothing here can name a visitor; none is stored.

export const RANGES = Object.freeze([7, 30, 90]);
export const TOP = 10;
/** With the app's "Counts only" setting on, a page or referrer seen fewer times than this is folded into OTHER. */
export const MIN_GROUP = 5;
export const SCRIPT_TAG = '<script defer src="/__appcrane/analytics.js"></script>';

const DAY = 86_400_000;

/** { env, days } from query or tool arguments. Throws 400. */
export function parseAnalyticsQuery({ env, days } = {}) {
  const e = env === undefined || env === '' ? 'production' : env;
  if (e !== 'production' && e !== 'sandbox') throw new AppError('env must be production or sandbox', 400, 'VALIDATION');
  const n = days === undefined || days === '' ? 30 : Number(days);
  if (!RANGES.includes(n)) throw new AppError(`days must be one of ${RANGES.join(', ')}`, 400, 'VALIDATION');
  return { env: e, days: n };
}

function topValues(rows, foldBelow) {
  let other = 0;
  const kept = [];
  for (const r of rows) {
    if (r.value === OTHER || r.views < foldBelow || kept.length >= TOP) other += r.views;
    else kept.push({ value: r.value, views: r.views });
  }
  if (other) kept.push({ value: OTHER, views: other });
  return kept;
}

export function appAnalytics(db, app, { env, days, now = Date.now() }) {
  flushAnalytics(db, now);
  const to = dayOf(now);
  const from = dayOf(now - (days - 1) * DAY);
  const args = [app.id, env, from, to];
  const where = 'WHERE app_id = ? AND env = ? AND day BETWEEN ? AND ?';

  const byDay = new Map(db.prepare(`SELECT day, views, visitors FROM app_analytics_daily ${where}`).all(...args).map((r) => [r.day, r]));
  const daily = [];
  for (let i = days - 1; i >= 0; i--) {
    const day = dayOf(now - i * DAY);
    const r = byDay.get(day);
    daily.push({ day, views: r?.views || 0, visitors: r?.visitors || 0 });
  }
  const first = db.prepare(`SELECT MIN(day) AS d FROM (SELECT day FROM app_analytics_daily WHERE app_id = ? AND env = ?
    UNION ALL SELECT day FROM app_analytics_vitals WHERE app_id = ? AND env = ?)`).get(app.id, env, app.id, env).d;
  // The average starts at the first day with data, not at days before the script was added.
  const measured = daily.filter((d) => first && d.day >= first);
  const sum = (k) => daily.reduce((n, d) => n + d[k], 0);

  const hidden = aggregatesOnly(db, app.id);
  const foldBelow = hidden ? MIN_GROUP : 0;
  const dims = { page: [], referrer: [], device: [] };
  for (const r of db.prepare(`SELECT dim, value, SUM(views) AS views FROM app_analytics_dims ${where} GROUP BY dim, value ORDER BY views DESC, value`).all(...args)) dims[r.dim].push(r);
  const deviceViews = new Map(dims.device.map((r) => [r.value, r.views]));

  const hist = db.prepare(`SELECT metric, device, le, SUM(n) AS n FROM app_analytics_vitals ${where} GROUP BY metric, device, le`).all(...args);
  const vitals = METRICS.map((metric) => {
    const rows = hist.filter((r) => r.metric === metric);
    const { unit, good, poor } = VITALS[metric];
    return {
      metric, unit, limits: { good, poor },
      ...(summarize(metric, rows) || { p75: null, rating: null, samples: 0, counts: { good: 0, needs_improvement: 0, poor: 0 } }),
      by_device: Object.fromEntries(DEVICES.map((d) => {
        const s = summarize(metric, rows.filter((r) => r.device === d));
        return [d, s && { p75: s.p75, rating: s.rating, samples: s.samples }];
      })),
    };
  });

  return {
    app: app.slug, env, days, range: { from, to }, retention_days: retentionDays(),
    first_day: first || null,
    summary: {
      views: sum('views'),
      visitors_per_day: measured.length ? Math.round((sum('visitors') / measured.length) * 10) / 10 : null,
    },
    daily,
    pages: topValues(dims.page, foldBelow),
    referrers: topValues(dims.referrer, foldBelow),
    devices: DEVICES.filter((d) => deviceViews.has(d)).map((d) => ({ value: d, views: deviceViews.get(d) })),
    vitals,
    aggregates_only: hidden,
    script_tag: SCRIPT_TAG,
  };
}
