import { getDb } from '../../db.js';
import log from '../../utils/logger.js';
import { OTHER } from './normalize.js';

// Counts beacons in memory and writes them in batches, like envActivity.js: one
// upsert per counter per flush, not one write per page view. A restart loses at
// most FLUSH_MS of counts.
//
// Nothing here touches envActivity: a beacon is not a visit for Idle reclaim.

const FLUSH_MS = 30_000;
const PRUNE_EVERY_MS = 60 * 60_000;
/** Distinct values kept per app environment and day; the rest count as OTHER. */
export const CAPS = Object.freeze({ page: 200, referrer: 100 });

const DEFAULT_RETENTION_DAYS = 90;
/** Days kept, today included: APP_ANALYTICS_RETENTION_DAYS (7 to 400), default 90. */
export function retentionDays() {
  const n = Number(process.env.APP_ANALYTICS_RETENTION_DAYS);
  return Number.isInteger(n) && n >= 7 && n <= 400 ? n : DEFAULT_RETENTION_DAYS;
}

const buckets = new Map(); // `${appId}:${env}:${day}` -> what is not written yet, and the values already in use that day
let timer = null;
let lastPruneAt = 0;

export const dayOf = (ms) => new Date(ms).toISOString().slice(0, 10);

function bucketFor(db, appId, env, day) {
  const key = `${appId}:${env}:${day}`;
  let b = buckets.get(key);
  if (!b) {
    const known = { page: new Set(), referrer: new Set() };
    for (const r of db.prepare("SELECT dim, value FROM app_analytics_dims WHERE app_id = ? AND env = ? AND day = ? AND dim IN ('page', 'referrer')").all(appId, env, day)) {
      if (r.value !== OTHER) known[r.dim].add(r.value);
    }
    b = { appId, env, day, known, views: 0, visitors: 0, dims: new Map(), vitals: new Map() };
    buckets.set(key, b);
  }
  return b;
}

const bump = (map, key) => map.set(key, (map.get(key) || 0) + 1);

function capped(b, dim, value) {
  if (value === OTHER || b.known[dim].has(value)) return value;
  if (b.known[dim].size >= CAPS[dim]) return OTHER;
  b.known[dim].add(value);
  return value;
}

/** Count one normalized beacon (normalize.js) for an app environment. */
export function recordBeacon(appId, env, beacon, { db = getDb(), now = Date.now() } = {}) {
  const b = bucketFor(db, appId, env, dayOf(now));
  if (beacon.type === 'view') {
    b.views++;
    if (beacon.firstToday) b.visitors++;
    bump(b.dims, `page\n${capped(b, 'page', beacon.path)}`);
    bump(b.dims, `device\n${beacon.device}`);
    if (beacon.referrer !== undefined) bump(b.dims, `referrer\n${capped(b, 'referrer', beacon.referrer)}`);
  } else {
    for (const [metric, le] of beacon.buckets) bump(b.vitals, `${metric}\n${beacon.device}\n${le}`);
  }
  if (!timer) {
    timer = setTimeout(() => { timer = null; flushAnalytics(); }, FLUSH_MS);
    timer.unref?.();
  }
}

/** Write what is pending; also deletes days past retention, at most once an hour. */
export function flushAnalytics(db = getDb(), now = Date.now()) {
  if (now - lastPruneAt >= PRUNE_EVERY_MS) {
    lastPruneAt = now;
    try { pruneAnalytics(db, now); } catch (e) { log.warn(`[app-analytics] prune failed: ${e.message}`); }
  }
  const today = dayOf(now);
  for (const [key, b] of buckets) {
    try {
      if (b.views || b.dims.size || b.vitals.size) write(db, b);
    } catch (e) {
      // An app deleted since the beacon fails its foreign key.
      log.warn(`[app-analytics] flush failed: ${e.message}`);
      buckets.delete(key);
      continue;
    }
    b.views = 0; b.visitors = 0; b.dims.clear(); b.vitals.clear();
    if (b.day < today) buckets.delete(key);
  }
}

function write(db, b) {
  db.transaction(() => {
    if (b.views) {
      db.prepare(`INSERT INTO app_analytics_daily (app_id, env, day, views, visitors) VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(app_id, env, day) DO UPDATE SET views = views + excluded.views, visitors = visitors + excluded.visitors`)
        .run(b.appId, b.env, b.day, b.views, b.visitors);
    }
    const dim = db.prepare(`INSERT INTO app_analytics_dims (app_id, env, day, dim, value, views) VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(app_id, env, day, dim, value) DO UPDATE SET views = views + excluded.views`);
    for (const [k, n] of b.dims) dim.run(b.appId, b.env, b.day, ...k.split('\n'), n);
    const vital = db.prepare(`INSERT INTO app_analytics_vitals (app_id, env, day, metric, device, le, n) VALUES (?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(app_id, env, day, metric, device, le) DO UPDATE SET n = n + excluded.n`);
    for (const [k, n] of b.vitals) {
      const [metric, device, le] = k.split('\n');
      vital.run(b.appId, b.env, b.day, metric, device, Number(le), n);
    }
  })();
}

/** Delete days older than the retention. Returns the rows deleted. */
export function pruneAnalytics(db = getDb(), now = Date.now()) {
  const oldest = dayOf(now - (retentionDays() - 1) * 86_400_000);
  let n = 0;
  for (const t of ['app_analytics_daily', 'app_analytics_dims', 'app_analytics_vitals']) {
    n += db.prepare(`DELETE FROM ${t} WHERE day < ?`).run(oldest).changes;
  }
  return n;
}

export function _resetAnalyticsForTests() {
  buckets.clear();
  lastPruneAt = 0;
  if (timer) { clearTimeout(timer); timer = null; }
}
