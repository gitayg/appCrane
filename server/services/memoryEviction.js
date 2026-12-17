// Memory eviction: free room for a start that does not fit by stopping the
// longest-idle app environments, the way Idle reclaim stops them.
//
// Called by memoryAdmission.js admitMemory only when a start does not fit and
// raises the total, in refuse or warn mode (never off). Candidates are running
// app containers (any app, production or sandbox) that Idle reclaim could stop:
//   - no sleep blocker (sleepPolicy.sleepBlockers), so their visits are known;
//   - awake (not already stopped or being woken) and not busy (a sleep, wake,
//     deploy, restore or automatic recreate in flight);
//   - not the env being started;
//   - idle for at least MIN_IDLE_MS: no visit (or start of tracking) in the
//     last 24 hours (the sleeper's visit clock), so a just-visited env is
//     never stopped and a wake by a visit cannot be undone by another start.
// Oldest idle first, at most MAX_EVICTIONS per start, stopping as soon as the
// start fits. Each is stopped with envWake.sleepEnv (reason 'memory'), the
// same `docker stop` Idle reclaim uses, so its next visit wakes it; its owners
// see a note (envSleepState.idleReclaimNote), not an e-mail. Each stop is
// audited ('memory.eviction'); the platform admins hear about all of them in
// the admission mail.

import { getDb } from '../db.js';
import log from '../utils/logger.js';
import { sleepBlockers } from './sleepPolicy.js';
import { activityOf, toSqlTime } from './envActivity.js';
import { sleepRow } from './envSleepState.js';
import { sleepEnv, opInFlight } from './envWake.js';
import { deployInFlight, visitClock } from './envSleeper.js';
import { automaticRecreateInFlight } from './containerRecreate.js';
import { restoreInProgress } from './managedDbRestoreGuard.js';
import { invalidateMemoryMeasurement, toMb } from './memoryAdmission.js';

export const MAX_EVICTIONS = 3;
export const MIN_IDLE_MS = 24 * 60 * 60 * 1000;

function busy(db, app, env) {
  return opInFlight(app.id, env) || deployInFlight(db, app.id, env)
    || restoreInProgress(app.slug, env) || automaticRecreateInFlight(app.id, env);
}

/**
 * The envs that may be stopped for this start, oldest idle first:
 * [{ app, env, name, countedBytes, idleSince, lastVisitAt }] (times in ms).
 */
export function evictionCandidates(db, measurement, { name, slug, env, now = Date.now() }) {
  const out = [];
  for (const c of measurement.containers) {
    if (c.kind !== 'app' || !c.slug || !c.env || c.name === name) continue;
    if (c.name !== `appcrane-${c.slug}-${c.env}`) continue;
    if (slug && env && c.slug === slug && c.env === env) continue;
    const app = db.prepare('SELECT * FROM apps WHERE slug = ?').get(c.slug);
    if (!app) continue;
    const row = sleepRow(db, app.id, c.env);
    if (row && row.state !== 'awake') continue;
    if (sleepBlockers(db, app, c.env).length) continue;
    if (busy(db, app, c.env)) continue;
    const act = activityOf(db, app.id, c.env);
    const idleSince = visitClock(db, app, c.env);
    if (!idleSince || now - idleSince < MIN_IDLE_MS) continue;
    out.push({ app, env: c.env, name: c.name, countedBytes: c.countedBytes || 0, idleSince, lastVisitAt: act.lastRequestAt || null,
      noVisitsSince: act.lastRequestAt || act.trackingSince || idleSince });
  }
  return out.sort((a, b) => a.idleSince - b.idleSince);
}

async function defaultAudit(appId, detail) {
  const { logAudit } = await import('../middleware/audit.js');
  logAudit(null, appId, 'memory.eviction', detail, 'system');
}

/**
 * Stop idle envs until verdictFor(measurement).fits, at most MAX_EVICTIONS.
 * Returns { evicted: [{ slug, env, appId, lastVisitAt, freedMb }], measurement, verdict }
 * where measurement no longer holds the stopped containers.
 */
export async function evictForStart({
  db = getDb(), measurement, verdictFor, name, slug = null, env = null, subject,
  now = Date.now(), stop = sleepEnv, audit = defaultAudit,
}) {
  let m = measurement;
  let verdict = verdictFor(m);
  const evicted = [];
  if (verdict.fits) return { evicted, measurement: m, verdict };
  const forWhom = subject || (slug ? `${slug}${env ? ` (${env})` : ''}` : name);
  for (const c of evictionCandidates(db, m, { name, slug, env, now })) {
    if (evicted.length >= MAX_EVICTIONS) break;
    const r = await stop(c.app, c.env, 'memory', {
      for: forWhom, no_visits_since: toSqlTime(c.noVisitsSince), freed_mb: toMb(c.countedBytes),
    });
    if (!r?.ok) {
      log.warn(`[memory-eviction] could not stop ${c.name}: ${r?.error || 'unknown error'}`);
      continue;
    }
    const e = {
      slug: c.app.slug, env: c.env, appId: c.app.id, name: c.name,
      lastVisitAt: c.lastVisitAt ? new Date(c.lastVisitAt).toISOString() : null,
      idleSince: new Date(c.idleSince).toISOString(), freedMb: toMb(c.countedBytes),
    };
    evicted.push(e);
    m = { ...m, containers: m.containers.filter((x) => x.name !== c.name) };
    verdict = verdictFor(m);
    try {
      await audit(c.app.id, { env: c.env, for: forWhom, last_visit_at: e.lastVisitAt, idle_since: e.idleSince, freed_mb: e.freedMb, fits_now: verdict.fits });
    } catch (err) {
      log.warn(`[memory-eviction] audit row skipped: ${err.message}`);
    }
    log.info(`[memory-eviction] stopped ${c.name} (idle since ${e.idleSince}) to free ${e.freedMb} MB for ${forWhom}`);
    if (verdict.fits) break;
  }
  if (evicted.length) invalidateMemoryMeasurement();
  return { evicted, measurement: m, verdict };
}
