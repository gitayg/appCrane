// Usage-based guaranteed memory (--memory-reservation) for app and managed
// database containers.
//
// An app container's guarantee is what it has actually used: the p95 of its
// memory samples over the last WINDOW_DAYS (metrics_history, written every
// 5 minutes by metricsSampler.js for each running app env), times FACTOR,
// clamped to [FLOOR_MB, half its max]. Production and sandbox follow the same
// rule, each from its own samples. With samples on fewer than MIN_DAYS
// distinct UTC days, or with the setting off, it stays at half its max (the
// rule before this existed).
//
// A managed database container (Postgres, MariaDB, Mongo, Redis) is guaranteed
// half its cap. No memory history is recorded for database containers, so the
// usage rule never applies to them; the clamp is the same.
//
// Every kind not listed here (coder, crew-coder, auto-patch, helpers) gets no
// reservation and admission counts it at its full cap.
//
// The number is computed in ONE place (startGuaranteeMb) and read by admission
// (memoryAdmission.js admitMemory), by the `docker run` of an app container
// (docker.js startApp), by a wake (envWake.js) and by the daily pass that
// applies it live (memoryGuaranteePass.js), so what admission counts is what
// the container gets.

import { getDb } from '../db.js';

export const USAGE_GUARANTEE_KEY = 'memory_usage_guarantee';
export const FLOOR_MB = 64;
export const FACTOR = 1.25;
export const WINDOW_DAYS = 7;
export const MIN_DAYS = 3;
const DAY_MS = 86_400_000;

/** Half the max, rounded down: the guarantee with no usage history. */
export function halfMb(maxMb) {
  return Math.floor(Math.max(0, Number(maxMb) || 0) / 2);
}

/** Is the usage rule on? (setting memory_usage_guarantee; on unless it says 'off'). */
export function usageGuaranteeEnabled(db = getDb()) {
  try {
    return db.prepare('SELECT value FROM settings WHERE key = ?').get(USAGE_GUARANTEE_KEY)?.value !== 'off';
  } catch (_) {
    return true;
  }
}

/** Nearest-rank 95th percentile; null for no values. */
export function p95(values) {
  const v = values.map(Number).filter(Number.isFinite).sort((a, b) => a - b);
  if (!v.length) return null;
  return v[Math.max(0, Math.ceil(0.95 * v.length) - 1)];
}

/** p95 x FACTOR, rounded up, clamped to [FLOOR_MB, half the max] (half the max wins when it is below the floor). */
export function clampGuarantee(p95Mb, maxMb) {
  const hi = halfMb(maxMb);
  return Math.min(hi, Math.max(FLOOR_MB, Math.ceil(p95Mb * FACTOR)));
}

/**
 * The guarantee from samples [{ mb, day }] (day = 'YYYY-MM-DD').
 * { mb, source: 'usage' | 'half', p95Mb, sampleDays }.
 */
export function guaranteeFromSamples(samples, maxMb) {
  const days = new Set(samples.map((s) => s.day)).size;
  const p = p95(samples.map((s) => s.mb));
  if (days < MIN_DAYS || p == null) return { mb: halfMb(maxMb), source: 'half', p95Mb: p, sampleDays: days };
  return { mb: clampGuarantee(p, maxMb), source: 'usage', p95Mb: p, sampleDays: days };
}

const sqlTime = (ms) => new Date(ms).toISOString().slice(0, 19).replace('T', ' ');

/** The env's memory samples of the last WINDOW_DAYS: [{ mb, day }]. */
export function appSamples(db, appId, env, now = Date.now()) {
  return db.prepare(`SELECT mem_mb AS mb, substr(recorded_at, 1, 10) AS day FROM metrics_history
                     WHERE app_id = ? AND env = ? AND recorded_at >= ? AND mem_mb IS NOT NULL`)
    .all(appId, env, sqlTime(now - WINDOW_DAYS * DAY_MS));
}

/** An app env's guarantee for a container whose max is maxMb. */
export function appGuarantee(db, { appId, env, maxMb, now = Date.now() }) {
  if (appId == null || !usageGuaranteeEnabled(db)) return { mb: halfMb(maxMb), source: 'half', p95Mb: null, sampleDays: 0 };
  return guaranteeFromSamples(appSamples(db, appId, env, now), maxMb);
}

/** A managed database container's guarantee: half its cap (no history is recorded for databases). */
export function dbGuarantee(maxMb) {
  return { mb: halfMb(maxMb), source: 'half', p95Mb: null, sampleDays: 0 };
}

/**
 * The reservation a new start of `kind` gets, in MB, or null for a kind
 * started without one (it counts at its full max).
 */
export function startGuaranteeMb({ db = getDb(), kind, appId = null, slug = null, env = null, memoryMb, now = Date.now() }) {
  if (kind === 'db') return dbGuarantee(memoryMb).mb;
  if (kind !== 'app') return null;
  let id = appId;
  if (id == null && slug) {
    try { id = db.prepare('SELECT id FROM apps WHERE slug = ?').get(slug)?.id ?? null; } catch (_) { id = null; }
  }
  if (id == null || (env !== 'production' && env !== 'sandbox')) return halfMb(memoryMb);
  return appGuarantee(db, { appId: id, env, maxMb: memoryMb, now }).mb;
}
