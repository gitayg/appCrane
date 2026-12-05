import { Router } from 'express';
import { getDb } from '../../db.js';
import log from '../../utils/logger.js';
import { requireAuth, requireAppAccess, requirePlatformAdmin } from '../../middleware/auth.js';
import { JOBS, jobStarted, trackJob, setJobDetail } from '../../services/jobHealth.js';
import { proRequiredError } from '../required.js';

// Audit streams without AppCrane Pro (the fail-closed stub; the real module is
// the overlay's server/pro/features/audit_streams.js, with the same exports).
// Delivery stops. siem_sinks and app_audit_streams rows, their settings and
// their cursors are left exactly as they are, so delivery resumes from the
// cursor once Pro is installed. Every enabled destination shows as failing in
// Job Health with NOTICE, and every streams route answers 402 PRO_REQUIRED.

export const FEATURE = 'audit_streams';
// What public code may use from this feature: the real module must export
// every name here (the registry refuses to load it otherwise).
export const PRO_INTERFACE = Object.freeze([
  'available', 'siemRouter', 'appAuditStreamsRouter', 'startDelivery', 'stopDelivery',
  'sinkHealth', 'platformPolicy', 'setPlatformPolicy', 'itSetupSinks',
]);
export const available = false;
export const NOTICE = 'Delivery stopped: audit streams need AppCrane Pro (the Pro package is not installed, or its licence does not include audit_streams). '
  + 'The destination, its settings and its cursor are kept; delivery resumes from the cursor once Pro is installed.';
const CADENCE_MS = 60_000;
export const APP_STREAMS_JOB = 'app-audit-streams';
const siemJob = (id) => `siem:${id}`;

const refuse = (req, res, next) => next(proRequiredError(FEATURE));

export const siemRouter = Router();
siemRouter.use('/siem', requireAuth, requirePlatformAdmin, refuse);

export const appAuditStreamsRouter = Router();
appAuditStreamsRouter.use('/apps/:slug/audit-streams', requireAuth, requireAppAccess, refuse);

function rows(db, sql) {
  try { return db.prepare(sql).all(); } catch (_) { return []; }
}

function fail(id, label, detail) {
  JOBS[id] ??= { label, cadenceMs: CADENCE_MS };
  jobStarted(id, { cadenceMs: CADENCE_MS });
  setJobDetail(id, { problem: NOTICE, pro_required: FEATURE, ...detail });
  return trackJob(id, async () => { throw new Error(NOTICE); }).catch(() => {});
}

/** One pass: every enabled destination recorded as a failed run. Returns how many were marked. */
export async function markStopped(db = getDb()) {
  const sinks = rows(db, 'SELECT id, name FROM siem_sinks WHERE enabled = 1 ORDER BY id');
  for (const s of sinks) await fail(siemJob(s.id), `SIEM stream: ${s.name}`, { sink_id: s.id });
  const streams = rows(db, 'SELECT id FROM app_audit_streams WHERE enabled = 1').length;
  if (streams) await fail(APP_STREAMS_JOB, 'App audit streams', { streams });
  return { sinks: sinks.length, streams };
}

let timer = null;
export function startDelivery({ intervalMs = CADENCE_MS } = {}) {
  if (timer) return;
  markStopped().then((n) => {
    if (n.sinks || n.streams) log.warn(`[pro] audit streams: AppCrane Pro is not available; delivery to ${n.sinks} SIEM sink(s) and ${n.streams} app audit stream(s) is stopped (settings and cursors kept)`);
  }).catch(() => {});
  timer = setInterval(() => { markStopped().catch(() => {}); }, intervalMs);
  timer.unref?.();
}

export function stopDelivery() {
  if (timer) clearInterval(timer);
  timer = null;
}

/** Evidence pack: no live health without the delivery worker. */
export function sinkHealth() {
  return { problem: NOTICE };
}

/** Owner streams are off without Pro, whatever the stored setting says. */
export function platformPolicy() {
  return { owner_streams_enabled: false, owner_streams_private: false };
}

export function setPlatformPolicy() {
  throw proRequiredError(FEATURE);
}

// IT setup links, scope 'siem' (services/itSetup/changes.js). Reads degrade to
// "no destination"; anything that would create or remove one is refused.
export const itSetupSinks = Object.freeze({
  validateSink() { throw proRequiredError(FEATURE); },
  insertSink() { throw proRequiredError(FEATURE); },
  deleteSink() { throw proRequiredError(FEATURE); },
  getSinkRow() { return null; },
  maskSink() { return null; },
  unregisterJob() {},
});
