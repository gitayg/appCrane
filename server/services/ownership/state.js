// An app's ownership state:
//   orphaned - no active owner (the same rule as appOwnership.js).
//   dormant  - it has active owners, and none of them has shown activity
//              (activity.js) for owner_dormant_after_days days or more. The
//              window starts no earlier than the app's creation, so an app
//              younger than the window is never dormant.
//   owned    - otherwise.

export const DORMANT_SETTING = 'owner_dormant_after_days';
export const DORMANT_DAYS = Object.freeze({ min: 14, max: 730, default: 90 });
const DAY_MS = 86_400_000;

/** The platform setting in force; an unset or invalid stored value means the default. */
export function dormantAfterDays(db) {
  const raw = db.prepare('SELECT value FROM settings WHERE key = ?').get(DORMANT_SETTING)?.value;
  const n = Number(raw);
  return raw != null && raw !== '' && Number.isInteger(n) && n >= DORMANT_DAYS.min && n <= DORMANT_DAYS.max ? n : DORMANT_DAYS.default;
}

/**
 * activeOwners: the active owner objects from ownerActivity(). appCreatedMs:
 * when the app was created (ms), or null. Returns { state, last_activity_ms,
 * idle_since_ms } where idle_since_ms is what the window is measured from.
 */
export function classify({ activeOwners, appCreatedMs = null, nowMs, days }) {
  if (!activeOwners.length) return { state: 'orphaned', last_activity_ms: null, idle_since_ms: null };
  let last = null;
  for (const o of activeOwners) {
    if (o.last_activity_ms != null && (last == null || o.last_activity_ms > last)) last = o.last_activity_ms;
  }
  const since = Math.max(last ?? -Infinity, appCreatedMs ?? -Infinity);
  const idleSince = Number.isFinite(since) ? since : null;
  const dormant = idleSince == null || nowMs - idleSince >= days * DAY_MS;
  return { state: dormant ? 'dormant' : 'owned', last_activity_ms: last, idle_since_ms: idleSince };
}
