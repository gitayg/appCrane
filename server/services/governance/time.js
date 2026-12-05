// Time helpers for the governance overview. Every table it reads stores UTC
// as SQLite datetime() text ('YYYY-MM-DD HH:MM:SS'), so windows are compared
// as text in that same shape, computed from the caller's `now`.

export const DAY_MS = 86_400_000;
export const WINDOW_DAYS = 30;

export const toSql = (ms) => new Date(ms).toISOString().slice(0, 19).replace('T', ' ');

export function fromSql(ts) {
  if (ts == null || ts === '') return null;
  const ms = Date.parse(String(ts).replace(' ', 'T') + (/[zZ]|[+-]\d\d:?\d\d$/.test(String(ts)) ? '' : 'Z'));
  return Number.isNaN(ms) ? null : ms;
}

export const isoOf = (ts) => {
  const ms = fromSql(ts);
  return ms == null ? null : new Date(ms).toISOString();
};

/** Whole days from `ts` to `nowMs`, never negative; null for no time. */
export function ageDays(ts, nowMs) {
  const ms = fromSql(ts);
  return ms == null ? null : Math.max(0, Math.floor((nowMs - ms) / DAY_MS));
}
