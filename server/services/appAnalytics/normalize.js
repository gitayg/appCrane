// What a beacon from /__appcrane/analytics.js may say. Everything in it comes
// from a browser, or from anyone who can reach the app, so each field is
// checked against a closed shape and nothing else is read.
import { METRICS, bucketOf } from './vitals.js';

export const OTHER = '(other)';
export const DIRECT = '(direct)';
export const DEVICES = Object.freeze(['desktop', 'tablet', 'mobile']);
export const MAX_PATH = 200;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const looksRandom = (s, min) => s.length >= min && /\d/.test(s) && /[a-z]/i.test(s);

// A path can carry what a query string would: an e-mail address, a reset token,
// a record's id. Those segments are replaced before anything is stored.
function maskSegment(s) {
  if (/[^@]+@[^@]+\.[^@]+/.test(s)) return '[email]';
  if (UUID.test(s) || /^\d{12,}$/.test(s)) return '[id]';
  if (s.split(/[-_.~]/).some((part) => looksRandom(part, 16))) return '[id]';
  if (s.length >= 32 && /[a-z]/.test(s) && /[A-Z]/.test(s) && /\d/.test(s)) return '[id]';
  return s;
}

/** The path without the '/<slug>' it may be served under. */
export function stripMount(path, mount) {
  if (!mount) return path;
  const l = path.toLowerCase(), m = mount.toLowerCase();
  return l === m || l.startsWith(`${m}/`) ? path.slice(mount.length) : path;
}

/**
 * A page path as stored: no query or fragment, decoded, secrets and ids
 * masked, no trailing slash; OTHER when still too long; null when it is not a
 * path. mount ('/<slug>' or null) is removed from its front.
 */
export function normalizePath(raw, mount = null) {
  if (typeof raw !== 'string' || raw[0] !== '/') return null;
  let p = raw.split(/[?#;]/, 1)[0];
  try { p = decodeURI(p); } catch { /* not valid percent-encoding: kept as sent */ }
  // Control and invisible formatting characters (newlines, bidi overrides) have no place in a path.
  if (/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Cs}]/u.test(p)) return null;
  p = stripMount(p, mount).split('/').map((s) => maskSegment(s.replace(/%40/g, '@'))).join('/').replace(/\/+$/, '') || '/';
  return p.length > MAX_PATH ? OTHER : p;
}

/** A referring host, DIRECT for '', undefined when the page view has none to report, null when invalid. */
export function normalizeReferrer(raw) {
  if (raw === undefined || raw === null) return undefined;
  if (raw === '') return DIRECT;
  if (typeof raw !== 'string' || raw.length > 253) return null;
  const h = raw.toLowerCase().replace(/^www\./, '');
  return /^[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_-]{1,63})*$/.test(h) ? h : null;
}

/**
 * { type: 'view', path, referrer, device, firstToday } or
 * { type: 'vitals', path, device, buckets: [[metric, le]] }, or null for
 * anything else.
 */
export function normalizeBeacon(body, mount = null) {
  if (!body || typeof body !== 'object' || Array.isArray(body) || body.v !== 1) return null;
  if (!DEVICES.includes(body.d)) return null;
  const path = normalizePath(body.p, mount);
  if (path === null) return null;
  if (body.t === 'view') {
    const referrer = normalizeReferrer(body.r);
    if (referrer === null) return null;
    return { type: 'view', path, referrer, device: body.d, firstToday: body.n === 1 };
  }
  if (body.t === 'vitals') {
    if (!body.m || typeof body.m !== 'object' || Array.isArray(body.m)) return null;
    const buckets = [];
    for (const metric of METRICS) {
      if (!Object.hasOwn(body.m, metric)) continue;
      const le = bucketOf(metric, body.m[metric]);
      if (le !== null) buckets.push([metric, le]);
    }
    return buckets.length ? { type: 'vitals', path, device: body.d, buckets } : null;
  }
  return null;
}
