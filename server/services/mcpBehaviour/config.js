// Thresholds for MCP behaviour alerts. Each is a protected setting
// (routes/protectedSettings.js, settingsOwnedKeys.js): turning detection off,
// raising a count or shortening a window weakens it and needs a recent step-up.
// The values are read through a short cache so a busy MCP endpoint does not
// read the settings table on every call.

import { getDb } from '../../db.js';

export const SETTINGS = Object.freeze({
  mcp_alerts_enabled: { kind: 'switch', default: true },
  // Burst: calls by one credential in one minute above this count, and above
  // the multiplier times its own baseline once it has one.
  mcp_alert_burst_floor: { kind: 'integer', min: 10, max: 100_000, default: 120, weaker: 'raised' },
  mcp_alert_burst_multiplier: { kind: 'integer', min: 2, max: 1000, default: 10, weaker: 'raised' },
  // Read then exfiltrate: a secret read followed within this many minutes.
  mcp_alert_exfil_minutes: { kind: 'integer', min: 1, max: 1440, default: 10, weaker: 'lowered' },
  // Denial storm: this many refusals from one credential inside the window.
  mcp_alert_denials_count: { kind: 'integer', min: 3, max: 100_000, default: 20, weaker: 'raised' },
  mcp_alert_denials_minutes: { kind: 'integer', min: 1, max: 1440, default: 5, weaker: 'lowered' },
});

export const KEYS = Object.freeze(Object.keys(SETTINGS));

/** The effective value of one setting from its stored string (null = unset). */
export function effectiveValue(key, raw) {
  const s = SETTINGS[key];
  if (s.kind === 'switch') return raw == null ? s.default : !['0', 'false', 'off'].includes(String(raw).trim().toLowerCase());
  const n = Number(raw);
  return raw != null && raw !== '' && Number.isInteger(n) && n >= s.min && n <= s.max ? n : s.default;
}

const CACHE_MS = 15_000;
let cached = null;
let cachedAt = 0;

/** { enabled, burstFloor, burstMultiplier, exfilMinutes, denialsCount, denialsMinutes } */
export function readConfig(db = getDb(), nowMs = Date.now()) {
  if (cached && nowMs - cachedAt < CACHE_MS) return cached;
  const rows = db.prepare(`SELECT key, value FROM settings WHERE key IN (${KEYS.map(() => '?').join(',')})`).all(...KEYS);
  const raw = Object.fromEntries(rows.map((r) => [r.key, r.value]));
  const v = (k) => effectiveValue(k, raw[k] ?? null);
  cached = {
    enabled: v('mcp_alerts_enabled'),
    burstFloor: v('mcp_alert_burst_floor'),
    burstMultiplier: v('mcp_alert_burst_multiplier'),
    exfilMinutes: v('mcp_alert_exfil_minutes'),
    denialsCount: v('mcp_alert_denials_count'),
    denialsMinutes: v('mcp_alert_denials_minutes'),
  };
  cachedAt = nowMs;
  return cached;
}

/** Forget the cached values (after a settings write, and in tests). */
export function resetConfigCache() {
  cached = null;
  cachedAt = 0;
}
