// The customer's own name, logo and colour on AppCrane (v2.203.0, licensed).
//
// One settings row (platform_branding, JSON { name, color, logo }) written only by
// PUT /api/branding. The sign-in page, the dashboard's sidebar, the browser tab,
// the error pages and AppCrane's e-mails read it through activeBranding(), which
// answers null without a valid licence: AppCrane's own look returns, and the
// saved values stay for when a licence is added.
//
// - The logo is a PNG or JPEG checked by its own bytes, never by the type the
//   browser claims. No SVG: it is served to people who have not signed in, from
//   the dashboard's own origin, and an SVG opened as a page runs script there.
// - Any colour is accepted, and moved lighter or darker until text on it stays
//   readable (accentFor), so a pale yellow cannot make a button illegible.

import { createHash } from 'node:crypto';
import { getDb } from '../db.js';
import { has, requirePro, LICENCE_REQUEST_URL, REQUIRED_MESSAGES } from '../pro/index.js';
import { AppError } from '../utils/errors.js';

export const BRANDING_SETTING = 'platform_branding';
export const MAX_NAME = 40;
export const MAX_LOGO_BYTES = 200 * 1024;
export const MAX_LOGO_SIDE = 2000;

const bad = (m) => new AppError(m, 400, 'VALIDATION');

export function checkBrandName(v) {
  if (v === null || v === undefined) return null;
  if (typeof v !== 'string') throw bad('name must be text');
  const n = v.replace(/\s+/g, ' ').trim();
  if (!n) return null;
  if (n.length > MAX_NAME) throw bad(`name is longer than ${MAX_NAME} characters`);
  // Control and invisible characters, and the ones that reverse text direction.
  if (/[\p{Cc}\p{Cf}<>]/u.test(n)) throw bad('name must not contain < or > or invisible characters');
  return n;
}

export function checkColor(v) {
  if (v === null || v === undefined || v === '') return null;
  if (typeof v !== 'string' || !/^#[0-9a-f]{6}$/i.test(v)) throw bad('color must be written like #1a73e8');
  return v.toLowerCase();
}

/** { type, width, height } of a PNG or JPEG read from its bytes, else null. */
export function imageInfo(buf) {
  if (buf.length > 33 && buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) && buf.toString('latin1', 12, 16) === 'IHDR') {
    return { type: 'image/png', width: buf.readUInt32BE(16), height: buf.readUInt32BE(20) };
  }
  if (buf.length > 4 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    let i = 2;
    while (i + 9 < buf.length) {
      if (buf[i] !== 0xff) return null;
      const m = buf[i + 1];
      if (m === 0xff) { i++; continue; }
      if (m >= 0xc0 && m <= 0xcf && ![0xc4, 0xc8, 0xcc].includes(m)) return { type: 'image/jpeg', height: buf.readUInt16BE(i + 5), width: buf.readUInt16BE(i + 7) };
      i += 2 + buf.readUInt16BE(i + 2);
    }
  }
  return null;
}

/** Base64 (or a data: URL) -> { type, data } as stored. */
export function checkLogo(v) {
  if (v === null || v === undefined || v === '') return null;
  if (typeof v !== 'string') throw bad('logo must be a base64 PNG or JPEG');
  const b64 = v.replace(/^data:[^,]*;base64,/, '');
  if (b64.length > Math.ceil(MAX_LOGO_BYTES / 3) * 4 + 4) throw bad(`The logo is larger than ${MAX_LOGO_BYTES / 1024} KB`);
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) throw bad('logo must be a base64 PNG or JPEG');
  const buf = Buffer.from(b64, 'base64');
  if (buf.length > MAX_LOGO_BYTES) throw bad(`The logo is larger than ${MAX_LOGO_BYTES / 1024} KB`);
  const info = imageInfo(buf);
  if (!info || !info.width || !info.height) throw bad('The logo must be a PNG or JPEG picture');
  if (info.width > MAX_LOGO_SIDE || info.height > MAX_LOGO_SIDE) throw bad(`The logo is ${info.width} x ${info.height}; use one of at most ${MAX_LOGO_SIDE} pixels a side`);
  return { type: info.type, data: buf.toString('base64') };
}

/** What is saved, licensed or not: { name, color, logo } with nulls. */
export function savedBranding(db = getDb()) {
  const empty = { name: null, color: null, logo: null };
  let v;
  try { v = JSON.parse(db.prepare('SELECT value FROM settings WHERE key = ?').get(BRANDING_SETTING)?.value || 'null'); } catch { return empty; }
  if (!v || typeof v !== 'object') return empty;
  // Read through the same checks: a settings import may have written the row.
  const safe = (fn, x) => { try { return fn(x); } catch { return null; } };
  return { name: safe(checkBrandName, v.name), color: safe(checkColor, v.color), logo: safe(checkLogo, v.logo?.data) };
}

const LIN = (c) => { const s = c / 255; return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4; };
const rgb = (hex) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16));
export const luminance = (hex) => { const [r, g, b] = rgb(hex).map(LIN); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
export const contrast = (a, b) => { const [x, y] = [luminance(a), luminance(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
const mix = (hex, target, t) => `#${rgb(hex).map((c) => Math.round(c + (target - c) * t).toString(16).padStart(2, '0')).join('')}`;

/**
 * The accent for each theme, close to `hex`. AppCrane writes white text ON the
 * accent (buttons) and accent text on the page. Light theme and e-mail: at least
 * 4.5:1 against white, which covers both. Dark theme: at least 3.6:1 against
 * both white and the dark surface (#1a1d27), what the built-in blue gives.
 */
export function accentFor(hex) {
  const toward = (from, target, ok) => {
    for (let t = 0; t <= 1; t += 0.01) { const c = mix(from, target, t); if (ok(c)) return c; }
    return null;
  };
  const light = toward(hex, 0, (c) => contrast(c, '#ffffff') >= 4.5);
  const darkOk = (c) => contrast(c, '#ffffff') >= 3.6 && contrast(c, '#1a1d27') >= 3.6;
  const dark = darkOk(hex) ? hex
    : (contrast(hex, '#ffffff') < 3.6 ? toward(hex, 0, (c) => contrast(c, '#ffffff') >= 3.6) : toward(hex, 255, (c) => contrast(c, '#1a1d27') >= 3.6));
  return { light, dark };
}

export const brandingLicensed = () => { try { return has('branding'); } catch { return false; } };

/** The branding in force: null without a valid licence or when nothing is set. Never throws. */
export function activeBranding(db) {
  try {
    if (!brandingLicensed()) return null;
    const b = savedBranding(db || getDb());
    return b.name || b.color || b.logo ? b : null;
  } catch { return null; }
}

/** For the error page (utils/errors.js setErrorPageBrand). */
export function errorPageBrand() {
  const b = activeBranding();
  return b && { name: b.name, accent: b.color ? accentFor(b.color).dark : null };
}

const logoTag = (logo) => createHash('sha256').update(logo.data).digest('hex').slice(0, 16);

/** What anyone may read (GET /api/branding): the sign-in page has no user yet. */
export function publicBranding(db) {
  const b = activeBranding(db);
  if (!b) return { name: null, accent: null, logo_url: null };
  return { name: b.name, accent: b.color ? accentFor(b.color) : null, logo_url: b.logo ? `/api/branding/logo?v=${logoTag(b.logo)}` : null };
}

/** What a platform admin edits: the saved values and whether they apply. */
export function brandingAdminView(db = getDb()) {
  const b = savedBranding(db);
  const licensed = brandingLicensed();
  return {
    name: b.name, color: b.color, accent: b.color ? accentFor(b.color) : null,
    logo: b.logo ? `data:${b.logo.type};base64,${b.logo.data}` : null,
    licensed, notice: licensed ? null : REQUIRED_MESSAGES.branding, contact_url: LICENCE_REQUEST_URL,
  };
}

/**
 * Saves the keys present in `body`; null clears one. Setting anything needs a
 * licence; clearing does not. Returns the names of the keys changed.
 */
export function saveBranding(body, db = getDb()) {
  const checks = { name: checkBrandName, color: checkColor, logo: checkLogo };
  const next = savedBranding(db);
  const changed = [];
  let sets = false;
  for (const [k, check] of Object.entries(checks)) {
    if (!body || body[k] === undefined) continue;
    const v = check(body[k]);
    if (JSON.stringify(v) === JSON.stringify(next[k])) continue;
    next[k] = v;
    changed.push(k);
    if (v !== null) sets = true;
  }
  if (sets) requirePro('branding');
  if (changed.length) {
    db.prepare(`INSERT INTO settings (key, value) VALUES (?, ?)
      ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')`).run(BRANDING_SETTING, JSON.stringify(next));
  }
  return changed;
}
