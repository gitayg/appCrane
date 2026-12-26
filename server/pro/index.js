import { existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { getDb } from '../db.js';
import { installId } from '../services/installCheckin.js';
import { AppError } from '../utils/errors.js';
import log from '../utils/logger.js';
import { LICENCE_PUBLIC_KEYS, TRIAL_PUBLIC_KEYS, verifyLicence } from './licence.js';

// The AppCrane Pro registry. Every feature is free on every install, so has()
// is true for all of them, except the LICENSED_FEATURES: those need a valid
// licence (any valid licence, trial and the 14-day grace included; the
// licence's own `features` list is not consulted). Backups needed one from
// v2.187.0 to v2.200.0 and are free again since v2.201.0. Since v2.189.0 'sso': sign-in through an
// outside identity provider (OIDC, the Google/Microsoft/Okta presets, SAML)
// and SCIM provisioning; AppCrane's own sign-in (password + two-factor, API
// keys, forward_auth in front of apps) stays free (services/ssoLicence.js).
// Since v2.190.0 also 'embedding': an app's own "Allowed embedders"
// (frame_ancestors) that let other sites frame it, the Launcher API
// (GET /api/launcher) and sign-in inside another site's frame; the platform's
// same-site default and AppCrane's own /launch page stay free
// (services/embeddingLicence.js). Since v2.203.0 also 'branding': the customer's own
// name, logo and colour on sign-in, the dashboard and e-mails (services/branding.js).
// The licence also lifts the app limit (at most
// FREE_APP_LIMIT apps without one, services/appLimit.js); this file verifies
// and reports it.

export const PRO_FEATURES = Object.freeze(['audit_streams', 'gvisor', 'egress', 'coder', 'backups', 'sso', 'embedding', 'branding']);
export const LICENSED_FEATURES = Object.freeze(['sso', 'embedding', 'branding']);
export const LICENCE_SETTING = 'pro_licence';
export const CONTACT_URL = 'https://appcrane.dev/contact.html';
export const LICENCE_REQUEST_URL = `${CONTACT_URL}#pro-licence`;
const REFRESH_MS = 60 * 60 * 1000;

const EMPTY_PACKAGE = { installed: false, version: null, error: null };
const EMPTY_LICENCE = { present: false, valid: false, reason: null, licensee: null, expires_at: null, in_grace: false, trial: false, max_apps: null, features: [] };

let state = { package: EMPTY_PACKAGE, licence: EMPTY_LICENCE };
let testState = null;
let licensedOverride = null;

function assertKnown(feature) {
  if (!PRO_FEATURES.includes(feature)) throw new Error(`pro: unknown feature '${feature}'`);
}

/** Public keys the licence is checked against (tests may replace them). */
export function licencePublicKeys() {
  return testState?.publicKeys || LICENCE_PUBLIC_KEYS;
}

/** Trial public keys (tests may replace them). */
export function licenceTrialKeys() {
  return testState?.trialKeys || TRIAL_PUBLIC_KEYS;
}

/** verifyLicence against this server's install ID and the configured keys. */
export function checkLicence(text, { dataDir = process.env.DATA_DIR || './data', now } = {}) {
  return verifyLicence(text, { publicKeys: licencePublicKeys(), trialKeys: licenceTrialKeys(), installId: installId(dataDir), ...(now && { now }) });
}

async function probePackage(dataDir) {
  const dir = resolve(process.env.APPCRANE_PRO_DIR || join(dataDir, 'pro'));
  const entry = join(dir, 'index.js');
  if (!existsSync(entry)) return EMPTY_PACKAGE;
  try {
    const mod = await import(pathToFileURL(entry).href);
    const version = typeof mod.version === 'string' ? mod.version : null;
    if (!version || !Array.isArray(mod.features)) return { installed: false, version, error: 'the package does not export { version, features }' };
    return { installed: true, version, error: null };
  } catch (e) {
    return { installed: false, version: null, error: `the package failed to load: ${String(e?.message || e).split('\n')[0].slice(0, 200)}` };
  }
}

function readLicence(db, dataDir) {
  let text = null;
  try { text = db.prepare('SELECT value FROM settings WHERE key = ?').get(LICENCE_SETTING)?.value ?? null; } catch (_) { text = null; }
  if (!text) return EMPTY_LICENCE;
  const v = checkLicence(text, { dataDir });
  return {
    present: true,
    valid: v.valid,
    reason: v.valid ? null : v.reason,
    licensee: v.licensee ?? null,
    expires_at: v.expires_at ?? null,
    in_grace: v.in_grace,
    trial: v.valid ? v.trial : false,
    max_apps: v.valid ? v.max_apps : null,
    features: v.features.filter((f) => PRO_FEATURES.includes(f)),
  };
}

/** Re-reads the licence and probes the package. Never throws. */
export async function loadPro({ dataDir = process.env.DATA_DIR || './data', db = getDb() } = {}) {
  try {
    state = { package: await probePackage(dataDir), licence: readLicence(db, dataDir) };
  } catch (e) {
    log.warn(`[pro] status check failed: ${e.message}`);
  }
  return proStatus();
}

let timer = null;
/** Boot: load once, then every hour. Never fatal. */
export function startProChecks() {
  loadPro().catch(() => {});
  if (!timer) {
    timer = setInterval(() => { loadPro().catch(() => {}); }, REFRESH_MS);
    timer.unref?.();
  }
}

const licensed = (f) => state.licence.valid && state.licence.features.includes(f);

/**
 * Whether this server holds a valid licence right now, read from the settings
 * row and verified on every call (as appLimit.js does), so a licence saved or
 * removed a moment ago counts at once and a scheduler that ticks before
 * loadPro() finished at boot is not told "no licence". Never throws.
 */
export function licenceValidNow(db) {
  if (licensedOverride !== null) return licensedOverride;
  let text = null;
  try { text = (db || getDb()).prepare('SELECT value FROM settings WHERE key = ?').get(LICENCE_SETTING)?.value ?? null; } catch (_) { return false; }
  if (!text) return false;
  try { return checkLicence(text).valid === true; } catch (_) { return false; }
}

export function proStatus() {
  const features = {};
  for (const f of PRO_FEATURES) {
    features[f] = LICENSED_FEATURES.includes(f)
      ? { licensed: licenceValidNow(), source: 'licence', requires_licence: true }
      : { licensed: licensed(f), source: 'builtin' };
  }
  return { package: { ...state.package }, licence: { ...state.licence, features: [...state.licence.features] }, enforced: false, features };
}

/** Whether a Pro feature may run: always, except a LICENSED_FEATURES entry without a valid licence. */
export function has(feature) {
  assertKnown(feature);
  if (LICENSED_FEATURES.includes(feature)) return licenceValidNow();
  return true;
}

export const REQUIRED_MESSAGES = Object.freeze({
  sso: 'Single sign-on needs an AppCrane Pro licence. This server has no valid licence, so sign-in through an outside identity provider (OIDC, Google, Microsoft, Okta, SAML) and SCIM provisioning are off. Saved settings are kept and work again once a licence is added. AppCrane\'s own sign-in (password and two-factor, API keys, and the sign-in in front of every app) stays free.',
  embedding: 'Embedding needs an AppCrane Pro licence. This server has no valid licence, so other websites cannot show its apps in a frame (each app\'s "Allowed embedders" is not applied), the Launcher API (GET /api/launcher) is off, and the sign-in page does not open inside another site\'s frame. Saved settings are kept and work again once a licence is added. Apps still open directly; the platform\'s same-site embedding default and AppCrane\'s own app launcher stay free.',
  branding: 'Your own name, logo and colour on AppCrane need an AppCrane Pro licence. This server has no valid licence, so people see AppCrane\'s own look. Saved values are kept and apply again once a licence is added.',
});

export function requirePro(feature) {
  if (has(feature)) return;
  const msg = REQUIRED_MESSAGES[feature] || `${feature} needs an AppCrane Pro licence.`;
  const err = new AppError(`${msg} Add a licence in Settings > Security, start a 30-day trial there, or request a licence key: ${LICENCE_REQUEST_URL}`, 402, 'PRO_REQUIRED');
  err.publicDetails = { feature, contact_url: LICENCE_REQUEST_URL };
  throw err;
}

/** Tests only: true or false replaces the licence check of LICENSED_FEATURES; null resets. */
export function _setLicensedForTests(next) {
  licensedOverride = next === true || next === false ? next : null;
}

/**
 * Tests: null resets. { publicKeys?: string[], trialKeys?: string[],
 * licence?: object, package?: object }.
 */
export function _setProForTests(next) {
  testState = next || null;
  if (!next) { state = { package: EMPTY_PACKAGE, licence: EMPTY_LICENCE }; return; }
  if (next.licence) state = { ...state, licence: { ...EMPTY_LICENCE, ...next.licence } };
  if (next.package) state = { ...state, package: { ...EMPTY_PACKAGE, ...next.package } };
}
