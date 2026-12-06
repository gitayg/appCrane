import { existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { getDb } from '../db.js';
import { installId } from '../services/installCheckin.js';
import { AppError } from '../utils/errors.js';
import log from '../utils/logger.js';
import { LICENCE_PUBLIC_KEYS, TRIAL_PUBLIC_KEYS, verifyLicence } from './licence.js';

// The AppCrane Pro registry. Every feature is free on every install, so has()
// is true for all of them. The licence only lifts the app limit (at most
// FREE_APP_LIMIT apps without one, services/appLimit.js); this file verifies
// and reports it.

export const PRO_FEATURES = Object.freeze(['audit_streams', 'gvisor', 'egress', 'coder']);
export const LICENCE_SETTING = 'pro_licence';
export const CONTACT_URL = 'https://appcrane.dev/contact.html';
const REFRESH_MS = 60 * 60 * 1000;

const EMPTY_PACKAGE = { installed: false, version: null, error: null };
const EMPTY_LICENCE = { present: false, valid: false, reason: null, licensee: null, expires_at: null, in_grace: false, trial: false, max_apps: null, features: [] };

let state = { package: EMPTY_PACKAGE, licence: EMPTY_LICENCE };
let testState = null;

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

export function proStatus() {
  const features = {};
  for (const f of PRO_FEATURES) features[f] = { licensed: licensed(f), source: 'builtin' };
  return { package: { ...state.package }, licence: { ...state.licence, features: [...state.licence.features] }, enforced: false, features };
}

/** Whether a Pro feature may run: always, every feature is free. */
export function has(feature) {
  assertKnown(feature);
  return true;
}

export function requirePro(feature) {
  if (has(feature)) return;
  throw new AppError(`${feature} needs an AppCrane Pro licence that includes it. To request a licence key: ${CONTACT_URL}`, 402, 'PRO_REQUIRED');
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
