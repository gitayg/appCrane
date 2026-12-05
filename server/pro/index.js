import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { getDb } from '../db.js';
import { installId } from '../services/installCheckin.js';
import log from '../utils/logger.js';
import { LICENCE_PUBLIC_KEYS, verifyLicence } from './licence.js';
import { CONTACT_URL, proRequiredError } from './required.js';
import * as auditStreamsStub from './stubs/audit_streams.js';
import * as gvisorStub from './stubs/gvisor.js';
import * as egressStub from './stubs/egress.js';
import * as coderStub from './stubs/coder.js';

// The AppCrane Pro registry (see the appcrane-pro DESIGN.md).
//
// Overlay contract: the private appcrane-pro package copies its files into
// this tree at their own paths (listed in the "AppCrane Pro overlay" block of
// .gitignore) and records what it installed in server/pro/installed.json.
// Each Pro feature has one entry module, server/pro/features/<feature>.js,
// and a fail-closed stub in the public repo, server/pro/stubs/<feature>.js;
// the entry module exports every name in the stub's PRO_INTERFACE. Public
// code reaches Pro code only through get() / getSync() / proRouter() here,
// never with a static import of an overlay path: a static import of a
// missing file stops the server from booting.
//
// Nothing is enforced yet: while enforced() is false, a feature whose files
// are installed runs whatever the licence says. A feature moved to the overlay
// (OVERLAY_FEATURES, every Pro feature since step 4) that is not installed
// gets its stub; one still shipping in this repository would report source
// 'builtin'.

export const PRO_FEATURES = Object.freeze(['audit_streams', 'gvisor', 'egress', 'coder']);
export const OVERLAY_FEATURES = Object.freeze(['audit_streams', 'gvisor', 'egress', 'coder']);
export const LICENCE_SETTING = 'pro_licence';
export { CONTACT_URL };
const REFRESH_MS = 60 * 60 * 1000;

const HERE = dirname(fileURLToPath(import.meta.url));
export const INSTALLED_FILE = join(HERE, 'installed.json');
const STUBS = Object.freeze({ audit_streams: auditStreamsStub, gvisor: gvisorStub, egress: egressStub, coder: coderStub });
const entryFor = (feature) => join(HERE, 'features', `${feature}.js`);

const EMPTY_PACKAGE = { installed: false, version: null, error: null, features: [] };
const EMPTY_LICENCE = { present: false, valid: false, reason: null, licensee: null, expires_at: null, in_grace: false, features: [] };

let state = { package: EMPTY_PACKAGE, licence: EMPTY_LICENCE };
const modules = new Map();
const moduleErrors = new Map();
let testState = null;

function assertKnown(feature) {
  if (!PRO_FEATURES.includes(feature)) throw new Error(`pro: unknown feature '${feature}'`);
}

/** Public keys the licence is checked against (tests may replace them). */
export function licencePublicKeys() {
  return testState?.publicKeys || LICENCE_PUBLIC_KEYS;
}

/** verifyLicence against this server's install ID and the configured keys. */
export function checkLicence(text, { dataDir = process.env.DATA_DIR || './data', now } = {}) {
  return verifyLicence(text, { publicKeys: licencePublicKeys(), installId: installId(dataDir), ...(now && { now }) });
}

const firstLine = (e) => String(e?.message || e).split('\n')[0].slice(0, 200);

/** What installed.json says. Never throws. */
export function readInstalled(file = INSTALLED_FILE) {
  if (!existsSync(file)) return EMPTY_PACKAGE;
  let j;
  try { j = JSON.parse(readFileSync(file, 'utf8')); } catch (e) {
    return { ...EMPTY_PACKAGE, error: `installed.json is unreadable: ${firstLine(e)}` };
  }
  const version = typeof j?.version === 'string' ? j.version : null;
  if (!version || !Array.isArray(j.features)) return { ...EMPTY_PACKAGE, version, error: 'installed.json has no { version, features }' };
  return { installed: true, version, error: null, features: j.features.filter((f) => PRO_FEATURES.includes(f)) };
}

/** Imports the entry module of every installed overlay feature not loaded yet. Never throws. */
async function loadModules(pkg) {
  for (const f of OVERLAY_FEATURES) {
    if (modules.has(f) || !pkg.features.includes(f)) continue;
    const entry = entryFor(f);
    if (!existsSync(entry)) { moduleErrors.set(f, `installed.json lists ${f} but server/pro/features/${f}.js is missing`); continue; }
    try {
      const mod = await import(pathToFileURL(entry).href);
      const missing = STUBS[f].PRO_INTERFACE.filter((k) => !(k in mod));
      if (missing.length) { moduleErrors.set(f, `${f} does not export: ${missing.join(', ')}`); continue; }
      modules.set(f, mod);
      moduleErrors.delete(f);
    } catch (e) {
      moduleErrors.set(f, `${f} failed to load: ${firstLine(e)}`);
    }
  }
  for (const [f, msg] of moduleErrors) log.warn(`[pro] ${msg}; running without it`);
}

// Loaded before any importer runs, so getSync() answers from the first call.
state.package = readInstalled();
await loadModules(state.package);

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
    features: v.features.filter((f) => PRO_FEATURES.includes(f)),
  };
}

/**
 * Re-reads the licence and installed.json. Never throws. A feature installed
 * after boot is loaded here; replacing an already loaded one needs a restart.
 */
export async function loadPro({ dataDir = process.env.DATA_DIR || './data', db = getDb(), installedFile = INSTALLED_FILE } = {}) {
  try {
    const pkg = readInstalled(installedFile);
    await loadModules(pkg);
    state = { package: pkg, licence: readLicence(db, dataDir) };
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

const enforced = () => testState?.enforced === true;
const licensed = (f) => state.licence.valid && state.licence.features.includes(f);
const isOverlay = (f) => OVERLAY_FEATURES.includes(f);
const installed = (f) => {
  if (testState?.modules && Object.prototype.hasOwnProperty.call(testState.modules, f)) return testState.modules[f] != null;
  return modules.has(f);
};

export function proStatus() {
  const features = {};
  for (const f of PRO_FEATURES) {
    features[f] = isOverlay(f)
      ? { licensed: licensed(f), source: 'overlay', installed: installed(f), error: moduleErrors.get(f) || null }
      : { licensed: licensed(f), source: 'builtin' };
  }
  const pkg = { installed: state.package.installed, version: state.package.version, error: state.package.error };
  return { package: pkg, licence: { ...state.licence, features: [...state.licence.features] }, enforced: enforced(), features };
}

/**
 * Whether a Pro feature may run. A feature moved to the overlay needs its
 * files installed; until enforcement ships, the licence is reported only.
 */
export function has(feature) {
  assertKnown(feature);
  if (testState?.has && Object.prototype.hasOwnProperty.call(testState.has, feature)) return testState.has[feature] === true;
  if (isOverlay(feature) && !installed(feature)) return false;
  if (!enforced()) return true;
  return licensed(feature);
}

export function requirePro(feature) {
  if (has(feature)) return;
  throw proRequiredError(feature);
}

/** The Pro module for an overlay feature when has(feature), else its fail-closed stub. */
export function getSync(feature) {
  assertKnown(feature);
  if (!isOverlay(feature)) throw new Error(`pro: ${feature} still ships in this repository; it has no overlay module yet`);
  const mod = testState?.modules && Object.prototype.hasOwnProperty.call(testState.modules, feature) ? testState.modules[feature] : modules.get(feature);
  return mod && has(feature) ? mod : STUBS[feature];
}

export async function get(feature) {
  return getSync(feature);
}

/**
 * An Express handler that dispatches each request to the router a feature
 * module exports under `name` (the real one or the stub's 402 router), chosen
 * per request so a licence or install change needs no remount.
 */
export function proRouter(feature, name) {
  assertKnown(feature);
  if (!STUBS[feature].PRO_INTERFACE.includes(name)) throw new Error(`pro: ${feature} has no router '${name}'`);
  return (req, res, next) => getSync(feature)[name](req, res, next);
}

/**
 * Tests: null resets. { publicKeys?: string[], enforced?: boolean,
 * has?: { feature: boolean }, modules?: { feature: module | null },
 * licence?: object, package?: object }.
 */
export function _setProForTests(next) {
  testState = next || null;
  if (!next) { state = { package: readInstalled(), licence: EMPTY_LICENCE }; return; }
  if (next.licence) state = { ...state, licence: { ...EMPTY_LICENCE, ...next.licence } };
  if (next.package) state = { ...state, package: { ...EMPTY_PACKAGE, ...next.package } };
}
