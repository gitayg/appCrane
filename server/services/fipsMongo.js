/**
 * Managed MongoDB under APPCRANE_FIPS. docs/FIPS.md ("MongoDB") is the
 * deployer's side.
 *
 * MongoDB documents FIPS mode as Enterprise-only: "FIPS mode is only available
 * with MongoDB Enterprise edition" (docs/manual/tutorial/configure-fips), and
 * the Community image AppCrane runs (mongo:8.0) rejects the flag:
 * "unrecognised option '--tlsFIPSMode'" (measured). So:
 *
 *   APPCRANE_FIPS=off      as before: MANAGED_DB_MONGO_IMAGE or mongo:8.0.
 *   APPCRANE_FIPS=prefer   a new server and a new database use MongoDB
 *                          Enterprise in FIPS mode when it is set up (below);
 *                          otherwise Community, with a warning.
 *   APPCRANE_FIPS=require  as prefer, but a new database (and so a new server)
 *                          on Community is refused with FIPS_MONGO_COMMUNITY.
 *
 * "Set up" is a platform-admin setting with three parts, all required:
 *   mongo_enterprise_image     a pinned Enterprise image reference;
 *   mongo_enterprise_verified  what AppCrane measured on that image when it was
 *                              saved: `mongod --version` lists the enterprise
 *                              module and mongod starts with --tlsFIPSMode
 *                              ("FIPS 140 mode activated"), plus the layout
 *                              managedMongo.enterpriseServerCommand relies on;
 *   mongo_enterprise_licence   who confirmed, and when, that the organisation
 *                              holds a MongoDB subscription covering this use,
 *                              with an optional contract reference.
 *
 * There is no product key. MongoDB Enterprise Server has no licence key or
 * activation step: the Customer Agreement grants a free licence "for
 * evaluation and development purposes" only, and "You will not use the
 * Software for any other purpose, including testing, quality assurance or
 * production purposes without purchasing a Subscription" (section 2(b),
 * mongodb.com/legal/customer-agreement). So AppCrane records an explicit
 * acknowledgement rather than inventing a key field.
 *
 * mongo_enterprise_server is written by AppCrane only: the edition the shared
 * server's DATA was last started with. A server that holds Community data keeps
 * Community until a platform admin converts it (managedDb.convertMongoServer):
 * its existing databases keep working under require, because refusing the
 * start would take every Mongo app down at the next restart without changing
 * anything about the data, and the same rule holds for the other engines'
 * existing servers (fipsImages.serverImageFor). New databases on it are refused
 * under require. Converting changes the binary under every app's data, needs
 * the licence and drops SCRAM-SHA-1 (measured: "Received authentication for
 * mechanism SCRAM-SHA-1 which is not enabled"), so it is never implicit.
 */
import { execFile } from 'child_process';
import { promisify } from 'util';
import { getDb } from '../db.js';
import { fipsSetting } from './fipsMode.js';
import { parseImageRef, pullImage } from './imageSource.js';
import { AppError } from '../utils/errors.js';
import { logAudit } from '../middleware/audit.js';
import log from '../utils/logger.js';
import { CPU_BUILD_FLAG } from './cpuPriority.js';
import { OOM_APP_FLAG } from './oomPriority.js';
import {
  MONGO_IMAGE, MONGO_EDITION_COMMUNITY, MONGO_EDITION_ENTERPRISE_FIPS,
  MONGO_ENTERPRISE_USER, MONGO_ENTERPRISE_ENTRYPOINT, MONGO_FIPS_ACTIVATED,
} from './managedMongo.js';

const execFileAsync = promisify(execFile);

export const IMAGE_KEY = 'mongo_enterprise_image';
export const VERIFIED_KEY = 'mongo_enterprise_verified';
export const LICENCE_KEY = 'mongo_enterprise_licence';
export const SERVER_KEY = 'mongo_enterprise_server';
export const KEY_PREFIX = 'mongo_enterprise_';
export const SETTING_ROUTE = 'PUT /api/managed-db/mongo-enterprise';
export const SETTINGS_PATH = '/settings#security';
export const LICENCE_URL = 'https://www.mongodb.com/legal/customer-agreement';
export const FIPS_DOC_URL = 'https://www.mongodb.com/docs/manual/tutorial/configure-fips/';
/** The series the Community data is on (mongo:8.0); an Enterprise image of another series would need a featureCompatibilityVersion upgrade. */
export const MONGO_SERIES = '8.0';
/** Shown as an example in the setting; never used without being saved and verified. */
export const SUGGESTED_IMAGE = 'mongodb/mongodb-enterprise-server:8.0.38-ubi9';
export const REFERENCE_MAX = 200;
export const LICENCE_STATEMENT = 'This organisation holds a MongoDB subscription (for example MongoDB Enterprise Advanced) that covers running'
  + ' MongoDB Enterprise Server on this AppCrane for the apps that use it. MongoDB\'s free licence covers evaluation and'
  + ' development only, not testing, quality assurance or production.';
export const LICENCE_STATEMENT_VERSION = 1;

function readJson(db, key) {
  const v = db.prepare('SELECT value FROM settings WHERE key = ?').get(key)?.value;
  if (!v) return null;
  try { return JSON.parse(v); } catch { return null; }
}

function readText(db, key) {
  return db.prepare('SELECT value FROM settings WHERE key = ?').get(key)?.value || null;
}

function write(db, key, value, userId) {
  if (value == null) {
    db.prepare('DELETE FROM settings WHERE key = ?').run(key);
    return;
  }
  db.prepare(`INSERT INTO settings (key, value, updated_by, updated_at) VALUES (?, ?, ?, datetime('now'))
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = datetime('now')`)
    .run(key, typeof value === 'string' ? value : JSON.stringify(value), userId ?? null);
}

/** A pinned reference: a sha256 digest, or a tag naming a full x.y.z version. */
export function assertPinnedImage(ref) {
  let parsed;
  try { parsed = parseImageRef(ref); } catch (e) {
    throw new AppError(`The MongoDB Enterprise image reference is not valid: ${e.message}`, 400, 'VALIDATION');
  }
  if (!parsed.digest && !(parsed.tag && /^\d+\.\d+\.\d+([-.].*)?$/.test(parsed.tag))) {
    throw new AppError(
      `Pin the MongoDB Enterprise image: give a tag with the full version (for example ${SUGGESTED_IMAGE}) or a @sha256: digest, not ${JSON.stringify(String(ref).trim())}. `
      + 'A moving tag would change the server binary under every app\'s data at the next recreate.',
      400, 'VALIDATION',
    );
  }
  return String(ref).trim();
}

/** The Enterprise set-up as stored. Never throws. */
export function enterpriseConfig(db = getDb()) {
  const image = readText(db, IMAGE_KEY);
  const verified = readJson(db, VERIFIED_KEY);
  const licence = readJson(db, LICENCE_KEY);
  const server = readJson(db, SERVER_KEY);
  const missing = [];
  if (!image) missing.push('image');
  else if (!verified || verified.image !== image) missing.push('verification');
  if (!licence || licence.statement_version !== LICENCE_STATEMENT_VERSION) missing.push('licence');
  return { image, verified, licence, server, ready: missing.length === 0, missing };
}

/** The edition the shared server's data was last started with, or null when there is no server. */
export function serverEdition(db = getDb()) {
  const row = db.prepare("SELECT image FROM managed_db_servers WHERE engine = 'mongo'").get();
  if (readJson(db, SERVER_KEY)?.edition === MONGO_EDITION_ENTERPRISE_FIPS) return MONGO_EDITION_ENTERPRISE_FIPS;
  return row ? MONGO_EDITION_COMMUNITY : null;
}

function missingText(missing) {
  const parts = {
    image: 'the MongoDB Enterprise image is not set',
    verification: 'the MongoDB Enterprise image has not been verified',
    licence: 'nobody has confirmed the MongoDB subscription that covers it',
    convert: 'the existing managed MongoDB server still runs Community and has not been converted to Enterprise',
  };
  return missing.map((m) => parts[m]).join('; ');
}

/**
 * What a server created now, and a database created now, would run on.
 * { mode, edition, image, fips, missing, refusal, warning }. Never throws
 * for a valid APPCRANE_FIPS.
 */
export function mongoPlan(db = getDb(), env = process.env) {
  const mode = fipsSetting(env);
  const cfg = enterpriseConfig(db);
  const existing = serverEdition(db);
  if (existing === MONGO_EDITION_ENTERPRISE_FIPS) {
    // A new verified pin applies at the next (re)create; without one, the image the data last ran on.
    const image = cfg.image && cfg.verified?.image === cfg.image ? cfg.image : cfg.server?.image || cfg.image;
    return { mode, edition: existing, image, fips: true, missing: [], refusal: null, warning: null };
  }
  if (mode === 'off') return { mode, edition: MONGO_EDITION_COMMUNITY, image: MONGO_IMAGE, fips: false, missing: [], refusal: null, warning: null };
  const missing = [...cfg.missing];
  if (existing === MONGO_EDITION_COMMUNITY) missing.push('convert');
  if (!missing.length) return { mode, edition: MONGO_EDITION_ENTERPRISE_FIPS, image: cfg.image, fips: true, missing, refusal: null, warning: null };
  const why = `MongoDB Community cannot run in FIPS mode (MongoDB: "FIPS mode is only available with MongoDB Enterprise edition"). Not set up yet: ${missingText(missing)}`;
  return {
    mode,
    edition: MONGO_EDITION_COMMUNITY,
    image: MONGO_IMAGE,
    fips: false,
    missing,
    refusal: mode === 'require' ? why : null,
    warning: mode === 'prefer' ? why : null,
  };
}

function nextStep(missing) {
  if (missing.length === 1 && missing[0] === 'convert') {
    return 'A platform admin converts the server under Settings > Security > MongoDB under FIPS (Convert to Enterprise); the data stays where it is.';
  }
  return 'A platform admin sets the pinned MongoDB Enterprise image and confirms the MongoDB subscription under Settings > Security > MongoDB under FIPS.'
    + (missing.includes('convert') ? ' Then the existing server is converted there (Convert to Enterprise).' : '');
}

/** The AppError for a refused Community database or server. */
export function communityRefusal(what, plan) {
  const err = new AppError(
    `APPCRANE_FIPS=require: AppCrane will not ${what} on MongoDB Community. ${plan.refusal}. ${nextStep(plan.missing)}`
    + ' MongoDB Enterprise needs a MongoDB subscription for anything beyond evaluation and development; there is no product key to enter.'
    + ' Or run AppCrane with APPCRANE_FIPS=prefer, which allows Community with a warning.',
    409, 'FIPS_MONGO_COMMUNITY',
  );
  err.publicDetails = {
    fips_mongo: {
      mode: plan.mode,
      missing: plan.missing,
      settings_path: SETTINGS_PATH,
      licence_url: LICENCE_URL,
      fips_doc_url: FIPS_DOC_URL,
    },
  };
  return err;
}

const warned = new Set();

/**
 * Called before a NEW managed Mongo database is created (and so before the
 * first server start). Throws FIPS_MONGO_COMMUNITY under require; logs once
 * per reason under prefer. Returns the plan.
 */
export function assertNewMongoDatabase(what = 'create a managed MongoDB database', db = getDb(), env = process.env) {
  const plan = mongoPlan(db, env);
  if (plan.refusal) throw communityRefusal(what, plan);
  if (plan.warning) {
    const key = plan.missing.join(',');
    if (!warned.has(key)) {
      warned.add(key);
      log.warn(`[fips] APPCRANE_FIPS=prefer: managed MongoDB runs outside FIPS mode: ${plan.warning}.`);
    }
  }
  return plan;
}

/** Logged once per process when a Community server holding data starts under prefer/require. */
export function noteCommunityStart(env = process.env) {
  const mode = fipsSetting(env);
  if (mode === 'off' || warned.has('start')) return;
  warned.add('start');
  log.warn(`[fips] APPCRANE_FIPS=${mode}: the managed MongoDB server holds Community data and runs outside FIPS mode;`
    + ' its existing databases keep working. Convert it under Settings > Security > MongoDB under FIPS.');
}

// ---------------------------------------------------------------------------
// Verifying an image
// ---------------------------------------------------------------------------

async function dockerRun(args, timeout = 180000) {
  try {
    const { stdout, stderr } = await execFileAsync('docker', args, { timeout, maxBuffer: 4 * 1024 * 1024 });
    return { code: 0, out: `${stdout}${stderr}` };
  } catch (e) {
    return { code: typeof e.code === 'number' ? e.code : 1, out: `${e.stdout || ''}${e.stderr || ''}${e.killed ? ' (timed out)' : ''}` };
  }
}

/** `mongod --version` output: { version, modules, openSSLVersion } or null. */
export function parseMongodVersion(out) {
  const i = String(out).indexOf('Build Info:');
  if (i === -1) return null;
  const s = String(out).slice(i + 'Build Info:'.length);
  const start = s.indexOf('{');
  if (start === -1) return null;
  let depth = 0;
  for (let j = start; j < s.length; j++) {
    if (s[j] === '{') depth++;
    else if (s[j] === '}' && --depth === 0) {
      try {
        const b = JSON.parse(s.slice(start, j + 1));
        return { version: String(b.version || ''), modules: Array.isArray(b.modules) ? b.modules : [], openSSLVersion: b.openSSLVersion || null };
      } catch { return null; }
    }
  }
  return null;
}

// Starts a throwaway mongod with --tlsFIPSMode inside the image, forks it
// (mongod --fork returns non-zero when the child dies, as it does when the
// FIPS provider cannot load), prints the FIPS lines and shuts it down. The
// container is --rm and has no network.
const FIPS_PROBE = 'mkdir -p /tmp/fipsprobe'
  + ' && mongod --tlsFIPSMode --dbpath /tmp/fipsprobe --bind_ip 127.0.0.1 --port 27999 --fork --logpath /tmp/fipsprobe.log >/dev/null 2>&1;'
  + ' rc=$?; grep -E "FIPS|Fatal" /tmp/fipsprobe.log | head -5;'
  + ' mongod --dbpath /tmp/fipsprobe --shutdown >/dev/null 2>&1; exit $rc';

const LAYOUT_PROBE = `id -u ${MONGO_ENTERPRISE_USER} && test -f ${MONGO_ENTERPRISE_ENTRYPOINT} && command -v setpriv && command -v python3 && command -v mongosh`;

function lineMsg(out) {
  const m = /"msg":"([^"]*)"/.exec(out);
  return (m ? m[1] : String(out).trim().split('\n').pop() || '').slice(0, 300);
}

/**
 * Pull and measure `image`. Resolves to the record stored as
 * mongo_enterprise_verified, or throws an AppError naming what failed.
 * `run` is the docker seam for tests.
 */
export async function verifyEnterpriseImage(image, { run = dockerRun, pull = pullImage } = {}) {
  assertPinnedImage(image);
  const have = await run(['image', 'inspect', '--format', '{{.Id}}', image], 30000);
  if (have.code !== 0) {
    try { await pull(image); } catch (e) {
      throw new AppError(`AppCrane could not pull ${image}: ${String(e.message).slice(0, 300)}`, 422, 'FIPS_MONGO_IMAGE_UNAVAILABLE');
    }
  }
  const id = (await run(['image', 'inspect', '--format', '{{.Id}}', image], 30000)).out.trim();
  const ver = await run(['run', '--rm', CPU_BUILD_FLAG, OOM_APP_FLAG, '--memory=512m', '--network', 'none', '--entrypoint', 'mongod', image, '--version']);
  const v = parseMongodVersion(ver.out);
  if (!v) throw new AppError(`${image} did not answer mongod --version (${lineMsg(ver.out)}); it is not a MongoDB server image.`, 422, 'FIPS_MONGO_NOT_ENTERPRISE');
  if (!v.modules.includes('enterprise')) {
    throw new AppError(`${image} is MongoDB ${v.version} without the enterprise module (modules: ${JSON.stringify(v.modules)}). FIPS mode needs MongoDB Enterprise.`, 422, 'FIPS_MONGO_NOT_ENTERPRISE');
  }
  if (!v.version.startsWith(`${MONGO_SERIES}.`)) {
    throw new AppError(`${image} is MongoDB ${v.version}; AppCrane's managed MongoDB data is on ${MONGO_SERIES}, so the Enterprise image must be ${MONGO_SERIES}.x.`, 422, 'FIPS_MONGO_WRONG_SERIES');
  }
  const layout = await run(['run', '--rm', CPU_BUILD_FLAG, OOM_APP_FLAG, '--memory=512m', '--network', 'none', '--user', '0', '--entrypoint', 'sh', image, '-c', LAYOUT_PROBE]);
  if (layout.code !== 0) {
    throw new AppError(
      `${image} does not have the layout AppCrane starts MongoDB Enterprise with (user ${MONGO_ENTERPRISE_USER}, ${MONGO_ENTERPRISE_ENTRYPOINT}, setpriv, python3, mongosh), as the official mongodb/mongodb-enterprise-server ubi9 images do.`,
      422, 'FIPS_MONGO_IMAGE_LAYOUT',
    );
  }
  const fips = await run(['run', '--rm', CPU_BUILD_FLAG, OOM_APP_FLAG, '--memory=512m', '--network', 'none', '--entrypoint', 'sh', image, '-c', FIPS_PROBE]);
  if (fips.code !== 0 || !fips.out.includes(MONGO_FIPS_ACTIVATED)) {
    throw new AppError(
      `${image} is MongoDB Enterprise ${v.version}, but mongod does not start in FIPS mode: ${lineMsg(fips.out) || `exit ${fips.code}`}. `
      + `Its OpenSSL (${v.openSSLVersion || 'unknown'}) has no usable FIPS provider. The ubi9 images ship one (Red Hat's); the ubuntu2204 images do not.`,
      422, 'FIPS_MONGO_NO_PROVIDER',
    );
  }
  return {
    image,
    image_id: id || null,
    version: v.version,
    openssl: v.openSSLVersion,
    fips_log: MONGO_FIPS_ACTIVATED,
    checked_at: new Date().toISOString(),
  };
}

// ---------------------------------------------------------------------------
// The setting
// ---------------------------------------------------------------------------

function who(user) {
  return String(user?.email || user?.username || user?.name || `user ${user?.id}`).slice(0, 200);
}

/**
 * PUT /api/managed-db/mongo-enterprise. body: { image?, acknowledge?, reference?, withdraw? }.
 *   image        a new pinned image: verified before it is stored.
 *   acknowledge  true records the licence statement for this user, now.
 *   reference    optional subscription or contract reference (text).
 *   withdraw     true removes the acknowledgement. A server already
 *                converted keeps running; new databases are refused
 *                under require until it is given again.
 */
export async function updateEnterpriseSetting(body, user, { db = getDb(), verify = verifyEnterpriseImage } = {}) {
  const b = body && typeof body === 'object' ? body : {};
  const before = enterpriseConfig(db);
  const changes = {};
  if (b.withdraw === true && b.acknowledge === true) throw new AppError('acknowledge and withdraw cannot both be true', 400, 'VALIDATION');
  if (b.reference != null && typeof b.reference !== 'string') throw new AppError('reference must be text', 400, 'VALIDATION');
  const reference = typeof b.reference === 'string' ? b.reference.trim() : '';
  if (reference.length > REFERENCE_MAX) throw new AppError(`reference must be at most ${REFERENCE_MAX} characters`, 400, 'VALIDATION');
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(reference)) throw new AppError('reference must be one line of text', 400, 'VALIDATION');
  if (b.image != null) {
    if (typeof b.image !== 'string') throw new AppError('image must be a string', 400, 'VALIDATION');
    const image = assertPinnedImage(b.image);
    logAudit(user.id, null, 'mongo-enterprise-image-verify', { image });
    const verified = await verify(image);
    write(db, IMAGE_KEY, image, user.id);
    write(db, VERIFIED_KEY, verified, user.id);
    changes.image = { from: before.image, to: image, version: verified.version, openssl: verified.openssl };
  }
  if (b.acknowledge === true) {
    const licence = {
      statement_version: LICENCE_STATEMENT_VERSION,
      user_id: user.id,
      by: who(user),
      at: new Date().toISOString(),
      reference: reference || null,
    };
    write(db, LICENCE_KEY, licence, user.id);
    changes.licence = { acknowledged: true, reference: licence.reference };
  } else if (b.withdraw === true) {
    write(db, LICENCE_KEY, null, user.id);
    changes.licence = { withdrawn: true, previous_by: before.licence?.by || null };
  } else if (b.reference != null && before.licence) {
    write(db, LICENCE_KEY, { ...before.licence, reference: reference || null }, user.id);
    changes.licence = { reference: reference || null };
  }
  if (!Object.keys(changes).length) throw new AppError('Nothing to change: pass image, acknowledge, reference or withdraw', 400, 'VALIDATION');
  logAudit(user.id, null, 'mongo-enterprise-setting', changes);
  return enterpriseView(db);
}

/** Record that the shared server's data now runs Enterprise (managedDb.js). */
export function recordServerEdition(edition, image, user, db = getDb()) {
  if (edition === MONGO_EDITION_ENTERPRISE_FIPS) {
    const prev = readJson(db, SERVER_KEY);
    const keep = prev?.edition === edition && !user;
    write(db, SERVER_KEY, {
      edition,
      image,
      since: keep ? prev.since : new Date().toISOString(),
      by: keep ? prev.by : user ? who(user) : 'AppCrane',
    }, user?.id ?? null);
  } else {
    write(db, SERVER_KEY, null, user?.id ?? null);
  }
}

/** For the setting card and the provisioning dialog. Never a secret: there is none. */
export function enterpriseView(db = getDb(), env = process.env) {
  const cfg = enterpriseConfig(db);
  let plan;
  try { plan = mongoPlan(db, env); } catch (e) { plan = { error: e.message }; }
  return {
    image: cfg.image,
    verified: cfg.verified,
    licence: cfg.licence,
    server: cfg.server,
    ready: cfg.ready,
    missing: cfg.missing,
    server_edition: serverEdition(db),
    plan,
    statement: LICENCE_STATEMENT,
    suggested_image: SUGGESTED_IMAGE,
    licence_url: LICENCE_URL,
    fips_doc_url: FIPS_DOC_URL,
    settings_path: SETTINGS_PATH,
    route: SETTING_ROUTE,
  };
}

/** What a non-admin provisioning dialog may see: whether Mongo can be created now, and why not. */
export function provisionView(db = getDb(), env = process.env) {
  let plan;
  try { plan = mongoPlan(db, env); } catch (e) { return { error: e.message }; }
  return {
    mode: plan.mode,
    edition: plan.edition,
    fips: plan.fips,
    missing: plan.missing,
    refused: Boolean(plan.refusal),
    warning: plan.warning,
    settings_path: SETTINGS_PATH,
    licence_url: LICENCE_URL,
  };
}

/**
 * For Settings -> Cryptography. `databases` is the count of managed Mongo
 * databases, `apps` their slugs. Never throws.
 */
export function mongoFipsStatus(db = getDb(), env = process.env) {
  try {
    const plan = mongoPlan(db, env);
    const cfg = enterpriseConfig(db);
    const rows = db.prepare(`SELECT DISTINCT a.slug FROM managed_databases m JOIN apps a ON a.id = m.app_id
      WHERE m.engine = 'mongo' ORDER BY a.slug`).all();
    const edition = serverEdition(db);
    const onCommunity = edition === MONGO_EDITION_COMMUNITY ? rows.map((r) => r.slug) : [];
    return {
      mode: plan.mode,
      server_edition: edition,
      server_image: edition === MONGO_EDITION_ENTERPRISE_FIPS ? cfg.server?.image || null
        : db.prepare("SELECT image FROM managed_db_servers WHERE engine = 'mongo'").get()?.image || null,
      new_databases: plan.edition,
      refused: Boolean(plan.refusal),
      warning: plan.warning,
      missing: plan.missing,
      enterprise_ready: cfg.ready,
      licence: cfg.licence ? { by: cfg.licence.by, at: cfg.licence.at, reference: cfg.licence.reference } : null,
      image: cfg.image,
      verified: cfg.verified ? { version: cfg.verified.version, openssl: cfg.verified.openssl, checked_at: cfg.verified.checked_at } : null,
      apps_on_community: onCommunity,
      ok: plan.mode === 'off' || (edition !== MONGO_EDITION_COMMUNITY && !plan.refusal && !plan.warning),
      error: null,
    };
  } catch (e) {
    return { ok: false, error: String(e?.message || e).slice(0, 200) };
  }
}

/** fipsMode.cryptoStatus() plus the Mongo state; not claimable while Mongo is outside FIPS mode. */
export function withMongoStatus(status, mongo) {
  return { ...status, mongo, claimable: Boolean(status.claimable) && mongo?.ok === true };
}

/** Test seam: forget the once-per-process warnings. */
export function _resetWarningsForTests() { warned.clear(); }

export const _internals = { FIPS_PROBE, LAYOUT_PROBE };
