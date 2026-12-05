import { Router } from 'express';
import { execFile } from 'child_process';
import { getDb } from '../../db.js';
import log from '../../utils/logger.js';
import { requireAuth, requireAppAccess, requirePlatformAdmin } from '../../middleware/auth.js';
import { requireStepUp } from '../../services/stepUp.js';
import { proRequiredError } from '../required.js';

// Egress policy without AppCrane Pro (the fail-closed stub; the real module is
// the overlay's server/pro/features/egress.js, with the same exports). There
// is no egress proxy and no anchor, so an app with enforcement on (the
// platform setting egress_mode = 'enforced', or its app_egress row) is refused
// at every start, before its running container is stopped: it is never
// started open. A helper container (coder, Ask, agent, Crew, npm) is refused
// while egress_coder_mode is 'enforce'; under 'observe' or 'off' it starts
// as with mode off (observe only ever logged). Settings, grants and tokens
// are left as they are, and every egress route answers 402 PRO_REQUIRED
// behind its usual guards.

export const FEATURE = 'egress';
// What public code may use from this feature: the real module must export
// every name here (the registry refuses to load it otherwise).
export const PRO_INTERFACE = Object.freeze([
  'available', 'assertStartAllowed', 'egressMode', 'egressPlan', 'applyEgressPlan', 'startAnchor', 'removeAnchor', 'resumeEgress',
  'helperEgressPlan', 'startHelperAnchor', 'helperEgressFlags', 'fitHelperArgv', 'anchorOfArgv', 'releaseHelperAnchor', 'helperAnchorName',
  'adminRouter', 'appRouter',
]);
export const available = false;

const defaultDocker = (args) => new Promise((res, rej) => {
  execFile('docker', args, { timeout: 20_000 }, (err, stdout, stderr) => (err ? rej(new Error(String(stderr || '').trim() || err.message)) : res(String(stdout).trim())));
});
let docker = defaultDocker;
// The app's anchor container, named as the real module names it (and as hostFirewall/dbDesired.js reads it).
const anchorFor = (slug, env) => `crane-egress-anchor.${slug}.${env}`;
/** Test seam. */
export function _setDockerForTests(fn) { docker = fn || defaultDocker; }

function setting(db, key) {
  return db.prepare('SELECT value FROM settings WHERE key = ?').get(key)?.value ?? null;
}

/** Whether enforcement is on for the app: the platform mode, or its own flag. */
export function enforced(app, db = getDb()) {
  if (setting(db, 'egress_mode') === 'enforced') return true;
  return Boolean(app) && db.prepare('SELECT enforced FROM app_egress WHERE app_id = ?').get(app.id)?.enforced === 1;
}

/** egress_mode as stored ('open' when unset, as with Pro); without Pro 'enforced' refuses starts, it proxies nothing. */
export function egressMode(db = getDb()) {
  const v = setting(db, 'egress_mode');
  return v === 'enforced' ? v : 'open';
}

/** egress_coder_mode as stored ('observe' when unset, as with Pro). */
export function coderMode(db = getDb()) {
  const v = setting(db, 'egress_coder_mode');
  return ['off', 'observe', 'enforce'].includes(v) ? v : 'observe';
}

/** Refuses (402) when enforcement is on for the app. Checked before a running container is stopped. */
export async function assertStartAllowed({ slug, env }, db = getDb()) {
  const app = db.prepare('SELECT * FROM apps WHERE slug = ?').get(slug) || null;
  if (!enforced(app, db)) return;
  throw proRequiredError(FEATURE, `App '${slug}'${env ? ` (${env})` : ''} has egress enforcement on, and without the egress proxy it could only start open, so it was not started;`
    + ' a running container was left as it is. Install AppCrane Pro, or have a platform admin turn enforcement off.');
}

/** null (start as before) unless enforced, which refuses. */
export async function egressPlan({ slug, env }, db = getDb()) {
  await assertStartAllowed({ slug, env }, db);
  return null;
}

export function applyEgressPlan(args) {
  return { appArgs: args, publish: [] };
}

export async function startAnchor() {
  throw proRequiredError(FEATURE);
}

/** Remove an anchor left from when Pro was installed, where one can exist. Never throws. */
export async function removeAnchor(slug, env, db = getDb()) {
  const touched = db.prepare(`SELECT 1 FROM settings WHERE key = 'egress_mode'
    UNION ALL SELECT 1 FROM app_egress e JOIN apps a ON a.id = e.app_id WHERE a.slug = ? LIMIT 1`).get(slug);
  if (!touched) return;
  await docker(['rm', '-f', anchorFor(slug, env)]).catch(() => {});
}

/** Boot: nothing to bring back; says so when something is set up to be enforced. */
export async function resumeEgress(db = getDb()) {
  const apps = db.prepare("SELECT 1 FROM settings WHERE key = 'egress_mode' AND value = 'enforced' UNION ALL SELECT 1 FROM app_egress WHERE enforced = 1 LIMIT 1").get();
  const coder = coderMode(db) === 'enforce';
  if (apps || coder) {
    log.warn(`[pro] egress: AppCrane Pro is not available, so there is no egress proxy;${apps ? ' egress-enforced apps are refused at their next start' : ''}`
      + `${apps && coder ? ' and' : ''}${coder ? ' coder and helper containers are refused while egress_coder_mode is enforce' : ''} (settings kept)`);
  }
  return false;
}

/** null (no proxy) unless egress_coder_mode is 'enforce', which refuses. */
export async function helperEgressPlan({ kind = 'agent' } = {}, db = getDb()) {
  if (coderMode(db) !== 'enforce') return null;
  throw proRequiredError(FEATURE, `Coder egress is enforced (egress_coder_mode), and without the egress proxy a ${kind} container could only start open, so it was not started.`
    + ' Install AppCrane Pro, or have a platform admin set the coder egress mode to observe or off.');
}

export async function startHelperAnchor() {
  throw proRequiredError(FEATURE);
}

export function helperEgressFlags() {
  return [];
}

export function fitHelperArgv(argv) {
  return argv;
}

export function anchorOfArgv() {
  return null;
}

export async function releaseHelperAnchor() {}

export function helperAnchorName() {
  return null;
}

const refuse = (req, res, next) => next(proRequiredError(FEATURE));
const step = requireStepUp('security_settings');
const writes = (req, res, next) => (req.method === 'GET' || req.method === 'HEAD' ? next() : step(req, res, next));

export const adminRouter = Router();
adminRouter.use(['/settings', '/coder'], requireAuth, requirePlatformAdmin, writes, refuse);

export const appRouter = Router();
const adminWrites = (req, res, next) => (req.method === 'GET' || req.method === 'HEAD' ? next() : requirePlatformAdmin(req, res, next));
appRouter.use('/:slug/egress', requireAuth, adminWrites, requireAppAccess, writes, refuse);
