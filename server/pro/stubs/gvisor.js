import { Router } from 'express';
import { getDb } from '../../db.js';
import { requireAuth, requireAppAccess, requirePlatformAdmin } from '../../middleware/auth.js';
import { planRuntimeFloor } from '../../services/plans/runtimeFloor.js';
import { proRequiredError } from '../required.js';

// gVisor without AppCrane Pro (the fail-closed stub; the real module is the
// overlay's server/pro/features/gvisor.js, with the same exports). The
// built-in default runtime is runc. An app whose runtime resolves to runsc
// through something a person set (the platform setting
// container_runtime_default, the app's row in app_container_runtime, or its
// plan floor) is refused at every start: it is never started on runc instead.
// The resolution is the real module's (override, else platform setting, else
// the built-in default; a plan floor of runsc raises it), so a runc override
// below a runsc platform setting still starts, as it would with Pro. Nothing
// stored is changed, and every runtime route answers 402 PRO_REQUIRED.

export const FEATURE = 'gvisor';
// What public code may use from this feature: the real module must export
// every name here (the registry refuses to load it otherwise).
export const PRO_INTERFACE = Object.freeze([
  'available', 'assertStartAllowed', 'runtimeRunArgs', 'runtimeStatus', 'effectiveRuntime', 'runscUnderFips',
  'platformDefault', 'platformDefaultSource', 'adminRouter', 'appRouter',
]);
export const available = false;
const RUNTIMES = ['runc', 'runsc'];

let floorOf = planRuntimeFloor;
/** Test seam for the plan floor. */
export function _setPlanFloorForTests(fn) { floorOf = fn || planRuntimeFloor; }

function stored(db, sql, ...args) {
  const v = db.prepare(sql).get(...args)?.runtime;
  return RUNTIMES.includes(v) ? v : null;
}

/** Where an explicit runsc comes from ('plan floor', 'app override', 'platform setting'), or null when the app resolves to runc. */
export function explicitRunsc(app, db = getDb()) {
  const platform = stored(db, 'SELECT value AS runtime FROM settings WHERE key = ?', 'container_runtime_default');
  const override = app ? stored(db, 'SELECT runtime FROM app_container_runtime WHERE app_id = ?', app.id) : null;
  if (app && floorOf(db, app) === 'runsc') return 'plan floor';
  if (override) return override === 'runsc' ? 'app override' : null;
  return platform === 'runsc' ? 'platform setting' : null;
}

function refusal(slug, source) {
  return proRequiredError(FEATURE, `App '${slug}' must run under gVisor (runsc: ${source}), and AppCrane does not fall back to runc, so it was not started.`
    + ' Install AppCrane Pro, or have a platform admin change the runtime policy (the setting stays as it is until then).');
}

function appBySlug(slug, db) {
  return db.prepare('SELECT * FROM apps WHERE slug = ?').get(slug) || null;
}

/** Refuses (402) when the app resolves to runsc. Checked before a running container is stopped. */
export async function assertStartAllowed({ slug }, db = getDb()) {
  const source = explicitRunsc(appBySlug(slug, db), db);
  if (source) throw refusal(slug, source);
}

/** The `docker run` runtime flags: none (runc), or a refusal when the app resolves to runsc. */
export async function runtimeRunArgs(slug, db = getDb()) {
  await assertStartAllowed({ slug }, db);
  return [];
}

const SOURCE = { 'plan floor': 'plan', 'app override': 'app', 'platform setting': 'platform' };

export async function runtimeStatus(app, _containerName, db = getDb()) {
  const source = explicitRunsc(app, db);
  return {
    desired: source ? 'runsc' : 'runc',
    source: SOURCE[source] || 'platform',
    applied: null,
    drift: false,
    pro_required: FEATURE,
    notice: source
      ? `This app must run under gVisor (${source}), which needs AppCrane Pro: its next start is refused.`
      : 'gVisor needs AppCrane Pro; without it apps run under runc.',
  };
}

/** Without Pro every app that starts runs under runc; one resolving to runsc is refused instead. */
export function effectiveRuntime(app, db = getDb()) {
  const source = explicitRunsc(app, db);
  return { runtime: 'runc', desired: source ? 'runsc' : 'runc', source: SOURCE[source] || 'platform', pro_required: FEATURE };
}

/** The runtime an app with no override starts under: runc without Pro (a runsc setting refuses the start instead). */
export function platformDefault() {
  return 'runc';
}

/** 'builtin': without Pro the default is runc whatever is stored (a stored runsc refuses starts, see explicitRunsc). */
export function platformDefaultSource() {
  return 'builtin';
}

/** Settings -> Cryptography: no app runs under gVisor without Pro. */
export function runscUnderFips() {
  return { platformDefault: 'runc', apps: [], error: null };
}

const refuse = (req, res, next) => next(proRequiredError(FEATURE));

export const adminRouter = Router();
adminRouter.use('/settings', requireAuth, requirePlatformAdmin, refuse);

export const appRouter = Router();
appRouter.use('/:slug/runtime', requireAuth, requireAppAccess, refuse);
