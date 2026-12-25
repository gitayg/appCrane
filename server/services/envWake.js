import { execFile } from 'child_process';
import { promisify } from 'util';
import net from 'net';
import { getDb } from '../db.js';
import log from '../utils/logger.js';
import { sleepRow, setSleepState } from './envSleepState.js';
import { toSqlTime } from './envActivity.js';
import { withDbAccessDuringStart } from './hostFirewall/dbChain.js';

// Putting an environment to sleep and waking it.
//
// Sleep is `docker stop` WITHOUT `rm`, and wake is `docker start` of that same
// container: same image, env, mounts and limits, the way a database restore
// stops and starts an app (managedDbRestoreGuard.js). --restart=on-failure:2
// does not restart a container stopped this way, Docker restart included.
//
// One operation per env at a time: every caller of wakeEnv while a wake is in
// flight gets the same promise, so twenty requests arriving together cause one
// `docker start`. A sleep never runs while a wake or sleep is in flight.

const execFileAsync = promisify(execFile);
const ops = new Map();

export const WAKE_HEALTH_WAIT_MS = 90_000;
const POLL_MS = 400;

const keyOf = (appId, env) => `${appId}:${env}`;
export const containerNameOf = (slug, env) => `appcrane-${slug}-${env}`;

async function dockerCmd(args, timeout = 30_000) {
  try {
    const { stdout } = await execFileAsync('docker', args, { timeout });
    return stdout;
  } catch (e) {
    throw new Error(e.stderr?.toString().trim() || e.message);
  }
}

function probeTcp(port, timeoutMs = 2000) {
  return new Promise((resolve) => {
    const s = net.createConnection({ host: '127.0.0.1', port });
    const done = (ok) => { s.destroy(); resolve(ok); };
    s.setTimeout(timeoutMs);
    s.once('connect', () => done(true));
    s.once('timeout', () => done(false));
    s.once('error', () => done(false));
  });
}

/** Serving means the app answered its health path below 500 (tcp: accepted a connection). */
export async function probeServing(db, app, env) {
  const { getPortsForSlot } = await import('./portAllocator.js');
  const ports = getPortsForSlot(app.slot);
  const port = env === 'production' ? ports.prod_be : ports.sand_be;
  const { getIngressForApp } = await import('./tcpIngress.js');
  if (getIngressForApp(db, app.id).ingress_type === 'tcp') return probeTcp(port);
  const hc = db.prepare('SELECT endpoint FROM health_configs WHERE app_id = ? AND env = ?').get(app.id, env);
  const path = (!hc?.endpoint || hc.endpoint === '/api/health') && app.health_path ? app.health_path : (hc?.endpoint || '/api/health');
  const { fetchAppProbe } = await import('./appProbeFetch.js');
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), 3000);
  try {
    const res = await fetchAppProbe(`http://localhost:${port}${path}`, { signal: ctl.signal });
    await res.body?.cancel().catch(() => {});
    return res.status > 0 && res.status < 500;
  } catch {
    return false;
  } finally {
    clearTimeout(t);
  }
}

async function defaultAdmit(app, env, reservationMb = null, what = 'wake') {
  const { admitAppStart } = await import('./deployer.js');
  await admitAppStart({ app, env, automatic: true, what, onWarn: 'silent', reservationMb });
}

// The guarantee a woken container gets (memoryGuarantee.js), the same figure
// its admission counts: `docker start` keeps whatever reservation the container
// had when it was stopped, so it is set again before the start.
async function defaultGuarantee(db, app, env) {
  const { appMemoryMb } = await import('./deployer.js');
  const { startGuaranteeMb } = await import('./memoryGuarantee.js');
  return startGuaranteeMb({ db, kind: 'app', appId: app.id, slug: app.slug, env, memoryMb: appMemoryMb(app) });
}

async function defaultVerifyTrust(app, env) {
  const name = containerNameOf(app.slug, env);
  const running = await (await import('./imageTrust/dockerImage.js')).containerImageId(name);
  if (!running.error) {
    await (await import('./imageTrust/verify.js')).enforceImageTrust({ slug: app.slug, env, image: running.ref, imageId: running.id, what: 'wake' });
  }
}

async function defaultAssertDisk(app, env) {
  await (await import('./appDisk/index.js')).assertDiskReadyForStart(app, env);
}

async function defaultAudit(appId, action, detail, userId = null) {
  const { logAudit } = await import('../middleware/audit.js');
  logAudit(userId, appId, action, detail, userId ? null : 'system');
}

async function invalidateDockerCaches() {
  const d = await import('./docker.js');
  d.invalidatePublishedPortsCache();
  d.invalidateResourcesCache();
}

function defaultDeps() {
  return {
    db: getDb(),
    docker: dockerCmd,
    probe: probeServing,
    admit: defaultAdmit,
    guarantee: defaultGuarantee,
    verifyTrust: defaultVerifyTrust,
    assertDisk: defaultAssertDisk,
    audit: defaultAudit,
    recoverSoon: async () => (await import('./containerRecovery.js')).recoverSoon(),
    invalidate: invalidateDockerCaches,
    now: () => Date.now(),
    sleep: (ms) => new Promise(r => setTimeout(r, ms)),
    healthWaitMs: WAKE_HEALTH_WAIT_MS,
  };
}

let depsOverride = null;
export function _setWakeDepsForTests(d) { depsOverride = d; }
const deps = () => ({ ...defaultDeps(), ...(depsOverride || {}) });

export function opInFlight(appId, env) {
  return ops.has(keyOf(appId, env));
}

/**
 * Stop `app`'s `env` container and record it sleeping. The state is written
 * BEFORE the stop, so the health checker and container recovery already leave
 * it alone while Docker is stopping it. Returns { ok, error? }.
 */
export async function sleepEnv(app, env, reason, detail = {}) {
  const key = keyOf(app.id, env);
  if (ops.has(key)) return { ok: false, error: 'another sleep or wake is in progress' };
  const d = deps();
  const run = (async () => {
    const sleptAt = toSqlTime(d.now());
    setSleepState(d.db, app.id, env, {
      state: 'sleeping', reason, slept_at: sleptAt, last_error: null,
      inactive_days: reason === 'inactive' ? (detail.inactive_days ?? null) : null,
      evicted_for: reason === 'memory' ? (detail.for ?? null) : null,
      no_visits_since: reason === 'memory' ? (detail.no_visits_since ?? null) : null,
    });
    try {
      await d.docker(['stop', containerNameOf(app.slug, env)], 60_000);
    } catch (e) {
      setSleepState(d.db, app.id, env, { state: 'awake', last_error: `could not stop: ${String(e.message).slice(0, 300)}` });
      log.warn(`[env-sleep] ${app.slug} ${env}: stop failed, left awake: ${e.message}`);
      return { ok: false, error: e.message };
    }
    await d.invalidate().catch(() => {});
    d.db.prepare('UPDATE health_state SET consecutive_fails = 0, is_down = 0 WHERE app_id = ? AND env = ?').run(app.id, env);
    await d.audit(app.id, 'env-sleep', { env, reason, ...detail });
    log.info(`[env-sleep] ${app.slug} ${env} is asleep (${reason})`);
    return { ok: true, slept_at: sleptAt };
  })();
  const entry = { kind: 'sleep', promise: run };
  ops.set(key, entry);
  try { return await run; } finally { if (ops.get(key) === entry) ops.delete(key); }
}

/**
 * Wake `app`'s `env` if it sleeps, and wait (bounded) until it serves. Concurrent
 * callers share one wake. Returns { ok, healthy?, already?, code?, error? }.
 */
export async function wakeEnv(app, env, { reason = 'request', userId = null } = {}) {
  const key = keyOf(app.id, env);
  const inflight = ops.get(key);
  if (inflight?.kind === 'wake') return inflight.promise;
  if (inflight) await inflight.promise.catch(() => {});
  const again = ops.get(key);
  if (again?.kind === 'wake') return again.promise;

  const d = deps();
  const row = sleepRow(d.db, app.id, env);
  if (!row || row.state === 'awake') return { ok: true, already: true };

  const promise = (async () => {
    const started = d.now();
    setSleepState(d.db, app.id, env, { state: 'waking', last_error: null });
    let reservationMb = null;
    try {
      reservationMb = await d.guarantee(d.db, app, env);
      await d.admit(app, env, reservationMb);
      await d.verifyTrust(app, env);
      // Its disk image (services/appDisk) mounted, or `docker start` would
      // bring it up on the empty directory underneath.
      await d.assertDisk(app, env);
    } catch (e) {
      setSleepState(d.db, app.id, env, { state: 'sleeping', last_error: String(e.message).slice(0, 500) });
      log.warn(`[env-wake] ${app.slug} ${env} not woken: ${e.message}`);
      return { ok: false, code: e.code || 'WAKE_REFUSED', error: e.message };
    }
    let recovering = false;
    try {
      // APPCRANE-DB: `docker start` can hand the container a new address, so
      // its database ports are held open until that address is on the list.
      const name = containerNameOf(app.slug, env);
      if (reservationMb > 0) {
        // docker update works on a stopped container and the value holds across the start (measured, Docker 29.9).
        await d.docker(['update', `--memory-reservation=${reservationMb}m`, name], 30_000)
          .catch((e) => log.warn(`[env-wake] ${app.slug} ${env}: guarantee not updated (${e.message}); it keeps its previous one`));
      }
      await withDbAccessDuringStart(name, () => d.docker(['start', name], 60_000));
    } catch (e) {
      if (!/no such (object|container)/i.test(e.message)) {
        setSleepState(d.db, app.id, env, { state: 'sleeping', last_error: `could not start: ${String(e.message).slice(0, 300)}` });
        log.warn(`[env-wake] ${app.slug} ${env}: start failed: ${e.message}`);
        return { ok: false, code: 'WAKE_FAILED', error: e.message };
      }
      // The container went while it slept (a prune, a host rebuild): container
      // recovery runs the live release again, as it does for any lost container.
      recovering = true;
      setSleepState(d.db, app.id, env, { state: 'awake', woke_at: toSqlTime(d.now()), wake_reason: `${reason} (recreated)` });
      await d.recoverSoon();
    }
    await d.invalidate().catch(() => {});
    let healthy = false;
    while (d.now() - started < d.healthWaitMs) {
      if (await d.probe(d.db, app, env)) { healthy = true; break; }
      await d.sleep(POLL_MS);
    }
    if (!recovering) setSleepState(d.db, app.id, env, { state: 'awake', woke_at: toSqlTime(d.now()), wake_reason: reason });
    await d.audit(app.id, 'env-wake', { env, reason, healthy, ms: d.now() - started, recreated: recovering }, userId);
    log.info(`[env-wake] ${app.slug} ${env} woke (${reason}) in ${d.now() - started} ms${healthy ? '' : ', not serving yet'}`);
    return { ok: true, healthy, ms: d.now() - started };
  })();
  const entry = { kind: 'wake', promise };
  ops.set(key, entry);
  try { return await promise; } finally { if (ops.get(key) === entry) ops.delete(key); }
}

/**
 * `docker start` of a container that stopped on its own (container recovery),
 * with a wake's checks before it, then wait until it serves. Throws when it was
 * refused, did not start, stopped again or does not serve in time.
 */
export async function startStopped(app, env) {
  const d = deps();
  const name = containerNameOf(app.slug, env);
  const reservationMb = await d.guarantee(d.db, app, env);
  await d.admit(app, env, reservationMb, 'restart');
  await d.verifyTrust(app, env);
  await d.assertDisk(app, env);
  if (reservationMb > 0) {
    await d.docker(['update', `--memory-reservation=${reservationMb}m`, name], 30_000)
      .catch((e) => log.warn(`[container-recovery] ${name}: guarantee not updated (${e.message}); it keeps its previous one`));
  }
  const started = d.now();
  await withDbAccessDuringStart(name, () => d.docker(['start', name], 60_000));
  await d.invalidate().catch(() => {});
  while (d.now() - started < d.healthWaitMs) {
    if (await d.probe(d.db, app, env)) return { ms: d.now() - started };
    const state = String(await d.docker(['inspect', '-f', '{{.State.Status}}|{{.State.ExitCode}}', name], 10_000)).trim();
    if (/^(exited|dead)\|/.test(state)) throw new Error(`it stopped again (exit code ${state.split('|')[1]})`);
    await d.sleep(POLL_MS);
  }
  throw new Error(`it did not answer its health check within ${d.healthWaitMs / 1000} s`);
}

/** For tools that need the container running (docker exec): wake it, or say why not. */
export async function ensureAwake(app, env, opts = {}) {
  const row = sleepRow(getDb(), app.id, env);
  if (!row || row.state === 'awake') return { ok: true, already: true };
  const r = await wakeEnv(app, env, opts);
  if (!r.ok) throw new Error(`${app.slug} (${env}) is asleep and could not be woken: ${r.error}`);
  return r;
}
