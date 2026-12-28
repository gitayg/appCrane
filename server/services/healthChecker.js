import net from 'net';
import { getDb } from '../db.js';
import { getPortsForSlot } from './portAllocator.js';
import { fetchAppProbe } from './appProbeFetch.js';
import { getIngressForApp } from './tcpIngress.js';
import log from '../utils/logger.js';
import { jobStarted, trackJob } from './jobHealth.js';
import { noteCheck } from './uptime.js';
import { maintenanceRow } from './maintenance.js';
import { restoreInProgress } from './managedDbRestoreGuard.js';
import { envIsSleepingById } from './envSleepState.js';
import { captureContainer } from './restartCapture.js';
import { recordIncident, restartDecision, noteBackoffRestart, expectPlanned } from './restartIncidents.js';

const PROBE_TIMEOUT_MS = 5000;

/**
 * A successful probe records status 200 whatever the protocol was.
 *
 * A TCP handshake has no status code, but `runCheck` and every reader of
 * `health_state.last_status` — the dashboard, the CPU/health panel, the
 * auto-restart threshold — already treat 200 as "healthy" and anything else as
 * a failure. Inventing a different success value would render as DOWN
 * everywhere, so the protocols share one sentinel.
 */
const HEALTHY = 200;

let checkIntervals = new Map();

// ── Disk limits (services/appDisk) ──────────────────────────────────────────
//
// The tenant quota deployer.js injects as APPCRANE_TENANT_QUOTA_BYTES is still
// cooperative: it splits an app's /data between tenants only if the app honours
// it. The app as a whole is held to its disk limits by services/appDisk: a soft
// limit that warns and, once the env is on a fixed-size disk image, a hard
// limit the kernel enforces (ENOSPC in that app only). The sweep runs on its
// own 5-minute timer here, not inside runCheck(): the liveness probes run every
// 30s and a du walk of an env not yet on an image costs far more than a probe.
const DISK_SWEEP_MS = 5 * 60_000;

let diskTimer = null;

export async function mapLimit(items, limit, fn) {
  let next = 0;
  const worker = async () => { while (next < items.length) { const i = next++; await fn(items[i], i); } };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
}

export async function runDiskChecks() {
  return (await import('./appDisk/index.js')).runDiskSweep();
}

/**
 * Start health checking for all apps.
 */
export function startHealthChecker() {
  const db = getDb();
  const configs = db.prepare(`
    SELECT hc.*, a.slug, a.slot, a.health_path FROM health_configs hc
    JOIN apps a ON a.id = hc.app_id
    WHERE hc.enabled = 1
  `).all();

  for (const config of configs) {
    scheduleCheck(config);
  }

  // Deliberately no immediate first run: boot is the busiest moment on the box.
  if (!diskTimer) {
    // A convert cut short by the restart that is booting us now: settled once
    // from the helper's status, so the env does not read 'converting' forever.
    import('./appDisk/index.js').then((m) => m.settleStaleConverts())
      .catch(e => log.error(`[app-disk] settling interrupted converts failed: ${e.message}`));
    jobStarted('disk-quota');
    diskTimer = setInterval(() => {
      trackJob('disk-quota', runDiskChecks).catch(e => log.error(`[app-disk] sweep failed: ${e.message}`));
    }, DISK_SWEEP_MS);
  }

  log.info(`Health checker started for ${configs.length} endpoints`);
}

/**
 * Schedule periodic health check for one app/env.
 */
function scheduleCheck(config) {
  const key = `${config.app_id}-${config.env}`;

  // Clear existing interval
  if (checkIntervals.has(key)) {
    clearTimeout(checkIntervals.get(key).timer);
  }

  const intervalMs = (config.interval_sec || 30) * 1000;
  const run = () => runCheck(config).catch(e => log.error(`Health check error: ${e.message}`));

  // Every app's timer used to start in the same boot tick, so all probes fired
  // at the same instant every interval. Each now starts at its own offset. The
  // first probe still waits a full interval, as before: an app scheduled at
  // creation or right after a deploy is not probed (and counted toward its
  // fail threshold) in the same instant.
  const handle = { timer: null };
  handle.timer = setTimeout(() => {
    handle.timer = setInterval(run, intervalMs);
  }, probeOffsetMs(key, intervalMs));

  checkIntervals.set(key, handle);
}

/** A stable offset in [0, intervalMs) for one app-env, so its probes keep their place across restarts. */
export function probeOffsetMs(key, intervalMs) {
  let h = 2166136261;
  for (const ch of String(key)) h = Math.imul(h ^ ch.charCodeAt(0), 16777619) >>> 0;
  return h % intervalMs;
}

/**
 * HTTP probe: healthy means the endpoint answered 200.
 */
/**
 * Which path this monitor probes (v2.67.1).
 *
 * AppCrane had TWO sources of truth for an app's health path and they never
 * spoke: apps.health_path, which the catalogue and the Deploy dialog write and
 * which deployer.js validates a new container against, and
 * health_configs.endpoint, which defaults to '/api/health' (migration 001) and
 * is what THIS monitor has always probed. Setting one did not touch the other.
 *
 * The result was an app that deployed green and then sat permanently red.
 * Measured on BookStack: deploy validated /status and passed, the monitor kept
 * probing /api/health, got a fast 404, and marked both environments down while
 * the app served pages normally. Nothing in the UI could explain it, because
 * the field the operator had set was not the field being used.
 *
 * health_configs.endpoint stays authoritative when an operator has actually
 * chosen it — that route exists (routes/health.js) and overriding it must keep
 * working. But a row still carrying the DEFAULT has expressed no preference,
 * and deferring to apps.health_path there is what makes a catalogue install
 * monitor the path it was installed with. No migration: this resolves at probe
 * time, so every already-broken app corrects itself on its next check.
 */
function effectiveEndpoint(config) {
  const DEFAULT_ENDPOINT = '/api/health';
  if (config.endpoint === DEFAULT_ENDPOINT && config.health_path) return config.health_path;
  return config.endpoint;
}

async function probeHttp(url) {
  const start = Date.now();
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), PROBE_TIMEOUT_MS);

    const response = await fetchAppProbe(url, { signal: controller.signal });
    clearTimeout(timeout);
    // Only the status counts; an unread body would keep its connection open.
    await response.body?.cancel().catch(() => {});

    return { status: response.status, responseMs: Date.now() - start };
  } catch (e) {
    // v2.6.10: surface the underlying cause. Node's fetch wraps the
    // real error as `cause`; without unwrapping it we lost "bad port"
    // (WHATWG block list), "ECONNREFUSED" vs "ETIMEDOUT", etc. — every
    // failure looked like a generic "fetch failed" and operators chased
    // wrong hypotheses for hours (castle / slot 23 → port 4045 = NFS
    // lockd, blocked by undici). Logged at WARN since healthy apps
    // would generate noise — only fires on failure.
    const cause = e?.cause?.message || e?.cause?.code || e?.message || String(e);
    return { status: 0, responseMs: Date.now() - start, error: cause };
  }
}

/**
 * TCP probe: healthy means the container completed a TCP handshake.
 *
 * A tcp app is on the platform precisely because it does not speak HTTP — a
 * CONNECT proxy cannot answer a GET /api/health, so fetch() would fail every
 * time, trip the auto-restart threshold, and leave the app in a permanent
 * restart loop. "The listener accepted a connection" is the strongest liveness
 * signal available without knowing the app's protocol.
 *
 * Same v2.6.10 lesson as the HTTP path: report the errno, not "probe failed".
 * ECONNREFUSED (container exited or never bound), ETIMEDOUT (bound but wedged)
 * and EHOSTUNREACH send an operator down completely different paths, and a
 * probe that only said "down" is the silent failure that comment exists to
 * prevent.
 */
function probeTcp(host, port) {
  return new Promise((resolve) => {
    const start = Date.now();
    let settled = false;
    const socket = net.createConnection({ host, port });

    const done = (result) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({ ...result, responseMs: Date.now() - start });
    };

    socket.setTimeout(PROBE_TIMEOUT_MS);
    socket.once('connect', () => done({ status: HEALTHY }));
    socket.once('timeout', () => done({ status: 0, error: `ETIMEDOUT (no TCP handshake within ${PROBE_TIMEOUT_MS}ms)` }));
    socket.once('error', (e) => done({ status: 0, error: e.code || e.message }));
  });
}

/**
 * Run a single health check.
 */
export async function runCheck(config) {
  // The row this timer was scheduled with can be stale: a probe disabled at
  // runtime, or an app deleted, would otherwise keep probing until a restart.
  const live = getDb().prepare(`SELECT hc.enabled FROM health_configs hc JOIN apps a ON a.id = hc.app_id
                                 WHERE hc.app_id = ? AND hc.env = ?`).get(config.app_id, config.env);
  if (!live || !live.enabled) { unscheduleCheck(config.app_id, config.env); return; }
  // Stopped on purpose for a restore: no failure count, no auto-restart, no DOWN mail.
  if (restoreInProgress(config.slug, config.env)) { noteCheck(config, 'planned'); return; }
  // Asleep on purpose (envSleeper.js): same treatment as a restore.
  if (envIsSleepingById(config.app_id, config.env)) { noteCheck(config, 'asleep'); return; }
  const db = getDb();
  const ports = getPortsForSlot(config.slot);
  const port = config.env === 'production' ? ports.prod_be : ports.sand_be;

  // Read the ingress type fresh on every probe instead of from `config`:
  // scheduleCheck() closes over the row it was created with, so an app flipped
  // to tcp would keep getting HTTP probes — and failing them into a restart
  // loop — until the process restarted.
  //
  // v2.45.0: 'dual' takes the HTTP branch on purpose. Both branches probe the
  // SAME loopback port — the choice is only handshake vs HTTP — and a handshake
  // is strictly the weaker of the two: it proves a socket is bound and nothing
  // else. That is all a pure-tcp app can offer. A dual app has a real HTTP
  // control plane on this port, so giving it the handshake would be a pure
  // downgrade: measured, a listener that accepts connections and never answers
  // reads HEALTHY under the tcp branch and DOWN under the http one, so a wedged
  // control plane — the plane Caddy actually serves users from — would look fine
  // and never reach the auto-restart below. So the condition is === 'tcp' and
  // must not be widened to !== 'http' when a publishing type is added:
  // publishing a raw port and being unable to speak HTTP are different facts,
  // and only the second one earns the weaker probe.
  const { ingress_type } = getIngressForApp(db, config.app_id);
  const isTcp = ingress_type === 'tcp';

  // Both protocols probe the LOOPBACK port every container publishes, never
  // the public one. The probe must work before the operator opens the
  // firewall, and must not depend on a public_port allocation existing.
  const target = isTcp
    ? `tcp://127.0.0.1:${port}`
    : `http://localhost:${port}${effectiveEndpoint(config)}`;

  const probe = isTcp
    ? await probeTcp('127.0.0.1', port)
    : await probeHttp(target);

  const { status, responseMs } = probe;
  if (probe.error) {
    log.warn(`[health-probe] ${config.slug} ${config.env} ${target}: ${probe.error}`);
  }

  // Get current state
  const state = db.prepare('SELECT * FROM health_state WHERE app_id = ? AND env = ?')
    .get(config.app_id, config.env);

  if (!state) return;

  const wasDown = state.is_down;
  const prevFails = state.consecutive_fails;

  if (status === HEALTHY) {
    // Healthy
    db.prepare(`
      UPDATE health_state SET consecutive_fails = 0, last_check_at = datetime('now'),
        last_status = ?, last_response_ms = ?, is_down = 0
      WHERE app_id = ? AND env = ?
    `).run(status, responseMs, config.app_id, config.env);
    noteCheck(config, 'up', { db });

    // Recovery notification
    if (wasDown && !maintenanceRow(db, config.app_id, config.env)) {
      log.info(`[RECOVERY] ${config.slug} ${config.env} is back up`);
      try {
        const { notifyHealthChange } = await import('./emailService.js');
        notifyHealthChange(config.app_id, config.env, 'recovered');
      } catch (e) {}
    }
  } else {
    // Failed
    const newFails = prevFails + 1;
    const isNowDown = newFails >= config.down_threshold;

    db.prepare(`
      UPDATE health_state SET consecutive_fails = ?, last_check_at = datetime('now'),
        last_status = ?, last_response_ms = ?, is_down = ?
      WHERE app_id = ? AND env = ?
    `).run(newFails, status, responseMs, isNowDown ? 1 : 0, config.app_id, config.env);
    noteCheck(config, 'down', { db, isDown: isNowDown, fails: newFails });

    // Auto-restart at fail threshold. Past it, only an env in a restart loop
    // whose backoff has run out is tried again (restartIncidents.js).
    if (newFails === config.fail_threshold || (newFails > config.fail_threshold && backoffRetryDue(config))) {
      await autoRestart(config, { newFails, status, probeError: probe.error || null });
    }

    // Down notification
    if (isNowDown && !wasDown) {
      log.error(`[DOWN] ${config.slug} ${config.env} is DOWN (${newFails} failures)`);
      // In maintenance nobody is mailed; setMaintenance() sends it if the app is still down at the end.
      if (!maintenanceRow(db, config.app_id, config.env)) try {
        const { notifyHealthChange } = await import('./emailService.js');
        notifyHealthChange(config.app_id, config.env, 'down');
      } catch (e) {}
    }
  }
}

export function backoffRetryDue(config) {
  const d = restartDecision({ appId: config.app_id, env: config.env });
  return d.unstable && d.allowed;
}

/**
 * Restart a failing env, recording why. The container's memory, exit state and
 * last log lines are captured first (a restart resets the cgroup), under a
 * deadline so the capture can never hold the restart up for long. An env in a
 * restart loop is restarted only once its backoff has run out; a skipped
 * restart is recorded too, with the reason.
 */
export async function autoRestart(config, { newFails, status = 0, probeError = null }) {
  const detail = { consecutive_fails: newFails, probe_error: probeError, last_status: status || null };
  log.warn(`[AUTO-RESTART] ${config.slug} ${config.env} (${newFails} consecutive failures)`);
  try {
    const { restartHoldReason } = await import('./appDisk/index.js');
    const hold = await restartHoldReason(config.app_id, config.env, config.slug);
    if (hold) {
      log.warn(`[AUTO-RESTART] ${config.slug} ${config.env} not restarted: ${hold}`);
      return { outcome: 'held', reason: hold };
    }
    // `docker restart` cannot bring back a container that no longer
    // exists; container recovery runs the live release again instead.
    const { containerMissing, recoverSoon } = await import('./containerRecovery.js');
    if (await containerMissing(config.slug, config.env)) {
      log.warn(`[AUTO-RESTART] ${config.slug} ${config.env} has no container; handing it to container recovery`);
      recoverSoon();
      return { outcome: 'recovery' };
    }
    const name = `appcrane-${config.slug}-${config.env}`;
    const decision = restartDecision({ appId: config.app_id, env: config.env });
    const capture = await captureContainer(name);
    if (!decision.allowed) {
      log.warn(`[AUTO-RESTART] ${config.slug} ${config.env} skipped: ${decision.reason}`);
      const incident = await recordIncident({ appId: config.app_id, env: config.env, trigger: 'health', action: 'skipped', capture, detail: { ...detail, skipped_reason: decision.reason } });
      return { outcome: 'skipped', incident };
    }
    expectPlanned(config.app_id, config.env, 'health');
    const { restartApp } = await import('./docker.js');
    try {
      await restartApp(config.slug, config.env);
    } catch (e) {
      // Image trust in enforce mode refused it before docker restart ran. It
      // already audits and mails that refusal; this only records it.
      if (e.code === 'IMAGE_UNTRUSTED') {
        log.warn(`[AUTO-RESTART] ${config.slug} ${config.env} refused by image trust`);
        const incident = await recordIncident({ appId: config.app_id, env: config.env, trigger: 'restart_refused', action: 'failed', capture, detail: { ...detail, error: e.message } });
        return { outcome: 'refused', incident };
      }
      const incident = await recordIncident({ appId: config.app_id, env: config.env, trigger: 'health', action: 'failed', capture, detail: { ...detail, error: e.message } });
      throw Object.assign(e, { incident });
    }
    if (decision.unstable) noteBackoffRestart({ appId: config.app_id, env: config.env });

    const { logAudit } = await import('../middleware/audit.js');
    logAudit(null, config.app_id, 'health-restart', { env: config.env, consecutive_fails: newFails });
    const incident = await recordIncident({ appId: config.app_id, env: config.env, trigger: 'health', action: 'restarted', capture, detail });
    return { outcome: 'restarted', incident };
  } catch (e) {
    log.error(`Auto-restart failed for ${config.slug}: ${e.message}`);
    return { outcome: 'error', error: e.message, incident: e.incident || null };
  }
}

/**
 * Stop all health checks.
 */
export function stopHealthChecker() {
  for (const [key, handle] of checkIntervals) {
    clearTimeout(handle.timer);
  }
  checkIntervals.clear();
  if (diskTimer) { clearInterval(diskTimer); diskTimer = null; }
  log.info('Health checker stopped');
}

/** Stop probing one app-env. True when a timer was running. */
export function unscheduleCheck(appId, env) {
  const key = `${appId}-${env}`;
  const handle = checkIntervals.get(key);
  if (!handle) return false;
  clearTimeout(handle.timer);
  clearInterval(handle.timer);
  checkIntervals.delete(key);
  return true;
}

/** True while a probe timer runs for this app-env (for tests and diagnostics). */
export function isCheckScheduled(appId, env) {
  return checkIntervals.has(`${appId}-${env}`);
}

/**
 * Refresh checks for a specific app (after config change). A disabled env's
 * timer is dropped; an enabled one is rescheduled with the new settings.
 */
export function refreshAppChecks(appId) {
  const db = getDb();
  for (const r of db.prepare('SELECT env FROM health_configs WHERE app_id = ? AND enabled = 0').all(appId)) unscheduleCheck(appId, r.env);
  const configs = db.prepare(`
    SELECT hc.*, a.slug, a.slot, a.health_path FROM health_configs hc
    JOIN apps a ON a.id = hc.app_id
    WHERE hc.app_id = ? AND hc.enabled = 1
  `).all(appId);

  for (const config of configs) {
    scheduleCheck(config);
  }
}
