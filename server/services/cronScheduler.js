/**
 * Host-side cron scheduler for app_cron_jobs.
 *
 * Why host-side, not in-container: containers come and go on every deploy.
 * A `schedule.every().day` loop inside the container is fine on the happy
 * path but: (a) every app reimplements the same primitive, (b) it doesn't
 * survive a deploy that lands while the loop is mid-tick, and (c) "did my
 * 00:00 UTC job fire" gets answered by reading the container's stderr
 * instead of one canonical row.
 *
 * What this does: every 60 seconds, walks app_cron_jobs WHERE enabled = 1
 * with the current wall-clock; for any whose `schedule` matches the
 * current minute, fires a one-off `docker exec` against the app's
 * container with the configured `command`. Records exit code + last 4 KB
 * of stdout/stderr on the row. Per-job mutex prevents overlap if the
 * previous run is still going.
 *
 * What this does NOT do: complex cron features (named days, range steps
 * mixed with lists, ranges with steps, year fields, @reboot). The five
 * fields are minute / hour / day-of-month / month / day-of-week, and each
 * supports `*`, integer literal, comma-list of integers, `*` -or-
 * integer/range with `/step`, and `a-b` ranges. Good enough for "rebuild
 * this dataset every day at midnight" and most other periodic-task shapes.
 */

import { spawn } from 'child_process';
import { getDb } from '../db.js';
import log from '../utils/logger.js';
import { jobStarted, trackJob, noteJobFailure } from './jobHealth.js';
import { inspectContainer, noteContainerDown, noteContainerUp } from './cronContainerGuard.js';
import { envIsSleepingById } from './envSleepState.js';
import { runHttpCron } from './cronHttp.js';
import { parseCron, matchesAtUtc } from './cronSchedule.js';
import { openRun, closeRun, recordSkip, noteRunResult, closeInterruptedRuns } from './cronRuns.js';

export { parseCron, matchesAtUtc };

const TICK_MS = 60_000;
const LOG_TAIL_BYTES = 4096;
const runningJobs = new Set(); // per-job mutex, keyed by `${app_id}:${env}:${name}`
let timer = null;

// ── Sync from deployhub.json ────────────────────────────────────────────────

/**
 * Replace the cron rows for (app_id, env) with what the manifest declares.
 * Removes rows that no longer appear; upserts the rest. Idempotent — safe to
 * call on every deploy.
 *
 * @param {number} appId
 * @param {'sandbox'|'production'} env
 * @param {Array<{name,schedule,command,enabled?,timeout_seconds?}>|undefined} cronArray
 */
export function syncCronJobsFromManifest(appId, env, cronArray) {
  const db = getDb();
  const jobs = Array.isArray(cronArray) ? cronArray : [];

  // Validate everything up front so a bad entry doesn't leave half-synced state.
  for (const j of jobs) {
    if (!j || typeof j.name !== 'string' || !j.name.trim()) {
      throw new Error('Each cron entry needs a non-empty "name"');
    }
    if (typeof j.schedule !== 'string') throw new Error(`cron[${j.name}]: schedule must be a string`);
    if (typeof j.command !== 'string' || !j.command.trim()) {
      throw new Error(`cron[${j.name}]: command must be a non-empty string`);
    }
    try { parseCron(j.schedule); }
    catch (e) { throw new Error(`cron[${j.name}]: invalid schedule "${j.schedule}" — ${e.message}`); }
  }

  const keepNames = new Set(jobs.map(j => j.name));
  const tx = db.transaction(() => {
    // Remove rows for this (app, env) whose name is no longer in the manifest.
    const existing = db.prepare("SELECT name FROM app_cron_jobs WHERE app_id = ? AND env = ? AND origin = 'manifest'").all(appId, env);
    for (const row of existing) {
      if (!keepNames.has(row.name)) {
        db.prepare("DELETE FROM app_cron_jobs WHERE app_id = ? AND env = ? AND name = ? AND origin = 'manifest'").run(appId, env, row.name);
      }
    }
    // Upsert the rest.
    const upsert = db.prepare(`
      INSERT INTO app_cron_jobs (app_id, env, name, schedule, command, enabled, timeout_seconds)
      VALUES (?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(app_id, env, name) DO UPDATE SET
        schedule        = excluded.schedule,
        command         = excluded.command,
        enabled         = excluded.enabled,
        timeout_seconds = excluded.timeout_seconds,
        kind            = 'exec',
        origin          = 'manifest',
        http_path       = NULL,
        updated_at      = datetime('now')
    `);
    for (const j of jobs) {
      upsert.run(
        appId, env, j.name, j.schedule, j.command,
        j.enabled === false ? 0 : 1,
        Number.isFinite(j.timeout_seconds) && j.timeout_seconds > 0
          ? Math.min(parseInt(j.timeout_seconds, 10), 3600)
          : 600,
      );
    }
  });
  tx();
  return { synced: jobs.length, removed: keepNames.size === 0 ? 'all' : undefined };
}

// ── Execution ───────────────────────────────────────────────────────────────

const containerName = (slug, env) => `appcrane-${slug}-${env}`;

// The output is kept as a rolling tail: a job may print any amount. (execFile's
// maxBuffer used to kill a job that printed more than 16 KB and call it failed.)
function runDockerExec(slug, env, command, timeoutSeconds) {
  return new Promise((resolve) => {
    let out = '';
    let timedOut = false;
    let done = false;
    const child = spawn('docker', ['exec', containerName(slug, env), 'sh', '-c', command], { stdio: ['ignore', 'pipe', 'pipe'] });
    const timer = setTimeout(() => { timedOut = true; child.kill('SIGTERM'); }, timeoutSeconds * 1000);
    const add = (d) => { out = (out + d).slice(-LOG_TAIL_BYTES); };
    child.stdout.setEncoding('utf8').on('data', add);
    child.stderr.setEncoding('utf8').on('data', add);
    const end = (exitCode, error) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve({ exitCode, log: out || error || '', error });
    };
    child.on('error', (e) => end(1, e.message));
    child.on('close', (code) => {
      if (timedOut) end(1, `still running after ${timeoutSeconds} seconds, so AppCrane stopped waiting for it`);
      else if (code === 0) end(0, null);
      else end(typeof code === 'number' ? code : 1, `exit code ${code ?? 'unknown'}`);
    });
  });
}

/**
 * Run a single cron job NOW, regardless of schedule. Used by the tick loop
 * (when due) and by the appcrane_run_cron_now MCP tool for manual triggers.
 * Records last_run_at / last_exit_code / last_log on the row.
 */
export async function runCronJob(jobRow, { trigger = 'schedule', userId = null } = {}) {
  const key = `${jobRow.app_id}:${jobRow.env}:${jobRow.name}`;
  if (runningJobs.has(key)) {
    log.info(`[cron] skip ${key} — previous run still in flight`);
    return { skipped: true, reason: 'previous run still in flight' };
  }
  runningJobs.add(key);
  const db = getDb();
  try {
    const app = db.prepare('SELECT id, slug, name, slot FROM apps WHERE id = ?').get(jobRow.app_id);
    if (!app) return { skipped: true, reason: 'app not found' };

    // Asleep on purpose (envSleeper.js): skipped, recorded, and not reported as
    // a container that is down. A scheduled run never wakes it, or a
    // once-a-minute job would keep every sleeping sandbox awake.
    if (envIsSleepingById(app.id, jobRow.env, db)) {
      const at = new Date().toISOString();
      const reason = 'skipped: the environment is asleep';
      db.prepare(`
        UPDATE app_cron_jobs
        SET last_run_at = ?, last_exit_code = NULL, last_log = ?, updated_at = datetime('now')
        WHERE id = ?
      `).run(at, `[${at}] ${reason}`, jobRow.id);
      recordSkip(db, jobRow, reason, { trigger, userId });
      return { skipped: true, reason };
    }
    const container = await inspectContainer(containerName(app.slug, jobRow.env));
    if (!container.running) {
      const reason = `skipped: ${container.reason}`;
      const at = new Date().toISOString();
      db.prepare(`
        UPDATE app_cron_jobs
        SET last_run_at = ?, last_exit_code = NULL, last_log = ?, updated_at = datetime('now')
        WHERE id = ?
      `).run(at, `[${at}] ${reason}`, jobRow.id);
      recordSkip(db, jobRow, reason, { trigger, userId });
      noteContainerDown(db, jobRow, app, container.reason);
      return { skipped: true, reason };
    }
    noteContainerUp(jobRow);

    const startedAt = new Date().toISOString();
    const isHttp = jobRow.kind === 'http';
    const runId = openRun(db, jobRow, { trigger, userId });
    log.info(`[cron] running ${key} (${jobRow.schedule}) → ${isHttp ? `GET ${jobRow.http_path}` : jobRow.command}`);
    const result = isHttp
      ? await runHttpCron(app, jobRow)
      : await runDockerExec(app.slug, jobRow.env, jobRow.command, jobRow.timeout_seconds);
    const finishedAt = new Date().toISOString();

    const logHeader = `[${startedAt} → ${finishedAt}, exit=${result.exitCode}]\n`;
    const persistedLog = (logHeader + (result.log || '')).slice(-LOG_TAIL_BYTES);

    db.prepare(`
      UPDATE app_cron_jobs
      SET last_run_at = ?, last_exit_code = ?, last_log = ?, last_http_status = ?, updated_at = datetime('now')
      WHERE id = ?
    `).run(finishedAt, result.exitCode, persistedLog, isHttp ? result.httpStatus : null, jobRow.id);

    const summary = isHttp && result.httpStatus ? `the app answered ${result.httpStatus}` : result.error || `exit code ${result.exitCode}`;
    closeRun(db, runId, { exitCode: result.exitCode, httpStatus: isHttp ? result.httpStatus ?? null : null, output: (result.log || '').slice(-LOG_TAIL_BYTES), reason: result.exitCode === 0 ? null : summary });
    noteRunResult(db, app, jobRow.id, { ok: result.exitCode === 0, trigger, summary, output: result.log });

    if (result.exitCode === 0) {
      log.info(`[cron] ✓ ${key} exit=0`);
    } else {
      log.warn(`[cron] ✗ ${key} exit=${result.exitCode}: ${(result.error || result.log || '').slice(0, 200)}`);
    }
    return isHttp
      ? { ran: true, exitCode: result.exitCode, httpStatus: result.httpStatus, log: persistedLog }
      : { ran: true, exitCode: result.exitCode, log: persistedLog };
  } finally {
    runningJobs.delete(key);
  }
}

// ── Tick loop ───────────────────────────────────────────────────────────────

async function tick() {
  try {
    const db = getDb();
    const now = new Date();
    // Round to the current minute boundary (the schedule fields don't go
    // finer than minutes) so identical wall-clocks don't double-fire on
    // back-to-back ticks.
    now.setUTCSeconds(0, 0);

    const jobs = db.prepare(`
      SELECT j.id, j.app_id, j.env, j.name, j.schedule, j.command, j.timeout_seconds, j.last_run_at, j.kind, j.http_path
      FROM app_cron_jobs j
      WHERE j.enabled = 1
    `).all();

    for (const job of jobs) {
      // Already ran this minute? skip.
      if (job.last_run_at && job.last_run_at.startsWith(now.toISOString().slice(0, 16))) continue;
      let parsed;
      try { parsed = parseCron(job.schedule); }
      catch (_) { continue; } // bad schedule — already logged at sync time; don't spam
      if (!matchesAtUtc(parsed, now)) continue;

      // Fire — don't await; one slow job shouldn't block the rest of the tick.
      runCronJob(job).catch(e => log.error(`[cron] runCronJob threw: ${e.message}`));
    }
  } catch (e) {
    log.error(`[cron] tick error: ${e.message}`);
    noteJobFailure('cron-scheduler', e);
  }
}

/** Start the scheduler. Idempotent — second call is a no-op. */
export function startCronScheduler() {
  if (timer) return;
  log.info(`[cron] scheduler started (tick every ${TICK_MS / 1000}s)`);
  jobStarted('cron-scheduler');
  try { closeInterruptedRuns(); } catch (e) { log.warn(`[cron] could not close interrupted runs: ${e.message}`); }
  timer = setInterval(() => { trackJob('cron-scheduler', tick).catch(() => {}); }, TICK_MS);
  // Don't fire immediately — wait for the first minute boundary tick.
  // (Test setups can call tick() directly.)
}

/** Stop the scheduler. Idempotent. */
export function stopCronScheduler() {
  if (timer) { clearInterval(timer); timer = null; }
}
