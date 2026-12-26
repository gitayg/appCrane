// The history of an app's scheduled jobs (app_cron_runs) and the mail when one
// starts failing.
//
// One mail per failure streak: when a job that worked fails, and one more when
// it works again. A job that keeps flipping sends at most one failure mail in
// MAIL_EVERY_MS. A run someone started by hand never mails that it failed: they
// are looking at it. Skipped runs (asleep, no container) are neither a failure
// nor a success; a missing container has its own mail (cronContainerGuard.js).

import { getDb } from '../db.js';
import log from '../utils/logger.js';
import { parseCron, matchesAtUtc } from './cronSchedule.js';
import { scrubOutput } from './outputScrub.js';
import { sendAppAlert, outputBlock } from './appAlertMail.js';
import { bulletList } from './mail/brandedLayout.js';

export const KEEP_RUNS = 100;
export const MAIL_EVERY_MS = 6 * 3_600_000;
export const CRON_FAILURE_SOURCE = 'cron-failing';
const MAIL_LOG_LINES = 12;

const iso = (ms) => new Date(ms).toISOString();

export function openRun(db, job, { trigger = 'schedule', userId = null, at = Date.now() } = {}) {
  return Number(db.prepare(`INSERT INTO app_cron_runs (job_id, app_id, env, trigger, started_by, status, started_at)
    VALUES (?, ?, ?, ?, ?, 'running', ?)`).run(job.id, job.app_id, job.env, trigger, userId, iso(at)).lastInsertRowid);
}

function prune(db, jobId) {
  db.prepare(`DELETE FROM app_cron_runs WHERE job_id = ? AND id <= (
    SELECT id FROM app_cron_runs WHERE job_id = ? ORDER BY id DESC LIMIT 1 OFFSET ?)`).run(jobId, jobId, KEEP_RUNS);
}

export function closeRun(db, runId, { exitCode, httpStatus = null, output = '', reason = null, at = Date.now() }) {
  const row = db.prepare('SELECT job_id, started_at FROM app_cron_runs WHERE id = ?').get(runId);
  if (!row) return; // the job left the manifest while it ran
  db.prepare(`UPDATE app_cron_runs SET status = ?, finished_at = ?, duration_ms = ?, exit_code = ?, http_status = ?, reason = ?, log = ? WHERE id = ?`)
    .run(exitCode === 0 ? 'ok' : 'failed', iso(at), Math.max(0, at - Date.parse(row.started_at)), exitCode, httpStatus, reason, output, runId);
  prune(db, row.job_id);
}

export function recordSkip(db, job, reason, { trigger = 'schedule', userId = null, at = Date.now() } = {}) {
  const last = db.prepare('SELECT id, status, reason, trigger FROM app_cron_runs WHERE job_id = ? ORDER BY id DESC LIMIT 1').get(job.id);
  if (last?.status === 'skipped' && last.reason === reason && last.trigger === trigger) {
    db.prepare('UPDATE app_cron_runs SET repeats = repeats + 1, finished_at = ? WHERE id = ?').run(iso(at), last.id);
    return;
  }
  db.prepare(`INSERT INTO app_cron_runs (job_id, app_id, env, trigger, started_by, status, started_at, finished_at, reason)
    VALUES (?, ?, ?, ?, ?, 'skipped', ?, ?, ?)`).run(job.id, job.app_id, job.env, trigger, userId, iso(at), iso(at), reason);
  prune(db, job.id);
}

/** At boot: AppCrane was not there to see how these ended. */
export function closeInterruptedRuns(db = getDb()) {
  return db.prepare(`UPDATE app_cron_runs SET status = 'failed', finished_at = ?, reason = 'AppCrane restarted while this job ran, so how it ended is not known'
    WHERE status = 'running'`).run(iso(Date.now())).changes;
}

const what = (job) => (job.kind === 'http' ? `GET ${job.http_path}` : job.command);

/** After a run that really ran: move the streak, and mail when it starts or ends. */
export function noteRunResult(db, app, jobId, { ok, trigger = 'schedule', summary = '', output = '', at = Date.now() }) {
  try {
    const job = db.prepare('SELECT * FROM app_cron_jobs WHERE id = ?').get(jobId);
    if (!job) return null;
    const where = `${app.name || app.slug} (${job.env})`;
    if (ok) {
      if (!job.failing_since) return null;
      db.prepare('UPDATE app_cron_jobs SET failing_since = NULL, streak_mailed = 0 WHERE id = ?').run(jobId);
      if (!job.streak_mailed) return null;
      const since = job.failing_since.slice(0, 16).replace('T', ' ');
      sendAppAlert(db, {
        app, env: job.env, family: 'app_jobs', source: CRON_FAILURE_SOURCE, key: `${jobId}:ok:${job.failing_since}`, tab: 'jobs',
        subject: `[AppCrane] Scheduled job works again: ${job.name} on ${app.slug}`,
        intro: `The scheduled job ${job.name} of ${where} works again.`,
        plain: `It had been failing since ${since} UTC.`,
        bodyHtml: `<p style="margin:12px 0 0;">It had been failing since ${since} UTC.</p>`,
        cta: 'See its runs',
      });
      return 'recovered';
    }
    const since = job.failing_since || iso(at);
    if (!job.failing_since) db.prepare('UPDATE app_cron_jobs SET failing_since = ? WHERE id = ?').run(since, jobId);
    if (trigger === 'manual' || job.streak_mailed) return null;
    if (job.last_failure_mail_at && at - Date.parse(job.last_failure_mail_at) < MAIL_EVERY_MS) return null;
    db.prepare('UPDATE app_cron_jobs SET streak_mailed = 1, last_failure_mail_at = ? WHERE id = ?').run(iso(at), jobId);
    const next = nextRunAt(job.schedule, at);
    const tail = scrubOutput(String(output || '')).trim().split('\n').slice(-MAIL_LOG_LINES).join('\n').slice(-1500);
    const facts = [`Runs: ${what(job)}`, `What happened: ${summary}`, next ? `Next run: ${next.slice(0, 16).replace('T', ' ')} UTC` : null,
      'You get one more mail when it works again.'].filter(Boolean);
    sendAppAlert(db, {
      app, env: job.env, family: 'app_jobs', source: CRON_FAILURE_SOURCE, key: `${jobId}:fail:${since}:${iso(at)}`, tab: 'jobs',
      subject: `[AppCrane] Scheduled job failed: ${job.name} on ${app.slug}`,
      intro: `The scheduled job ${job.name} of ${where} failed.`,
      plain: `${facts.map((f) => `- ${f}`).join('\n')}${tail ? `\n\nThe end of its output:\n\n${tail}` : ''}`,
      bodyHtml: bulletList(facts) + (tail ? outputBlock(tail) : ''),
      cta: 'See its runs',
    });
    return 'failing';
  } catch (e) {
    log.warn(`[cron] could not record the result of job ${jobId}: ${e.message}`);
    return null;
  }
}

/** The next minute this schedule matches after `from`, ISO, or null within four years. */
export function nextRunAt(schedule, from = Date.now()) {
  let p;
  try { p = parseCron(schedule); } catch { return null; }
  const [minutes, hours] = p;
  const anyTime = [new Set([0]), new Set([0]), p[2], p[3], p[4]];
  const mins = [...minutes].sort((a, b) => a - b);
  const hrs = [...hours].sort((a, b) => a - b);
  const start = new Date(from);
  const day = new Date(Date.UTC(start.getUTCFullYear(), start.getUTCMonth(), start.getUTCDate()));
  for (let i = 0; i < 1462; i++, day.setUTCDate(day.getUTCDate() + 1)) {
    if (!matchesAtUtc(anyTime, day)) continue;
    for (const h of hrs) for (const m of mins) {
      const t = day.getTime() + (h * 60 + m) * 60_000;
      if (t > from) return iso(t);
    }
  }
  return null;
}

const DAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];

/** The common shapes in words; anything else is the expression itself. */
export function describeSchedule(expr) {
  const f = String(expr || '').trim().split(/\s+/);
  if (f.length !== 5) return String(expr);
  const [m, h, dom, mon, dow] = f;
  const num = (s) => /^\d{1,2}$/.test(s);
  const rest = dom === '*' && mon === '*';
  if (rest && dow === '*' && h === '*') {
    if (m === '*' || m === '*/1') return 'Every minute';
    const step = /^\*\/(\d+)$/.exec(m);
    if (step && 60 % Number(step[1]) === 0) return `Every ${step[1]} minutes`;
    if (num(m)) return `Every hour at ${m.padStart(2, '0')} past`;
  }
  const everyH = /^\*\/(\d+)$/.exec(h);
  if (rest && dow === '*' && everyH && num(m) && 24 % Number(everyH[1]) === 0) return `Every ${everyH[1]} hours at ${m.padStart(2, '0')} past`;
  if (!num(m) || !num(h)) return String(expr);
  const at = `${h.padStart(2, '0')}:${m.padStart(2, '0')} UTC`;
  if (rest && dow === '*') return `Every day at ${at}`;
  if (rest && dow === '1-5') return `Monday to Friday at ${at}`;
  if (rest && /^[0-6]$/.test(dow)) return `Every ${DAYS[Number(dow)]} at ${at}`;
  if (mon === '*' && dow === '*' && num(dom)) return `Day ${dom} of every month at ${at}`;
  return String(expr);
}

const JOB_COLS = `id, env, name, kind, origin, schedule, command, http_path, enabled, timeout_seconds,
  last_run_at, last_exit_code, last_http_status, last_log, failing_since`;

export function runsOf(db, jobId, limit = 20) {
  return db.prepare(`SELECT r.id, r.trigger, r.status, r.started_at, r.finished_at, r.duration_ms, r.exit_code, r.http_status, r.reason, r.log, r.repeats,
      u.name AS started_by_name FROM app_cron_runs r LEFT JOIN users u ON u.id = r.started_by
    WHERE r.job_id = ? ORDER BY r.id DESC LIMIT ?`).all(jobId, limit);
}

/** Every job of the app with its schedule in words, next run and recent runs. */
export function listJobs(db, app, { env = null, runs = 20, now = Date.now(), withLog = true } = {}) {
  return db.prepare(`SELECT ${JOB_COLS} FROM app_cron_jobs WHERE app_id = ? ${env ? 'AND env = ?' : ''} ORDER BY env, name`)
    .all(...(env ? [app.id, env] : [app.id])).map((j) => ({
      ...j,
      schedule_text: describeSchedule(j.schedule),
      next_run_at: j.enabled ? nextRunAt(j.schedule, now) : null,
      runs: runsOf(db, j.id, runs).map((r) => (withLog ? r : { ...r, log: undefined })),
    }));
}
