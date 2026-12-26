import { Router } from 'express';
import { requireAuth, requireAppAccess } from '../middleware/auth.js';
import { auditMiddleware } from '../middleware/audit.js';
import { AppError } from '../utils/errors.js';
import { getDb } from '../db.js';
import log from '../utils/logger.js';
import { isAppOwnerOrPlatformAdmin } from '../services/permissions.js';
import { listJobs } from '../services/cronRuns.js';
import { listAppErrors, setErrorState } from '../services/appErrors/index.js';

// An app's scheduled jobs and the errors its server logged. Mounted at /api/apps.
//
//   GET  /:slug/jobs                       jobs, next run, last 20 runs each
//   POST /:slug/jobs/:jobId/run            run one now (202; the run shows up in the list)
//   GET  /:slug/errors?resolved=1          distinct errors, newest first
//   POST /:slug/errors/:errorId {action}   resolve | mute | reopen
//
// All of it quotes the app's own output, so it is the app owner's and platform
// admins', like the log.

const router = Router();

function requireOwner(req, _res, next) {
  if (isAppOwnerOrPlatformAdmin(req.user, req.appRow)) return next();
  next(new AppError('Only the owner of this app and platform admins can see this.', 403, 'FORBIDDEN'));
}

const idOf = (raw, what) => {
  const id = Number(raw);
  if (!Number.isInteger(id) || id <= 0) throw new AppError(`${what} not found`, 404, 'NOT_FOUND');
  return id;
};

router.get('/:slug/jobs', requireAuth, requireAppAccess, requireOwner, (req, res) => {
  res.json({ jobs: listJobs(getDb(), req.appRow), server_time: new Date().toISOString() });
});

router.post('/:slug/jobs/:jobId/run', requireAuth, requireAppAccess, requireOwner, auditMiddleware('cron-run'), async (req, res) => {
  const db = getDb();
  const job = db.prepare(`SELECT id, app_id, env, name, schedule, command, timeout_seconds, kind, http_path
    FROM app_cron_jobs WHERE id = ? AND app_id = ?`).get(idOf(req.params.jobId, 'Job'), req.appRow.id);
  if (!job) throw new AppError('Job not found', 404, 'NOT_FOUND');
  if (db.prepare("SELECT 1 FROM app_cron_runs WHERE job_id = ? AND status = 'running'").get(job.id)) {
    throw new AppError('This job is running already.', 409, 'JOB_RUNNING');
  }
  await (await import('../services/envWake.js')).ensureAwake(req.appRow, job.env, { reason: 'cron-run', userId: req.user.id });
  const { runCronJob } = await import('../services/cronScheduler.js');
  // A job may take up to an hour: answer now, the page follows the run.
  runCronJob(job, { trigger: 'manual', userId: req.user.id }).catch((e) => log.error(`[cron] manual run of ${req.appRow.slug}/${job.env}/${job.name}: ${e.message}`));
  res.status(202).json({ started: true, job_id: job.id });
});

router.get('/:slug/errors', requireAuth, requireAppAccess, requireOwner, (req, res) => {
  const db = getDb();
  const read = db.prepare('SELECT env, read_to FROM app_error_cursors WHERE app_id = ?').all(req.appRow.id);
  res.json({
    errors: listAppErrors(db, req.appRow, { resolved: req.query.resolved === '1' }),
    read_to: Object.fromEntries(read.map((r) => [r.env, r.read_to])),
  });
});

router.post('/:slug/errors/:errorId', requireAuth, requireAppAccess, requireOwner, auditMiddleware('app-error-update'), (req, res) => {
  const action = req.body?.action;
  if (!['resolve', 'mute', 'reopen'].includes(action)) throw new AppError('action must be resolve, mute or reopen', 400, 'VALIDATION');
  if (!setErrorState(getDb(), req.appRow, idOf(req.params.errorId, 'Error'), action)) throw new AppError('Error not found', 404, 'NOT_FOUND');
  res.json({ ok: true });
});

export default router;
