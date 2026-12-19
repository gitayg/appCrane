import { Router } from 'express';
import { isAppOwnerOrPlatformAdmin } from '../services/permissions.js';
import { getDb } from '../db.js';
import { requireAuth, requireAppUser, requireAppAccess } from '../middleware/auth.js';
import { auditMiddleware } from '../middleware/audit.js';
import { AppError } from '../utils/errors.js';
import { execFile } from 'child_process';
import { promisify } from 'util';
import { existsSync, mkdirSync, statSync, mkdtempSync, rmSync } from 'fs';
import { join, resolve, sep } from 'path';
import { managedDbScopeFor, SANDBOX_TENANT, envForTenant } from '../services/sandboxDb.js';
import { dumpScope, restoreDatabase, rowsForScope } from '../services/managedDbBackup.js';
import { runWithAppStopped, envsForRestore, restoreStatus, describeSteps } from '../services/managedDbRestoreGuard.js';
import { logAudit } from '../middleware/audit.js';
import { isPlatformAdmin } from '../utils/roles.js';
import { isDiskFull, diskFullError, assertDataMounted } from '../services/appDataWrite.js';
import { assertBackupsLicensed, backupsLicence } from '../services/backupLicence.js';
import { appBackupEnabled, setAppBackupEnabled } from '../services/appBackupPrefs.js';

const router = Router();
const execFileAsync = promisify(execFile);

// Engine handles for the managed-database dump/restore. null = the real ones
// (managedDb.backupAccess). Tests replace them so the gate and the cross-app
// checks can be exercised without database servers; the streamed dump and
// restore commands still go through `docker`, which tests shim on PATH.
let dbOps = null;
export function __setBackupDbOpsForTests(ops) { dbOps = ops; }

const DB_ENGINES = new Set(['postgres', 'mariadb', 'mongo', 'redis']);

/** The `databases` column, parsed. Server-written; malformed reads as none. */
function parseDatabases(raw) {
  if (!raw) return [];
  try {
    const v = JSON.parse(raw);
    return Array.isArray(v) ? v.filter((d) => d && DB_ENGINES.has(d.engine) && typeof d.db_name === 'string') : [];
  } catch (_) {
    return [];
  }
}

/** What the API says about a backup's databases: no host paths. */
function databasesView(raw) {
  return parseDatabases(raw).map((d) => ({
    engine: d.engine,
    env: envForTenant(d.tenant || null),
    db_name: d.db_name,
    size_bytes: Number(d.size_bytes) || 0,
  }));
}

router.use(requireAuth);

/**
 * POST /api/apps/:slug/backup/:env - Create backup
 */
router.post('/:slug/backup/:env', requireAppUser, auditMiddleware('backup-create'), async (req, res) => {
  const { env } = req.params;
  if (!['production', 'sandbox'].includes(env)) {
    throw new AppError('env must be production or sandbox', 400, 'INVALID_ENV');
  }
  // v2.187.0: taking a backup needs a licence (402 PRO_REQUIRED); listing and
  // restoring the backups that exist stay free (the routes below).
  assertBackupsLicensed();
  const db = getDb();
  const app = req.appRow;
  if (!appBackupEnabled(app.id, db)) {
    throw new AppError(`${app.slug} is switched out of backups ("Include in backups" is off), so no backup is taken. An app owner or a platform admin can switch it back on on the app's Backups card or with PUT /api/apps/${app.slug}/backup-settings.`, 409, 'APP_EXCLUDED_FROM_BACKUPS');
  }
  const dataDir = process.env.DATA_DIR || './data';

  const sourceDir = join(dataDir, 'apps', app.slug, env, 'shared', 'data');
  // Unmounted, shared/data is the empty directory under the image, and the
  // backup would silently be of nothing.
  await assertDataMounted(app, env);
  const backupDir = join(dataDir, 'backups', app.slug);
  mkdirSync(backupDir, { recursive: true });

  const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
  const base = `${env}-${timestamp}`;
  const backupFile = join(backupDir, `${base}.tar.gz`);

  // The databases of the scope THIS environment connects to — the same
  // function the deployer uses to inject DB_* — so a sandbox backup of an app
  // without a separate sandbox database dumps the shared (production)
  // database, which is what that sandbox actually reads and writes. Only this
  // app's rows: rowsForScope selects on app_id, and nothing else decides
  // which databases a per-app backup contains.
  const scope = managedDbScopeFor(db, app, env);
  const hasDb = rowsForScope(scope.appId, scope.tenant).length > 0;

  if (!existsSync(sourceDir) && !hasDb) {
    throw new AppError(`No data directory found for ${app.slug} ${env}`, 404, 'NO_DATA');
  }

  try {
    if (existsSync(sourceDir)) {
      await execFileAsync('tar', ['-czf', backupFile, '-C', sourceDir, '.'], { timeout: 120000 });
    } else {
      // A database-only app (no /data yet): an empty archive keeps every
      // backup record the same shape, and restoring it extracts nothing.
      const empty = mkdtempSync(join(backupDir, '.empty-'));
      try { await execFileAsync('tar', ['-czf', backupFile, '-C', empty, '.'], { timeout: 120000 }); }
      finally { rmSync(empty, { recursive: true, force: true }); }
    }
  } catch (e) {
    throw new AppError(`Backup failed: ${e.message}`, 500, 'BACKUP_FAILED');
  }

  let databases = [];
  if (hasDb) {
    try {
      databases = await dumpScope(scope, backupDir, base, { ops: dbOps });
    } catch (e) {
      // All or nothing: a record that claimed a backup while its database was
      // missing would be restored later as if it were complete.
      rmSync(backupFile, { force: true });
      for (const eng of DB_ENGINES) rmSync(join(backupDir, `${base}.${eng}.dump`), { force: true });
      throw new AppError(`Database backup failed: ${e.message}`, 500, 'BACKUP_FAILED');
    }
  }

  const stats = statSync(backupFile);

  const result = db.prepare(`
    INSERT INTO backups (app_id, env, size_bytes, file_path, created_by, databases)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(app.id, env, stats.size, backupFile, req.user.id, databases.length ? JSON.stringify(databases) : null);

  res.json({
    backup: {
      id: result.lastInsertRowid,
      app: app.slug,
      env,
      size_bytes: stats.size,
      databases: databasesView(databases.length ? JSON.stringify(databases) : null),
      created_at: new Date().toISOString(),
    },
    message: databases.length
      ? `Backup created successfully, including ${databases.map((d) => d.engine).join(', ')} database${databases.length > 1 ? 's' : ''}`
      : 'Backup created successfully',
  });
});

/**
 * GET /api/apps/:slug/backups - List backups
 */
router.get('/:slug/backups', requireAppAccess, (req, res) => {
  const db = getDb();
  const backups = db.prepare(`
    SELECT b.*, u.name as created_by_name FROM backups b
    LEFT JOIN users u ON b.created_by = u.id
    WHERE b.app_id = ?
    ORDER BY b.created_at DESC
    LIMIT 50
  `).all(req.appRow.id);

  res.json({
    // file_path is left out for the same reason databasesView drops each
    // dump's `file`: it is a host path (DATA_DIR and the box's layout) and
    // this list is readable by every app member. Nothing reads it — restore
    // looks the row up by id. POST /backup never returned it either.
    backups: backups.map(({ file_path: _hostPath, ...b }) => {
      const databases = databasesView(b.databases);
      return { ...b, databases, includes_database: databases.length > 0 };
    }),
    // Whether "Back up now" can work on this server (v2.187.0).
    backups_licence: backupsLicence(),
    include_in_backups: appBackupEnabled(req.appRow.id),
  });
});

/**
 * GET /api/apps/:slug/backup-settings - Whether the app is included in backups
 * PUT /api/apps/:slug/backup-settings { include_in_backups } - owner or platform admin
 *
 * On by default (v2.187.0). Off leaves the app out of the scheduled local and
 * off-site backups and refuses its "Back up now"; restoring existing backups
 * is unaffected. Saving it needs no licence: it is a preference, and it takes
 * effect whenever the server takes backups.
 */
router.get('/:slug/backup-settings', requireAppAccess, (req, res) => {
  res.json({ include_in_backups: appBackupEnabled(req.appRow.id), backups_licence: backupsLicence() });
});

// requireAppAccess, not requireAppUser: the switch is a preference, not app
// data, so a platform admin needs no app assignment to change it; anyone else
// must be the owner (checked below).
router.put('/:slug/backup-settings', requireAppAccess, (req, res) => {
  const v = (req.body || {}).include_in_backups;
  if (typeof v !== 'boolean') throw new AppError('include_in_backups must be true or false', 400, 'VALIDATION');
  if (!isAppOwnerOrPlatformAdmin(req.user, req.appRow)) {
    throw new AppError('Only the app owner or a platform admin can change whether this app is backed up', 403, 'FORBIDDEN');
  }
  const before = appBackupEnabled(req.appRow.id);
  const after = setAppBackupEnabled(req.appRow.id, v, req.user.id);
  if (before !== after) logAudit(req.user.id, req.appRow.id, 'backup-include-change', { from: before, to: after });
  res.json({ include_in_backups: after, backups_licence: backupsLicence() });
});

/**
 * POST /api/apps/:slug/restore/:id - Restore from backup
 */
router.post('/:slug/restore/:id', requireAppUser, auditMiddleware('backup-restore'), async (req, res) => {
  const db = getDb();
  const backup = db.prepare('SELECT * FROM backups WHERE id = ? AND app_id = ?')
    .get(parseInt(req.params.id), req.appRow.id);

  if (!backup) throw new AppError('Backup not found', 404, 'NOT_FOUND');

  // include_database: opt-out, default on when the backup has a database.
  const databases = parseDatabases(backup.databases);
  // Body only (from when requireAppUser shadowed Express's own application handle
  // and req.query threw; the row is on req.appRow now).
  const includeDb = databases.length > 0 && (req.body || {}).include_database !== false;

  // Security audit 2026-10-06, M2: restoring overwrites that environment's data.
  if (backup.env === 'production' && !isAppOwnerOrPlatformAdmin(req.user, req.appRow)) {
    throw new AppError('Only the app owner or a platform admin can restore production data', 403, 'FORBIDDEN');
  }
  // The same rule, applied to the DATABASE rather than the env label. A
  // sandbox backup of an app whose sandbox shares production's database holds
  // a dump of that shared database, and restoring it overwrites production's
  // data — so it is gated as production, whoever may restore sandbox /data.
  if (includeDb && databases.some((d) => (d.tenant || '') !== SANDBOX_TENANT)
      && !isAppOwnerOrPlatformAdmin(req.user, req.appRow)) {
    throw new AppError(
      'This backup\'s database is the one production uses (sandbox shares it), so only the app owner or a platform admin can restore it. Retry with include_database=false to restore only the sandbox files.',
      403, 'FORBIDDEN',
    );
  }
  if (!existsSync(backup.file_path)) throw new AppError('Backup file missing from disk', 404, 'FILE_MISSING');

  const dataDir = process.env.DATA_DIR || './data';
  const backupRoot = resolve(join(dataDir, 'backups', req.appRow.slug));
  if (includeDb) {
    for (const d of databases) {
      // Server-written paths, still confined: a dump is only ever read from
      // this app's own backups directory.
      const abs = resolve(String(d.file || ''));
      if (!abs.startsWith(backupRoot + sep) || !existsSync(abs)) {
        throw new AppError(`Database dump for ${d.engine} missing from disk`, 404, 'FILE_MISSING');
      }
      // Checked BEFORE anything is overwritten (restoreDatabase checks again
      // at the point of use): the dump must be of a database THIS app owns.
      const own = rowsForScope(req.appRow.id, d.tenant || '').find((r) => r.engine === d.engine);
      if (!own || own.db_name !== d.db_name) {
        throw new AppError(`This backup's ${d.engine} dump is not of this app's database; refusing to restore across apps`, 403, 'CROSS_APP_RESTORE');
      }
    }
  }

  // The app keeps running unless a platform admin says it tolerates a restore underneath it.
  const keepRunning = (req.body || {}).keep_running === true;
  if (keepRunning && !isPlatformAdmin(req.user)) {
    throw new AppError('Only a platform admin can restore without stopping the app', 403, 'FORBIDDEN');
  }

  const targetDir = join(dataDir, 'apps', req.appRow.slug, backup.env, 'shared', 'data');
  await assertDataMounted(req.appRow, backup.env);
  mkdirSync(targetDir, { recursive: true });

  const envs = envsForRestore(req.appRow.id, { env: backup.env, tenants: includeDb ? databases.map((d) => d.tenant || '') : [] });
  const audit = (outcome, steps) => logAudit(req.user.id, req.appRow.id, 'restore-run', {
    backup_id: backup.id, env: backup.env, envs, keep_running: keepRunning, outcome, steps,
  });
  let run;
  try {
    run = await runWithAppStopped({ app: req.appRow, envs, keepRunning }, async () => {
      try {
        await execFileAsync('tar', ['-xzf', backup.file_path, '-C', targetDir], { timeout: 120000 });
      } catch (e) {
        // Restored through the mounted shared/data, so a backup larger than
        // the env's hard limit stops here with ENOSPC.
        if (isDiskFull(e)) throw await diskFullError({ slug: req.appRow.slug, env: backup.env, what: 'Restore' });
        throw new AppError(`Restore failed: ${e.message}`, 500, 'RESTORE_FAILED');
      }
      const restored = [];
      if (includeDb) {
        for (const d of databases) {
          try {
            // appId is THIS app, always; restoreDatabase refuses a dump whose
            // database is not this app's (cross-app), on the server.
            restored.push(await restoreDatabase(
              { appId: req.appRow.id, tenant: d.tenant || '', engine: d.engine, expectDbName: d.db_name },
              resolve(d.file), { ops: dbOps },
            ));
          } catch (e) {
            if (e.code === 'CROSS_APP_RESTORE') throw new AppError(e.message, 403, 'CROSS_APP_RESTORE');
            throw new AppError(`Database restore failed (${d.engine}): ${e.message}`, e.status || 500, 'RESTORE_FAILED');
          }
        }
      }
      return restored;
    });
  } catch (e) {
    if (!e.restoreSteps) throw e;
    audit('failed', e.restoreSteps);
    const notStarted = e.startFailures.map((f) => f.env);
    return res.status(e.status || 500).json({
      error: {
        code: e.code || 'RESTORE_FAILED',
        message: e.message + (notStarted.length ? ` The app (${notStarted.join(', ')}) also did not start again; start it from the app page or redeploy.` : ''),
      },
      steps: e.restoreSteps,
    });
  }

  const restored = run.result;
  const message = `Restored backup #${backup.id} to ${req.appRow.slug} ${backup.env}`
    + (restored.length ? `, including the ${restored.map((r) => r.engine).join(', ')} database` : '');
  if (run.startFailures.length) {
    audit('restored-app-not-started', run.steps);
    return res.status(500).json({
      error: {
        code: 'APP_START_FAILED',
        message: `${message}, but the app (${run.startFailures.map((f) => `${f.env}: ${f.error}`).join('; ')}) did not start again. Start it from the app page or redeploy.`,
      },
      databases_restored: restored,
      steps: run.steps,
    });
  }
  audit('ok', run.steps);
  res.json({
    message: `${message} (${describeSteps(run.steps)})`,
    databases_restored: restored,
    steps: run.steps,
  });
});

/**
 * GET /api/apps/:slug/restore-status - What a running restore is doing, for the restore UI.
 */
router.get('/:slug/restore-status', requireAppUser, (req, res) => {
  res.json(restoreStatus(req.appRow.slug));
});

/**
 * POST /api/apps/:slug/copy-data - Copy prod data to sandbox
 */
router.post('/:slug/copy-data', requireAppUser, auditMiddleware('copy-data'), async (req, res) => {
  // Security audit 2026-10-06, M2: this copies production data into sandbox,
  // which members can deploy code to and so read.
  if (!isAppOwnerOrPlatformAdmin(req.user, req.appRow)) {
    throw new AppError('Only the app owner or a platform admin can copy production data to sandbox', 403, 'FORBIDDEN');
  }
  const dataDir = process.env.DATA_DIR || './data';
  const prodData = join(dataDir, 'apps', req.appRow.slug, 'production', 'shared', 'data');
  const sandData = join(dataDir, 'apps', req.appRow.slug, 'sandbox', 'shared', 'data');
  await assertDataMounted(req.appRow, 'production');
  await assertDataMounted(req.appRow, 'sandbox');

  if (!existsSync(prodData)) {
    throw new AppError('No production data to copy', 404, 'NO_DATA');
  }

  mkdirSync(sandData, { recursive: true });

  try {
    await execFileAsync('rsync', ['-a', '--delete', prodData + '/', sandData + '/'], { timeout: 120000 });
  } catch (e) {
    if (isDiskFull(e)) throw await diskFullError({ slug: req.appRow.slug, env: 'sandbox', what: 'Copy' });
    // Fallback to cp if rsync not available
    try {
      await execFileAsync('cp', ['-r', prodData + '/.', sandData + '/'], { timeout: 120000 });
    } catch (e2) {
      if (isDiskFull(e2)) throw await diskFullError({ slug: req.appRow.slug, env: 'sandbox', what: 'Copy' });
      throw new AppError(`Copy failed: ${e2.message}`, 500, 'COPY_FAILED');
    }
  }

  res.json({ message: `Copied production data to sandbox for ${req.appRow.slug}` });
});

export default router;
