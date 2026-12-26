// Bringing an app's data from Lovable, Anything, Supabase or any Postgres.
//
//   start   takes a staged upload, reads it and reports what is in it
//   run     loads the database into a staging copy as the app's own login,
//           swaps it in with the app stopped, and copies the files to /data
//   undo    puts the replaced database back (kept for a week)
//   grant   gives access to the imported people who already have an account
//
// App owner or platform admin only: this is personal data, and it replaces
// what the environment has now.

import { execFile } from 'child_process';
import { randomBytes } from 'crypto';
import { cpSync, existsSync, mkdirSync, readdirSync, renameSync, rmSync, statSync, statfsSync } from 'fs';
import { dirname, join, resolve } from 'path';
import { promisify } from 'util';
import { getDb } from '../../db.js';
import { logAudit } from '../../middleware/audit.js';
import { AppError } from '../../utils/errors.js';
import log from '../../utils/logger.js';
import { isAppOwnerOrPlatformAdmin, roleForUserOnApp } from '../permissions.js';
import { checkCapability, recordImplicit, neededEngine } from '../capabilities/enforce.js';
import { getSeparateSandboxDb, managedDbScopeFor } from '../sandboxDb.js';
import { dumpDatabase, loadImported, swapImported, discardImported, postgresHasTables, restoreDatabase } from '../managedDbBackup.js';
import { envsForRestore, runWithAppStopped, restoreInProgress } from '../managedDbRestoreGuard.js';
import { assertDataMounted, isDiskFull, diskFullError } from '../appDataWrite.js';
import { extractIntoLiveData } from '../copyAppData.js';
import { applyAppRole } from '../appRoleChange.js';
import { buildLoad, loadChunks, parseOutput } from './build.js';
import { inspectUpload, openSql, unpackFiles } from './source.js';

const run = promisify(execFile);
const READY_HOURS = 24;
const DONE_DAYS = 7;
export const FILES_DIR = 'imported';
const maxSqlBytes = () => parseInt(process.env.DATA_IMPORT_MAX_BYTES || String(4 * 1024 ** 3), 10);

const root = () => join(resolve(process.env.DATA_DIR || './data'), 'data-imports');
const dirOf = (id) => join(root(), id);
const wipe = (id, keep = []) => {
  const d = dirOf(id);
  if (!existsSync(d)) return;
  if (!keep.length) { rmSync(d, { recursive: true, force: true }); return; }
  for (const n of readdirSync(d)) if (!keep.includes(n)) rmSync(join(d, n), { recursive: true, force: true });
};

// Tests: the engine handles, the file copy and the provisioning.
let seam = {};
export function __setDataImportSeamForTests(s) { seam = s || {}; }

export function assertMayImport(user, app) {
  if (!isAppOwnerOrPlatformAdmin(user, app)) throw new AppError('Only the app owner or a platform admin can import data into this app.', 403, 'FORBIDDEN');
}

const tables = (db, app, env) => {
  const scope = managedDbScopeFor(db, app, env);
  return db.prepare("SELECT * FROM managed_databases WHERE app_id = ? AND tenant = ? AND engine = 'postgres'").get(app.id, scope.tenant || '') || null;
};

function get(app, id) {
  const row = typeof id === 'string' && getDb().prepare('SELECT * FROM data_imports WHERE id = ? AND app_id = ?').get(id, app.id);
  if (!row) throw new AppError('No such import. It may have expired; upload the export again.', 404, 'NOT_FOUND');
  return row;
}

const set = (id, patch) => {
  const k = Object.keys(patch);
  getDb().prepare(`UPDATE data_imports SET ${k.map((c) => `${c} = ?`).join(', ')} WHERE id = ?`).run(...k.map((c) => patch[c]), id);
};

export function view(row) {
  const report = row.report_json ? JSON.parse(row.report_json) : null;
  const result = row.result_json ? JSON.parse(row.result_json) : null;
  return {
    id: row.id, env: row.env, filename: row.filename, size_bytes: row.size_bytes, status: row.status, step: row.step,
    report, result, error: row.error, can_undo: row.can_undo === 1,
    created_at: row.created_at, finished_at: row.finished_at, expires_at: row.expires_at,
  };
}

export const getImport = (user, app, id) => { assertMayImport(user, app); return view(get(app, id)); };
export function listImports(user, app) {
  assertMayImport(user, app);
  return getDb().prepare('SELECT * FROM data_imports WHERE app_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 10').all(app.id).map(view);
}

/** What running it would touch, read now rather than when the file was read. */
async function targetOf(app, env) {
  const db = getDb();
  const row = tables(db, app, env);
  const envs = envsForRestore(app.id, { env, tenants: [managedDbScopeFor(db, app, env).tenant || ''] });
  return { envs, shared: !getSeparateSandboxDb(db, app.id), has_data: row ? await postgresHasTables(row, { ops: seam.ops }) : false };
}

function roomLeft() {
  try { const s = statfsSync(root()); return s.bavail * s.bsize; } catch { return Infinity; }
}

/** Takes over a staged upload and starts reading it. Returns at once with status 'reading'. */
export function startImport(user, app, { token, env = 'sandbox', database = 'production' } = {}) {
  assertMayImport(user, app);
  if (!['sandbox', 'production'].includes(env)) throw new AppError('env must be sandbox or production', 400, 'VALIDATION');
  if (!['production', 'development'].includes(database)) throw new AppError('database must be production or development', 400, 'VALIDATION');
  const db = getDb();
  const staged = typeof token === 'string' && db.prepare("SELECT * FROM staged_files WHERE token = ? AND user_id = ? AND pushed_at IS NULL AND expires_at > datetime('now')").get(token, user.id);
  if (!staged || !existsSync(staged.scratch_path)) throw new AppError('The uploaded file was not found or has expired. Upload it again.', 404, 'UPLOAD_NOT_FOUND');
  if (db.prepare("SELECT 1 FROM data_imports WHERE app_id = ? AND status IN ('reading', 'importing')").get(app.id)) {
    throw new AppError('An import is already running for this app. Wait for it to finish.', 409, 'IMPORT_RUNNING');
  }
  const id = randomBytes(12).toString('hex');
  mkdirSync(root(), { recursive: true, mode: 0o700 });
  mkdirSync(dirOf(id), { mode: 0o700 });
  const upload = join(dirOf(id), 'upload');
  try { renameSync(staged.scratch_path, upload); } catch { cpSync(staged.scratch_path, upload); }
  rmSync(dirname(staged.scratch_path), { recursive: true, force: true });
  db.prepare('DELETE FROM staged_files WHERE token = ?').run(token);
  // An earlier upload nobody ran is replaced by this one.
  for (const o of db.prepare("SELECT id FROM data_imports WHERE app_id = ? AND status IN ('ready', 'failed') AND can_undo = 0").all(app.id)) { wipe(o.id); db.prepare('DELETE FROM data_imports WHERE id = ?').run(o.id); }
  db.prepare(`INSERT INTO data_imports (id, app_id, user_id, env, filename, size_bytes, expires_at) VALUES (?, ?, ?, ?, ?, ?, datetime('now', '+${READY_HOURS} hours'))`)
    .run(id, app.id, user.id, env, staged.filename, statSync(upload).size);
  logAudit(user.id, app.id, 'data-import-read', { import_id: id, env, filename: staged.filename, bytes: staged.size_bytes, sha256: staged.sha256 });
  const work = read(app, id, env, database).catch((e) => {
    log.warn(`[data-import] ${app.slug}: could not read the upload: ${e.message}`);
    wipe(id);
    set(id, { status: 'failed', step: null, error: String(e.message).slice(0, 1000), finished_at: now() });
  });
  return withDone(view(get(app, id)), work);
}

// The caller answers at once; tests wait for the work.
const withDone = (v, work) => Object.defineProperty(v, 'done', { value: work, enumerable: false });

const now = () => new Date().toISOString().slice(0, 19).replace('T', ' ');

async function read(app, id, env, prefer) {
  const dir = dirOf(id);
  const upload = join(dir, 'upload');
  const found = await inspectUpload(upload, { prefer });
  const maxBytes = Math.min(maxSqlBytes(), Math.floor(roomLeft() * 0.4));
  let report = null;
  let plan = null;
  if (found.sql.length) {
    let last = 0;
    ({ plan, ...report } = await buildLoad(openSql(upload, found, maxBytes), dir, {
      maxBytes,
      onProgress: (n) => { if (n - last > 32 * 1024 ** 2) { last = n; set(id, { step: `Reading the database (${Math.round(n / 1024 ** 2)} MB)` }); } },
    }));
  }
  report = {
    ...(report || { source: 'files', tables: [], users: null }),
    database_file: found.choice, other_databases: found.others,
    files: { count: found.files.length, bytes: found.files.reduce((n, f) => n + f.rawSize, 0), csv: found.csv, sample: found.files.slice(0, 8).map((f) => f.name) },
    env_files: found.env_files,
    target: found.sql.length ? await targetOf(app, env) : { envs: [env], shared: false, has_data: false },
  };
  set(id, { status: 'ready', step: null, report_json: JSON.stringify(report), plan_json: plan ? JSON.stringify(plan) : null });
}

/** Loads it. Returns at once with status 'importing'. */
export async function runImport(user, app, id, { confirm = null, keep_passwords: keepPasswords = false, files = true } = {}) {
  assertMayImport(user, app);
  const row = get(app, id);
  if (row.status !== 'ready') throw new AppError(`This import is ${row.status}, so it cannot be started. Upload the export again.`, 409, 'NOT_READY');
  const db = getDb();
  const plan = row.plan_json ? JSON.parse(row.plan_json) : null;
  const report = JSON.parse(row.report_json);
  const target = plan ? await targetOf(app, row.env) : null;
  if (target?.has_data && confirm !== app.slug) {
    throw new AppError(`This replaces everything in the database ${target.envs.join(' and ')} ${target.envs.length > 1 ? 'use' : 'uses'} now. Pass confirm: "${app.slug}" to go ahead.`, 400, 'CONFIRM_REQUIRED');
  }
  if (restoreInProgress(app.slug)) throw new AppError('A restore of this app is running. Wait for it to finish.', 409, 'RESTORE_IN_PROGRESS');
  const checks = plan ? [checkCapability(db, { app, user, capability: 'managed_database', needed: neededEngine(db, app, 'postgres') })] : [];
  const claimed = db.prepare("UPDATE data_imports SET status = 'importing', step = 'Starting' WHERE id = ? AND status = 'ready'").run(id);
  if (claimed.changes !== 1) throw new AppError('This import has already been started.', 409, 'NOT_READY');
  recordImplicit(db, { app, user, via: 'data-import' }, checks);
  const work = load(user, app, row, { plan, report, keepPasswords, files }).catch((e) => {
    log.warn(`[data-import] ${app.slug}: import failed`);
    wipe(id);
    set(id, { status: 'failed', step: null, can_undo: 0, error: String(e.message).slice(0, 1000), finished_at: now() });
    logAudit(user.id, app.id, 'data-import', { import_id: id, env: row.env, outcome: 'failed' });
  });
  return withDone(view(get(app, id)), work);
}

// Postgres names the row it refused; the first line is what helps.
function loadError(e) {
  const m = /ERROR:\s+(.+)/.exec(e.message || '');
  const what = m ? m[1].trim() : String(e.message || '').split('\n')[0];
  const ctx = /(?:SQL statement "|CONTEXT:\s+COPY )([^\n"]{1,120})/.exec(e.message || '');
  return new AppError(`The database could not be loaded, and nothing was changed: ${what}${ctx ? ` (at: ${ctx[1]})` : ''}`, 422, 'IMPORT_FAILED');
}

async function load(user, app, row, { plan, report, keepPasswords, files }) {
  const db = getDb();
  const { id, env } = row;
  const dir = dirOf(id);
  const ops = seam.ops || null;
  const result = { tables: [], skipped: [], people: [], files: null, replaced: false };
  let canUndo = 0;

  // Files first: they are only added, so a failure here leaves the database alone.
  if (files && report.files.count) {
    set(id, { step: 'Copying files' });
    result.files = await copyFiles(app, env, dir);
  }

  if (plan) {
    set(id, { step: 'Preparing the database' });
    const scope = managedDbScopeFor(db, app, env);
    if (!tables(db, app, env)) {
      const provision = seam.provision || (await import('../managedDb.js')).provision;
      try { await provision(scope, 'postgres'); } catch (e) {
        // The engine's message can hold the generated password.
        log.error(`[data-import] provisioning for ${app.slug} failed: ${e.message}`);
        throw new AppError('The database server could not create a database for this app. A platform admin can read why in the server log.', 502, 'MANAGED_DB_ENGINE_ERROR');
      }
    }
    const target = tables(db, app, env);
    set(id, { step: 'Loading the database' });
    let out;
    try { out = await loadImported(target, loadChunks(dir, plan, { appUser: target.app_user || null, keepPasswords }), { ops }); } catch (e) { throw loadError(e); }
    Object.assign(result, parseOutput(out, plan));
    try {
      await runWithAppStopped({ app, envs: envsForRestore(app.id, { tenants: [scope.tenant || ''] }) }, async () => {
        if (await postgresHasTables(target, { ops })) {
          set(id, { step: 'Keeping a copy of the current data' });
          await dumpDatabase(target, join(dir, 'before.dump'), { ops });
          result.replaced = true; canUndo = 1;
        }
        set(id, { step: 'Switching to the imported data' });
        await swapImported(target, { ops });
      });
    } catch (e) {
      await discardImported(target, { ops });
      throw e;
    }
    result.database = { env, db_name: target.db_name, used_by: envsForRestore(app.id, { tenants: [scope.tenant || ''] }) };
  }
  wipe(id, canUndo ? ['before.dump'] : []);
  set(id, {
    status: 'done', step: null, result_json: JSON.stringify(result), can_undo: canUndo, finished_at: now(),
    expires_at: new Date(Date.now() + DONE_DAYS * 86400_000).toISOString().slice(0, 19).replace('T', ' '),
  });
  logAudit(user.id, app.id, 'data-import', {
    import_id: id, env, outcome: 'done', source: report.source, tables: result.tables.length, rows: result.tables.reduce((n, t) => n + t.rows, 0),
    people: result.people.length, files: result.files?.count || 0, replaced: result.replaced, passwords_kept: !!keepPasswords && plan?.users?.schema === 'auth',
  });
}

async function copyFiles(app, env, dir) {
  const upload = join(dir, 'upload');
  const found = await inspectUpload(upload);
  const tree = join(dir, 'files');
  mkdirSync(join(tree, FILES_DIR), { recursive: true });
  const max = Math.min(2 * 1024 ** 3, Math.floor(roomLeft() * 0.4));
  const r = await unpackFiles(upload, found.files, join(tree, FILES_DIR), max);
  await assertDataMounted(app, env);
  const data = join(resolve(process.env.DATA_DIR || './data'), 'apps', app.slug, env, 'shared', 'data');
  mkdirSync(data, { recursive: true });
  const st = statSync(data);
  const owner = st.uid ? [st.uid, st.gid] : [1000, 1000];
  const tar = join(dir, 'files.tgz');
  await run('tar', ['-C', tree, `--owner=${owner[0]}`, `--group=${owner[1]}`, '--numeric-owner', '-czf', tar, FILES_DIR], { timeout: 10 * 60_000 });
  // In a container that sees only this /data: a link the app planted leads nowhere.
  try { await (seam.extract || extractIntoLiveData)({ archive: tar, to: data }); } catch (e) {
    if (isDiskFull(e)) throw await diskFullError({ slug: app.slug, env, what: 'Copying the files' });
    log.error(`[data-import] ${app.slug}: copying files failed: ${e.message}`);
    throw new AppError('The files could not be copied into /data. A platform admin can read why in the server log.', 500, 'FILES_FAILED');
  }
  rmSync(tree, { recursive: true, force: true });
  rmSync(tar, { force: true });
  return { ...r, path: `/data/${FILES_DIR}` };
}

/** Puts the database that was replaced back. */
export async function undoImport(user, app, id, { confirm = null } = {}) {
  assertMayImport(user, app);
  const row = get(app, id);
  const file = join(dirOf(id), 'before.dump');
  if (row.can_undo !== 1 || !existsSync(file)) throw new AppError('There is no earlier data to put back for this import.', 409, 'NO_UNDO');
  if (confirm !== app.slug) throw new AppError(`This removes the imported data and anything written since. Pass confirm: "${app.slug}" to go ahead.`, 400, 'CONFIRM_REQUIRED');
  const target = tables(getDb(), app, row.env);
  const was = row.result_json ? JSON.parse(row.result_json).database?.db_name : target?.db_name;
  if (!target || target.db_name !== was) throw new AppError('This environment uses a different database now, so the earlier data was not put back.', 409, 'DATABASE_CHANGED');
  await runWithAppStopped({ app, envs: envsForRestore(app.id, { tenants: [target.tenant || ''] }) }, () => restoreDatabase(
    { appId: app.id, tenant: target.tenant || '', engine: 'postgres', expectDbName: target.db_name }, file, { ops: seam.ops || null },
  ));
  wipe(id);
  set(id, { status: 'undone', can_undo: 0 });
  logAudit(user.id, app.id, 'data-import-undo', { import_id: id, env: row.env });
  return view(get(app, id));
}

/** The imported people, by whether they have an account here and access to the app. */
function sortPeople(db, app, emails) {
  const find = db.prepare("SELECT id, email, role, active, kind FROM users WHERE lower(email) = ? AND active = 1 AND COALESCE(kind, 'human') = 'human'");
  const out = { with_access: [], can_grant: [], no_account: [] };
  for (const email of emails) {
    const u = find.get(email);
    if (!u) out.no_account.push(email);
    else if (roleForUserOnApp(u, app)) out.with_access.push(email);
    else out.can_grant.push({ id: u.id, email });
  }
  return out;
}

export function importedPeople(user, app, id) {
  assertMayImport(user, app);
  const row = get(app, id);
  const emails = row.result_json ? JSON.parse(row.result_json).people || [] : [];
  const p = sortPeople(getDb(), app, emails);
  return { total: emails.length, with_access: p.with_access.length, can_grant: p.can_grant.map((x) => x.email), no_account: p.no_account };
}

/** Gives the imported people who already have an account here the app's user role. Nobody is invited or mailed an invitation. */
export async function grantImported(user, app, id) {
  assertMayImport(user, app);
  const row = get(app, id);
  if (row.status !== 'done') throw new AppError('Import the data first.', 409, 'NOT_READY');
  const { can_grant: list } = sortPeople(getDb(), app, JSON.parse(row.result_json).people || []);
  let granted = 0;
  const failed = [];
  for (const p of list) {
    try { await applyAppRole(getDb(), user.id, app, p.id, 'user'); granted++; } catch (e) { failed.push({ email: p.email, reason: e.message }); }
  }
  logAudit(user.id, app.id, 'data-import-grant', { import_id: id, granted, failed: failed.length });
  return { granted, failed, ...importedPeople(user, app, id) };
}

export function discardImport(user, app, id) {
  assertMayImport(user, app);
  const row = get(app, id);
  if (['reading', 'importing'].includes(row.status)) throw new AppError('This import is still running.', 409, 'IMPORT_RUNNING');
  wipe(id);
  getDb().prepare('DELETE FROM data_imports WHERE id = ?').run(id);
}

/** Every few minutes: expired uploads and copies, and directories no row knows. */
export function sweepDataImports() {
  const db = getDb();
  for (const r of db.prepare("SELECT id FROM data_imports WHERE expires_at < datetime('now') AND status NOT IN ('reading', 'importing')").all()) {
    wipe(r.id);
    db.prepare('DELETE FROM data_imports WHERE id = ?').run(r.id);
  }
  if (!existsSync(root())) return;
  for (const n of readdirSync(root())) if (!db.prepare('SELECT 1 FROM data_imports WHERE id = ?').get(n)) wipe(n);
}

/** At boot: nothing is running any more. */
export function failInterruptedImports() {
  const db = getDb();
  for (const r of db.prepare("SELECT id, status FROM data_imports WHERE status IN ('reading', 'importing')").all()) {
    const kept = r.status === 'importing' && existsSync(join(dirOf(r.id), 'before.dump'));
    wipe(r.id, kept ? ['before.dump'] : []);
    db.prepare("UPDATE data_imports SET status = 'failed', step = NULL, can_undo = ?, error = ?, finished_at = datetime('now') WHERE id = ?")
      .run(kept ? 1 : 0, r.status === 'reading' ? 'AppCrane restarted while reading the file. Upload it again.' : 'AppCrane restarted during the import. Check the app\'s data before importing again.', r.id);
  }
}
