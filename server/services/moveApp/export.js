// Moving one app to another AppCrane server, first half: the app as one file.
//
//   In the file   the code (a Crane-hosted repository with its history, or which
//                 image or GitHub repository it runs), /data and declared volumes of
//                 both environments, its databases, variables and secrets, stored .env
//                 files, name, description, tags, icon, screenshots, roles, people by
//                 e-mail, data classification, health check, sleep and database settings.
//   Not in it     anything that opens the app wider or belongs to this server: custom
//                 domains, sign-in exceptions, visibility, tokens and keys, connections,
//                 backups, history. The other side lists what has to be set again.
//
// App owner or platform admin, from the dashboard, having just confirmed it is them:
// this is every secret and every row the app has. The app itself is only read.

import { copyFileSync, existsSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'fs';
import { join } from 'path';
import { getDb } from '../../db.js';
import { logAudit } from '../../middleware/audit.js';
import { AppError } from '../../utils/errors.js';
import log from '../../utils/logger.js';
import { isAppOwnerOrPlatformAdmin } from '../permissions.js';
import { usesLocalRepo } from '../managedRepo.js';
import { previewOf } from '../previews/store.js';
import { decrypt } from '../encryption.js';
import { createTar, treeBytes } from '../backupFiles.js';
import { runRepoTask } from '../repoArchive.js';
import { rowsForScope, dumpDatabase } from '../managedDbBackup.js';
import { getSeparateSandboxDb, SANDBOX_TENANT } from '../sandboxDb.js';
import { assertDataMounted } from '../appDataWrite.js';
import { instanceName } from '../configArchiveGuard.js';
import { dualApprovalOn } from '../productionApproval.js';
import { getAppPolicy } from '../sleepPolicy.js';
import { listStoredEnvFiles, readStoredEnvFile } from '../envFileStore.js';
import { parseContainerCommand, parseVolumePaths } from '../containerRuntimeSpec.js';
import { screenshotFile, screenshotsOf, tagsOf } from '../launchPage.js';
import { FILE_EXT, FORMAT, newCode, packFile } from './format.js';
import { create, dataDir, dirOf, fileOf, freeSpace, now, remove, row, seam, set, shown, view, wipe, withDone } from './store.js';

export const ENVS = ['production', 'sandbox'];
const TREES = ['data', 'volumes'];
const tenantOf = (env) => (env === 'sandbox' ? SANDBOX_TENANT : '');

/** How the code travels, or null when there is nothing to take. */
export function codeKind(app) {
  if (usesLocalRepo(app)) return 'repository';
  if (app.source_type === 'image' && app.image_ref) return 'image';
  if (app.source_type === 'upload') return 'upload';
  return app.github_url ? 'github' : null;
}

/** Why this app cannot be moved, or null. */
export function moveRefusal(db, app) {
  if (previewOf(app.id, db)) return 'This is a preview of a branch. Move the app itself.';
  if (app.multitenant) return 'It keeps separate data for each of its customers, which one file cannot carry yet.';
  if (!codeKind(app)) return 'AppCrane has no code of it to take along.';
  return null;
}

function assertMayMove(user, app) {
  if (!isAppOwnerOrPlatformAdmin(user, app)) throw new AppError('Only the app owner or a platform admin can move an app to another server.', 403, 'FORBIDDEN');
}

const rowOf = (app, id) => {
  const r = typeof id === 'string' && getDb().prepare("SELECT * FROM app_moves WHERE id = ? AND app_id = ? AND direction = 'export'").get(id, app.id);
  if (!r) throw new AppError('No such export. Files are kept for a day; export the app again.', 404, 'NOT_FOUND');
  return r;
};

export function listExports(user, app) {
  assertMayMove(user, app);
  const db = getDb();
  return {
    why_not: moveRefusal(db, app),
    exports: db.prepare("SELECT * FROM app_moves WHERE app_id = ? AND direction = 'export' ORDER BY created_at DESC, rowid DESC LIMIT 5").all(app.id).map(view),
  };
}

/** Starts the export. The answer holds the transfer code: the only time it is shown. */
export function startExport(user, app) {
  assertMayMove(user, app);
  const db = getDb();
  const refusal = moveRefusal(db, app);
  if (refusal) throw new AppError(`This app cannot be moved. ${refusal}`, 409, 'NOT_MOVABLE');
  const old = db.prepare("SELECT * FROM app_moves WHERE app_id = ? AND direction = 'export'").all(app.id);
  if (old.some((r) => r.status === 'exporting')) throw new AppError('This app is being exported right now. Wait for it to finish.', 409, 'MOVE_RUNNING');
  // One file per app: an earlier one is out of date, and it holds every secret.
  for (const r of old) remove(r);
  const code = newCode();
  const r = create({ direction: 'export', appId: app.id, userId: user.id, filename: `${app.slug}-${now().slice(0, 10)}${FILE_EXT}`, status: 'exporting' });
  logAudit(user.id, app.id, 'app-move-export', { move_id: r.id, slug: app.slug, outcome: 'started' });
  const work = build(user, app, r.id, code).catch((e) => {
    log.warn(`[move-app] export of ${app.slug} failed: ${e.message}`);
    wipe(r.id);
    set(r.id, { status: 'failed', step: null, error: shown(e, 'The export did not finish. A platform admin can read why in the server log.').slice(0, 1000), finished_at: now() });
    logAudit(user.id, app.id, 'app-move-export', { move_id: r.id, outcome: 'failed' });
  });
  return withDone({ ...view(r), code }, work);
}

async function build(user, app, id, code) {
  const db = getDb();
  const dir = dirOf(id);
  const kind = codeKind(app);
  const members = [];
  const add = (name) => { members.push(name); return join(dir, name); };
  const step = (s) => set(id, { step: s });
  const shared = (env) => join(dataDir(), 'apps', app.slug, env, 'shared');

  const trees = ENVS.flatMap((env) => TREES.map((t) => ({ env, t, path: join(shared(env), t) }))).filter((x) => existsSync(x.path));
  let bytes = 0;
  for (const x of trees) { x.bytes = await treeBytes(x.path); bytes += x.bytes; }
  // The pieces and the file are on disk together for a moment.
  if (bytes * 2 > freeSpace()) throw new AppError(`This server does not have the space to build the file. It needs about ${Math.ceil(bytes * 2 / 1024 ** 3)} GB free.`, 507, 'DISK_FULL');

  const settings = readSettings(db, app, kind);
  if (kind === 'repository') {
    step('Reading the code');
    const { head } = await runRepoTask({ op: 'bundle', slug: app.slug, out: join(dir, 'repo.bundle') });
    if (existsSync(join(dir, 'repo.bundle'))) { members.push('repo.bundle'); settings.app.head = head; }
  }
  for (const x of trees) {
    if (!x.bytes && !(await hasEntries(x.path))) continue;
    step(`Copying the files of ${x.env}`);
    await assertDataMounted(app, x.env);
    await createTar(add(`${x.t}-${x.env}.tgz`), [{ cwd: x.path, paths: ['.'] }], { gzip: true });
  }
  for (const env of ENVS) {
    for (const d of rowsForScope(app.id, tenantOf(env))) {
      step(`Copying the ${env} database`);
      const name = `db-${d.engine}-${env}.dump`;
      const { bytes: size } = await dumpDatabase(d, add(name), { ops: seam.ops || null });
      settings.databases.push({ engine: d.engine, env, db_name: d.db_name, bytes: size });
    }
  }
  const icon = ['png', 'jpg', 'webp'].map((e) => join(dataDir(), 'apps', app.slug, `icon.${e}`)).find(existsSync);
  if (icon) copyFileSync(icon, add('icon.img'));
  screenshotsOf(db, app.id).slice(0, 4).forEach((s, i) => {
    try { copyFileSync(screenshotFile(db, app, s.id).path, join(dir, `shot-${i + 1}.img`)); members.push(`shot-${i + 1}.img`); settings.screenshots.push(s.caption || ''); } catch { /* the picture is gone from disk */ }
  });
  writeFileSync(add('settings.json'), JSON.stringify(settings), { mode: 0o600 });

  step('Encrypting the file');
  const part = join(dir, 'app.part');
  await packFile(dir, members, part, code);
  for (const m of members) rmSync(join(dir, m), { force: true });
  renameSync(part, fileOf(id));
  const size = statSync(fileOf(id)).size;
  const report = {
    code: kind,
    environments_with_files: [...new Set(members.map((m) => /^(?:data|volumes)-(\w+)\./.exec(m)?.[1]).filter(Boolean))],
    databases: settings.databases.map(({ engine, env }) => ({ engine, env })),
    variables: ENVS.reduce((n, e) => n + Object.keys(settings.env[e]).length, 0),
    env_files: settings.env_files.length, people: settings.people.length,
  };
  set(id, { status: 'done', step: null, size_bytes: size, report_json: JSON.stringify(report), finished_at: now() });
  logAudit(user.id, app.id, 'app-move-export', { move_id: id, outcome: 'done', bytes: size, ...report });
}

async function hasEntries(path) {
  const { readdir } = await import('fs/promises');
  return (await readdir(path)).length > 0;
}

function readSettings(db, app, kind) {
  const one = (sql) => db.prepare(sql).get(app.id) || null;
  const count = (sql) => { try { return db.prepare(sql).get(app.id).n; } catch { return 0; } };
  let limits = {};
  try { limits = JSON.parse(app.resource_limits || '{}'); } catch { /* defaults */ }
  const intake = one('SELECT data_classification, purpose, personal_data, external_integrations, access_notes FROM app_intake WHERE app_id = ?');
  const prefs = one('SELECT show_sandbox, whats_new_email FROM app_settings WHERE app_id = ?');
  const sleep = getAppPolicy(db, app.id);
  const env = { production: {}, sandbox: {} };
  for (const r of db.prepare('SELECT env, key, value_encrypted FROM env_vars WHERE app_id = ? ORDER BY env, key').all(app.id)) if (env[r.env]) env[r.env][r.key] = decrypt(r.value_encrypted);
  const roles = db.prepare('SELECT key, label, description FROM app_defined_roles WHERE app_id = ? ORDER BY key').all(app.id);
  return {
    kind: 'appcrane-app', format: FORMAT, exported_at: new Date().toISOString(), server: instanceName(), appcrane: version(),
    app: {
      name: app.name, slug: app.slug, description: app.description || null, category: app.category || null, code: kind,
      branch: app.branch || 'main', github_url: kind === 'github' ? app.github_url : null,
      image_ref: kind === 'image' ? app.image_ref : null, container_port: app.container_port, health_path: app.health_path,
      container_command: parseContainerCommand(app.container_command), volume_paths: parseVolumePaths(app.volume_paths),
      catalog_slug: app.catalog_slug || null, max_ram_mb: limits.max_ram_mb || null, max_cpu_percent: limits.max_cpu_percent || null,
      email_from_name: app.email_from_name || null, separate_sandbox_db: getSeparateSandboxDb(db, app.id),
    },
    intake, dual_approval: dualApprovalOn(db, app.id), prefs, tags: tagsOf(db, app.id), roles, screenshots: [], databases: [],
    sleep: { sandbox_idle_minutes: sleep.sandbox_idle_minutes, sandbox_schedule: sleep.sandbox_schedule, inactive_days: sleep.inactive_days },
    health: db.prepare('SELECT env, endpoint, interval_sec, fail_threshold, down_threshold, enabled FROM health_configs WHERE app_id = ?').all(app.id),
    env,
    not_secret: Object.fromEntries(ENVS.map((e) => [e, db.prepare('SELECT key FROM env_vars WHERE app_id = ? AND env = ? AND not_secret = 1').all(app.id, e).map((r) => r.key)])),
    env_files: listStoredEnvFiles(db, app.id).map((f) => ({ env: f.env, path: f.path, content: readStoredEnvFile(db, app.id, f.env, f.path).content.toString('base64') })),
    people: db.prepare(`SELECT u.email, r.app_role, (SELECT group_concat(d.key) FROM app_role_grants g JOIN app_defined_roles d ON d.id = g.role_id WHERE g.app_id = r.app_id AND g.user_id = r.user_id) AS roles
      FROM app_user_roles r JOIN users u ON u.id = r.user_id WHERE r.app_id = ? AND r.app_role IN ('owner', 'admin', 'user') AND u.active = 1 AND COALESCE(u.kind, 'human') = 'human' AND u.email IS NOT NULL ORDER BY u.email`)
      .all(app.id).map((p) => ({ email: p.email, app_role: p.app_role, roles: p.roles ? p.roles.split(',') : [] })),
    // Only that they were there: what the person has to set again on the other server.
    left_behind: {
      domains: [app.domain, ...db.prepare('SELECT domain FROM app_domain_aliases WHERE app_id = ?').all(app.id).map((d) => d.domain)].filter(Boolean),
      public: app.visibility === 'public', sign_in: app.auth_mode !== 'authenticated' || !['', '[]'].includes(app.auth_bypass_paths ?? ''),
      github_token: !!app.github_token_encrypted, service_token: !!app.service_token_hash, ports: app.ingress_type !== 'http',
      connections: count('SELECT COUNT(*) AS n FROM secret_connections WHERE app_id = ?'),
      jobs: count("SELECT COUNT(DISTINCT name) AS n FROM app_cron_jobs WHERE app_id = ? AND enabled = 1"),
    },
  };
}

const version = () => { try { return JSON.parse(readFileSync(new URL('../../../package.json', import.meta.url), 'utf8')).version; } catch { return null; } };

/** { path, filename } of a finished file, for the download. */
export function exportFile(user, app, id) {
  assertMayMove(user, app);
  const r = rowOf(app, id);
  if (r.status !== 'done' || !existsSync(fileOf(r.id))) throw new AppError('This file is not ready.', 409, 'NOT_READY');
  logAudit(user.id, app.id, 'app-move-download', { move_id: r.id, bytes: r.size_bytes });
  return { path: fileOf(r.id), filename: r.filename };
}

export function discardExport(user, app, id) {
  assertMayMove(user, app);
  remove(rowOf(app, id));
}
