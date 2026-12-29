// Moving one app to another AppCrane server, second half: the file becomes an app here.
//
//   begin   a row to upload to, in pieces (routes/appMoves.js)
//   check   opens the file with its transfer code and reports what is in it;
//           nothing has been created yet
//   run     creates the app under the chosen name and address and puts everything
//           back. Nothing is deployed. If any step fails the app is removed again
//           and the file stays, so it can be tried once more.
//
// The file was made by somebody on another server. Every value goes through the
// same check as if a person had typed it here, the databases load as the app's own
// login, and files are unpacked in a container that sees only this app's data.
// Whoever brings it in owns it. What would open the app wider is not in the file.

import { existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'fs';
import { join } from 'path';
import { getDb } from '../../db.js';
import { logAudit } from '../../middleware/audit.js';
import { AppError } from '../../utils/errors.js';
import { slugRefusal, slugTakenRefusal } from '../../utils/slugPolicy.js';
import log from '../../utils/logger.js';
import { userHasPlatformPermission } from '../permissions.js';
import { assertMayCreateApp } from '../appLimit.js';
import { approvalRequired } from '../capabilities/store.js';
import { recordImplicit, checkCapability, neededEngine } from '../capabilities/enforce.js';
import { encrypt, decrypt } from '../encryption.js';
import { runRepoTask } from '../repoArchive.js';
import { restoreDatabase, rowsForScope } from '../managedDbBackup.js';
import { SANDBOX_TENANT, setSeparateSandboxDb } from '../sandboxDb.js';
import { extractIntoLiveData } from '../copyAppData.js';
import { isDiskFull, assertDataMounted } from '../appDataWrite.js';
import { createRole, setUserRoleKeys } from '../appDefinedRoles.js';
import { setDualApproval } from '../productionApproval.js';
import { parsePolicyBody, setAppPolicy } from '../sleepPolicy.js';
import { putStoredEnvFile } from '../envFileStore.js';
import { assertStorableValue, isSecretRef } from '../secretRefs.js';
import { validateContainerCommand, validateVolumePaths } from '../containerRuntimeSpec.js';
import { isHealthPath } from '../healthProbeTarget.js';
import { addScreenshot, imageExt, setTags, SHOT_BYTES } from '../launchPage.js';
import { applyAppRole } from '../appRoleChange.js';
import { deleteApp } from '../appDelete.js';
import { LEVELS } from '../dataClassification.js';
import { ENVS } from './export.js';
import { checkCode, FORMAT, gunzippedBytes, unpackFile } from './format.js';
import { create, dataDir, dirOf, fileOf, freeSpace, now, remove, row, seam, set, shown, view, wipe, withDone } from './store.js';

const KEY_RE = /^[A-Z_][A-Z0-9_]*$/i;
const ENGINES = ['postgres', 'mariadb', 'mongo', 'redis'];
const maxBytes = () => parseInt(process.env.APP_MOVE_MAX_BYTES || String(50 * 1024 ** 3), 10);
const files = (id) => join(dirOf(id), 'files');
const part = (id, name) => join(files(id), name);
const has = (id, name) => existsSync(part(id, name));

function assertMayBring(user) {
  if (!userHasPlatformPermission(user, 'platform.create_app')) throw new AppError('You do not have permission to create apps on this server, so you cannot bring one in.', 403, 'FORBIDDEN');
}

/** A file is seen and used only by the person who uploaded it. */
function mine(user, id) {
  assertMayBring(user);
  const r = typeof id === 'string' && getDb().prepare("SELECT * FROM app_moves WHERE id = ? AND user_id = ? AND direction = 'import'").get(id, user.id);
  if (!r) throw new AppError('No such upload. Files are kept for a day; upload it again.', 404, 'NOT_FOUND');
  return r;
}

export const getMove = (user, id) => view(mine(user, id));
export function currentMove(user) {
  assertMayBring(user);
  const r = getDb().prepare("SELECT * FROM app_moves WHERE user_id = ? AND direction = 'import' ORDER BY created_at DESC, rowid DESC LIMIT 1").get(user.id);
  return r ? view(r) : null;
}
export const discardMove = (user, id) => remove(mine(user, id));

export function beginUpload(user, { filename, size_bytes: size } = {}) {
  assertMayBring(user);
  const db = getDb();
  assertMayCreateApp(db, user);
  if (!Number.isInteger(size) || size <= 0) throw new AppError('size_bytes must be the size of the file', 400, 'VALIDATION');
  if (size > maxBytes()) throw new AppError(`The file is larger than the ${Math.floor(maxBytes() / 1024 ** 3)} GB this server takes.`, 413, 'TOO_LARGE');
  // The upload, its decrypted copy and the unpacked app.
  if (size * 3 > freeSpace()) throw new AppError('This server does not have enough free disk space for this app.', 507, 'DISK_FULL');
  for (const r of db.prepare("SELECT * FROM app_moves WHERE user_id = ? AND direction = 'import' AND status != 'done'").all(user.id)) remove(r);
  const name = String(filename || 'app').replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 200);
  return view(create({ direction: 'import', userId: user.id, filename: name, size, status: 'uploading' }));
}

/** { path, have, size } for the next piece of an upload. */
export function uploadTarget(user, id) {
  const r = mine(user, id);
  if (r.status !== 'uploading') throw new AppError('This file has already been uploaded.', 409, 'NOT_UPLOADING');
  const path = fileOf(r.id);
  return { path, have: existsSync(path) ? statSync(path).size : 0, size: r.size_bytes };
}

/** Opens the file. A wrong code is said at once and can be typed again. */
export async function startCheck(user, id, code) {
  const { path, have, size } = uploadTarget(user, id);
  if (have !== size) throw new AppError(`Only ${have} of ${size} bytes have arrived. Finish the upload first.`, 409, 'UPLOAD_INCOMPLETE');
  await checkCode(path, code);
  if (getDb().prepare("UPDATE app_moves SET status = 'reading', step = 'Opening the file', error = NULL WHERE id = ? AND status = 'uploading'").run(id).changes !== 1) throw new AppError('This file is already being read.', 409, 'NOT_UPLOADING');
  const work = open(id, code).catch((e) => {
    log.warn(`[move-app] could not read ${id}: ${e.message}`);
    wipe(id);
    set(id, { status: 'failed', step: null, error: shown(e, 'The file could not be read. A platform admin can read why in the server log.').slice(0, 1000), finished_at: now() });
  });
  return withDone(view(row(id)), work);
}

async function open(id, code) {
  const tar = join(dirOf(id), 'plain.tar');
  const names = await unpackFile(fileOf(id), tar, files(id), code);
  rmSync(tar, { force: true });
  rmSync(fileOf(id), { force: true });
  const s = parseSettings(readFileSync(part(id, 'settings.json'), 'utf8'), names);
  // Every secret of the app: from here on under this server's own key.
  writeFileSync(join(dirOf(id), 'settings.enc'), encrypt(JSON.stringify(s)), { mode: 0o600 });
  rmSync(part(id, 'settings.json'), { force: true });
  set(id, { step: 'Checking the files' });
  let bytes = 0;
  for (const n of names.filter((x) => x.endsWith('.tgz'))) bytes += await gunzippedBytes(part(id, n), freeSpace() * 0.8 - bytes);
  set(id, { status: 'ready', step: null, report_json: JSON.stringify(reportOf(s, names, bytes, row(id).user_id)) });
}

const bad = (what) => new AppError(`This app file has ${what} that AppCrane does not accept. Nothing was created.`, 422, 'BAD_APP_FILE');
const str = (v, max) => (typeof v === 'string' && v.trim() ? v.trim().slice(0, max) : null);
const arr = (v) => (Array.isArray(v) ? v : []);
const obj = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : {});

/** The settings, rebuilt from known fields only. */
export function parseSettings(text, names) {
  let s;
  try { s = JSON.parse(text); } catch { throw bad('settings'); }
  if (obj(s).kind !== 'appcrane-app') throw bad('settings');
  if (s.format !== FORMAT) throw new AppError('This file was made by a newer AppCrane. Update this server first.', 422, 'NEWER_FORMAT');
  const a = obj(s.app);
  if (!['repository', 'image', 'github', 'upload'].includes(a.code) || !str(a.name, 100) || !str(a.slug, 100)) throw bad('settings');
  if (a.head !== undefined && !/^refs\/heads\/(?!-)[A-Za-z0-9._/-]{1,200}$/.test(a.head)) throw bad('a branch name');
  if ((a.head !== undefined) !== names.includes('repo.bundle') || (a.head && a.code !== 'repository')) throw bad('code');
  let command; let volumes;
  try { command = validateContainerCommand(a.container_command ?? null); volumes = validateVolumePaths(a.volume_paths ?? []); } catch { throw bad('a start command or volume'); }
  const env = {};
  for (const e of ENVS) {
    env[e] = {};
    for (const [k, v] of Object.entries(obj(obj(s.env)[e]))) {
      if (!KEY_RE.test(k) || typeof v !== 'string') throw bad('a variable name');
      env[e][k] = v;
    }
  }
  const databases = arr(s.databases).map((d) => ({ engine: d?.engine, env: d?.env, db_name: d?.db_name }));
  for (const d of databases) {
    if (!ENGINES.includes(d.engine) || !ENVS.includes(d.env) || !/^[a-z][a-z0-9_]{0,62}$/.test(String(d.db_name)) || !names.includes(`db-${d.engine}-${d.env}.dump`)) throw bad('a database');
  }
  if (new Set(databases.map((d) => `${d.engine} ${d.env}`)).size !== names.filter((n) => n.startsWith('db-')).length) throw bad('a database');
  const left = obj(s.left_behind);
  return {
    exported_at: str(s.exported_at, 40), server: str(s.server, 253), appcrane: str(s.appcrane, 20),
    app: {
      name: str(a.name, 100), slug: str(a.slug, 100), description: str(a.description, 2000), category: str(a.category, 100), code: a.code, head: a.head || null,
      branch: str(a.branch, 200) || 'main', github_url: str(a.github_url, 300), image_ref: str(a.image_ref, 500),
      container_port: Number.isInteger(a.container_port) ? a.container_port : null, health_path: str(a.health_path, 300),
      container_command: command, volume_paths: volumes, catalog_slug: str(a.catalog_slug, 100),
      max_ram_mb: inRange(a.max_ram_mb, 64, 16384), max_cpu_percent: inRange(a.max_cpu_percent, 5, 800),
      email_from_name: str(a.email_from_name, 100), separate_sandbox_db: a.separate_sandbox_db === true || databases.some((d) => d.env === 'sandbox'),
    },
    intake: obj(s.intake), dual_approval: s.dual_approval === true, prefs: obj(s.prefs), tags: arr(s.tags).filter((t) => typeof t === 'string'),
    roles: arr(s.roles).map(obj), screenshots: arr(s.screenshots).map((c) => str(c, 140) || ''), sleep: obj(s.sleep), health: arr(s.health).map(obj), env, databases,
    not_secret: Object.fromEntries(ENVS.map((e) => [e, arr(obj(s.not_secret)[e]).filter((k) => typeof k === 'string')])),
    env_files: arr(s.env_files).map(obj).filter((f) => ENVS.includes(f.env) && typeof f.path === 'string' && typeof f.content === 'string'),
    people: arr(s.people).map(obj).filter((p) => str(p.email, 320)).map((p) => ({ email: p.email.trim().toLowerCase(), app_role: ['owner', 'admin'].includes(p.app_role) ? 'admin' : 'user', roles: arr(p.roles).filter((k) => typeof k === 'string') })),
    left_behind: {
      domains: arr(left.domains).map((d) => str(d, 253)).filter(Boolean), connections: Number(left.connections) || 0, jobs: Number(left.jobs) || 0,
      ...Object.fromEntries(['public', 'sign_in', 'github_token', 'service_token', 'ports'].map((k) => [k, left[k] === true])),
    },
  };
}
const inRange = (v, lo, hi) => (Number.isFinite(v) && v >= lo && v <= hi ? Math.round(v) : null);

function reportOf(s, names, bytes, userId) {
  const db = getDb();
  return {
    name: s.app.name, slug: s.app.slug, slug_taken: !!slugTakenRefusal(db, s.app.slug),
    server: s.server, exported_at: s.exported_at, appcrane: s.appcrane, code: s.app.code,
    source: s.app.code === 'image' ? s.app.image_ref : s.app.code === 'github' ? s.app.github_url : null,
    files: { bytes, environments: ENVS.filter((e) => names.includes(`data-${e}.tgz`) || names.includes(`volumes-${e}.tgz`)) },
    databases: s.databases.map(({ engine, env }) => ({ engine, env })), separate_sandbox_db: s.app.separate_sandbox_db,
    variables: ENVS.reduce((n, e) => n + Object.keys(s.env[e]).length, 0), env_files: s.env_files.length,
    people: { total: s.people.length, known_here: s.people.filter((p) => { const u = accountOf(db, p.email); return u && u.id !== userId; }).length },
  };
}

const accountOf = (db, email) => db.prepare("SELECT id FROM users WHERE lower(email) = ? AND active = 1 AND COALESCE(kind, 'human') = 'human'").get(email) || null;

/** Creates the app. Returns at once with status 'importing'. */
export async function runMove(user, id, { name, slug, people = false } = {}) {
  const r = mine(user, id);
  if (r.status !== 'ready') throw new AppError(`This file is ${r.status}, so it cannot be brought in now.`, 409, 'NOT_READY');
  const db = getDb();
  const s = JSON.parse(decrypt(readFileSync(join(dirOf(id), 'settings.enc'), 'utf8')));
  s.app.name = str(name, 100) || s.app.name;
  s.app.slug = String(slug ?? s.app.slug).trim();
  const refusal = slugRefusal(s.app.slug, user) || slugTakenRefusal(db, s.app.slug);
  if (refusal) throw new AppError(refusal, 409, 'SLUG_TAKEN');
  assertMayCreateApp(db, user);
  if (s.databases.length && user.role !== 'platform_admin' && approvalRequired(db, 'managed_database')) {
    throw new AppError('On this server a platform admin decides which apps get a database, and this app has one. Ask a platform admin to bring it in; they can make you its owner afterwards.', 403, 'APPROVAL_REQUIRED');
  }
  if (db.prepare("UPDATE app_moves SET status = 'importing', step = 'Starting', error = NULL WHERE id = ? AND status = 'ready'").run(id).changes !== 1) throw new AppError('This has already been started.', 409, 'NOT_READY');
  const work = bring(user, id, s, people === true).catch((e) => {
    log.warn(`[move-app] bringing in ${s.app.slug} failed: ${e.message}`);
    set(id, { status: 'ready', step: null, app_id: null, error: shown(e, 'The app could not be brought in. A platform admin can read why in the server log.').slice(0, 1000) });
    logAudit(user.id, null, 'app-move-import', { move_id: id, slug: s.app.slug, from: s.server, outcome: 'failed' });
  });
  return withDone(view(row(id)), work);
}

async function bring(user, id, s, withPeople) {
  const db = getDb();
  const step = (t) => set(id, { step: t });
  let stage = null; let app = null; let head = null; let before = Infinity;
  try {
    if (s.app.head) {
      // Verified before the app exists: a bundle git refuses leaves nothing behind.
      step('Checking the code');
      stage = await runRepoTask({ op: 'new-stage' });
      try { head = (await runRepoTask({ op: 'stage', stageDir: stage, slug: s.app.slug, head: s.app.head, bundlePath: part(id, 'repo.bundle') })).headSha; } catch (e) {
        log.warn(`[move-app] ${s.app.slug}: ${e.message}`);
        throw new AppError('The code in this file is damaged. Export the app again.', 422, 'BAD_CODE_BUNDLE');
      }
    }
    step('Creating the app');
    // Asked again: creating at an address that is taken means "repair that app".
    const taken = slugTakenRefusal(db, s.app.slug);
    if (taken) throw new AppError(taken, 409, 'SLUG_TAKEN');
    before = db.prepare('SELECT COALESCE(MAX(id), 0) AS n FROM apps').get().n;
    app = await createIt(user, s, before);
    set(id, { app_id: app.id });
    if (stage) {
      const aside = join(dirOf(id), 'replaced');
      mkdirSync(aside, { mode: 0o700 });
      await runRepoTask({ op: 'install', stageDir: stage, slugs: [app.slug], preDir: aside });
      rmSync(aside, { recursive: true, force: true });
      db.prepare('UPDATE apps SET last_managed_push_sha = ? WHERE id = ?').run(head, app.id);
    }
    const todo = applySettings(db, user, app, id, s);
    for (const env of ENVS) {
      for (const tree of ['data', 'volumes']) if (has(id, `${tree}-${env}.tgz`)) { step(`Copying the files of ${env}`); await putFiles(app, env, tree, part(id, `${tree}-${env}.tgz`)); }
    }
    for (const d of s.databases) { step(`Loading the ${d.env} database`); await putDatabase(user, app, d, part(id, `db-${d.engine}-${d.env}.dump`)); }
    const people = withPeople ? await addPeople(db, user, app, s) : null;
    const result = { slug: app.slug, name: app.name, code: s.app.code, commit: head, people, todo };
    wipe(id);
    set(id, { status: 'done', step: null, result_json: JSON.stringify(result), finished_at: now() });
    logAudit(user.id, app.id, 'app-move-import', { move_id: id, slug: app.slug, from: s.server, from_slug: s.app.slug, outcome: 'done', databases: s.databases.length, variables: ENVS.reduce((n, e) => n + Object.keys(s.env[e]).length, 0), people: people?.added ?? 0 });
  } catch (e) {
    const made = app || db.prepare('SELECT * FROM apps WHERE slug = ? AND created_by = ? AND id > ?').get(s.app.slug, user.id, Number.isFinite(before) ? before : Number.MAX_SAFE_INTEGER);
    if (made) {
      // Before the delete, or the row (and with it the file) goes with the app.
      set(id, { app_id: null });
      try { await deleteApp(made); } catch (d) {
        log.error(`[move-app] ${made.slug} was left incomplete: ${d.message}`);
        throw new AppError(`${shown(e, 'The app could not be brought in.')} An incomplete ${made.slug} was left: delete it before you try again.`, 500, 'MOVE_INCOMPLETE');
      }
    }
    throw e;
  } finally {
    if (stage) rmSync(stage, { recursive: true, force: true });
  }
}

async function createIt(user, s, before) {
  const a = s.app; const i = s.intake;
  const level = LEVELS.includes(i.data_classification) ? i.data_classification : null;
  const base = {
    name: a.name, slug: a.slug, ...(a.description && { description: a.description }),
    // Only a platform admin sets these; anybody else gets them on the to-do list.
    ...(user.role === 'platform_admin' && a.max_ram_mb && { max_ram_mb: a.max_ram_mb }), ...(user.role === 'platform_admin' && a.max_cpu_percent && { max_cpu_percent: a.max_cpu_percent }),
    intake: {
      purpose: str(i.purpose, 2000) || `Moved from ${s.server || 'another server'}`, ...(level && { data_classification: level }), personal_data: i.personal_data === 1 || i.personal_data === true,
      ...(str(i.external_integrations, 2000) && { external_integrations: str(i.external_integrations, 2000) }), ...(str(i.access_notes, 2000) && { access: str(i.access_notes, 2000) }),
    },
  };
  const [tool, args] = a.code === 'repository' ? ['appcrane_create_managed_app', { ...base, branch: a.branch }]
    : ['appcrane_create_app', {
      ...base, source_type: a.code,
      ...(a.code === 'github' && { github_url: a.github_url, branch: a.branch }), ...(a.code === 'image' && { image_ref: a.image_ref }),
      ...(a.container_port && a.code === 'image' && { container_port: a.container_port }), ...(a.health_path && a.code === 'image' && { health_path: a.health_path }),
    }];
  const callTool = seam.call || (await import('../mcpTools.js')).callTool;
  try { await callTool(user, tool, args); } catch (e) { throw e instanceof AppError ? e : new AppError(e.message, e.status || 400, e.code || 'MOVE_FAILED'); }
  const made = getDb().prepare('SELECT * FROM apps WHERE slug = ? AND created_by = ? AND id > ?').get(a.slug, user.id, before);
  if (!made) throw new AppError(`There is already an app at /${a.slug}. Choose another address.`, 409, 'SLUG_TAKEN');
  return made;
}

/** Everything that is a row. Returns what the person still has to do. */
function applySettings(db, user, app, id, s) {
  const a = s.app; const left = s.left_behind; const todo = [];
  const attempt = (what, fn) => { try { fn(); } catch (e) { log.warn(`[move-app] ${app.slug}: ${what}: ${e.message}`); todo.push(`Set again: ${what}.`); } };
  db.prepare('UPDATE apps SET category = ?, container_command = ?, volume_paths = ?, email_from_name = ? WHERE id = ?')
    .run(a.category, a.container_command ? JSON.stringify(a.container_command) : null, a.volume_paths.length ? JSON.stringify(a.volume_paths) : null, a.email_from_name, app.id);
  if (a.separate_sandbox_db) setSeparateSandboxDb(db, app.id, true);
  const flag = (v) => (v === 0 || v === false ? 0 : 1);
  db.prepare('INSERT INTO app_settings (app_id, show_sandbox, whats_new_email) VALUES (?, ?, ?) ON CONFLICT(app_id) DO UPDATE SET show_sandbox = excluded.show_sandbox, whats_new_email = excluded.whats_new_email')
    .run(app.id, flag(s.prefs.show_sandbox), flag(s.prefs.whats_new_email));
  if (s.dual_approval) setDualApproval(db, app, true, user);
  attempt('the tags', () => setTags(db, app, s.tags));
  for (const r of s.roles) attempt(`the role ${str(r.key, 60)}`, () => createRole(app.id, r, user.id));
  attempt('when the app sleeps', () => setAppPolicy(db, app.id, parsePolicyBody({ sandbox_idle_minutes: s.sleep.sandbox_idle_minutes ?? null, sandbox_schedule: s.sleep.sandbox_schedule ?? null, inactive_days: s.sleep.inactive_days ?? null }, { allowNull: true }), user.id));
  for (const h of s.health) {
    if (!ENVS.includes(h.env) || !isHealthPath(h.endpoint)) continue;
    db.prepare('UPDATE health_configs SET endpoint = ?, interval_sec = ?, fail_threshold = ?, down_threshold = ?, enabled = ? WHERE app_id = ? AND env = ?')
      .run(h.endpoint, inRange(h.interval_sec, 10, 86400) || 30, inRange(h.fail_threshold, 1, 100) || 3, inRange(h.down_threshold, 1, 100) || 5, flag(h.enabled), app.id, h.env);
  }

  const put = db.prepare("INSERT INTO env_vars (app_id, env, key, value_encrypted, updated_by, not_secret, updated_at) VALUES (?, ?, ?, ?, ?, ?, datetime('now'))");
  const outside = new Set(); const old = new Set();
  for (const env of ENVS) {
    for (const [k, v] of Object.entries(s.env[env])) {
      if (isSecretRef(v)) { try { assertStorableValue(v, { app }); } catch { outside.add(k); continue; } }
      put.run(app.id, env, k, encrypt(v), user.id, s.not_secret[env].includes(k) ? 1 : 0);
      if ([s.server, ...left.domains].some((d) => d && d.includes('.') && v.toLowerCase().includes(d.toLowerCase()))) old.add(k);
    }
  }
  for (const f of s.env_files) attempt(`the file ${f.path.slice(0, 200)} (${f.env})`, () => putStoredEnvFile(db, app.id, f.env, f.path, Buffer.from(f.content, 'base64')));

  if (has(id, 'icon.img') && statSync(part(id, 'icon.img')).size <= SHOT_BYTES) {
    const buf = readFileSync(part(id, 'icon.img')); const ext = imageExt(buf);
    if (ext) { mkdirSync(join(dataDir(), 'apps', app.slug), { recursive: true }); writeFileSync(join(dataDir(), 'apps', app.slug, `icon.${ext}`), buf); }
  }
  s.screenshots.slice(0, 4).forEach((caption, i) => { const f = `shot-${i + 1}.img`; if (has(id, f)) attempt('a screenshot', () => addScreenshot(db, app, user, readFileSync(part(id, f)), caption)); });
  if (a.catalog_slug && a.catalog_slug !== 'constructor' && /^[a-z0-9][a-z0-9-]{0,63}$/.test(a.catalog_slug)) db.prepare('UPDATE apps SET catalog_slug = ? WHERE id = ?').run(a.catalog_slug, app.id);

  if (a.code === 'upload') todo.push('Upload the release again: AppCrane has no code for an app whose releases are uploaded.');
  if (a.code === 'github' && left.github_token) todo.push('Add a GitHub token, if the repository is private.');
  if (outside.size) todo.push(`Set these variables: ${[...outside].sort().join(', ')}. They point to a secret store this server does not use.`);
  if (old.size) todo.push(`Look at these variables, they mention the old address: ${[...old].sort().join(', ')}.`);
  if (left.connections) todo.push(`Set up ${left.connections === 1 ? 'its connection' : `its ${left.connections} connections`} to other services again.`);
  if (left.service_token) todo.push('Make a new service token, if something outside calls this app with one.');
  if (left.sign_in) todo.push('Set the sign-in options again: every page asks people to sign in now.');
  if (left.public) todo.push('Set who can see the app again: it starts out private.');
  if (left.ports) todo.push('Open its network ports again.');
  if ((a.max_ram_mb || 512) > 512 && user.role !== 'platform_admin') todo.push(`Ask a platform admin for ${a.max_ram_mb} MB of memory; it has 512 MB now.`);
  if (left.jobs) todo.push(`Stop the old app before you deploy this one to production, or ${left.jobs === 1 ? 'its scheduled job runs' : `its ${left.jobs} scheduled jobs run`} on both servers.`);
  if (left.domains.length) todo.push(`Add the custom address ${left.domains.join(', ')} here once this app works, and point its DNS to this server.`);
  return todo;
}

async function putFiles(app, env, tree, archive) {
  await assertDataMounted(app, env);
  const to = join(dataDir(), 'apps', app.slug, env, 'shared', tree);
  mkdirSync(to, { recursive: true });
  try { await (seam.extract || extractIntoLiveData)({ archive, to }); } catch (e) {
    log.error(`[move-app] ${app.slug}: copying files failed: ${e.message}`);
    throw isDiskFull(e) ? new AppError('This server ran out of disk space while copying the app\'s files.', 507, 'DISK_FULL')
      : new AppError('The app\'s files could not be copied. A platform admin can read why in the server log.', 500, 'FILES_FAILED');
  }
}

async function putDatabase(user, app, d, file) {
  const db = getDb();
  const tenant = d.env === 'sandbox' ? SANDBOX_TENANT : null;
  const check = checkCapability(db, { app, user, capability: 'managed_database', needed: neededEngine(db, app, d.engine) });
  recordImplicit(db, { app, user, via: 'app-move' }, [check]);
  try {
    const provision = seam.provision || (await import('../managedDb.js')).provision;
    await provision({ appId: app.id, tenant }, d.engine);
    const target = rowsForScope(app.id, tenant).find((x) => x.engine === d.engine);
    await restoreDatabase({ appId: app.id, tenant: tenant || '', engine: d.engine, expectDbName: target.db_name, from: d.db_name }, file, { ops: seam.ops || null });
  } catch (e) {
    // The engine's message can hold the generated password.
    log.error(`[move-app] ${app.slug}: ${d.engine} ${d.env}: ${e.message}`);
    const why = /ERROR:\s+([^\n]{1,300})/.exec(e.message || '')?.[1];
    throw new AppError(`The ${d.env} database could not be loaded${why ? `: ${why}` : '. A platform admin can read why in the server log.'}`, 422, 'DATABASE_FAILED');
  }
}

/** People who already have an account here. Nobody is invited, and nobody but the importer becomes an owner. */
async function addPeople(db, user, app, s) {
  let added = 0; const missing = [];
  const keys = new Set(db.prepare('SELECT key FROM app_defined_roles WHERE app_id = ?').all(app.id).map((r) => r.key));
  for (const p of s.people) {
    const u = accountOf(db, p.email);
    if (!u) { missing.push(p.email); continue; }
    try {
      if (u.id !== user.id) { await applyAppRole(db, user.id, app, u.id, p.app_role); added++; }
      const roles = p.roles.filter((k) => keys.has(k));
      if (roles.length) setUserRoleKeys(app.id, u.id, roles, user.id);
    } catch (e) { log.warn(`[move-app] ${app.slug}: a person was not added: ${e.message}`); missing.push(p.email); }
  }
  return { added, missing };
}
