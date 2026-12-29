// Copy an app: a new app with the same code, for somebody who wants to change it
// without touching the first (v2.211.0).
//
//   Code      what production runs (else sandbox, else the tip of a Crane-hosted
//             repository), as one first commit of a new Crane-hosted repository. The
//             history stays behind, and so does every .env file.
//   Image app the same image, port, health path, command and volumes.
//   Copied    description, category, tags, icon, data classification.
//   Settings  the variables marked "not a secret" (plainSettings.js).
//   Not       data, databases, secrets (their names are returned),
//             members, custom domain, visibility, sign-in settings, schedules' history.
//
// For the app's owner and platform admins who may create apps: a copy is a read of the
// code. Nothing is deployed.

import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync } from 'fs';
import { join, resolve } from 'path';
import { AppError } from '../utils/errors.js';
import { logAudit } from '../middleware/audit.js';
import { isAppOwnerOrPlatformAdmin } from './permissions.js';
import { usesLocalRepo } from './managedRepo.js';
import { planEnv } from './uploadConversion.js';
import { plainSettings } from './plainSettings.js';
import { encrypt } from './encryption.js';

/** Why this app cannot be copied, or null. */
export function copyRefusal(db, app) {
  if (app.catalog_slug) return 'It comes from the Catalogue: add it from there again for a second one.';
  if (app.source_type === 'image') return app.image_ref ? null : 'It has no image yet.';
  if (app.source_type === 'upload' || app.source_type === 'managed_legacy') return 'Its releases are uploaded, so AppCrane has no code to copy.';
  if (usesLocalRepo(app) || liveRelease(db, app)) return null;
  return 'Nothing of it is running, so AppCrane has no code to copy. Deploy it first.';
}

const liveRelease = (db, app) => ['production', 'sandbox'].map((env) => planEnv(db, app, env, { fallback: false })).find((p) => p.releaseDir && existsSync(join(p.releaseDir, '.git'))) || null;

const dataDir = () => resolve(process.env.DATA_DIR || './data');

/** The code a copy takes (production's, else sandbox's, else the repository's tip) as one commit in `into`. */
export async function snapshotOfApp(db, app, into, message) {
  const git = await import('./localGit.js');
  const live = liveRelease(db, app);
  const snap = git.snapshotForCopySync({ source: live?.releaseDir || null, slug: app.slug, branch: app.branch || 'main', into, message });
  return { snap, from: live ? live.env : 'repository' };
}

export async function copyApp(db, user, app, { name, slug } = {}, { call } = {}) {
  if (!isAppOwnerOrPlatformAdmin(user, app)) throw new AppError('Only the app owner or a platform admin can copy an app.', 403, 'FORBIDDEN');
  const refusal = copyRefusal(db, app);
  if (refusal) throw new AppError(refusal, 409, 'NOT_COPYABLE');
  const newName = String(name ?? '').trim(); const newSlug = String(slug ?? '').trim();
  if (!newName || !newSlug) throw new AppError('A copy needs a name and an address', 400, 'VALIDATION');
  // appcrane_create_managed_app on a slug that exists means "repair it": never here.
  if (db.prepare('SELECT 1 FROM apps WHERE slug = ?').get(newSlug)) throw new AppError(`There is already an app at /${newSlug}`, 409, 'SLUG_TAKEN');

  const level = db.prepare('SELECT data_classification FROM app_intake WHERE app_id = ?').get(app.id)?.data_classification;
  const base = { name: newName, slug: newSlug, ...(app.description && { description: app.description }), intake: { purpose: `Copy of ${app.name}`, ...(level && { data_classification: level }) } };
  const create = async (tool, args) => {
    const callTool = call || (await import('./mcpTools.js')).callTool;
    try { await callTool(user, tool, args); } catch (e) { throw e instanceof AppError ? e : new AppError(e.message, e.status || 400, e.code || 'COPY_FAILED'); }
    return db.prepare('SELECT * FROM apps WHERE slug = ?').get(newSlug);
  };

  let copy; let commit = null; let from = 'image';
  if (app.source_type === 'image') {
    copy = await create('appcrane_create_app', { ...base, source_type: 'image', image_ref: app.image_ref, ...(app.container_port && { container_port: app.container_port }), ...(app.health_path && { health_path: app.health_path }) });
    db.prepare('UPDATE apps SET container_command = ?, volume_paths = ? WHERE id = ?').run(app.container_command ?? null, app.volume_paths ?? null, copy.id);
  } else {
    const git = await import('./localGit.js');
    mkdirSync(join(dataDir(), 'tmp'), { recursive: true });
    const scratch = mkdtempSync(join(dataDir(), 'tmp', 'copy-'));
    try {
      // Read before the new app exists, so a copy that cannot work leaves nothing behind.
      const taken = await snapshotOfApp(db, app, join(scratch, 'tree'), `Copied from ${app.name}`);
      const { snap } = taken; from = taken.from;
      copy = await create('appcrane_create_managed_app', base);
      commit = git.adoptSnapshotSync(copy.slug, copy.branch || 'main', snap);
      db.prepare('UPDATE apps SET last_managed_push_sha = ? WHERE id = ?').run(commit, copy.id);
    } finally { rmSync(scratch, { recursive: true, force: true }); }
  }

  db.prepare('UPDATE apps SET category = ? WHERE id = ?').run(app.category ?? null, copy.id);
  db.prepare('INSERT OR IGNORE INTO app_tags (app_id, tag) SELECT ?, tag FROM app_tags WHERE app_id = ?').run(copy.id, app.id);
  const dir = join(dataDir(), 'apps', app.slug);
  for (const f of existsSync(dir) ? readdirSync(dir).filter((n) => /^icon\.(png|jpg|webp|gif|svg)$/.test(n)) : []) copyFileSync(join(dir, f), join(dataDir(), 'apps', copy.slug, f));

  // Variables marked "not a secret" come along; the rest are named, for the owner to set.
  const put = db.prepare("INSERT INTO env_vars (app_id, env, key, value_encrypted, updated_by, not_secret, updated_at) VALUES (?, ?, ?, ?, ?, 1, datetime('now'))");
  const shown = plainSettings(app, db);
  for (const [env, vars] of Object.entries(shown)) for (const [k, v] of Object.entries(vars)) put.run(copy.id, env, k, encrypt(v), user.id);
  const copied = [...new Set(Object.values(shown).flatMap((v) => Object.keys(v)))].sort();
  const variables = db.prepare("SELECT env, key FROM env_vars WHERE app_id = ? ORDER BY key").all(app.id).filter((r) => shown[r.env]?.[r.key] === undefined).map((r) => r.key).filter((k, i, all) => all.indexOf(k) === i);
  logAudit(user.id, copy.id, 'app-copy', { from: app.slug, code_from: from, commit });
  logAudit(user.id, app.id, 'app-copied', { to: copy.slug });
  return { slug: copy.slug, name: copy.name, copied_from: app.slug, code_from: from, commit, variables_to_set: variables, ...(copied.length && { settings_copied: copied }) };
}
