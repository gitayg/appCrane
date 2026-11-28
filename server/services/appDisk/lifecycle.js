import { mkdirSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { getDb } from '../../db.js';
import { AppError } from '../../utils/errors.js';
import log from '../../utils/logger.js';
import { helperInstalled, helperJson, runHelper, helperWhy, diskBusyError, HELPER_BUSY, ENVS } from './helper.js';
import { getRow, rowsForApp, setState, saveLimits, deleteRows, autoNewEnabled, envHadDeployment } from './store.js';
import { getDiskLimits } from './limits.js';
import { takeLock, lockOf, forgetApp } from './cache.js';
import { effectiveState } from './state.js';

export const envDir = (slug, env) => resolve(join(resolve(process.env.DATA_DIR || './data'), 'apps', slug, env));
export const sharedDir = (slug, env) => join(envDir(slug, env), 'shared');

/** Take the env's disk-operation lock or throw 409 DISK_BUSY. Call before the operation's first await. */
export function lockEnv(app, env, op) {
  const release = takeLock(app.id, env, op);
  if (!release) throw diskBusyError(app, env, lockOf(app.id, env));
  return release;
}

/** Run the helper's convert with the row moving converting -> active | failed. The caller holds the lock. Throws on failure. */
export async function convertImage(app, env, sizeMb, userId = null) {
  const db = getDb();
  setState(db, app.id, env, { state: 'converting', last_error: null }, userId);
  try {
    mkdirSync(sharedDir(app.slug, env), { recursive: true });
    const out = await helperJson(['convert', app.slug, env, sizeMb]);
    const oldCopy = typeof out.old_copy === 'string' ? out.old_copy : null;
    setState(db, app.id, env, { state: 'active', image_mb: sizeMb, old_copy: oldCopy, last_error: null }, userId);
    saveLimits(db, app.id, env, { hard_mb: sizeMb }, userId);
    return { old_copy: oldCopy };
  } catch (e) {
    setState(db, app.id, env, { state: 'failed', last_error: e.message }, userId);
    throw e;
  }
}

// A pre-disk copy is dropped automatically only when nothing in it is a
// regular file, and only at the path a convert of this env leaves. Anything
// unreadable counts as holding data.
function holdsFiles(dir) {
  try {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      if (e.isFile()) return true;
      if (e.isDirectory() && holdsFiles(join(dir, e.name))) return true;
    }
    return false;
  } catch {
    return true;
  }
}

export function oldCopyIsEmpty(app, env, oldCopy) {
  if (!resolve(oldCopy).startsWith(`${envDir(app.slug, env)}/shared.pre-disk-`)) return false;
  return !holdsFiles(oldCopy);
}

export async function ensureDiskForFirstDeploy(app, env) {
  let release = null;
  try {
    const db = getDb();
    if (!autoNewEnabled(db) || !helperInstalled()) return;
    if ((getRow(db, app.id, env)?.state || 'none') !== 'none') return;
    if (envHadDeployment(db, app.id, env)) return;
    release = takeLock(app.id, env, 'convert');
    if (!release) {
      log.warn(`[app-disk] ${app.slug} ${env}: not put on a disk image before its first deploy: another disk operation (${lockOf(app.id, env)}) is running`);
      return;
    }
    const { hard_mb } = getDiskLimits(app.id, env, db);
    const { old_copy } = await convertImage(app, env, hard_mb);
    if (old_copy && oldCopyIsEmpty(app, env, old_copy)) {
      const r = await runHelper(['drop-old-copy', app.slug, env]);
      if (r.code === 0) setState(db, app.id, env, { old_copy: null });
      else log.warn(`[app-disk] ${app.slug} ${env}: could not delete the empty pre-disk copy: ${helperWhy(r)}`);
    } else if (old_copy) {
      log.info(`[app-disk] ${app.slug} ${env}: the pre-disk copy ${old_copy} holds files and is kept until a platform admin deletes it`);
    }
    log.info(`[app-disk] ${app.slug} ${env}: new environment put on a ${hard_mb} MB disk image`);
  } catch (e) {
    log.error(`[app-disk] ${app.slug} ${env}: could not put the new environment on a disk image (deploying without one): ${e.message}`);
  } finally {
    release?.();
  }
}

async function mountAgain(slug, envs, why) {
  const failed = [];
  for (const env of envs) {
    const r = await runHelper(['mount', slug, env]).catch((err) => ({ code: null, error: err.message }));
    if (r.code !== 0) {
      log.error(`[app-disk] ${slug} ${env}: could not mount the disk image again ${why}: ${helperWhy(r)}`);
      failed.push(env);
    }
  }
  return failed;
}

// Rename, step 1 (appRename.js, before the app directory moves): unmount each
// env on an image. Any failure throws, and the rename stops before anything
// moved; envs already unmounted are mounted again. Returns the envs it
// unmounted, which cancelAppRename mounts again if the move then fails.
export async function beforeAppRename(oldSlug, appId) {
  const db = getDb();
  const app = { id: appId, slug: oldSlug };
  const rows = rowsForApp(db, appId).filter((r) => r.state === 'active' || r.state === 'converting' || r.state === 'failed');
  if (!rows.length) return { unmounted: [] };
  const releases = [];
  const unmounted = [];
  try {
    for (const row of rows) releases.push(lockEnv(app, row.env, 'rename'));
    if (!helperInstalled()) {
      throw new AppError(`${oldSlug} keeps data on a disk image and the disk helper is not installed on this host, so the image cannot be unmounted for the rename. Nothing was renamed.`, 409, 'DISK_HELPER_MISSING');
    }
    for (const row of rows) {
      const state = await effectiveState(db, app, row.env);
      if (state === 'converting') {
        throw new AppError(`${oldSlug} ${row.env} was being converted to a disk image when AppCrane restarted and the disk helper's status cannot be read, so it is not known whether it is on an image. Nothing was renamed.`, 409, 'DISK_STATUS_FAILED');
      }
      if (state !== 'active') continue;
      const r = await runHelper(['umount', oldSlug, row.env]).catch((e) => ({ code: null, error: e.message }));
      if (r.code === HELPER_BUSY) throw diskBusyError(app, row.env, 'helper');
      if (r.code !== 0) {
        throw new AppError(`could not unmount the disk image of ${oldSlug} ${row.env} for the rename: ${helperWhy(r)}. Nothing was renamed.`, 409, 'DISK_UMOUNT_FAILED');
      }
      unmounted.push(row.env);
    }
  } catch (e) {
    await mountAgain(oldSlug, unmounted, 'after a refused rename');
    throw e;
  } finally {
    for (const release of releases) release();
  }
  return { unmounted };
}

// Rename, when the directory move failed after step 1 (appRename.js moved
// everything back): mount each env on an image at its old path again.
// Never throws; returns the envs that could not be mounted.
export async function cancelAppRename(oldSlug, appId) {
  const db = getDb();
  const app = { id: appId, slug: oldSlug };
  const out = { mounted: [], failed: [] };
  for (const row of rowsForApp(db, appId).filter((r) => r.state === 'active')) {
    const release = takeLock(appId, row.env, 'rename');
    try {
      if (!release) throw diskBusyError(app, row.env, lockOf(appId, row.env));
      if ((await mountAgain(oldSlug, [row.env], 'after a failed rename')).length) throw new Error('mount failed');
      out.mounted.push(row.env);
    } catch (e) {
      setState(db, appId, row.env, { last_error: `not mounted again after a failed rename: ${e.message}` });
      out.failed.push(row.env);
    } finally {
      release?.();
    }
  }
  return out;
}

// Rename, step 2 (after the directory moved): the helper re-points each image
// at the new path, then mounts it. Never throws; the envs that failed are
// returned for appRename.js to report.
export async function onAppRenamed(oldSlug, newSlug, appId) {
  const db = getDb();
  const app = { id: appId, slug: newSlug };
  const out = { renamed: [], failed: [] };
  const rows = rowsForApp(db, appId).filter((r) => r.state === 'active');
  const held = rows.map((row) => [row, takeLock(appId, row.env, 'rename')]);
  for (const [row, release] of held) {
    try {
      if (!release) throw diskBusyError(app, row.env, lockOf(appId, row.env));
      if (oldSlug !== newSlug) {
        const r = await runHelper(['rename', oldSlug, newSlug, row.env]);
        if (r.code !== 0) throw new Error(helperWhy(r));
      }
      const m = await runHelper(['mount', newSlug, row.env]);
      if (m.code !== 0) throw new Error(`moved, but not mounted: ${helperWhy(m)}`);
      out.renamed.push(row.env);
    } catch (e) {
      log.error(`[app-disk] rename ${oldSlug} -> ${newSlug} ${row.env}: ${e.message}`);
      setState(db, appId, row.env, { last_error: `rename from ${oldSlug} failed: ${e.message}` });
      out.failed.push(row.env);
    } finally {
      release?.();
    }
  }
  return out;
}

function lostReported(stdout) {
  const line = String(stdout || '').trim().split('\n').filter(Boolean).pop();
  try {
    return JSON.parse(line)?.lost === true;
  } catch {
    return false;
  }
}

// App delete (appDelete.js, before the trash move): the helper copies each
// image's data back into the plain directory and removes the image, so the
// trash keeps the data as for an app without one. Any failure throws 409
// DISK_RELEASE_FAILED and appDelete.js stops with nothing deleted. An env
// whose image file was already gone is released without data (the helper
// drops its unit and guard), audited 'disk-image-lost', and returned in
// `lost` for appDelete.js to report as disk_lost.
export async function onAppDeleted(app) {
  const db = getDb();
  const releases = [];
  const out = { released: [], lost: [] };
  try {
    for (const env of ENVS) releases.push(lockEnv(app, env, 'release'));
    for (const env of ENVS) {
      const state = await effectiveState(db, app, env);
      if (state === 'converting') {
        throw new AppError(`${app.slug} ${env} was being converted to a disk image when AppCrane restarted and the disk helper's status cannot be read, so its data may be on an image that cannot be copied out now. The app was not deleted.`, 409, 'DISK_RELEASE_FAILED');
      }
      if (state !== 'active') continue;
      if (!helperInstalled()) {
        throw new AppError(`${app.slug} ${env} keeps its data on a disk image and the disk helper is not installed on this host, so the data cannot be copied out of it. The app was not deleted.`, 409, 'DISK_RELEASE_FAILED');
      }
      const r = await runHelper(['release', app.slug, env]).catch((e) => ({ code: null, error: e.message }));
      if (r.code === HELPER_BUSY) throw diskBusyError(app, env, 'helper');
      if (r.code !== 0) {
        throw new AppError(`could not copy ${app.slug} ${env}'s data out of its disk image: ${helperWhy(r)}. The app was not deleted; the image and its data are where they were.`, 409, 'DISK_RELEASE_FAILED');
      }
      setState(db, app.id, env, { state: 'none', image_mb: null, last_error: null });
      if (lostReported(r.stdout)) {
        log.error(`[app-disk] ${app.slug} ${env}: its disk image was already gone; the env was released with no data to copy back`);
        const { logAudit } = await import('../../middleware/audit.js');
        logAudit(null, app.id, 'disk-image-lost', { env, slug: app.slug });
        out.lost.push(env);
      } else out.released.push(env);
    }
    deleteRows(db, app.id);
    forgetApp(app.id);
  } finally {
    for (const release of releases) release();
  }
  return out;
}
