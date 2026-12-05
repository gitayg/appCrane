import { statfs } from 'node:fs/promises';
import { resolve } from 'node:path';
import { getDb } from '../../db.js';
import { AppError } from '../../utils/errors.js';
import log from '../../utils/logger.js';
import { deps } from './deps.js';
import { helperInstalled, runHelper, helperWhy, diskBusyError, HELPER_BUSY, ENVS, MIN_IMAGE_MB, MAX_IMAGE_MB } from './helper.js';
import { getRow, saveLimits, setState, platformDefaults, defaultsView, MiB } from './store.js';
import { getDiskLimits } from './limits.js';
import { diskState, effectiveState } from './state.js';
import { convertImage, lockEnv } from './lifecycle.js';
import { lastMeasured } from './cache.js';

// What the /disk routes do. Each throws an AppError the route passes through.

const RANGES = Object.freeze({
  soft_mb: [1, MAX_IMAGE_MB],
  hard_mb: [MIN_IMAGE_MB, MAX_IMAGE_MB],
  layer_soft_mb: [1, MAX_IMAGE_MB],
  layer_hard_mb: [1, MAX_IMAGE_MB],
});

export function assertEnv(env) {
  if (!ENVS.includes(env)) throw new AppError('env must be production or sandbox', 400, 'VALIDATION');
}

const LIMIT_KEYS = Object.keys(RANGES);
const pickLimits = (o) => Object.fromEntries(LIMIT_KEYS.map((k) => [k, o?.[k] ?? null]));

const PAIRS = Object.freeze([['soft_mb', 'hard_mb', 'the soft limit', 'the hard limit'], ['layer_soft_mb', 'layer_hard_mb', 'the layer soft limit', 'the layer hard limit']]);

/** Why the effective limits cannot hold (a soft limit not below its hard one), or null. */
function inconsistency(limits) {
  const bad = PAIRS.filter(([s, h]) => limits[s] >= limits[h]).map(([s, h, sl, hl]) => `${sl} (${limits[s]} MB) is not below ${hl} (${limits[h]} MB)`);
  return bad.length ? `${bad.join('; ')}: the soft limit warns only once it is below the hard limit` : null;
}

const joinErrors = (...e) => e.filter(Boolean).join('; ') || null;

/** One env as GET /api/apps/:slug/disk shows it (CONTRACT-v2 EnvView). old_copy is for platform admins only. */
export async function envView(app, env, { admin = true } = {}) {
  const db = getDb();
  const row = getRow(db, app.id, env);
  const st = await diskState(app, env);
  const limits = pickLimits(getDiskLimits(app.id, env, db));
  return {
    limits,
    overrides: pickLimits(row),
    state: st.state,
    enforced: st.enforced,
    reason: st.reason,
    mounted: st.mounted,
    image_mb: st.image_mb,
    fs_bytes: st.fs_bytes,
    used_bytes: st.used_bytes,
    avail_bytes: st.avail_bytes,
    layer_bytes: st.layer_bytes,
    old_copy: admin ? st.old_copy : null,
    last_error: joinErrors(row?.last_error, inconsistency(limits)),
  };
}

export async function appView(app, user) {
  const admin = user?.role === 'platform_admin';
  const envs = {};
  for (const env of ENVS) envs[env] = await envView(app, env, { admin });
  return { slug: app.slug, helper_installed: helperInstalled(), defaults: defaultsView(), envs };
}

function parseLimits(body) {
  const out = {};
  for (const k of Object.keys(body || {})) {
    if (!Object.hasOwn(RANGES, k)) throw new AppError(`unknown field ${k}: send soft_mb, hard_mb, layer_soft_mb or layer_hard_mb`, 400, 'VALIDATION');
    const v = body[k];
    if (v === null) { out[k] = null; continue; }
    const [min, max] = RANGES[k];
    if (!Number.isInteger(v) || v < min || v > max) throw new AppError(`${k} must be a whole number of MB from ${min} to ${max}, or null for the platform default`, 400, 'VALIDATION');
    out[k] = v;
  }
  if (!Object.keys(out).length) throw new AppError('nothing to change: send soft_mb, hard_mb, layer_soft_mb or layer_hard_mb', 400, 'VALIDATION');
  return out;
}

/**
 * PUT /api/apps/:slug/disk/:env. On an env with a disk image the hard limit is
 * the image size: raising it grows the image online, lowering it is refused.
 */
export async function setEnvLimits(app, env, body, user) {
  assertEnv(env);
  const changes = parseLimits(body);
  const release = lockEnv(app, env, 'limits');
  try {
    const db = getDb();
    const def = platformDefaults(db);
    const row = getRow(db, app.id, env);
    const before = getDiskLimits(app.id, env, db);
    const active = row?.state === 'active';
    if (active && Object.hasOwn(changes, 'hard_mb') && changes.hard_mb === null) {
      throw new AppError('an env on a disk image keeps its own hard limit; send a larger number to grow it', 400, 'VALIDATION');
    }
    const pick = (k) => (Object.hasOwn(changes, k) ? changes[k] : row?.[k] ?? null) ?? def[k];
    const next = Object.fromEntries(LIMIT_KEYS.map((k) => [k, pick(k)]));
    for (const [s, h, sl, hl] of PAIRS) {
      if (!Object.hasOwn(changes, s) && !Object.hasOwn(changes, h)) continue;
      if (next[s] >= next[h]) throw new AppError(`${sl} (${next[s]} MB) must be below ${hl} (${next[h]} MB)`, 400, 'VALIDATION');
    }

    let grewTo = null;
    const imageMb = row?.image_mb ?? row?.hard_mb ?? null;
    if (active && Object.hasOwn(changes, 'hard_mb') && next.hard_mb !== imageMb) {
      if (imageMb != null && next.hard_mb < imageMb) {
        throw new AppError(`the disk image is ${imageMb} MB and cannot be shrunk; set a hard limit of at least ${imageMb} MB`, 409, 'DISK_SHRINK_UNSUPPORTED');
      }
      if (!helperInstalled()) throw new AppError('this env is on a disk image but the disk helper is not installed, so the image cannot be resized', 409, 'DISK_HELPER_MISSING');
      const r = await runHelper(['grow', app.slug, env, next.hard_mb]);
      if (r.code === HELPER_BUSY) throw diskBusyError(app, env, 'helper');
      if (r.code !== 0) throw new AppError(`growing the disk image failed: ${helperWhy(r)}`, r.code === 3 ? 409 : 502, 'DISK_GROW_FAILED');
      setState(db, app.id, env, { image_mb: next.hard_mb }, user.id);
      grewTo = next.hard_mb;
    }
    saveLimits(db, app.id, env, changes, user.id);
    const { logAudit } = await import('../../middleware/audit.js');
    logAudit(user.id, app.id, 'app-disk-limits', { env, from: before, to: getDiskLimits(app.id, env, db), set: changes, grew_to_mb: grewTo });
    return { ...(await envView(app, env)), grew_to_mb: grewTo };
  } finally {
    release();
  }
}

async function containerRunning(app, env) {
  const r = await deps().run('docker', ['inspect', '--format', '{{.State.Running}}', `appcrane-${app.slug}-${env}`], { timeout: 10_000 });
  return { exists: r.code === 0, running: r.code === 0 && r.stdout.trim() === 'true' };
}

/** POST /api/apps/:slug/disk/:env/convert. Stops the env if it runs, converts, recreates it if it ran. */
export async function convertEnv(app, env, user, ip) {
  assertEnv(env);
  const release = lockEnv(app, env, 'convert');
  try {
    const db = getDb();
    const d = deps();
    if (!helperInstalled()) throw new AppError('the disk image helper is not installed on this host (Linux only: run host hardening)', 409, 'DISK_HELPER_MISSING');
    const state = await effectiveState(db, app, env);
    if (state === 'converting') {
      throw new AppError(`${app.slug} ${env} was being converted to a disk image when AppCrane restarted, and the disk helper's status cannot be read now. Try again when it answers.`, 409, 'DISK_STATUS_FAILED');
    }
    if (state === 'active') throw new AppError(`${app.slug} ${env} is already on a disk image`, 409, 'DISK_ALREADY_ACTIVE');
    const busy = (await d.recreating(app.id, env)) ? 'a restart is in progress' : await d.busy(db, app, env);
    if (busy) throw new AppError(`Not converted: ${busy}. Try again when it has finished.`, 409, 'ENV_BUSY');

    const { hard_mb } = getDiskLimits(app.id, env, db);
    const { logAudit } = await import('../../middleware/audit.js');
    logAudit(user.id, app.id, 'app-disk-convert-start', { env, size_mb: hard_mb, ip });

    const c = await containerRunning(app, env);
    // Recreated after the convert: refused before the stop when it could not
    // be started as isolated as it is set up to be (containerIsolation.js).
    if (c.running) await (await import('../containerIsolation.js')).assertStartAllowed({ slug: app.slug, env });
    if (c.running) {
      const r = await d.run('docker', ['stop', `appcrane-${app.slug}-${env}`], { timeout: 60_000 });
      if (r.code !== 0) {
        logAudit(user.id, app.id, 'app-disk-convert', { env, ok: false, error: `stop failed: ${r.stderr || r.error}`, ip });
        throw new AppError(`could not stop ${app.slug} ${env}: ${r.stderr || r.error}`, 502, 'STOP_FAILED');
      }
    }

    let result;
    try {
      result = await convertImage(app, env, hard_mb, user.id);
    } catch (e) {
      if (c.running) await d.run('docker', ['start', `appcrane-${app.slug}-${env}`], { timeout: 60_000 });
      logAudit(user.id, app.id, 'app-disk-convert', { env, ok: false, size_mb: hard_mb, error: e.message, restarted: c.running, ip });
      if (e.helperExit === HELPER_BUSY) throw diskBusyError(app, env, 'helper');
      throw new AppError(`converting ${app.slug} ${env} to a disk image failed, its data was left where it was: ${e.message}`, e.helperExit === 3 ? 409 : 502, 'DISK_CONVERT_FAILED');
    }

    let restartError = null;
    if (c.running) {
      try {
        await d.recreate({ app, env, actor: user, reason: 'disk-convert' });
      } catch (e) {
        restartError = e.message;
        log.error(`[app-disk] ${app.slug} ${env} converted but not recreated: ${e.message}`);
      }
    }
    logAudit(user.id, app.id, 'app-disk-convert', { env, ok: true, size_mb: hard_mb, old_copy: result.old_copy, restarted: c.running && !restartError, restart_error: restartError, ip });
    return { ...(await envView(app, env)), restart_error: restartError };
  } finally {
    release();
  }
}

/** DELETE /api/apps/:slug/disk/:env/old-copy. */
export async function dropOldCopy(app, env, user, ip) {
  assertEnv(env);
  const release = lockEnv(app, env, 'old-copy');
  try {
    const db = getDb();
    const row = getRow(db, app.id, env);
    if (!row?.old_copy) throw new AppError(`${app.slug} ${env} has no copy left over from a convert`, 404, 'NO_OLD_COPY');
    if (!helperInstalled()) throw new AppError('the disk image helper is not installed on this host', 409, 'DISK_HELPER_MISSING');
    const r = await runHelper(['drop-old-copy', app.slug, env]);
    const { logAudit } = await import('../../middleware/audit.js');
    if (r.code !== 0) {
      logAudit(user.id, app.id, 'app-disk-old-copy-delete', { env, ok: false, old_copy: row.old_copy, error: helperWhy(r), ip });
      if (r.code === HELPER_BUSY) throw diskBusyError(app, env, 'helper');
      throw new AppError(`deleting the old copy failed: ${helperWhy(r)}`, 502, 'DISK_HELPER_FAILED');
    }
    setState(db, app.id, env, { old_copy: null }, user.id);
    logAudit(user.id, app.id, 'app-disk-old-copy-delete', { env, ok: true, old_copy: row.old_copy, ip });
    return envView(app, env);
  } finally {
    release();
  }
}

/** GET /api/platform/app-disks. hard_committed_bytes: the images' sizes, set against the host's free bytes (overcommit shown, not refused). */
export async function platformOverview() {
  const db = getDb();
  const apps = db.prepare('SELECT id, name, slug FROM apps ORDER BY slug').all();
  const rows = [];
  let committed = 0;
  for (const app of apps) {
    for (const env of ENVS) {
      const row = getRow(db, app.id, env);
      const limits = pickLimits(getDiskLimits(app.id, env, db));
      const m = lastMeasured(app.id, env);
      const state = row?.state || 'none';
      if (state === 'active') committed += (row.image_mb ?? limits.hard_mb) * MiB;
      rows.push({
        slug: app.slug, name: app.name, env, state, limits, overrides: pickLimits(row),
        image_mb: row?.image_mb ?? null, used_bytes: m?.used_bytes ?? null, layer_bytes: m?.layer_bytes ?? null,
        measured_at: m?.at ? new Date(m.at).toISOString() : null, last_error: joinErrors(row?.last_error, inconsistency(limits)), old_copy: row?.old_copy ?? null,
      });
    }
  }
  let host = null;
  try {
    const s = await statfs(resolve(process.env.DATA_DIR || './data'));
    host = { free_bytes: s.bavail * s.bsize, total_bytes: s.blocks * s.bsize };
  } catch (e) {
    log.warn(`[app-disk] could not read the free space of DATA_DIR: ${e.message}`);
  }
  return { helper_installed: helperInstalled(), defaults: defaultsView(db), rows, host, hard_committed_bytes: committed };
}
