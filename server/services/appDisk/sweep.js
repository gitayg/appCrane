import { noteDisk } from '../appCosts.js';
import { existsSync } from 'node:fs';
import { getDb } from '../../db.js';
import log from '../../utils/logger.js';
import { deps } from './deps.js';
import { helperInstalled, helperJson, ENVS } from './helper.js';
import { getRow, setState, saveLimits, MiB } from './store.js';
import { getDiskLimits } from './limits.js';
import { sharedDir } from './lifecycle.js';
import { noteMeasured, noteLayerStop, lockOf } from './cache.js';
import { recordMeasurement } from './peaks.js';

// Every 5 minutes (healthChecker.js owns the timer). An env on a disk image is
// read from the helper's statfs (cheap); an env still on a plain directory is
// walked with du, a few at a time, as the old 15-minute quota check did. The
// writable layers come from one `docker ps -s` per sweep.

export const SWEEP_CONCURRENCY = 3;
export const NEAR_FULL = 0.95;

// Re-alert at most daily per app env and kind while it stays over. Held in
// memory on purpose: a restart re-states an unresolved condition once.
export const ALERT_COOLDOWN_MS = 24 * 60 * 60_000;
const alertedAt = new Map();

export function _resetSweepForTests() { alertedAt.clear(); }

// du exits 1 when it cannot read a subdirectory but still prints the total of
// what it read: a usable lower bound, so it is kept.
async function measureDirBytes(dir) {
  const r = await deps().run('du', ['-sk', dir], { timeout: 120_000 });
  const kb = parseInt(String(r.stdout).trim().split(/\s+/)[0], 10);
  if (Number.isFinite(kb)) return kb * 1024;
  log.warn(`[app-disk] could not measure ${dir}: ${r.error || r.stderr || `exit ${r.code}`}`);
  return null;
}

const UNITS = { B: 1, KB: 1e3, MB: 1e6, GB: 1e9, TB: 1e12, PB: 1e15 };

/** Bytes from docker's human size ("2.19GB (virtual 3.1GB)", "0B", "12.3kB"), or null. */
export function parseDockerSize(s) {
  const m = /^\s*([\d.]+)\s*([kKmMgGtTpP]?B)\b/.exec(String(s || ''));
  if (!m) return null;
  const n = Number(m[1]);
  const mult = UNITS[m[2].toUpperCase()];
  return Number.isFinite(n) && mult ? Math.round(n * mult) : null;
}

/** Map name -> { id, bytes } from `docker ps -s --format '{{.ID}}\t{{.Names}}\t{{.Size}}'`. */
export function parsePsSizes(text) {
  const out = new Map();
  for (const line of String(text || '').split('\n')) {
    const [id, name, size] = line.split('\t');
    if (!id || !name) continue;
    const bytes = parseDockerSize(size);
    if (bytes != null) out.set(name.trim(), { id: id.trim(), bytes });
  }
  return out;
}

async function layerSizes() {
  const r = await deps().run('docker', ['ps', '-s', '--format', '{{.ID}}\t{{.Names}}\t{{.Size}}'], { timeout: 120_000 });
  if (r.code !== 0) {
    log.debug(`[app-disk] writable layers not measured: ${r.missing ? 'docker is not installed' : r.stderr || r.error}`);
    return null;
  }
  return parsePsSizes(r.stdout);
}

async function alert(app, env, kind, detail) {
  const key = `${app.id}-${env}-${kind}`;
  const last = alertedAt.get(key) || 0;
  if (Date.now() - last < ALERT_COOLDOWN_MS) return false;
  alertedAt.set(key, Date.now());
  try {
    const { logAudit } = await import('../../middleware/audit.js');
    logAudit(null, app.id, kind, { env, ...detail });
  } catch (e) {
    log.warn(`[app-disk] audit write failed for ${app.slug}: ${e.message}`);
  }
  try {
    await deps().notify(app, env, kind, detail);
  } catch (e) {
    log.error(`[app-disk] ${kind} mail for ${app.slug} ${env} failed to send: ${e.message}`);
  }
  return true;
}

const clear = (app, env, kind) => alertedAt.delete(`${app.id}-${env}-${kind}`);

/** null once stopped, else why it was not (a later sweep tries again). */
async function stopForLayer(db, app, env, c) {
  const d = deps();
  const busy = (await d.recreating(app.id, env)) ? 'a restart is in progress' : await d.busy(db, app, env);
  if (busy) {
    log.warn(`[app-disk] ${app.slug} ${env} is over its writable-layer hard limit but was not stopped: ${busy}`);
    return busy;
  }
  const r = await d.run('docker', ['stop', c.id], { timeout: 30_000 });
  if (r.code !== 0) {
    log.error(`[app-disk] stopping ${app.slug} ${env} at its writable-layer hard limit failed: ${r.stderr || r.error}`);
    return `docker stop failed: ${String(r.stderr || r.error || `exit ${r.code}`).trim()}`;
  }
  noteLayerStop(app.id, env, c.id);
  return null;
}

// The image is larger than recorded when AppCrane stopped between a grow and
// its database write. The hard limit is the image's size, so it follows. The
// filesystem's own size decides, not the file's: a grow that failed half way
// leaves a longer file around an unchanged filesystem.
function followImage(db, { app, env, st, fs }) {
  const row = getRow(db, app.id, env);
  if (!st?.image_bytes || !fs || lockOf(app.id, env) || row?.state !== 'active') return false;
  const known = row.image_mb ?? row.hard_mb;
  if (known == null || fs <= known * MiB) return false;
  const mb = Math.floor(st.image_bytes / MiB);
  setState(db, app.id, env, { image_mb: mb });
  saveLimits(db, app.id, env, { hard_mb: mb });
  log.warn(`[app-disk] ${app.slug} ${env}: its disk image is ${mb} MB, not the recorded ${known} MB; the hard limit now says so`);
  return true;
}

export async function sweepOnce() {
  const db = getDb();
  const helper = helperInstalled();
  const apps = db.prepare('SELECT id, name, slug FROM apps').all();
  const targets = [];
  for (const app of apps) {
    for (const env of ENVS) {
      const image = helper && getRow(db, app.id, env)?.state === 'active';
      const dir = sharedDir(app.slug, env);
      if (image || existsSync(dir)) targets.push({ app, env, dir, image, limits: getDiskLimits(app.id, env, db) });
    }
  }

  const { mapLimit } = await import('../healthChecker.js');
  await mapLimit(targets, SWEEP_CONCURRENCY, async (t) => {
    if (!t.image) { t.used = await measureDirBytes(t.dir); return; }
    try {
      const st = await helperJson(['status', t.app.slug, t.env]);
      t.st = st;
      t.mounted = !!st.mounted;
      t.used = st.mounted ? st.used_bytes ?? null : null;
      t.fs = st.mounted && st.used_bytes != null && st.avail_bytes != null ? st.used_bytes + st.avail_bytes : null;
    } catch (e) {
      log.warn(`[app-disk] status of ${t.app.slug} ${t.env} failed: ${e.message}`);
    }
  });

  const layers = await layerSizes();

  for (const t of targets) {
    const { app, env } = t;
    if (t.image && t.mounted && followImage(db, t)) t.limits = getDiskLimits(app.id, env, db);
    const { limits } = t;
    const layer = layers?.get(`appcrane-${app.slug}-${env}`) || null;
    const reading = { used_bytes: t.used ?? null, layer_bytes: layer ? layer.bytes : null };
    noteMeasured(app.id, env, reading);
    const peaks = recordMeasurement(db, app.id, env, reading);
    if (reading.used_bytes != null) noteDisk(db, app.id, env, reading.used_bytes + (reading.layer_bytes || 0));
    if (t.image && t.mounted === false && lockOf(app.id, env)) {
      log.info(`[app-disk] ${app.slug} ${env}: its disk image is not mounted while a ${lockOf(app.id, env)} runs on it; no alert`);
    } else if (t.image && t.mounted === false) {
      log.error(`[app-disk] ${app.slug} ${env}: its disk image is not mounted`);
      await alert(app, env, 'disk-not-mounted', { image: !!t.st.image, unit: !!t.st.unit, hard_bytes: limits.hard_mb * MiB });
    } else if (t.image && t.mounted) clear(app, env, 'disk-not-mounted');

    const soft = limits.soft_mb * MiB;
    if (t.used != null && t.used >= soft) {
      await alert(app, env, 'disk-soft-limit', {
        used_bytes: t.used, soft_bytes: soft, hard_bytes: limits.hard_mb * MiB, enforced: !!(t.image && t.mounted),
        peak_used_bytes: peaks.peak_used_bytes, peak_used_at: peaks.peak_used_at,
      });
    } else if (t.used != null) clear(app, env, 'disk-soft-limit');

    if (t.image && t.fs && t.used >= t.fs * NEAR_FULL) {
      await alert(app, env, 'disk-hard-limit-near', { used_bytes: t.used, fs_bytes: t.fs, avail_bytes: t.fs - t.used, hard_bytes: limits.hard_mb * MiB, enforced: true });
    } else if (t.image && t.used != null) clear(app, env, 'disk-hard-limit-near');

    if (!layer) continue;
    const lsoft = limits.layer_soft_mb * MiB;
    const lhard = limits.layer_hard_mb * MiB;
    if (layer.bytes >= lhard) {
      const notStopped = await stopForLayer(db, app, env, layer);
      const detail = { layer_bytes: layer.bytes, layer_soft_bytes: lsoft, layer_hard_bytes: lhard };
      if (!notStopped) {
        clear(app, env, 'disk-layer-hard-limit-stop');
        await alert(app, env, 'disk-layer-hard-limit-stop', { ...detail, stopped: true });
      } else {
        await alert(app, env, 'disk-layer-hard-limit', { ...detail, stopped: false, not_stopped_because: notStopped });
      }
      continue;
    }
    clear(app, env, 'disk-layer-hard-limit');
    if (layer.bytes >= lsoft) {
      await alert(app, env, 'disk-layer-soft-limit', { layer_bytes: layer.bytes, layer_soft_bytes: lsoft, layer_hard_bytes: lhard });
    } else clear(app, env, 'disk-layer-soft-limit');
  }
  return targets.length;
}

let running = false;

/** One sweep at a time: a timer tick that lands while one runs is dropped. */
export async function runDiskSweep() {
  if (running) return;
  running = true;
  try {
    await sweepOnce();
  } finally {
    running = false;
  }
}
