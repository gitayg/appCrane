import { getDb } from '../../db.js';
import { AppError } from '../../utils/errors.js';
import log from '../../utils/logger.js';
import { deps } from './deps.js';
import { helperInstalled, helperJson, runHelper, helperWhy, diskBusyError } from './helper.js';
import { getRow, setState, saveLimits, MiB } from './store.js';
import { readPeaks } from './peaks.js';
import { lastMeasured, isConverting, layerStopOf, clearLayerStop, takeLock, lockOf } from './cache.js';

const NOT_INSTALLED = 'the disk image helper is not installed on this host (Linux only: run host hardening)';

async function statusOf(app, env) {
  try {
    return { st: await helperJson(['status', app.slug, env]) };
  } catch (e) {
    return { error: e.message };
  }
}

// A row left at 'converting' by an AppCrane restart mid-convert. Only a
// status that answers decides it: an image there makes the env 'active' (the
// image's size becomes its hard limit, as a finished convert records it), no
// image makes it 'failed'. A status that errors leaves it 'converting', so the
// start gate keeps refusing rather than starting onto the directory under it.
export async function settleInterrupted(db, app, env) {
  const { st, error } = await statusOf(app, env);
  if (!st) {
    log.warn(`[app-disk] ${app.slug} ${env}: an interrupted convert stays unsettled: ${error}`);
    return 'converting';
  }
  if (st.image) {
    const imageMb = st.image_bytes ? Math.round(st.image_bytes / MiB) : null;
    setState(db, app.id, env, { state: 'active', image_mb: imageMb, last_error: null });
    if (imageMb) saveLimits(db, app.id, env, { hard_mb: imageMb });
    return 'active';
  }
  setState(db, app.id, env, { state: 'failed', last_error: 'the convert was interrupted (AppCrane restarted while it ran)' });
  return 'failed';
}

// The state a disk operation acts on: an interrupted convert is settled, and a
// 'failed' row whose image the helper still reports counts as 'active' (and is
// recorded so). Returns 'converting' when that cannot be told.
export async function effectiveState(db, app, env) {
  const state = getRow(db, app.id, env)?.state || 'none';
  if (state === 'converting') return settleInterrupted(db, app, env);
  if (state !== 'failed' || !helperInstalled()) return state;
  const { st } = await statusOf(app, env);
  return st?.image ? settleInterrupted(db, app, env) : 'failed';
}

/** At boot: settle every row a restart left at 'converting'. */
export async function settleStaleConverts() {
  const db = getDb();
  const rows = db.prepare("SELECT d.app_id, d.env, a.slug, a.name FROM app_disk_limits d JOIN apps a ON a.id = d.app_id WHERE d.state = 'converting'").all();
  for (const r of rows) {
    const release = takeLock(r.app_id, r.env, 'settle');
    if (!release) continue;
    try {
      const state = await settleInterrupted(db, { id: r.app_id, slug: r.slug, name: r.name }, r.env);
      log.warn(`[app-disk] ${r.slug} ${r.env}: a convert interrupted by a restart was settled as ${state}`);
    } finally {
      release();
    }
  }
}

export async function diskState(app, env) {
  const db = getDb();
  const row = getRow(db, app.id, env);
  const state = row?.state || 'none';
  const m = lastMeasured(app.id, env);
  const base = {
    enforced: false, reason: null, state, mounted: null,
    image_mb: row?.image_mb ?? null, fs_bytes: null, used_bytes: m?.used_bytes ?? null, avail_bytes: null,
    layer_bytes: m?.layer_bytes ?? null, old_copy: row?.old_copy ?? null,
    ...readPeaks(db, app.id, env),
  };
  if (!helperInstalled()) {
    return { ...base, reason: state === 'active' ? `the disk image cannot be checked: ${NOT_INSTALLED}` : NOT_INSTALLED };
  }
  if (state === 'converting') {
    return { ...base, reason: lockOf(app.id, env) ? 'converting to a disk image' : 'a convert to a disk image was interrupted by an AppCrane restart; it is settled at the next start or convert' };
  }
  if (state === 'failed') return { ...base, reason: `the last convert to a disk image failed: ${row.last_error || 'unknown error'}` };
  if (state !== 'active') return { ...base, reason: 'not on a disk image: the soft limit warns, nothing stops a write' };
  const { st, error } = await statusOf(app, env);
  if (!st) return { ...base, reason: error };
  const mounted = !!st.mounted;
  return {
    ...base,
    enforced: mounted,
    reason: mounted ? null : 'the disk image is not mounted',
    mounted,
    fs_bytes: st.fs_bytes ?? null,
    used_bytes: st.used_bytes ?? base.used_bytes,
    avail_bytes: st.avail_bytes ?? null,
  };
}

export async function assertDiskReadyForStart(app, env) {
  const db = getDb();
  const state = getRow(db, app.id, env)?.state || 'none';
  if (state === 'none') return;
  const lock = lockOf(app.id, env);
  if (state === 'converting' && lock) {
    throw new AppError(`${app.slug} ${env} is being converted to a disk image. Start it again when the convert has finished.`, 409, 'DISK_CONVERTING');
  }
  if (lock === 'rename' || lock === 'release') throw diskBusyError(app, env, lock);
  if (state === 'failed' && !helperInstalled()) return;
  const now = await effectiveState(db, app, env);
  if (now === 'none' || now === 'failed') return;
  if (now === 'converting') {
    throw new AppError(`${app.slug} ${env} was being converted to a disk image when AppCrane restarted, and the disk helper's status cannot be read now, so the container was not started.`, 409, 'DISK_NOT_MOUNTED');
  }
  if (!helperInstalled()) {
    throw new AppError(`${app.slug} ${env} keeps its data on a disk image, and ${NOT_INSTALLED}, so the mount cannot be checked. The container was not started.`, 409, 'DISK_NOT_MOUNTED');
  }
  let { st, error } = await statusOf(app, env);
  if (!st?.mounted) {
    const r = await runHelper(['mount', app.slug, env]);
    if (r.code !== 0) error = `mount failed: ${helperWhy(r)}`;
    const again = await statusOf(app, env);
    st = again.st;
    error = again.error || error;
  }
  if (!st?.mounted) {
    log.error(`[app-disk] ${app.slug} ${env}: disk image not mounted, start refused${error ? ` (${error})` : ''}`);
    throw new AppError(
      `The disk image of ${app.slug} ${env} is not mounted at its data directory, so the container was not started: it would have written into the empty directory underneath.${error ? ` ${error}` : ''}`,
      409, 'DISK_NOT_MOUNTED');
  }
}

/** Why the health checker must not restart this env now, or null. */
export async function restartHoldReason(appId, env, slug) {
  if (isConverting(appId, env)) return 'it is being converted to a disk image';
  const id = layerStopOf(appId, env);
  if (!id) return null;
  const r = await deps().run('docker', ['inspect', '--format', '{{.Id}}', `appcrane-${slug}-${env}`], { timeout: 10_000 });
  const cur = r.code === 0 ? r.stdout.trim() : '';
  if (cur && (cur.startsWith(id) || id.startsWith(cur))) {
    return 'it was stopped at its writable-layer hard limit; a deploy or Restart recreates it with a fresh layer';
  }
  clearLayerStop(appId, env);
  return null;
}
