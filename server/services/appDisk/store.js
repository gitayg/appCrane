import { getDb } from '../../db.js';

// app_disk_limits (migration 320) and the platform defaults behind it.

export const MiB = 1024 * 1024;

export const DEFAULTS = Object.freeze({
  app_disk_soft_mb: 2048,
  app_disk_hard_mb: 5120,
  app_layer_soft_mb: 2048,
  app_layer_hard_mb: 8192,
});

const setting = (db, key) => db.prepare('SELECT value FROM settings WHERE key = ?').get(key)?.value ?? null;

function positiveInt(raw) {
  if (raw == null || raw === '') return null;
  const n = Number(raw);
  return Number.isInteger(n) && n > 0 ? n : null;
}

// A soft default must stay below its hard default: the old
// app_disk_quota_mb, or a soft default that is not below the hard one (an
// imported setting skips the protected-settings check), gives way to 80% of
// the hard default.
export function platformDefaults(db = getDb()) {
  const hard = positiveInt(setting(db, 'app_disk_hard_mb')) ?? DEFAULTS.app_disk_hard_mb;
  const soft = positiveInt(setting(db, 'app_disk_soft_mb')) ?? positiveInt(setting(db, 'app_disk_quota_mb')) ?? DEFAULTS.app_disk_soft_mb;
  const layerHard = positiveInt(setting(db, 'app_layer_hard_mb')) ?? DEFAULTS.app_layer_hard_mb;
  const layerSoft = positiveInt(setting(db, 'app_layer_soft_mb')) ?? DEFAULTS.app_layer_soft_mb;
  return {
    soft_mb: soft < hard ? soft : Math.floor(hard * 0.8),
    hard_mb: hard,
    layer_soft_mb: layerSoft < layerHard ? layerSoft : Math.floor(layerHard * 0.8),
    layer_hard_mb: layerHard,
  };
}

export const defaultsView = (db = getDb()) => ({ ...platformDefaults(db), auto_new: autoNewEnabled(db) });

/** The raw stored value of a default key as a positive integer, or null. */
export const storedDefault = (db, key) => positiveInt(setting(db, key));

export function autoNewEnabled(db = getDb()) {
  const v = setting(db, 'app_disk_auto_new');
  return !['0', 'false', 'off'].includes(String(v ?? '1').trim().toLowerCase());
}

export function getRow(db, appId, env) {
  return db.prepare('SELECT * FROM app_disk_limits WHERE app_id = ? AND env = ?').get(appId, env) || null;
}

export function rowsForApp(db, appId) {
  return db.prepare('SELECT * FROM app_disk_limits WHERE app_id = ?').all(appId);
}

const LIMIT_COLS = ['soft_mb', 'hard_mb', 'layer_soft_mb', 'layer_hard_mb'];
const STATE_COLS = ['state', 'image_mb', 'old_copy', 'last_error'];

function upsert(db, appId, env, fields, userId) {
  const cols = Object.keys(fields);
  if (!cols.length) return;
  const sets = cols.map((c) => `${c} = excluded.${c}`).join(', ');
  db.prepare(`INSERT INTO app_disk_limits (app_id, env, ${cols.join(', ')}, updated_by, updated_at)
    VALUES (?, ?, ${cols.map(() => '?').join(', ')}, ?, datetime('now'))
    ON CONFLICT(app_id, env) DO UPDATE SET ${sets}, updated_by = excluded.updated_by, updated_at = excluded.updated_at`)
    .run(appId, env, ...cols.map((c) => fields[c]), userId ?? null);
}

export function saveLimits(db, appId, env, limits, userId = null) {
  const fields = {};
  for (const c of LIMIT_COLS) if (Object.hasOwn(limits, c)) fields[c] = limits[c];
  upsert(db, appId, env, fields, userId);
}

export function setState(db, appId, env, state, userId = null) {
  const fields = {};
  for (const c of STATE_COLS) if (Object.hasOwn(state, c)) fields[c] = state[c];
  upsert(db, appId, env, fields, userId);
}

export function deleteRows(db, appId) {
  db.prepare('DELETE FROM app_disk_limits WHERE app_id = ?').run(appId);
}

/** True when a deployment of the env ever reached a running container: deployer.js marks it live, and rolled_back once replaced. */
export function envHadDeployment(db, appId, env) {
  return !!db.prepare(
    "SELECT 1 FROM deployments WHERE app_id = ? AND env = ? AND status IN ('live','rolled_back') LIMIT 1",
  ).get(appId, env);
}
