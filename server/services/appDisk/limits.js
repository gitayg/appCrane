import { getDb } from '../../db.js';
import { platformDefaults, getRow } from './store.js';

const KEYS = ['soft_mb', 'hard_mb', 'layer_soft_mb', 'layer_hard_mb'];

/** The effective limits of one app env in MB; source says whether they came from the app's row, the platform defaults or both. */
export function getDiskLimits(appId, env, db = getDb()) {
  const def = platformDefaults(db);
  const row = getRow(db, appId, env);
  const out = {};
  let own = 0;
  for (const k of KEYS) {
    if (row?.[k] != null) { out[k] = row[k]; own++; } else out[k] = def[k];
  }
  out.source = own === 0 ? 'platform' : own === KEYS.length ? 'app' : 'mixed';
  return out;
}
