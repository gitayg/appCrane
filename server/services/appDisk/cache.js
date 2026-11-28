// What the last sweep measured, and the restart holds the health checker
// honours. In memory: a restart forgets them, and the next sweep (5 minutes)
// measures again.

const measured = new Map();
const layerStops = new Map();
const locks = new Map();

const key = (appId, env) => `${appId}-${env}`;

export function noteMeasured(appId, env, m) {
  measured.set(key(appId, env), { ...(measured.get(key(appId, env)) || {}), ...m, at: Date.now() });
}

export const lastMeasured = (appId, env) => measured.get(key(appId, env)) || null;

export function forgetApp(appId) {
  for (const env of ['production', 'sandbox']) {
    measured.delete(key(appId, env));
    layerStops.delete(key(appId, env));
  }
}


export function noteLayerStop(appId, env, containerId) {
  layerStops.set(key(appId, env), String(containerId));
}

export const layerStopOf = (appId, env) => layerStops.get(key(appId, env)) || null;

export function clearLayerStop(appId, env) {
  layerStops.delete(key(appId, env));
}

// One disk operation at a time per app env (convert, grow, old-copy delete,
// rename, release). Taken synchronously, before the operation's first await.
export function takeLock(appId, env, op) {
  const k = key(appId, env);
  if (locks.has(k)) return null;
  locks.set(k, op);
  return () => { if (locks.get(k) === op) locks.delete(k); };
}

export const lockOf = (appId, env) => locks.get(key(appId, env)) || null;

export const isConverting = (appId, env) => lockOf(appId, env) === 'convert';

export function _resetCacheForTests() {
  measured.clear();
  layerStops.clear();
  locks.clear();
}
