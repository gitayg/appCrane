// Apps with no live production release: auto-patch fixes them in sandbox and
// stops there. Shared by the dependency worker and the runtime worker.

export const NO_PRODUCTION = 'this app has no live production release';

export function liveDeployment(db, appId, env) {
  return db.prepare(`SELECT * FROM deployments WHERE app_id = ? AND env = ? AND status = 'live' ORDER BY id DESC LIMIT 1`).get(appId, env) || null;
}

/** A production release that is live or on its way, or null: read again right before a sandbox-only run ends. */
export function productionAppeared(db, appId) {
  return db.prepare(`SELECT id, status FROM deployments WHERE app_id = ? AND env = 'production'
    AND (status = 'live' OR (status IN ('pending', 'building', 'deploying') AND started_at > datetime('now', '-30 minutes')))
    ORDER BY id DESC LIMIT 1`).get(appId) || null;
}
