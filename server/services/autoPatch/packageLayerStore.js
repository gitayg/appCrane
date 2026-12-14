// Where an OS-package layer lives between deploys (migration 339).
//
// A layer is a row in image_package_layers keyed by the base image's digest,
// plus a local image tag. deployments.image_ref keeps recording the registry
// digest the layer sits on (provenance); deployments.package_layer_id records
// the layer the container was started from. So:
//   - rollback, promote and container recovery pass the deployment's own
//     package_layer_id (null included), and start exactly what that deployment
//     ran;
//   - a plain redeploy (no layer named) gets the app's active layer for the
//     digest the tag resolves to; a tag that moved resolves to another digest,
//     and no layer is applied to it;
//   - a named layer whose base digest is not the digest being deployed is
//     refused, never applied;
//   - a layer whose image is gone from this host (pruned, restored onto a new
//     host) is rebuilt from base_ref and packages_json, and the deploy fails
//     when it cannot be, rather than starting the base without it.

import { getDb } from '../../db.js';
import log from '../../utils/logger.js';

const digestOf = (ref) => { const at = String(ref || '').indexOf('@'); return at >= 0 ? String(ref).slice(at + 1) : null; };
const parse = (s, fb) => { try { return s ? JSON.parse(s) : fb; } catch { return fb; } };

const defaults = {
  imageId: async (ref) => {
    const { execFile } = await import('child_process');
    return new Promise((res) => execFile('docker', ['image', 'inspect', '--format', '{{.Id}}', ref], { timeout: 60_000 },
      (err, out) => res(err ? null : String(out).trim() || null)));
  },
  build: async (a) => (await import('./packageLayer.js')).buildPackageLayer(a),
};
let testDeps = null;
/** Test seam. */
export function _setLayerStoreDepsForTests(d) { testDeps = d; }
const dep = () => ({ ...defaults, ...(testDeps || {}) });

export function layerById(db, id) {
  return id ? db.prepare('SELECT * FROM image_package_layers WHERE id = ?').get(id) || null : null;
}

/** The layer a plain deploy of `baseRef` gets: the newest active one for that digest. */
export function activeLayerFor(db, appId, baseRef) {
  const digest = digestOf(baseRef);
  if (!digest) return null;
  return db.prepare("SELECT * FROM image_package_layers WHERE app_id = ? AND base_digest = ? AND status = 'active' ORDER BY id DESC LIMIT 1")
    .get(appId, digest) || null;
}

export function recordCandidate(db, { appId, runId, baseRef, distro, packages, layerKey }) {
  const id = db.prepare(`INSERT INTO image_package_layers (app_id, run_id, base_ref, base_digest, distro, packages_json, layer_key, status)
    VALUES (?, ?, ?, ?, ?, ?, ?, 'candidate')`).run(appId, runId ?? null, baseRef, digestOf(baseRef), distro, JSON.stringify(packages), layerKey).lastInsertRowid;
  return layerById(db, Number(id));
}

export function recordBuilt(db, id, { layerRef, imageId, versions }) {
  db.prepare("UPDATE image_package_layers SET layer_ref = ?, image_id = ?, versions_json = ?, built_at = datetime('now') WHERE id = ?")
    .run(layerRef, imageId, JSON.stringify(versions || {}), id);
}

/** The run applied the layer: it becomes the one plain deploys of its digest get, and earlier ones for that digest retire. */
export function activate(db, id) {
  const row = layerById(db, id);
  if (!row) return;
  db.prepare("UPDATE image_package_layers SET status = 'retired', reason = ? WHERE app_id = ? AND base_digest = ? AND status = 'active' AND id != ?")
    .run(`replaced by layer #${id}`, row.app_id, row.base_digest, id);
  db.prepare("UPDATE image_package_layers SET status = 'active', reason = NULL WHERE id = ?").run(id);
}

export function retire(db, id, reason) {
  if (id) db.prepare("UPDATE image_package_layers SET status = 'retired', reason = ? WHERE id = ? AND status != 'retired'").run(reason, id);
}

/** The app moved to another base: its active layers for other digests stop applying to plain deploys. */
export function retireOtherBases(db, appId, baseRef, reason) {
  const digest = digestOf(baseRef);
  if (!digest) return 0;
  return db.prepare("UPDATE image_package_layers SET status = 'retired', reason = ? WHERE app_id = ? AND base_digest != ? AND status = 'active'")
    .run(reason, appId, digest).changes;
}

/**
 * Called by deployApp for an image app once the base digest is known.
 * `requested`: undefined = plain deploy (active layer for the digest, if any);
 * null = no layer (the deployment being restored ran none); a number = that
 * layer, which must sit on this digest.
 * Returns { layer: row|null, image: ref to start|null }. Throws when a layer
 * applies and cannot be started.
 */
export async function resolveDeployLayer({ db = getDb(), app, baseRef, requested, appendLog = () => {} }) {
  const d = dep();
  let layer = null;
  if (requested === null) return { layer: null, image: null };
  if (requested === undefined) {
    layer = activeLayerFor(db, app.id, baseRef);
    if (!layer) return { layer: null, image: null };
  } else {
    layer = layerById(db, Number(requested));
    if (!layer || layer.app_id !== app.id) throw new Error(`package layer #${requested} does not belong to ${app.slug}`);
  }
  const digest = digestOf(baseRef);
  if (layer.base_digest !== digest) {
    throw new Error(`package layer #${layer.id} was built on ${layer.base_digest}, not on ${digest || baseRef}; it is never applied to another base`);
  }
  const present = layer.layer_ref ? await d.imageId(layer.layer_ref) : null;
  if (present && present === layer.image_id) {
    appendLog(`Package layer #${layer.id} (${layer.layer_ref}) on ${baseRef}`);
    return { layer, image: layer.layer_ref };
  }
  appendLog(`Package layer #${layer.id} is not on this host${layer.layer_ref ? ` (${layer.layer_ref})` : ''}; rebuilding it on ${baseRef}`);
  const packages = parse(layer.packages_json, []);
  let built;
  try {
    built = await d.build({ slug: app.slug, baseRef, distro: layer.distro, packages, onLog: appendLog });
  } catch (e) {
    log.warn(`[pkg-layer] ${app.slug}: rebuilding layer #${layer.id} failed: ${e.message}`);
    throw new Error(`package layer #${layer.id} (${packages.map((p) => p.name).join(', ')}) could not be rebuilt on this host (${e.message}); the deploy stops rather than start ${baseRef} without the upgrades it runs with`);
  }
  recordBuilt(db, layer.id, built);
  return { layer: layerById(db, layer.id), image: built.layerRef };
}
