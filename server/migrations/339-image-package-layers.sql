-- OS-package upgrade layers for image apps (services/autoPatch/packageLayer.js,
-- packageLayerStore.js, imageWorker.js).
--
-- image_package_layers: one row per layer built on one base digest.
--   base_ref: the digest-pinned base (repo@sha256:...) the layer was built on;
--     base_digest is its sha256:... part, which is what a deploy matches on, so
--     a layer is never applied to any other base.
--   packages_json: [{ name, installed, fixed, ids }] the layer upgrades.
--   layer_ref / image_id: the local tag and image id of the built layer; the
--     deployer rebuilds it from base_ref and packages_json when the tag is gone.
--   status: candidate (built, sandbox under test), active (the run applied it,
--     so a plain redeploy of that digest gets it), retired (the run was
--     reverted, or the app moved to another base).
--
-- deployments.package_layer_id: the layer a deployment started, so rollback,
-- promote and container recovery start the same layer again.
-- image_patch_runs.method: 'tag' (moved to a newer tag) or 'packages' (layer).

CREATE TABLE IF NOT EXISTS image_package_layers (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  app_id         INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  run_id         INTEGER,
  base_ref       TEXT NOT NULL,
  base_digest    TEXT NOT NULL,
  distro         TEXT NOT NULL CHECK (distro IN ('alpine', 'debian', 'ubuntu')),
  packages_json  TEXT NOT NULL,
  layer_key      TEXT NOT NULL,
  layer_ref      TEXT,
  image_id       TEXT,
  versions_json  TEXT,
  status         TEXT NOT NULL DEFAULT 'candidate' CHECK (status IN ('candidate', 'active', 'retired')),
  reason         TEXT,
  created_at     TEXT NOT NULL DEFAULT (datetime('now')),
  built_at       TEXT
);
CREATE INDEX IF NOT EXISTS idx_pkg_layers_app ON image_package_layers(app_id, base_digest, status);

ALTER TABLE deployments ADD COLUMN package_layer_id INTEGER;
ALTER TABLE image_patch_runs ADD COLUMN method TEXT;
ALTER TABLE image_patch_runs ADD COLUMN layer_id INTEGER;
