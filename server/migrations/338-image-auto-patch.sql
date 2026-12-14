-- migration:no-transaction
--
-- Image auto-patch (services/autoPatch/imageWorker.js): an app that runs a
-- prebuilt image whose scan has a fixable remote-code-execution or high and
-- critical advisory is moved to a newer tag of the same image, sandbox first.
--
-- image_patch_runs: one row per attempt.
--   advisory_key: sha256 of the sorted advisory ids the run was started for
--     (an image carries hundreds; the list is in advisories_json).
--   from_ref / to_ref: the app's tag before and the tag moved to.
--   from_image: the digest-pinned image the environment ran when the run
--     started; one run per (app, advisory_key, from_image).
--   to_image: the digest-pinned image sandbox ran after the move; a run that
--     waits for upstream is not deployed again onto the same digest.
--   db_snapshot_json: the managed-database dumps taken before the first deploy
--     that could migrate a database, restored when the run is reverted.
--
-- promotion_requests.source gains 'image-patch'. The value is in a CHECK, so
-- the table is rebuilt as in 326: foreign_keys OFF outside a transaction,
-- legacy_alter_table ON for the RENAME, the rebuild in its own BEGIN/COMMIT,
-- columns copied by name, indexes recreated verbatim. Nothing references
-- promotion_requests by foreign key, trigger or view (grep of
-- server/migrations).

PRAGMA foreign_keys = OFF;
PRAGMA legacy_alter_table = ON;

BEGIN;

CREATE TABLE IF NOT EXISTS image_patch_runs (
  id                        INTEGER PRIMARY KEY AUTOINCREMENT,
  app_id                    INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  request_id                INTEGER,
  advisory_key              TEXT NOT NULL,
  advisories_json           TEXT,
  advisory_kind             TEXT,
  env                       TEXT NOT NULL CHECK (env IN ('production', 'sandbox')),
  from_ref                  TEXT,
  from_image                TEXT NOT NULL,
  to_ref                    TEXT,
  to_image                  TEXT,
  status                    TEXT NOT NULL CHECK (status IN ('running', 'ineligible', 'deferred', 'fallback', 'applied', 'rolled_back', 'awaiting_approval', 'applied_sandbox')),
  reason                    TEXT,
  sandbox_deployment_id     INTEGER,
  production_deployment_id  INTEGER,
  release_check_id          INTEGER,
  promotion_request_id      INTEGER,
  db_snapshot_json          TEXT,
  started_at                TEXT NOT NULL DEFAULT (datetime('now')),
  finished_at               TEXT,
  retry_after               TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_image_patch_one_running
  ON image_patch_runs(app_id) WHERE status = 'running';
CREATE UNIQUE INDEX IF NOT EXISTS idx_image_patch_once
  ON image_patch_runs(app_id, advisory_key, from_image);
CREATE INDEX IF NOT EXISTS idx_image_patch_app ON image_patch_runs(app_id, id);

CREATE TABLE promotion_requests_new (
  id                        INTEGER PRIMARY KEY AUTOINCREMENT,
  app_id                    INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  status                    TEXT NOT NULL DEFAULT 'pending'
                              CHECK (status IN ('pending', 'promoting', 'promoted', 'rejected', 'cancelled', 'expired', 'superseded', 'failed')),
  sandbox_deployment_id     INTEGER NOT NULL,
  sandbox_version           TEXT,
  sandbox_commit            TEXT,
  requested_by              INTEGER REFERENCES users(id) ON DELETE SET NULL,
  source                    TEXT NOT NULL DEFAULT 'user' CHECK (source IN ('user', 'auto-patch', 'runtime-patch', 'image-patch')),
  source_run_id             INTEGER,
  promote_opts_json         TEXT,
  owner_approved_by         INTEGER REFERENCES users(id) ON DELETE SET NULL,
  owner_approved_at         TEXT,
  admin_approved_by         INTEGER REFERENCES users(id) ON DELETE SET NULL,
  admin_approved_at         TEXT,
  decided_by                INTEGER REFERENCES users(id) ON DELETE SET NULL,
  decided_at                TEXT,
  decision_note             TEXT,
  result_deployment_id      INTEGER,
  created_at                TEXT NOT NULL DEFAULT (datetime('now')),
  expires_at                TEXT NOT NULL
);
INSERT INTO promotion_requests_new (
  id, app_id, status, sandbox_deployment_id, sandbox_version, sandbox_commit, requested_by, source, source_run_id,
  promote_opts_json, owner_approved_by, owner_approved_at, admin_approved_by, admin_approved_at, decided_by,
  decided_at, decision_note, result_deployment_id, created_at, expires_at
)
SELECT
  id, app_id, status, sandbox_deployment_id, sandbox_version, sandbox_commit, requested_by, source, source_run_id,
  promote_opts_json, owner_approved_by, owner_approved_at, admin_approved_by, admin_approved_at, decided_by,
  decided_at, decision_note, result_deployment_id, created_at, expires_at
FROM promotion_requests;
DROP TABLE promotion_requests;
ALTER TABLE promotion_requests_new RENAME TO promotion_requests;
CREATE UNIQUE INDEX IF NOT EXISTS idx_promotion_requests_one_open
  ON promotion_requests(app_id) WHERE status IN ('pending', 'promoting');
CREATE INDEX IF NOT EXISTS idx_promotion_requests_app ON promotion_requests(app_id, id);

COMMIT;

PRAGMA legacy_alter_table = OFF;
PRAGMA foreign_keys = ON;
