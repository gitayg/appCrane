-- migration:no-transaction
--
-- Dual approval for production (services/productionApproval.js).
--
-- app_production_approval: the per-app switch. enabled = 1 means every new
-- release into production needs an approval from an app owner AND one from a
-- platform admin. No row (or 0) is off, so an upgrade changes nothing. Only a
-- platform admin can set it. Its own table rather than a column on apps: apps
-- is only ever changed by a full rebuild that restates every column
-- (test/upload-source-type.test.js holds the live table to the newest one).
--
-- promotion_requests: one row per request to promote the live sandbox release.
-- Pinned to the sandbox deployment that was live when it was made; if sandbox
-- changes before both sides approve, the request fails and nothing ships.
--   status: pending, promoting (both sides approved, promote running),
--           promoted, rejected, cancelled, expired, superseded (a newer request
--           replaced it), failed (sandbox changed or the promote was refused).
--   requested_by: NULL for a request filed by AppCrane itself (auto-patch).
--   promote_opts_json: options an automatic request hands to the promote
--           (the auto-patch release-check delta, a fresh base image).
--   source_run_id: the auto_patch_runs / runtime_patch_runs row that filed it.
--
-- auto_patch_runs and runtime_patch_runs gain the status 'awaiting_approval'
-- (sandbox passed, production waits for the two approvals) and a
-- promotion_request_id. The status is in a CHECK, so both tables are rebuilt as
-- in 300: foreign_keys OFF outside a transaction, legacy_alter_table ON for the
-- RENAME, the rebuild in its own BEGIN/COMMIT. Columns are copied by name: 149
-- plus 325's lockfiles_json for auto_patch_runs, 151 for runtime_patch_runs.
-- Nothing references either table by foreign key, trigger or view (grep of
-- server/migrations); their indexes are recreated verbatim.

PRAGMA foreign_keys = OFF;
PRAGMA legacy_alter_table = ON;

BEGIN;

CREATE TABLE IF NOT EXISTS app_production_approval (
  app_id      INTEGER PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
  enabled     INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
  updated_by  INTEGER REFERENCES users(id) ON DELETE SET NULL,
  updated_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS promotion_requests (
  id                        INTEGER PRIMARY KEY AUTOINCREMENT,
  app_id                    INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  status                    TEXT NOT NULL DEFAULT 'pending'
                              CHECK (status IN ('pending', 'promoting', 'promoted', 'rejected', 'cancelled', 'expired', 'superseded', 'failed')),
  sandbox_deployment_id     INTEGER NOT NULL,
  sandbox_version           TEXT,
  sandbox_commit            TEXT,
  requested_by              INTEGER REFERENCES users(id) ON DELETE SET NULL,
  source                    TEXT NOT NULL DEFAULT 'user' CHECK (source IN ('user', 'auto-patch', 'runtime-patch')),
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
CREATE UNIQUE INDEX IF NOT EXISTS idx_promotion_requests_one_open
  ON promotion_requests(app_id) WHERE status IN ('pending', 'promoting');
CREATE INDEX IF NOT EXISTS idx_promotion_requests_app ON promotion_requests(app_id, id);

CREATE TABLE auto_patch_runs_new (
  id                        INTEGER PRIMARY KEY AUTOINCREMENT,
  app_id                    INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  request_id                INTEGER,
  advisory_id               TEXT NOT NULL,
  ecosystem                 TEXT NOT NULL,
  package                   TEXT NOT NULL,
  from_version              TEXT,
  to_version                TEXT,
  status                    TEXT NOT NULL CHECK (status IN ('running', 'ineligible', 'deferred', 'fallback', 'applied', 'rolled_back', 'awaiting_approval')),
  reason                    TEXT,
  classification_json       TEXT,
  commit_sha                TEXT,
  sandbox_deployment_id     INTEGER,
  production_deployment_id  INTEGER,
  release_check_id          INTEGER,
  started_at                TEXT NOT NULL DEFAULT (datetime('now')),
  finished_at               TEXT,
  retry_after               TEXT,
  lockfiles_json            TEXT,
  promotion_request_id      INTEGER
);
INSERT INTO auto_patch_runs_new (
  id, app_id, request_id, advisory_id, ecosystem, package, from_version, to_version, status, reason,
  classification_json, commit_sha, sandbox_deployment_id, production_deployment_id, release_check_id,
  started_at, finished_at, retry_after, lockfiles_json
)
SELECT
  id, app_id, request_id, advisory_id, ecosystem, package, from_version, to_version, status, reason,
  classification_json, commit_sha, sandbox_deployment_id, production_deployment_id, release_check_id,
  started_at, finished_at, retry_after, lockfiles_json
FROM auto_patch_runs;
DROP TABLE auto_patch_runs;
ALTER TABLE auto_patch_runs_new RENAME TO auto_patch_runs;
CREATE UNIQUE INDEX IF NOT EXISTS idx_auto_patch_one_running
  ON auto_patch_runs(app_id) WHERE status = 'running';
CREATE UNIQUE INDEX IF NOT EXISTS idx_auto_patch_request
  ON auto_patch_runs(request_id) WHERE request_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_auto_patch_app ON auto_patch_runs(app_id, id);

CREATE TABLE runtime_patch_runs_new (
  id                        INTEGER PRIMARY KEY AUTOINCREMENT,
  app_id                    INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  request_id                INTEGER,
  advisory_key              TEXT NOT NULL,
  runtime                   TEXT NOT NULL,
  from_version              TEXT,
  to_version                TEXT,
  fixed_version             TEXT,
  base_image                TEXT,
  from_digest               TEXT,
  to_digest                 TEXT,
  prod_image_id             TEXT NOT NULL,
  status                    TEXT NOT NULL CHECK (status IN ('running', 'ineligible', 'deferred', 'fallback', 'applied', 'rolled_back', 'awaiting_approval')),
  reason                    TEXT,
  commit_sha                TEXT,
  sandbox_deployment_id     INTEGER,
  production_deployment_id  INTEGER,
  release_check_id          INTEGER,
  started_at                TEXT NOT NULL DEFAULT (datetime('now')),
  finished_at               TEXT,
  retry_after               TEXT,
  promotion_request_id      INTEGER
);
INSERT INTO runtime_patch_runs_new (
  id, app_id, request_id, advisory_key, runtime, from_version, to_version, fixed_version, base_image,
  from_digest, to_digest, prod_image_id, status, reason, commit_sha, sandbox_deployment_id,
  production_deployment_id, release_check_id, started_at, finished_at, retry_after
)
SELECT
  id, app_id, request_id, advisory_key, runtime, from_version, to_version, fixed_version, base_image,
  from_digest, to_digest, prod_image_id, status, reason, commit_sha, sandbox_deployment_id,
  production_deployment_id, release_check_id, started_at, finished_at, retry_after
FROM runtime_patch_runs;
DROP TABLE runtime_patch_runs;
ALTER TABLE runtime_patch_runs_new RENAME TO runtime_patch_runs;
CREATE UNIQUE INDEX IF NOT EXISTS idx_runtime_patch_one_running
  ON runtime_patch_runs(app_id) WHERE status = 'running';
CREATE UNIQUE INDEX IF NOT EXISTS idx_runtime_patch_once
  ON runtime_patch_runs(app_id, advisory_key, prod_image_id);
CREATE INDEX IF NOT EXISTS idx_runtime_patch_app ON runtime_patch_runs(app_id, id);

COMMIT;

PRAGMA legacy_alter_table = OFF;
PRAGMA foreign_keys = ON;
