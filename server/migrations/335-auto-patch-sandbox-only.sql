-- migration:no-transaction
--
-- Security fixes for apps that run only in sandbox (services/autoPatch/).
--
-- auto_patch_runs and runtime_patch_runs gain the status 'applied_sandbox': the
-- fix is live and healthy in sandbox and the app has no live production
-- release. Kept apart from 'applied', which means production runs the fix. The
-- status is in a CHECK, so both tables are rebuilt exactly as in 326, with
-- every column copied by name (326 plus 333's advisory_kind).
--
-- Dependency runs that ended because production had no live release with a
-- recorded commit are looked at once more: a deferred run with no retry time is
-- a candidate on the next sweep (worker.js candidateRequests). Matched on that
-- exact reason, which the worker no longer writes, so nothing else is re-run.

PRAGMA foreign_keys = OFF;
PRAGMA legacy_alter_table = ON;

BEGIN;

CREATE TABLE auto_patch_runs_new (
  id                        INTEGER PRIMARY KEY AUTOINCREMENT,
  app_id                    INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  request_id                INTEGER,
  advisory_id               TEXT NOT NULL,
  ecosystem                 TEXT NOT NULL,
  package                   TEXT NOT NULL,
  from_version              TEXT,
  to_version                TEXT,
  status                    TEXT NOT NULL CHECK (status IN ('running', 'ineligible', 'deferred', 'fallback', 'applied', 'rolled_back', 'awaiting_approval', 'applied_sandbox')),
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
  started_at, finished_at, retry_after, lockfiles_json, promotion_request_id
)
SELECT
  id, app_id, request_id, advisory_id, ecosystem, package, from_version, to_version, status, reason,
  classification_json, commit_sha, sandbox_deployment_id, production_deployment_id, release_check_id,
  started_at, finished_at, retry_after, lockfiles_json, promotion_request_id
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
  status                    TEXT NOT NULL CHECK (status IN ('running', 'ineligible', 'deferred', 'fallback', 'applied', 'rolled_back', 'awaiting_approval', 'applied_sandbox')),
  reason                    TEXT,
  commit_sha                TEXT,
  sandbox_deployment_id     INTEGER,
  production_deployment_id  INTEGER,
  release_check_id          INTEGER,
  started_at                TEXT NOT NULL DEFAULT (datetime('now')),
  finished_at               TEXT,
  retry_after               TEXT,
  promotion_request_id      INTEGER,
  advisory_kind             TEXT
);
INSERT INTO runtime_patch_runs_new (
  id, app_id, request_id, advisory_key, runtime, from_version, to_version, fixed_version, base_image,
  from_digest, to_digest, prod_image_id, status, reason, commit_sha, sandbox_deployment_id,
  production_deployment_id, release_check_id, started_at, finished_at, retry_after,
  promotion_request_id, advisory_kind
)
SELECT
  id, app_id, request_id, advisory_key, runtime, from_version, to_version, fixed_version, base_image,
  from_digest, to_digest, prod_image_id, status, reason, commit_sha, sandbox_deployment_id,
  production_deployment_id, release_check_id, started_at, finished_at, retry_after,
  promotion_request_id, advisory_kind
FROM runtime_patch_runs;
DROP TABLE runtime_patch_runs;
ALTER TABLE runtime_patch_runs_new RENAME TO runtime_patch_runs;
CREATE UNIQUE INDEX IF NOT EXISTS idx_runtime_patch_one_running
  ON runtime_patch_runs(app_id) WHERE status = 'running';
CREATE UNIQUE INDEX IF NOT EXISTS idx_runtime_patch_once
  ON runtime_patch_runs(app_id, advisory_key, prod_image_id);
CREATE INDEX IF NOT EXISTS idx_runtime_patch_app ON runtime_patch_runs(app_id, id);

UPDATE auto_patch_runs SET status = 'deferred', retry_after = NULL
  WHERE status = 'fallback'
    AND reason = 'production has no live release with a recorded commit, so there is nothing auto-patch may build on; a person must deploy production first.';

COMMIT;

PRAGMA legacy_alter_table = OFF;
PRAGMA foreign_keys = ON;
