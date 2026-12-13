-- Moving a GitHub-backed managed app onto this server from the code it runs
-- now (services/repoMoveFromRelease.js), and pulling from GitHub afterwards with
-- the app owner's own token (services/githubPull.js).
--
-- repo_migrations.method: 'github_fetch' (the boot migration, repoMigration.js)
--   or 'live_release' (built from the live release directories, history dropped).
-- repo_migrations.import_commit: for 'live_release', the tip of the repository it
--   built. While the app's deploy branch is still exactly this commit, the first
--   pull from GitHub may replace it with GitHub's branch (unrelated history).
-- repo_migrations.source_json: per environment, the release directory, its
--   deployment id, the commit its own .git named and the deployment's previous
--   commit_hash. Paths, ids and SHAs only.

ALTER TABLE repo_migrations ADD COLUMN method TEXT;
ALTER TABLE repo_migrations ADD COLUMN import_commit TEXT;
ALTER TABLE repo_migrations ADD COLUMN source_json TEXT;
ALTER TABLE repo_migrations ADD COLUMN actor_id INTEGER;

-- One row per Crane-hosted app that pulls from GitHub. Own table, not columns on
-- apps (apps changes only by a full rebuild). No FOREIGN KEY, as repo_migrations.
-- token_encrypted: encryption.js encrypt(), the same as env_vars; write-only,
--   never returned by any route or tool, never logged or audited. It belongs to
--   repo_url: a save that names another repository clears it.
-- token_set_by: who saved the token. It is used only while that person is an
--   active owner or admin of the app.
-- last_status: up_to_date | fast_forwarded | replaced_import | refused | failed.
-- last_notified_key: what the owners were last mailed about, so an automatic pull
--   that keeps hitting the same refusal mails once.
CREATE TABLE IF NOT EXISTS app_github_pull (
  app_id             INTEGER PRIMARY KEY,
  repo_url           TEXT,
  branch             TEXT,
  token_encrypted    TEXT,
  token_set_by       INTEGER,
  auto_pull          INTEGER NOT NULL DEFAULT 0,
  interval_minutes   INTEGER NOT NULL DEFAULT 60,
  updated_by         INTEGER,
  updated_at         TEXT,
  last_run_at        TEXT,
  last_trigger       TEXT,
  last_status        TEXT,
  last_code          TEXT,
  last_message       TEXT,
  last_local_sha     TEXT,
  last_github_sha    TEXT,
  last_deployment_id INTEGER,
  last_notified_key  TEXT
);
