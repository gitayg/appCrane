-- The coder on GitHub-connected apps (services/builder/githubRelease.js): a
-- release pushes a coder/* branch, opens a pull request into the app's branch
-- and deploys that branch to sandbox. git_ref records the branch a deployment
-- was built from when it is not apps.branch; promote refuses such a deployment.
ALTER TABLE deployments ADD COLUMN git_ref TEXT;

CREATE TABLE IF NOT EXISTS coder_github_releases (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  app_id INTEGER NOT NULL,
  session_id INTEGER,
  branch TEXT NOT NULL,
  base_sha TEXT,
  commit_sha TEXT NOT NULL,
  pr_number INTEGER,
  pr_url TEXT,
  deployment_id INTEGER,
  released_by INTEGER,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_coder_github_releases_app ON coder_github_releases(app_id, created_at);
