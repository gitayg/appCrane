-- A preview is one branch (or pull request) of an app, running at its own URL.
-- It is a hidden child row in `apps` that only ever deploys to sandbox;
-- app_previews says whose child it is (services/previews/).
--
-- parent_id has no ON DELETE: deleting a parent whose previews still exist must
-- fail, or a child would lose this row and show up as an ordinary app.
-- services/appDelete.js removes the previews first.
CREATE TABLE IF NOT EXISTS app_previews (
  app_id        INTEGER PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
  parent_id     INTEGER NOT NULL REFERENCES apps(id),
  branch        TEXT NOT NULL,
  source        TEXT NOT NULL CHECK (source IN ('pull_request', 'branch', 'manual')),
  pr_number     INTEGER,
  pr_title      TEXT,
  pr_url        TEXT,
  pr_author     TEXT,
  status        TEXT NOT NULL DEFAULT 'queued'
                CHECK (status IN ('queued', 'building', 'live', 'failed', 'closing')),
  wanted_sha    TEXT NOT NULL,
  deployed_sha  TEXT,
  error         TEXT,
  comment_id    INTEGER,
  comment_error TEXT,
  created_by    INTEGER REFERENCES users(id) ON DELETE SET NULL,
  created_at    TEXT NOT NULL DEFAULT (datetime('now')),
  last_push_at  TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE (parent_id, branch)
);

CREATE TABLE IF NOT EXISTS app_preview_settings (
  app_id            INTEGER PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
  enabled           INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
  share_sandbox_env INTEGER NOT NULL DEFAULT 0 CHECK (share_sandbox_env IN (0, 1)),
  comment_on_pr     INTEGER NOT NULL DEFAULT 0 CHECK (comment_on_pr IN (0, 1)),
  max_active        INTEGER NOT NULL DEFAULT 3 CHECK (max_active BETWEEN 1 AND 20),
  ttl_days          INTEGER NOT NULL DEFAULT 14 CHECK (ttl_days BETWEEN 1 AND 90),
  updated_by        INTEGER REFERENCES users(id) ON DELETE SET NULL,
  updated_at        TEXT NOT NULL DEFAULT (datetime('now'))
);

-- A branch not to preview again until it gets a new commit: its preview was
-- deleted by hand, expired, or there was no free slot for it (reason 'limit',
-- shown to the owner and retried when a slot frees).
CREATE TABLE IF NOT EXISTS app_preview_skips (
  parent_id  INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  branch     TEXT NOT NULL,
  sha        TEXT NOT NULL,
  reason     TEXT NOT NULL CHECK (reason IN ('deleted', 'expired', 'limit')),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (parent_id, branch)
);

-- Who may open a preview is who may open its app. Done here rather than in the
-- code that changes roles, so every path that changes one (dashboard, SCIM,
-- owner transfer, user removal) reaches the previews in the same statement and
-- a person taken off an app is off its previews at once.
CREATE TRIGGER IF NOT EXISTS trg_preview_roles_insert
AFTER INSERT ON app_user_roles
WHEN EXISTS (SELECT 1 FROM app_previews WHERE parent_id = NEW.app_id)
BEGIN
  DELETE FROM app_user_roles WHERE user_id = NEW.user_id
    AND app_id IN (SELECT app_id FROM app_previews WHERE parent_id = NEW.app_id);
  INSERT INTO app_user_roles (app_id, user_id, app_role)
    SELECT app_id, NEW.user_id, NEW.app_role FROM app_previews WHERE parent_id = NEW.app_id;
END;

CREATE TRIGGER IF NOT EXISTS trg_preview_roles_update
AFTER UPDATE ON app_user_roles
WHEN EXISTS (SELECT 1 FROM app_previews WHERE parent_id = NEW.app_id)
BEGIN
  DELETE FROM app_user_roles WHERE user_id = NEW.user_id
    AND app_id IN (SELECT app_id FROM app_previews WHERE parent_id = NEW.app_id);
  INSERT INTO app_user_roles (app_id, user_id, app_role)
    SELECT app_id, NEW.user_id, NEW.app_role FROM app_previews WHERE parent_id = NEW.app_id;
END;

CREATE TRIGGER IF NOT EXISTS trg_preview_roles_delete
AFTER DELETE ON app_user_roles
WHEN EXISTS (SELECT 1 FROM app_previews WHERE parent_id = OLD.app_id)
BEGIN
  DELETE FROM app_user_roles WHERE user_id = OLD.user_id
    AND app_id IN (SELECT app_id FROM app_previews WHERE parent_id = OLD.app_id);
END;
