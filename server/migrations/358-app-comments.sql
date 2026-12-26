-- Comments people pin on an app's sandbox or on one of its previews
-- (services/appComments/). app_id is always the app itself, never a preview:
-- a preview and its rows go when its branch is merged, the discussion stays.
-- preview_slug and branch say where it was written; both NULL means sandbox.
--
-- selector + off_x/off_y (0..1 inside that element) is where the pin sits, page
-- the path inside the app. thread_id is NULL on the first comment of a thread.
-- via: 'agent' when it came in through an MCP tool. mailed_at: the mail batch
-- that covered it (services/appComments/mail.js).
CREATE TABLE IF NOT EXISTS app_comments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  thread_id INTEGER REFERENCES app_comments(id) ON DELETE CASCADE,
  preview_slug TEXT,
  branch TEXT,
  user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  via TEXT NOT NULL DEFAULT 'person' CHECK(via IN ('person', 'agent')),
  body TEXT NOT NULL,
  page TEXT NOT NULL DEFAULT '/',
  selector TEXT NOT NULL DEFAULT '',
  element TEXT NOT NULL DEFAULT '',
  off_x REAL,
  off_y REAL,
  commit_hash TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  resolved_at TEXT,
  resolved_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  mailed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_app_comments_app ON app_comments(app_id, thread_id, resolved_at);
CREATE INDEX IF NOT EXISTS idx_app_comments_thread ON app_comments(thread_id);
CREATE INDEX IF NOT EXISTS idx_app_comments_unmailed ON app_comments(created_at) WHERE mailed_at IS NULL;
