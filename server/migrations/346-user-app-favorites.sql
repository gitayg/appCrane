-- Favorite apps, per user. A star on a Launch tile adds a row; the Launch page
-- shows favorites first. A row is a preference only: it grants nothing, and
-- /api/apps reads it only for apps the caller can already see.

CREATE TABLE IF NOT EXISTS user_app_favorites (
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  app_id     INTEGER NOT NULL REFERENCES apps(id)  ON DELETE CASCADE,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (user_id, app_id)
);
