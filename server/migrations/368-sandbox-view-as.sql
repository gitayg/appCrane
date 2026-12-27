-- Open an app's sandbox as another person (services/sandboxViewAs.js). Tied to one
-- platform session of the person doing it, one app, for an hour. as_user_id NULL is
-- the sample person, who has no account.
CREATE TABLE IF NOT EXISTS sandbox_view_as (
  session_hash TEXT NOT NULL,
  app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  as_user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
  started_at TEXT NOT NULL DEFAULT (datetime('now')),
  expires_at TEXT NOT NULL,
  PRIMARY KEY (session_hash, app_id)
);
