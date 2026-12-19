-- Slack and Teams destinations an app may post messages to (services/chatNotify.js).
-- The app owner registers a named incoming webhook; the app sends through
-- POST /api/service/chat with its service token and the destination's name.
-- url_enc is an encryption.js blob and is never returned by the API.
CREATE TABLE IF NOT EXISTS app_chat_destinations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('slack', 'teams')),
  url_enc TEXT NOT NULL,
  url_host TEXT NOT NULL,
  created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  last_sent_at TEXT,
  last_status TEXT,
  sent_count INTEGER NOT NULL DEFAULT 0,
  UNIQUE (app_id, name)
);
