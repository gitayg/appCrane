-- Teams channels that get AppCrane's own alerts (services/platformChat.js).
-- A platform admin adds a channel webhook and picks the events it gets.
-- url_enc is an encryption.js blob and is never returned by the API.
CREATE TABLE IF NOT EXISTS platform_chat_channels (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL DEFAULT 'teams' CHECK (kind IN ('teams')),
  url_enc TEXT NOT NULL,
  url_host TEXT NOT NULL,
  events_json TEXT NOT NULL,
  created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  last_sent_at TEXT,
  last_status TEXT,
  last_error TEXT,
  sent_count INTEGER NOT NULL DEFAULT 0
);
