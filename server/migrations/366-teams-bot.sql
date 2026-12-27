-- Approve from Teams (services/teamsBot/) and the Monday summary (weeklySummary.js).
--
-- platform_chat_channels gains kind 'teams-bot': a channel the AppCrane bot was
-- added to. It has no webhook, so url_enc becomes nullable. A CHECK list only
-- changes by a rebuild; nothing referenced this table before this migration.
CREATE TABLE platform_chat_channels_new (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL DEFAULT 'teams' CHECK (kind IN ('teams', 'teams-bot')),
  url_enc TEXT,
  url_host TEXT NOT NULL,
  events_json TEXT NOT NULL,
  created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  last_sent_at TEXT,
  last_status TEXT,
  last_error TEXT,
  sent_count INTEGER NOT NULL DEFAULT 0,
  bot_service_url TEXT,
  bot_team_id TEXT,
  bot_channel_id TEXT,
  CHECK ((kind = 'teams' AND url_enc IS NOT NULL) OR (kind = 'teams-bot' AND bot_service_url IS NOT NULL AND bot_channel_id IS NOT NULL))
);
INSERT INTO platform_chat_channels_new (id, name, kind, url_enc, url_host, events_json, created_by, created_at, last_sent_at, last_status, last_error, sent_count)
  SELECT id, name, kind, url_enc, url_host, events_json, created_by, created_at, last_sent_at, last_status, last_error, sent_count FROM platform_chat_channels;
DROP TABLE platform_chat_channels;
ALTER TABLE platform_chat_channels_new RENAME TO platform_chat_channels;
CREATE UNIQUE INDEX IF NOT EXISTS idx_platform_chat_bot_channel ON platform_chat_channels(bot_channel_id) WHERE bot_channel_id IS NOT NULL;

-- The Azure bot this server answers as. One row.
CREATE TABLE IF NOT EXISTS teams_bot (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  app_id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  secret_enc TEXT NOT NULL,
  direct_release INTEGER NOT NULL DEFAULT 0 CHECK (direct_release IN (0, 1)),
  updated_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  last_heard_at TEXT
);

-- Cards with buttons that are still in a channel, so they can say what was decided.
CREATE TABLE IF NOT EXISTS teams_cards (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  channel_id INTEGER NOT NULL REFERENCES platform_chat_channels(id) ON DELETE CASCADE,
  conversation_id TEXT NOT NULL,
  activity_id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('release', 'access')),
  ref_id INTEGER NOT NULL,
  state TEXT NOT NULL,
  open INTEGER NOT NULL DEFAULT 1 CHECK (open IN (0, 1)),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_teams_cards_open ON teams_cards(open, kind, ref_id);

-- alert_prefs gains 'weekly': the Monday summary, for the person and not for an app.
CREATE TABLE alert_prefs_new (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  app_id INTEGER REFERENCES apps(id) ON DELETE CASCADE,
  family TEXT NOT NULL CHECK (family IN ('outage', 'disk', 'capacity', 'app_jobs', 'app_errors', 'server', 'jobs', 'weekly')),
  enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
INSERT INTO alert_prefs_new (id, user_id, app_id, family, enabled, updated_at)
  SELECT id, user_id, app_id, family, enabled, updated_at FROM alert_prefs;
DROP TABLE alert_prefs;
ALTER TABLE alert_prefs_new RENAME TO alert_prefs;
CREATE UNIQUE INDEX IF NOT EXISTS idx_alert_prefs_app
  ON alert_prefs(user_id, app_id, family) WHERE app_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_alert_prefs_default
  ON alert_prefs(user_id, family) WHERE app_id IS NULL;

-- Platform mail has app_id NULL, so its idempotency key needs an index of its own.
CREATE UNIQUE INDEX IF NOT EXISTS idx_email_queue_weekly_and_denied
  ON email_queue(idempotency_key) WHERE source IN ('weekly-summary', 'access-denied') AND idempotency_key IS NOT NULL;
