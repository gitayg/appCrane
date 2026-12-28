-- Maintenance mode (services/maintenance.js): a row while it is on.
CREATE TABLE IF NOT EXISTS app_maintenance (
  app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  env TEXT NOT NULL CHECK (env IN ('production', 'sandbox')),
  message TEXT,
  started_at TEXT NOT NULL,
  expected_end_at TEXT,
  started_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  PRIMARY KEY (app_id, env)
);
-- Messages from an app's owner to the people who use it (services/appMessages.js).
CREATE TABLE IF NOT EXISTS app_messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  body TEXT NOT NULL,
  created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL,
  ends_at TEXT NOT NULL,
  ended_at TEXT,
  mailed INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_app_messages_app ON app_messages (app_id, id);
-- Uptime (services/uptime.js): seconds per UTC day by what the health check
-- found. Time without a check is in none of them.
CREATE TABLE IF NOT EXISTS app_uptime_days (
  app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  env TEXT NOT NULL CHECK (env IN ('production', 'sandbox')),
  day TEXT NOT NULL,
  up_sec INTEGER NOT NULL DEFAULT 0,
  down_sec INTEGER NOT NULL DEFAULT 0,
  planned_sec INTEGER NOT NULL DEFAULT 0,
  asleep_sec INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (app_id, env, day)
);
CREATE TABLE IF NOT EXISTS app_outages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  env TEXT NOT NULL CHECK (env IN ('production', 'sandbox')),
  started_at TEXT NOT NULL,
  ended_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_app_outages_app ON app_outages (app_id, env, id);
