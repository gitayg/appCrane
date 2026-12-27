-- Background workers (services/appWorkers.js): processes AppCrane keeps running
-- inside the app's own container, declared as `workers` in deployhub.json.
CREATE TABLE IF NOT EXISTS app_workers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  env TEXT NOT NULL CHECK (env IN ('production', 'sandbox')),
  name TEXT NOT NULL,
  command TEXT NOT NULL,
  paused INTEGER NOT NULL DEFAULT 0,
  started_at TEXT,
  restarts INTEGER NOT NULL DEFAULT 0,
  last_exit_at TEXT,
  last_exit_code INTEGER,
  last_log TEXT,
  failing_since TEXT,
  last_failure_mail_at TEXT,
  mailed INTEGER NOT NULL DEFAULT 0,
  UNIQUE (app_id, env, name)
);
