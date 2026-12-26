-- v2.207.0: what each app's scheduled jobs did, and the errors its server logs.

-- One row per run of an app's cron job (services/cronRuns.js). A run skipped for
-- the same reason as the one before it adds to `repeats` instead of a new row,
-- or a once-a-minute job of a sleeping sandbox would fill the table.
CREATE TABLE IF NOT EXISTS app_cron_runs (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  job_id      INTEGER NOT NULL REFERENCES app_cron_jobs(id) ON DELETE CASCADE,
  app_id      INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  env         TEXT    NOT NULL,
  trigger     TEXT    NOT NULL DEFAULT 'schedule' CHECK (trigger IN ('schedule', 'manual')),
  started_by  INTEGER REFERENCES users(id) ON DELETE SET NULL,
  status      TEXT    NOT NULL CHECK (status IN ('running', 'ok', 'failed', 'skipped')),
  started_at  TEXT    NOT NULL,
  finished_at TEXT,
  duration_ms INTEGER,
  exit_code   INTEGER,
  http_status INTEGER,
  reason      TEXT,
  log         TEXT,
  repeats     INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_app_cron_runs_job ON app_cron_runs(job_id, id);

-- The failure streak of a job: one mail when it starts failing, one when it works again.
ALTER TABLE app_cron_jobs ADD COLUMN failing_since TEXT;
ALTER TABLE app_cron_jobs ADD COLUMN streak_mailed INTEGER NOT NULL DEFAULT 0;
ALTER TABLE app_cron_jobs ADD COLUMN last_failure_mail_at TEXT;

-- Errors found in an app container's log (services/appErrors/), one row per
-- distinct error. message and sample are scrubbed before they are stored.
CREATE TABLE IF NOT EXISTS app_errors (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  app_id        INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  env           TEXT    NOT NULL CHECK (env IN ('sandbox', 'production')),
  fingerprint   TEXT    NOT NULL,
  kind          TEXT    NOT NULL,
  message       TEXT    NOT NULL,
  sample        TEXT,
  count         INTEGER NOT NULL DEFAULT 1,
  first_seen    TEXT    NOT NULL,
  last_seen     TEXT    NOT NULL,
  first_version TEXT,
  last_version  TEXT,
  resolved_at   TEXT,
  reopened      INTEGER NOT NULL DEFAULT 0,
  muted         INTEGER NOT NULL DEFAULT 0,
  notified_at   TEXT,
  UNIQUE(app_id, env, fingerprint)
);

-- How far each env's log has been read, and when its owner was last mailed.
CREATE TABLE IF NOT EXISTS app_error_cursors (
  app_id    INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  env       TEXT    NOT NULL,
  read_to   TEXT    NOT NULL,
  mailed_at TEXT,
  PRIMARY KEY (app_id, env)
);

-- alert_prefs gains two app families: app_jobs and app_errors. The CHECK list
-- can only change by a rebuild; nothing references this table.
CREATE TABLE alert_prefs_new (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  app_id INTEGER REFERENCES apps(id) ON DELETE CASCADE,
  family TEXT NOT NULL CHECK (family IN ('outage', 'disk', 'capacity', 'app_jobs', 'app_errors', 'server', 'jobs')),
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
