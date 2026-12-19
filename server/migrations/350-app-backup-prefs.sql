-- Per-app "Include in backups" switch (v2.187.0). No row means included: every
-- existing app stays in the backups, and only a switched-off app has a row with
-- enabled = 0. A separate table because `apps` changes only by a full rebuild.
-- The scheduled local and off-site backups and the per-app "Back up now" leave
-- an excluded app out (its /data, volumes, managed-database dumps and
-- repository archive); deployhub.db and .env are always in them.

CREATE TABLE IF NOT EXISTS app_backup_prefs (
  app_id     INTEGER PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
  enabled    INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  updated_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
