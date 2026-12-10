-- alert_prefs: what operational alert mail each person wants, per app
-- (services/alertPrefs.js). No row means the alert is sent, as before.
--
--   family  - outage | disk | capacity   (about one app; app_id set, or NULL for
--                                         "all my apps", which a per-app row overrides)
--             server | jobs              (about the AppCrane server itself; platform
--                                         admins only, app_id always NULL)
--   enabled - 1 send, 0 do not send
--
-- A person can set a row only for apps they may hear about: every app for a
-- platform admin, otherwise apps where they are owner or app admin.
CREATE TABLE IF NOT EXISTS alert_prefs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  app_id INTEGER REFERENCES apps(id) ON DELETE CASCADE,
  family TEXT NOT NULL CHECK (family IN ('outage', 'disk', 'capacity', 'server', 'jobs')),
  enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_alert_prefs_app
  ON alert_prefs(user_id, app_id, family) WHERE app_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_alert_prefs_default
  ON alert_prefs(user_id, family) WHERE app_id IS NULL;
