-- What each app costs (services/appCosts.js): one row per app, env and UTC day.
-- metrics_history keeps 7 days and gateway usage 90, so months need their own sums.
CREATE TABLE IF NOT EXISTS app_cost_days (
  app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  env TEXT NOT NULL,
  day TEXT NOT NULL,
  mem_mb_hours REAL NOT NULL DEFAULT 0,
  cpu_hours REAL NOT NULL DEFAULT 0,
  disk_bytes INTEGER,
  ai_usd REAL NOT NULL DEFAULT 0,
  ai_unpriced INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (app_id, env, day)
);
CREATE INDEX IF NOT EXISTS idx_app_cost_days_day ON app_cost_days (day);
-- A team a platform admin set for an app; without a row it is the owner's department.
CREATE TABLE IF NOT EXISTS app_teams (
  app_id INTEGER PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
  team TEXT NOT NULL
);
-- What is still on record: a memory sample stands for 5 minutes.
INSERT INTO app_cost_days (app_id, env, day, mem_mb_hours, cpu_hours)
  SELECT app_id, env, date(recorded_at), SUM(mem_mb) / 12.0, SUM(cpu_percent) / 1200.0 FROM metrics_history
  WHERE app_id IN (SELECT id FROM apps) GROUP BY app_id, env, date(recorded_at);
INSERT INTO app_cost_days (app_id, env, day, ai_usd, ai_unpriced)
  SELECT app_id, env, date(created_at), COALESCE(SUM(cost_usd), 0), SUM(cost_usd IS NULL AND outcome = 'ok') FROM llm_gateway_usage
  WHERE app_id IN (SELECT id FROM apps) GROUP BY app_id, env, date(created_at)
  ON CONFLICT(app_id, env, day) DO UPDATE SET ai_usd = excluded.ai_usd, ai_unpriced = excluded.ai_unpriced;
