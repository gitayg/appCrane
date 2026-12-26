-- App analytics (services/appAnalytics/): page views and real-user page speed
-- reported by /__appcrane/analytics.js. Counters per app, environment and UTC
-- day, never a row per hit, and nothing about who the visitor was: no user, no
-- address, no browser string.
CREATE TABLE app_analytics_daily (
  app_id   INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  env      TEXT NOT NULL CHECK (env IN ('sandbox', 'production')),
  day      TEXT NOT NULL,
  views    INTEGER NOT NULL DEFAULT 0,
  visitors INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (app_id, env, day)
);

-- value: a page path, a referring host or a device type, or '(other)' once the
-- day's cap on distinct values is reached (appAnalytics/collect.js CAPS).
CREATE TABLE app_analytics_dims (
  app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  env    TEXT NOT NULL CHECK (env IN ('sandbox', 'production')),
  day    TEXT NOT NULL,
  dim    TEXT NOT NULL CHECK (dim IN ('page', 'referrer', 'device')),
  value  TEXT NOT NULL,
  views  INTEGER NOT NULL,
  PRIMARY KEY (app_id, env, day, dim, value)
);

-- Histograms: n measurements at or below `le` and above the bucket before it
-- (appAnalytics/vitals.js EDGES). p75 is read from these.
CREATE TABLE app_analytics_vitals (
  app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  env    TEXT NOT NULL CHECK (env IN ('sandbox', 'production')),
  day    TEXT NOT NULL,
  metric TEXT NOT NULL CHECK (metric IN ('LCP', 'INP', 'CLS', 'FCP', 'TTFB')),
  device TEXT NOT NULL CHECK (device IN ('desktop', 'tablet', 'mobile')),
  le     REAL NOT NULL,
  n      INTEGER NOT NULL,
  PRIMARY KEY (app_id, env, day, metric, device, le)
);

CREATE INDEX idx_app_analytics_daily_day ON app_analytics_daily(day);
CREATE INDEX idx_app_analytics_dims_day ON app_analytics_dims(day);
CREATE INDEX idx_app_analytics_vitals_day ON app_analytics_vitals(day);
