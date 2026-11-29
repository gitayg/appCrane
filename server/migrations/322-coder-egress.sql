-- Outbound control for the containers that run AI-written code or hold a
-- Claude credential (services/egress/helperPolicy.js, helperContainer.js): the
-- coder, runAgentNew runs, Ask, the Crew app coder and the AppStudio npm
-- install. settings key
-- egress_coder_mode: 'off', 'observe' (default: proxied requests are logged,
-- nothing is refused) or 'enforce' (no default route; only the coder list plus
-- the app's own egress grants, through the proxy).
--
-- The proxy knows such a container by a token per app and container kind
-- (app_id NULL for a run with no app), hashed for lookup and encrypted for
-- re-injection at every start.
CREATE TABLE IF NOT EXISTS helper_egress_tokens (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  app_id          INTEGER REFERENCES apps(id) ON DELETE CASCADE,
  kind            TEXT    NOT NULL CHECK (kind IN ('coder', 'agent', 'ask', 'crew', 'npm')),
  token_hash      TEXT    NOT NULL UNIQUE,
  token_encrypted TEXT    NOT NULL,
  created_at      TEXT    NOT NULL DEFAULT (datetime('now'))
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_helper_egress_tokens_scope ON helper_egress_tokens(COALESCE(app_id, 0), kind);

-- One row per destination, kind, app and verdict; hits counts the proxied
-- connections. Kept 30 days from last_seen and at most 5000 rows.
CREATE TABLE IF NOT EXISTS helper_egress_log (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  kind       TEXT    NOT NULL,
  app_slug   TEXT    NOT NULL DEFAULT '',
  host       TEXT    NOT NULL,
  port       INTEGER NOT NULL,
  decision   TEXT    NOT NULL CHECK (decision IN ('allowed', 'refused')),
  mode       TEXT    NOT NULL,
  reason     TEXT,
  hits       INTEGER NOT NULL DEFAULT 1,
  first_seen TEXT    NOT NULL DEFAULT (datetime('now')),
  last_seen  TEXT    NOT NULL DEFAULT (datetime('now')),
  UNIQUE (kind, app_slug, host, port, decision)
);
CREATE INDEX IF NOT EXISTS idx_helper_egress_log_seen ON helper_egress_log(last_seen);
