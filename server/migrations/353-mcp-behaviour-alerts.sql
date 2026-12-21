-- MCP behaviour alerts (v2.193.0, services/mcpBehaviour/). Alerting only:
-- nothing here blocks a call.
--
-- mcp_behaviour_credentials: what the detector has learned about one
-- credential (a personal MCP key, an OAuth connection, a user API key, a Crew
-- agent token or a dashboard session calling MCP). credential_key is
-- '<kind>:<id>' and never holds the credential, its hash or a prefix of it.
-- The baseline is calls per active minute (an exponential average), written
-- once per credential per minute with traffic; networks are /24 (IPv4) or /48
-- (IPv6) prefixes, never full addresses; client families are the first
-- product token of the User-Agent.
CREATE TABLE IF NOT EXISTS mcp_behaviour_credentials (
  credential_key   TEXT PRIMARY KEY,
  kind             TEXT NOT NULL,
  label            TEXT,
  owner_user_id    INTEGER REFERENCES users(id) ON DELETE SET NULL,
  first_seen_at    TEXT NOT NULL DEFAULT (datetime('now')),
  last_seen_at     TEXT NOT NULL DEFAULT (datetime('now')),
  baseline_per_min REAL NOT NULL DEFAULT 0,
  baseline_minutes INTEGER NOT NULL DEFAULT 0,
  networks         TEXT NOT NULL DEFAULT '[]',
  client_families  TEXT NOT NULL DEFAULT '[]',
  scopes_used      TEXT NOT NULL DEFAULT '[]'
);

-- One row per alert, deduplicated per (credential, rule, hour): a rule that
-- keeps firing for the same credential inside the same UTC hour raises the
-- count and last_at of the existing row and sends no further mail. evidence is
-- a JSON summary (tool names, app slugs, counts, networks, times); never a
-- request body, an argument value or a secret.
CREATE TABLE IF NOT EXISTS mcp_behaviour_alerts (
  id               INTEGER PRIMARY KEY AUTOINCREMENT,
  credential_key   TEXT NOT NULL,
  credential_kind  TEXT NOT NULL,
  credential_label TEXT,
  owner_user_id    INTEGER REFERENCES users(id) ON DELETE SET NULL,
  rule             TEXT NOT NULL CHECK (rule IN ('burst', 'read_then_exfil', 'first_high_risk_scope', 'new_client', 'denial_storm')),
  severity         TEXT NOT NULL CHECK (severity IN ('warning', 'critical')),
  summary          TEXT NOT NULL,
  evidence         TEXT NOT NULL DEFAULT '{}',
  hour_bucket      TEXT NOT NULL,
  count            INTEGER NOT NULL DEFAULT 1,
  first_at         TEXT NOT NULL,
  last_at          TEXT NOT NULL,
  acked_at         TEXT,
  acked_by         INTEGER REFERENCES users(id) ON DELETE SET NULL,
  UNIQUE (credential_key, rule, hour_bucket)
);
CREATE INDEX IF NOT EXISTS idx_mcp_behaviour_alerts_open ON mcp_behaviour_alerts (acked_at, id);
