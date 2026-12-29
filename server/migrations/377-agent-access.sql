-- One-app, sandbox-only access for an AI agent (services/agentAccess.js).
-- A row is a code a person copied (kind 'string', born approved) or an ask an
-- agent made itself (kind 'request', approved or denied by a person). Only the
-- SHA-256 of the secret is stored. It is swapped once for a short-lived key.
CREATE TABLE IF NOT EXISTS agent_access_requests (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  kind         TEXT NOT NULL CHECK (kind IN ('string', 'request')),
  secret_hash  TEXT NOT NULL UNIQUE,
  user_code    TEXT UNIQUE,
  status       TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'used')),
  app_id       INTEGER REFERENCES apps(id) ON DELETE CASCADE,
  user_id      INTEGER REFERENCES users(id) ON DELETE CASCADE,
  agent_name   TEXT,
  asked_app    TEXT,
  ip           TEXT,
  created_at   TEXT NOT NULL DEFAULT (datetime('now')),
  expires_at   TEXT NOT NULL,
  decided_at   TEXT,
  used_at      TEXT
);
CREATE INDEX IF NOT EXISTS idx_agent_access_requests_created ON agent_access_requests(created_at);

-- 1: the key an agent got in exchange. middleware/auth.js holds it to app_id.
ALTER TABLE user_mcp_keys ADD COLUMN agent_access INTEGER NOT NULL DEFAULT 0;
