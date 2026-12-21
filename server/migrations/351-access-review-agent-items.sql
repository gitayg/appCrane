-- Agents in access reviews (v2.191.0): the credentials agents use are reviewed
-- in the same campaigns as people's access. Rules live in
-- server/services/accessReviews/agentItems.js; this file is only the shape.
--
-- One row per live agent credential, copied as it stood when the campaign
-- started (owner, label, scopes, apps, dates), so the evidence survives the
-- credential being revoked, rotated or deleted. A row hangs off an existing
-- access_reviews row: the review of the one app the credential is limited to
-- (reviewed by that app's owners), else the platform review (platform admins).
--
-- kind / credential_id:
--   mcp_key      user_mcp_keys.id        personal MCP key (dhk_mcp_*)
--   oauth_grant  oauth_grants.id         MCP OAuth connection
--   crew_token   crew_agent_tokens.id    Crew agent token (dhk_crew_*)
--   app_key      user_app_keys.id        personal app sign-in key (dhk_uak_*)
--   api_key      users.id                personal API key (dhk_user_* / dhk_admin_*);
--                key_fingerprint (SHA-256 of the stored key hash, never the
--                key or its hash) tells this key from a later rotation, which
--                a Revoke must never touch.
-- unused: no use in the policy's agent_unused_days (a never-used credential
-- counts from its creation). recommendation 'revoke' pre-flags unused
-- credentials and those of deactivated owners; the reviewer still decides.
-- revoke_result: 'revoked', or 'already_gone' when the credential was revoked,
-- expired or rotated before the decision.
CREATE TABLE IF NOT EXISTS access_review_agent_items (
  id                    INTEGER PRIMARY KEY AUTOINCREMENT,
  review_id             INTEGER NOT NULL REFERENCES access_reviews(id) ON DELETE CASCADE,
  kind                  TEXT    NOT NULL CHECK (kind IN ('mcp_key', 'oauth_grant', 'crew_token', 'app_key', 'api_key')),
  credential_id         INTEGER NOT NULL,
  owner_user_id         INTEGER,
  owner_name            TEXT,
  owner_email           TEXT,
  owner_kind            TEXT,
  owner_active          INTEGER NOT NULL DEFAULT 1,
  label                 TEXT,
  scopes                TEXT,
  blueprint             TEXT,
  apps                  TEXT,
  credential_created_at TEXT,
  credential_issued_at  TEXT,
  key_fingerprint       TEXT,
  last_used_at          TEXT,
  expires_at            TEXT,
  unused                INTEGER NOT NULL DEFAULT 0 CHECK (unused IN (0, 1)),
  recommendation        TEXT    CHECK (recommendation IS NULL OR recommendation IN ('revoke')),
  recommendation_reason TEXT,
  decision              TEXT    CHECK (decision IS NULL OR decision IN ('keep', 'revoke')),
  revoke_result         TEXT    CHECK (revoke_result IS NULL OR revoke_result IN ('revoked', 'already_gone')),
  note                  TEXT,
  decided_by            INTEGER,
  decided_at            TEXT,
  UNIQUE (review_id, kind, credential_id)
);
CREATE INDEX IF NOT EXISTS idx_access_review_agent_items_review ON access_review_agent_items(review_id);
