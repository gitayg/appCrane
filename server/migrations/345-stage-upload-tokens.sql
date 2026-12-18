-- Single-use upload tokens for appcrane_stage_upload_url.
--
-- The MCP tool issues a random token (32 bytes, base64url) bound to one user,
-- one app, one filename, an exact size and SHA-256, and a 10-minute expiry.
-- The agent then PUTs the bytes to /api/stage/upload with the token in the
-- Authorization header (never in the URL). Only the SHA-256 of the token is
-- stored here. The PUT claims the row with
--   UPDATE ... SET used_at = now WHERE used_at IS NULL AND expires_at > now
-- so a token works once, also under concurrent requests. A good upload becomes
-- a staged_files row whose token is staged_token, and the existing consumers
-- (appcrane_deploy_artifact, appcrane_push_staged_file,
-- appcrane_push_to_managed_app { staged_token }) take it unchanged.

CREATE TABLE IF NOT EXISTS stage_upload_tokens (
  token_hash   TEXT PRIMARY KEY,
  user_id      INTEGER NOT NULL,
  app_id       INTEGER NOT NULL,
  filename     TEXT NOT NULL,
  size_bytes   INTEGER NOT NULL,
  sha256       TEXT NOT NULL,
  staged_token TEXT NOT NULL UNIQUE,
  created_at   TEXT NOT NULL DEFAULT (datetime('now')),
  expires_at   TEXT NOT NULL,
  used_at      TEXT,
  FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  FOREIGN KEY (app_id)  REFERENCES apps(id)  ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_stage_upload_tokens_expires ON stage_upload_tokens(expires_at);
