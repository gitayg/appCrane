-- What the person chose on the MCP consent screen (services/grantAccess.js).
-- app_ids: JSON list of apps.id, NULL = every app they reach. Ids, not slugs: a
-- deleted app's slug can be taken by a new app, which the grant must not reach.
-- access_level: read | sandbox | manage | full, NULL = a connection made before this
-- existed (full). max_days: ends the connection earlier than the API key window.
ALTER TABLE oauth_codes ADD COLUMN app_ids TEXT;
ALTER TABLE oauth_codes ADD COLUMN access_level TEXT;
ALTER TABLE oauth_codes ADD COLUMN max_days INTEGER;
ALTER TABLE oauth_grants ADD COLUMN app_ids TEXT;
ALTER TABLE oauth_grants ADD COLUMN access_level TEXT;
ALTER TABLE oauth_grants ADD COLUMN max_days INTEGER;
