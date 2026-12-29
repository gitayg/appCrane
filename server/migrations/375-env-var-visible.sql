-- 1: the app owner said this variable is not a secret (services/plainSettings.js).
-- The value stays encrypted at rest like every other; only who may see it changes.
ALTER TABLE env_vars ADD COLUMN not_secret INTEGER NOT NULL DEFAULT 0;
