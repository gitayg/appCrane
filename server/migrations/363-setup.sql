-- One-time sign-in links for a platform admin with no password yet
-- (services/setupLink.js, "crane signin-link"): only the SHA-256 is stored.
CREATE TABLE IF NOT EXISTS setup_links (
  token_hash TEXT PRIMARY KEY,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at TEXT NOT NULL,
  used_at    TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- The "Get started" card (services/setupStatus.js) is for new servers. One
-- that already runs apps has been set up.
INSERT OR IGNORE INTO settings (key, value) SELECT 'setup_card', 'hidden' WHERE EXISTS (SELECT 1 FROM apps);
