-- Approved building blocks (services/buildingBlocks.js): a frozen copy of one app's
-- code, offered by its owner and approved by a platform admin, that a new app can
-- start from. `bundle` is a git bundle of one commit, without history or .env files.
-- It lives here, not in the source app's repository, so the app can change or be
-- deleted and what was approved stays exactly what was approved.
CREATE TABLE building_blocks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  key TEXT NOT NULL,
  name TEXT NOT NULL,
  description TEXT NOT NULL,
  source_app_id INTEGER REFERENCES apps(id) ON DELETE SET NULL,
  source_slug TEXT NOT NULL,
  commit_sha TEXT NOT NULL,
  file_count INTEGER NOT NULL,
  bundle BLOB,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'declined', 'retired', 'withdrawn')),
  note TEXT,
  proposed_by INTEGER,
  proposed_at TEXT NOT NULL DEFAULT (datetime('now')),
  decided_by INTEGER,
  decided_at TEXT,
  times_used INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX building_blocks_approved ON building_blocks(key) WHERE status = 'approved';
CREATE UNIQUE INDEX building_blocks_pending ON building_blocks(key) WHERE status = 'pending';
