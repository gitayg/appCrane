-- Moving one app between servers in a single file (services/moveApp). One row per
-- export or import; the files are in DATA_DIR/app-moves/<id> and go with the row.
-- The transfer code is never stored.
CREATE TABLE IF NOT EXISTS app_moves (
  id TEXT PRIMARY KEY,
  direction TEXT NOT NULL CHECK (direction IN ('export', 'import')),
  app_id INTEGER REFERENCES apps(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL,
  filename TEXT NOT NULL,
  size_bytes INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL
    CHECK (status IN ('exporting', 'uploading', 'reading', 'ready', 'importing', 'done', 'failed')),
  step TEXT,
  report_json TEXT,
  result_json TEXT,
  error TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  finished_at TEXT,
  expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_app_moves_app ON app_moves(app_id, created_at);
CREATE INDEX IF NOT EXISTS idx_app_moves_user ON app_moves(user_id, created_at);
