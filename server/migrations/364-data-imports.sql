-- Data brought in from another app platform (services/dataImport). The upload
-- and the copy of the data it replaced live in DATA_DIR/data-imports/<id>/ and
-- go when the row expires. result_json can hold people's e-mail addresses,
-- so an expired row is emptied, not kept.
CREATE TABLE IF NOT EXISTS data_imports (
  id TEXT PRIMARY KEY,
  app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL,
  env TEXT NOT NULL CHECK (env IN ('sandbox', 'production')),
  filename TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'reading'
    CHECK (status IN ('reading', 'ready', 'importing', 'done', 'failed', 'undone')),
  step TEXT,
  report_json TEXT,
  plan_json TEXT,
  result_json TEXT,
  error TEXT,
  can_undo INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  finished_at TEXT,
  expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_data_imports_app ON data_imports(app_id, created_at);
