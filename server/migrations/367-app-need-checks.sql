-- "Still need this app?" (services/needCheck.js): one row per time AppCrane asked.
-- open: waiting for the owner. kept / not_needed: the answer. used: somebody opened
-- the app again before anyone answered. Nothing here ever stops or deletes an app.
CREATE TABLE IF NOT EXISTS app_need_checks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'kept', 'not_needed', 'used')),
  quiet_since TEXT NOT NULL,
  asked_at TEXT NOT NULL,
  reminded_at TEXT,
  answered_at TEXT,
  answered_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  note TEXT,
  ask_again_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_app_need_checks_open ON app_need_checks(app_id) WHERE status = 'open';
CREATE INDEX IF NOT EXISTS idx_app_need_checks_app ON app_need_checks(app_id, id);

-- One mail covers all of an owner's apps, so it has no app_id and needs its own index.
CREATE UNIQUE INDEX IF NOT EXISTS idx_email_queue_need_check
  ON email_queue(idempotency_key) WHERE source = 'need-check' AND idempotency_key IS NOT NULL;
