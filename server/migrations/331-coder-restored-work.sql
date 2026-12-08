-- coder_restored_work: saved coder work (an agent/<userId>/<sessionId> branch of a
-- Crane-hosted app, or a saved bundle of a GitHub-connected app) that AppCrane
-- has already dealt with when a session started, keyed by the saved commit id,
-- so the same save is never put back into a workspace twice
-- (services/builder/restoreSavedWork.js).
--
--   restored   - its changes were put into a new workspace as uncommitted changes
--   empty      - it held no change against the code it was based on
--   superseded - an older save of the same user, passed over when a newer one
--                was restored; its branch or bundle is kept, it is only never
--                restored automatically
--
-- A save that did not apply (its changes conflict with the current code) gets
-- no row, so the next session tries it again.
CREATE TABLE IF NOT EXISTS coder_restored_work (
  app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  commit_sha TEXT NOT NULL,
  user_id INTEGER NOT NULL,
  source TEXT NOT NULL,
  outcome TEXT NOT NULL CHECK (outcome IN ('restored', 'empty', 'superseded')),
  files INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (app_id, commit_sha)
);
