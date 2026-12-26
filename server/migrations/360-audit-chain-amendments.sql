-- Audit chain checkpoints gain the kind 'amendment': AppCrane's own signed
-- record of a change it made to rows that were already sealed (masking secrets
-- in old rows). SQLite cannot widen a CHECK, so the table is rebuilt with every
-- row and id as it was.
CREATE TABLE audit_chain_checkpoints_new (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  kind           TEXT    NOT NULL CHECK (kind IN ('seal', 'retention', 'compaction', 'amendment')),
  src            TEXT,
  upto_row_id    INTEGER,
  chain_hash     TEXT,
  data           TEXT,
  created_at     TEXT    NOT NULL,
  prev_signature TEXT,
  signature      TEXT    NOT NULL
);
INSERT INTO audit_chain_checkpoints_new (id, kind, src, upto_row_id, chain_hash, data, created_at, prev_signature, signature)
  SELECT id, kind, src, upto_row_id, chain_hash, data, created_at, prev_signature, signature FROM audit_chain_checkpoints ORDER BY id;
DROP TABLE audit_chain_checkpoints;
ALTER TABLE audit_chain_checkpoints_new RENAME TO audit_chain_checkpoints;
CREATE TRIGGER audit_chain_checkpoints_append_only
BEFORE UPDATE ON audit_chain_checkpoints
BEGIN
  SELECT RAISE(ABORT, 'audit_chain_checkpoints are append-only');
END;
