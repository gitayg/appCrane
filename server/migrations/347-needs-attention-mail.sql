-- The daily Needs attention mail is platform mail (app_id NULL), which
-- idx_email_queue_idem cannot dedupe; this makes its per-day, per-address key
-- unique, so a restart or a second tick never mails an admin twice in a day.
CREATE UNIQUE INDEX IF NOT EXISTS idx_email_queue_needs_attention
  ON email_queue(idempotency_key) WHERE source = 'needs-attention' AND idempotency_key IS NOT NULL;
