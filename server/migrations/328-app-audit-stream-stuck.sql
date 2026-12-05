-- Stuck owner audit streams (services/appAudit/streamAlerts.js). A stream is
-- stuck while delivery has failed for config.alert_after_sec or more, or the
-- oldest event it has not passed is older than config.max_lag_sec (the rule
-- platform SIEM sinks use, siem/delivery.js lagProblem). stuck_since opens a
-- stuck episode and is cleared when the stream recovers; it is the episode's
-- key, so the stuck and recovered e-mails and audit rows go out once each.
ALTER TABLE app_audit_streams ADD COLUMN stuck_since TEXT;
ALTER TABLE app_audit_streams ADD COLUMN stuck_reason TEXT;

-- The e-mails are platform mail (app_id NULL), which idx_email_queue_idem
-- cannot dedupe; the key names the stream, the episode and the recipient.
CREATE UNIQUE INDEX IF NOT EXISTS idx_email_queue_app_audit_stream
  ON email_queue(idempotency_key)
  WHERE source = 'app-audit-stream' AND idempotency_key IS NOT NULL;
