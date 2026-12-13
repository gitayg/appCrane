-- Auto-patch policy v2 (services/autoPatch/classify.js): an advisory rated high
-- or critical is acted on like a remote-code-execution one.
--
-- runtime_patch_runs.advisory_kind: 'rce' | 'high-severity' | 'security-release',
-- recorded when the run starts, so the mail, the request and the audit say why.
-- NULL on older rows, which were all RCE or security releases and are read
-- from their advisory ids as before (runtimeAdvisories.js runKind).
ALTER TABLE runtime_patch_runs ADD COLUMN advisory_kind TEXT;

-- Dependency requests v1 set aside as "not a code-execution advisory" are
-- looked at again under v2: a deferred run with no retry time is a candidate
-- on the next sweep (worker.js candidateRequests), which re-reads the OSV
-- record. Withdrawn, medium and low advisories come back ineligible.
UPDATE auto_patch_runs SET status = 'deferred', retry_after = NULL, finished_at = datetime('now')
  WHERE status = 'ineligible';
