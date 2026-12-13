-- Auto-patch runs that ended for two reasons the worker no longer ends on are
-- looked at once more: a deferred run with no retry time is a candidate on the
-- next sweep (services/autoPatch/worker.js candidateRequests).
--
-- 1. The lowest fixed version had advisories of its own. The worker now looks
--    for the next clean release in the same major (pickVersion.js). Matched on
--    the whole old sentence, "<package>@<version> has advisories of its own
--    (<ids>).", built from the run's own columns; substr, not LIKE, because
--    package names contain "_".
UPDATE auto_patch_runs SET status = 'deferred', retry_after = NULL
  WHERE status = 'fallback'
    AND substr(reason, 1, length(package || '@' || to_version || ' has advisories of its own ('))
      = package || '@' || to_version || ' has advisories of its own ('
    AND substr(reason, -2) = ').';

-- 2. The label said medium or low while the CVSS v3 score was 7.0 or more
--    (classify.js now takes the higher). Read from the score the run recorded:
--    without a low or medium label it already made the advisory eligible. The
--    reason is checked too: a run looked at twice can keep an older
--    classification and have ended because the finding was gone.
UPDATE auto_patch_runs SET status = 'deferred', retry_after = NULL
  WHERE status = 'ineligible'
    AND reason LIKE 'not a code-execution advisory (CWE %'
    AND CASE WHEN json_valid(classification_json)
          THEN json_extract(classification_json, '$.severity.score') >= 7.0 ELSE 0 END;
