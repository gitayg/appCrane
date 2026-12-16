-- Idle reclaim (services/envSleeper.js inactive_days rule), on by default.
--
-- An environment with no visitors for inactive_days (a visit is a request
-- through the app's URL, counted at forward_auth) is stopped until the next
-- visit wakes it. The platform default was 0 (off); it becomes 7 days where it
-- is still the untouched install value. A platform admin who saved the
-- defaults (updated_by set) keeps what they chose, 0 included.
UPDATE sleep_platform SET inactive_days = 7
WHERE id = 1 AND COALESCE(inactive_days, 0) = 0 AND updated_by IS NULL;

-- The signed-in user of the newest request per app environment, written on the
-- same path as last_request_at (envActivity.js flushActivity). NULL when that
-- request was not signed in, or before this column existed. No foreign key: a
-- deleted user must not block its own deletion; readers LEFT JOIN users.
ALTER TABLE env_activity_last ADD COLUMN last_user_id INTEGER;

-- How many days without visitors the days rule waited before it stopped the
-- env, for the note owners see while it sleeps. NULL for other sleep reasons.
ALTER TABLE env_sleep ADD COLUMN inactive_days INTEGER;
