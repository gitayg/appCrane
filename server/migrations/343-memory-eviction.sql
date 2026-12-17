-- Memory eviction (services/memoryEviction.js): a start that does not fit the
-- server stops the longest-idle app environments (reason 'memory'), the way
-- Idle reclaim stops them, until it fits. The note owners see while one sleeps
-- names who it was stopped for and since when it had no visitors.
-- NULL for every other sleep reason.
ALTER TABLE env_sleep ADD COLUMN evicted_for TEXT;
ALTER TABLE env_sleep ADD COLUMN no_visits_since TEXT;
