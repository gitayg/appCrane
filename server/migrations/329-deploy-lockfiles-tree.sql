-- Every lockfile in the release tree a deploy built from (services/deployIntegrity.js),
-- not just the root one in lockfile_name / lockfile_sha256: a JSON object mapping each
-- release-relative path (e.g. "client/package-lock.json") to its sha256. '{}' means
-- the tree had none; NULL means nothing was recorded (an upload or image deploy, or a
-- row written before this column).
ALTER TABLE deployments ADD COLUMN lockfiles_json TEXT;
