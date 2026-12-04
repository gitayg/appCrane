-- auto_patch_runs.lockfiles_json: the package-lock.json files a run patches,
-- as a JSON array of repo paths (["package-lock.json", "client/package-lock.json"]).
-- Auto-patch bumps every npm project folder that locks the vulnerable version,
-- not only the root; the list is written when patching starts so the note, the
-- audit row and the owner e-mail name it, also for a run a restart interrupted.
ALTER TABLE auto_patch_runs ADD COLUMN lockfiles_json TEXT;
