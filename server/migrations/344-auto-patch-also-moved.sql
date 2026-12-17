-- auto_patch_runs.also_moved: what a run moved besides the fixed package, as
-- the commit, the note, the audit row and the owner e-mail name it
-- ("rolldown 1.2.12 -> 1.2.19, +tslib 2.9.1, -x 1.0.0"). For npm, the fixed
-- package's own dependency chain (autoPatch/npmChain.js); for Go and Cargo,
-- what the resolver moved. NULL when nothing else moved. Kept on the row so a
-- run settled later (a promotion request approved) still names it.
ALTER TABLE auto_patch_runs ADD COLUMN also_moved TEXT;
