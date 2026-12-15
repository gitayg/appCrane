-- Image auto-patch runs record which of their advisories the sandbox rescan
-- found gone (fixed_json) and which it still reported (remaining_json), so the
-- owner e-mail (services/autoPatch/imageMail.js) and the dashboard can name
-- them. Both are JSON arrays of advisory ids; NULL until a rescan ran.

ALTER TABLE image_patch_runs ADD COLUMN fixed_json TEXT;
ALTER TABLE image_patch_runs ADD COLUMN remaining_json TEXT;
