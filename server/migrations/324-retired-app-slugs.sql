-- A slug an app held, recorded when the app is deleted. A secret connection
-- scoped with path_prefix {slug} hands an app the store paths named after its
-- slug, so an app created later with a deleted app's slug (or a slug another
-- app renamed away from) would read the deleted app's items. Resolution refuses
-- {slug} for such an app (externalSecrets/resolve.js); this table is what it
-- checks. The trigger covers every delete path; app_slug_renames cascades away
-- with the app, so its old slugs are copied here first.
--
-- A migration that rebuilds the apps table drops this trigger with it;
-- test/secret-ref-slug-reuse.test.js fails when it is missing.

CREATE TABLE IF NOT EXISTS retired_app_slugs (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  slug        TEXT NOT NULL,
  app_id      INTEGER,
  retired_at  TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_retired_app_slugs_slug ON retired_app_slugs (slug, retired_at);

CREATE TRIGGER IF NOT EXISTS apps_retire_slug_on_delete
BEFORE DELETE ON apps
BEGIN
  INSERT INTO retired_app_slugs (slug, app_id) VALUES (OLD.slug, OLD.id);
  INSERT INTO retired_app_slugs (slug, app_id)
    SELECT DISTINCT old_slug, OLD.id FROM app_slug_renames WHERE app_id = OLD.id;
END;

-- Deletes before this migration, from the audit log. An attempt that failed is
-- recorded too, but it is dated after the surviving app was created, and the
-- check only counts a slug retired before the app holding it now was created.
INSERT INTO retired_app_slugs (slug, app_id, retired_at)
SELECT json_extract(detail, '$.slug'), json_extract(detail, '$.app_id'), created_at
  FROM audit_log WHERE action = 'app-trash' AND json_valid(detail) AND json_extract(detail, '$.slug') IS NOT NULL
UNION ALL
SELECT json_extract(detail, '$.params.slug'), NULL, created_at
  FROM audit_log WHERE action = 'app-delete' AND json_valid(detail) AND json_extract(detail, '$.params.slug') IS NOT NULL
UNION ALL
SELECT json_extract(detail, '$.args.slug'), NULL, created_at
  FROM audit_log WHERE action = 'mcp.appcrane_delete_app' AND json_valid(detail)
   AND json_extract(detail, '$.ok') = 1 AND json_extract(detail, '$.args.slug') IS NOT NULL;
