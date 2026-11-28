-- Per-app disk limits (services/appDisk). One row per app environment that has
-- an override or a disk image; an env with no row uses the platform defaults
-- (settings app_disk_soft_mb, app_disk_hard_mb, app_layer_soft_mb,
-- app_layer_hard_mb). A NULL limit column also means the platform default.
--
-- state: none        shared/ is a plain directory; the soft limit only warns
--        converting  the root helper is copying shared/ into the image
--        active      shared/ is a fixed-size ext4 image (hard limit = ENOSPC)
--        failed      the last convert failed and left shared/ untouched
-- image_mb: the size the image was created or last grown to (state active).
-- old_copy: the shared.pre-disk-* directory a convert left behind, until a
--   platform admin deletes it.
CREATE TABLE IF NOT EXISTS app_disk_limits (
  app_id INTEGER NOT NULL,
  env TEXT NOT NULL,
  soft_mb INTEGER,
  hard_mb INTEGER,
  layer_soft_mb INTEGER,
  layer_hard_mb INTEGER,
  state TEXT NOT NULL DEFAULT 'none',
  image_mb INTEGER,
  old_copy TEXT,
  last_error TEXT,
  updated_by INTEGER,
  updated_at TEXT,
  PRIMARY KEY (app_id, env)
);
