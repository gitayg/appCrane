-- The highest disk and writable-layer use the 5-minute disk sweep measured per
-- app env in the last 24 hours (services/appDisk/peaks.js). The sweep's latest
-- reading is held in memory only, and an app that writes large files and
-- deletes them within minutes shows near-empty there while its soft-limit
-- mail named gigabytes. One row per app env, upserted once per sweep.
--
-- measured_at: the latest sweep that measured the env (epoch ms).
-- peak_used_bytes / peak_used_at: the highest /data (and volumes) reading and
--   when it was taken; replaced by the next reading once it is 24 h old.
-- peak_layer_bytes / peak_layer_at: the same for the container's writable layer.
CREATE TABLE IF NOT EXISTS app_disk_peaks (
  app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  env TEXT NOT NULL,
  measured_at INTEGER NOT NULL,
  peak_used_bytes INTEGER,
  peak_used_at INTEGER,
  peak_layer_bytes INTEGER,
  peak_layer_at INTEGER,
  PRIMARY KEY (app_id, env)
);
