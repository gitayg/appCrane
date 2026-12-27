-- The Launch page (services/launchPage.js): an app's own tags, next to its one
-- category, and the pictures its owner adds. The files are in
-- apps/<slug>/screenshots/<id>.<ext>.
CREATE TABLE IF NOT EXISTS app_tags (
  app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  tag TEXT NOT NULL COLLATE NOCASE,
  PRIMARY KEY (app_id, tag)
);

CREATE TABLE IF NOT EXISTS app_screenshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  app_id INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  ext TEXT NOT NULL CHECK (ext IN ('png', 'jpg', 'webp')),
  caption TEXT,
  created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_app_screenshots_app ON app_screenshots(app_id);
