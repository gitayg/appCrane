import { getDb } from '../db.js';

// Per-app "Include in backups" (v2.187.0, migration 350). On by default: no
// row means included. An app switched off is left out of the scheduled local
// and off-site backups (its icons, /data, volumes, managed-database dumps and
// repository archive) and its own "Back up now" is refused; deployhub.db and
// .env are always backed up. Restoring backups that exist is unaffected.

/** Whether the app is included in backups. */
export function appBackupEnabled(appId, db = getDb()) {
  const row = db.prepare('SELECT enabled FROM app_backup_prefs WHERE app_id = ?').get(Number(appId));
  return !row || row.enabled === 1;
}

/** Switch the app in or out of backups. Returns the new state. */
export function setAppBackupEnabled(appId, enabled, userId = null, db = getDb()) {
  db.prepare(`INSERT INTO app_backup_prefs (app_id, enabled, updated_by, updated_at) VALUES (?, ?, ?, datetime('now'))
    ON CONFLICT(app_id) DO UPDATE SET enabled = excluded.enabled, updated_by = excluded.updated_by, updated_at = datetime('now')`)
    .run(Number(appId), enabled ? 1 : 0, userId ?? null);
  return appBackupEnabled(appId, db);
}

/** Apps switched out of backups: [{ id, slug }]. */
export function excludedApps(db = getDb()) {
  return db.prepare(`SELECT a.id, a.slug FROM app_backup_prefs p JOIN apps a ON a.id = p.app_id
    WHERE p.enabled = 0 ORDER BY a.slug`).all();
}
