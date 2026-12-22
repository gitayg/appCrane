// A platform admin who opens an app's own data (secrets, files, backups, its
// database) is added to the app as a member at that moment, instead of being
// told to add themselves first. The membership and its audit row are written
// before anything is returned, so the access is visible in the app's member
// list and audit log exactly as when they did it by hand.

import { getDb } from '../db.js';
import { isAdmin } from '../utils/roles.js';
import { logAudit } from '../middleware/audit.js';

/** True when `user` is assigned to the app, adding a platform admin who is not yet. */
export function ensureAppMembership(user, app) {
  const db = getDb();
  if (db.prepare('SELECT 1 FROM app_users WHERE app_id = ? AND user_id = ?').get(app.id, user.id)) return true;
  // View-as lowers what a platform admin sees and must never write.
  if (!isAdmin(user) || user.view_as) return false;
  db.transaction(() => {
    const added = db.prepare("INSERT INTO app_user_roles (app_id, user_id, app_role) VALUES (?, ?, 'user') ON CONFLICT(app_id, user_id) DO NOTHING")
      .run(app.id, user.id).changes;
    if (added) {
      logAudit(user.id, app.id, 'app-set-role', {
        slug: app.slug, body: { user_id: user.id, app_role: 'user' }, via: 'platform-admin-auto',
        reason: "opened the app's own data or secrets",
      });
    }
  })();
  return true;
}
