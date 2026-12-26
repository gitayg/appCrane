import { Router } from 'express';
import { getDb } from '../db.js';
import { requireAuth } from '../middleware/auth.js';
import { userHasPlatformPermission } from '../services/permissions.js';
import { userAppLimitStatus } from '../services/appLimit.js';
import { notPreview } from '../services/previews/store.js';

const router = Router();

function httpsUrlOrNull(v) {
  if (typeof v !== 'string' || v.length > 2048) return null;
  try { return new URL(v).protocol === 'https:' ? v : null; } catch { return null; }
}

/**
 * GET /api/auth/me
 * Return current user info based on API key.
 */
router.get('/me', requireAuth, (req, res) => {
  const { id, name, email, role, created_at } = req.user;
  const db = getDb();

  // Get assigned apps for non-admin users
  let apps = [];
  if (role === 'user') {
    apps = db.prepare(`
      SELECT a.slug, a.name, a.domain FROM apps a
      WHERE ${notPreview('a')} AND a.id IN (
        SELECT app_id FROM app_users WHERE user_id = ?
        UNION
        SELECT app_id FROM app_user_roles WHERE user_id = ?
      )
    `).all(id, id);
  } else {
    apps = db.prepare(`SELECT slug, name, domain FROM apps WHERE ${notPreview()}`).all();
  }

  const can_create_apps = userHasPlatformPermission(req.user, 'platform.create_app');
  // v2.182.0: the per-person app quota (apps_per_user_limit); limit null is none.
  const q = userAppLimitStatus(db, req.user);
  const app_quota = { count: q.count, limit: q.exempt ? null : q.limit, at_limit: q.at_limit };
  // v2.18.0: surface the directory attributes inherited from the IdP (SCIM).
  const dir = db.prepare("SELECT department, region, location, avatar_url, (password_hash IS NOT NULL AND password_hash != '') AS has_password FROM users WHERE id = ?").get(id) || {};
  res.json({
    user: {
      id, name, email, role, created_at, can_create_apps, app_quota,
      department: dir.department || null,
      region:     dir.region || null,
      location:   dir.location || null,
      has_password: !!dir.has_password,
      // The account button's picture (v2.188.0). Only an https address: the
      // dashboard's CSP allows https: images and nothing else from outside.
      avatar_url: httpsUrlOrNull(dir.avatar_url),
    },
    apps,
  });
});

export default router;
