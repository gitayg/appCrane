import { Router } from 'express';
import { lstatSync, readFileSync } from 'fs';
import { join, resolve } from 'path';
import { getDb } from '../db.js';
import { requireAuth } from '../middleware/auth.js';
import { resolveAppRole } from './identity.js';
import { decideAccess, effectiveRules } from '../services/accessRules.js';
import { appUrl } from '../services/appOrigin.js';
import { issuerOf } from '../services/oauthPolicy.js';
import { assertEmbeddingLicensed } from '../services/embeddingLicence.js';

// GET /api/launcher: the apps the signed-in person may open, for a launcher
// inside another web app (the "hosting app"). The hosting app's backend gets an
// AppCrane OAuth access token for the person (ID-JAG jwt-bearer grant or the
// authorization-code flow) with scope mcp:launcher and calls this; the person
// is whoever the token was issued to, never a name the caller sends.
//
// middleware/auth.js lets an OAuth access token in here only for GET, only for
// the platform MCP resource, and only when its scopes hold mcp:launcher. A
// dashboard session or a personal API key may call it too; a personal MCP key
// (dhk_mcp_*) may not (it stays on /api/mcp).
//
// Which apps: exactly forward_auth's verdict (routes/identity.js resolveAppRole,
// then the app's path role rules for GET / in production), narrowed twice:
//   - a platform admin sees only the apps they hold a role on or that are
//     public, not every app their admin power would let them into;
//   - only apps with a live production release (there is nothing to open
//     otherwise).
// An OAuth token limited to some apps (a blueprint's app list, the person's MCP
// app scope) is limited to those here too.
//
// Each entry: slug, name, description, the production URL the dashboard links
// to, and the icon as a data: URI (null when there is none or it is over
// ICON_MAX_BYTES). Nothing about sandbox, members, settings or secrets.
//
// v2.190.0: the Launcher API is part of embedding, a licensed feature
// (services/embeddingLicence.js). Without a valid licence it answers 402
// PRO_REQUIRED, after requireAuth (a missing or bad credential is still 401)
// and before any app is read. AppCrane's own /launch page does not call it.

const router = Router();

export const ICON_MAX_BYTES = 64 * 1024;
const ICON_TYPES = [
  ['png', 'image/png'], ['jpg', 'image/jpeg'], ['jpeg', 'image/jpeg'],
  ['webp', 'image/webp'], ['gif', 'image/gif'], ['svg', 'image/svg+xml'],
];
const SLUG_RE = /^[a-z0-9][a-z0-9-]*$/;

// Same file and order GET /api/apps/:slug/icon serves (server/index.js). A
// regular file only: a link is never followed.
export function iconDataUri(slug) {
  if (!SLUG_RE.test(slug)) return null;
  const dir = resolve(join(process.env.DATA_DIR || './data', 'apps', slug));
  for (const [ext, type] of ICON_TYPES) {
    const p = join(dir, `icon.${ext}`);
    let st;
    try { st = lstatSync(p); } catch (_) { continue; }
    if (!st.isFile()) return null;
    if (st.size === 0 || st.size > ICON_MAX_BYTES) return null;
    try {
      const buf = readFileSync(p);
      if (buf.length > ICON_MAX_BYTES) return null;
      return `data:${type};base64,${buf.toString('base64')}`;
    } catch (_) { return null; }
  }
  return null;
}

// The credential's own app limit, OAuth only: a blueprint's apps or the
// person's MCP app scope (applyCredentialScopes narrows it onto req.user).
// null = no limit.
function credentialApps(req) {
  if (req.auth_kind !== 'oauth') return null;
  const raw = req.user.mcp_app_scope;
  if (raw == null || raw === '') return null;
  try {
    const list = JSON.parse(raw);
    return Array.isArray(list) ? new Set(list.map(String)) : new Set();
  } catch (_) { return new Set(); }
}

export function launcherApps(db, user, { craneBase, onlySlugs = null } = {}) {
  const session = { user_id: user.id, crane_role: user.role };
  const asMember = { user_id: user.id, crane_role: null };
  const rows = db.prepare(`
    SELECT a.id, a.slug, a.name, a.description, a.visibility FROM apps a
    WHERE EXISTS (SELECT 1 FROM deployments d WHERE d.app_id = a.id AND d.env = 'production' AND d.status = 'live')
  `).all();
  const out = [];
  for (const app of rows) {
    if (onlySlugs && !onlySlugs.has(app.slug)) continue;
    // Hidden apps stay off the launcher, as on /portal: a hidden app is opened by link only.
    if (app.visibility === 'hidden') continue;
    const role = resolveAppRole(db, session, app);
    if (role === 'none') continue;
    // A platform admin's reach that comes only from being admin is left out.
    if (resolveAppRole(db, asMember, app) === 'none') continue;
    const verdict = decideAccess(effectiveRules(db, app.id, 'production'), {
      method: 'GET', uri: '/', mountPrefix: `/${app.slug}`, appRole: role,
    });
    if (!verdict.ok) continue;
    out.push({
      slug: app.slug,
      name: app.name,
      description: app.description || null,
      url: appUrl(db, app.slug, 'production', { craneBase }),
      icon: iconDataUri(app.slug),
    });
  }
  return out.sort((a, b) => String(a.name).localeCompare(String(b.name)) || a.slug.localeCompare(b.slug));
}

router.get('/', requireAuth, (req, res) => {
  assertEmbeddingLicensed();
  const db = getDb();
  res.set('Cache-Control', 'no-store');
  res.set('Pragma', 'no-cache');
  const apps = launcherApps(db, req.user, { craneBase: issuerOf(req), onlySlugs: credentialApps(req) });
  res.json({ user: { name: req.user.name ?? null, email: req.user.email ?? null }, apps });
});

export default router;
