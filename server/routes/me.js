/**
 * GET /api/me — canonical "who is the caller" endpoint for proxied apps.
 *
 * Designed so an app running behind AppCrane's Caddy proxy can do:
 *
 *   const r = await fetch('/api/me');               // default same-origin
 *   if (r.ok) {
 *     const { user, app_role } = await r.json();
 *     // user.id, user.name, user.email, user.role (global)
 *   }
 *
 * Auth precedence (first match wins):
 *   1. `cc_token` cookie — what proxied apps actually have. Browser auto-sends
 *      it on same-origin requests; httpOnly so the app's JS can't read it
 *      directly, but it travels with fetch transparently.
 *   2. `Authorization: Bearer <token>` — for CLI / programmatic callers.
 *   3. `X-API-Key: dhk_*` — admin / agent keys.
 *
 * Optional query: `?app=<slug>` to get the caller's per-app role. Without it
 * the response includes the global role only.
 *
 * On an app's own host (per-app origins, services/appOrigin.js) the only
 * credential is that host's app-session cookie, and the app is the host's:
 * `?app=` and Referer are ignored there.
 *
 * NEVER returns a session token, password hash, or any other secret. Just
 * identity + role so the app can decorate its UI ("Hi, Alice. You're an
 * admin on this app.") or branch its logic.
 */
import { Router } from 'express';
import { getDb } from '../db.js';
import { hashApiKey } from '../services/encryption.js';
import { roleKeysForUser } from '../services/appDefinedRoles.js';
import { AppError } from '../utils/errors.js';
import { auditMiddleware } from '../middleware/audit.js';
import { readCookie, readSessionCookie, cookieWriteAllowed } from '../utils/sessionCookie.js';
import { APP_SESSION_COOKIE } from '../services/appOrigin.js';
import { resolveAppHost } from './appHandoff.js';
import { resolveAppRole } from './identity.js';
import { assertUserKeyIngress } from '../utils/ingress.js';
import {
  userClaudeTokenMeta,
  setUserClaudeToken,
  clearUserClaudeToken,
  validateUserClaudeToken,
} from '../services/userClaudeToken.js';

const router = Router();

function sessionUserFor(db, token) {
  if (!token) return null;
  return db.prepare(`
    SELECT u.* FROM identity_sessions s
    JOIN users u ON s.user_id = u.id
    WHERE s.token_hash = ? AND s.scope = 'platform' AND s.expires_at > datetime('now') AND u.active = 1
  `).get(hashApiKey(token)) || null;
}

function appSessionUserFor(db, token, site) {
  if (!token) return null;
  return db.prepare(`
    SELECT u.* FROM identity_sessions s
    JOIN users u ON s.user_id = u.id
    WHERE s.token_hash = ? AND s.scope = 'app' AND s.app_id = ? AND s.app_env = ?
      AND datetime(s.expires_at) > datetime('now') AND u.active = 1
  `).get(hashApiKey(token), site.app.id, site.env) || null;
}

// Resolve the calling platform user from the proxied-app auth precedence:
// session cookie (what a proxied app's browser has) → Authorization: Bearer →
// X-API-Key. Returns null if none match. Shared by /me and /directory.
// On an app host: that host's app-session cookie and nothing else.
function authedUser(db, req, site = resolveAppHost(db, req.headers.host)) {
  if (site) return appSessionUserFor(db, readCookie(req, APP_SESSION_COOKIE), site);
  return platformUser(db, req);
}

function platformUser(db, req) {
  let user = sessionUserFor(db, readSessionCookie(req));
  if (user) req.authed_by_cookie = true;
  if (!user) {
    const bearer = (req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();
    if (bearer) user = sessionUserFor(db, bearer);
  }
  if (!user) {
    const apiKey = req.headers['x-api-key'];
    if (apiKey) {
      user = db.prepare('SELECT * FROM users WHERE api_key_hash = ? AND active = 1').get(hashApiKey(apiKey)) || null;
      if (user) assertUserKeyIngress(req, user.id, 'me');
    }
  }
  return user;
}

router.get('/me', (req, res) => {
  const db = getDb();
  const site = resolveAppHost(db, req.headers.host);
  const user = authedUser(db, req, site);
  if (!user) throw new AppError('Authentication required', 401, 'UNAUTHORIZED');

  // Per-app role. Resolution order for the app context:
  //   1. Explicit `?app=<slug>` query (caller knows exactly what it wants).
  //   2. Referer fallback — the app's frontend at /<slug>/... or
  //      /<slug>-sandbox/... fetches /api/me, and the browser auto-sends
  //      Referer on same-origin requests. We extract the first path segment
  //      and use it as the slug. SECURITY: this is a pure look-up — the
  //      user's role is computed from THEIR per-app row, not derived from
  //      the slug, so a spoofed Referer can only ask "what's my role on
  //      app X", never escalate. If no Referer / malformed / no match, the
  //      response omits the per-app fields (lean global-only payload).
  let appSlug = site ? site.app.slug : (req.query.app ? String(req.query.app) : null);
  if (!appSlug) {
    const ref = req.headers.referer || '';
    if (ref) {
      try {
        const seg = new URL(ref).pathname.split('/').filter(Boolean)[0];
        if (seg && /^[a-z0-9][a-z0-9-]*$/.test(seg)) appSlug = seg;
      } catch (_) { /* malformed referer — ignore */ }
    }
  }

  // Platform admins are 'admin' on every app (matches /verify).
  // Public apps grant 'viewer' to any authenticated user without an explicit
  // per-app role. Sandbox URLs run at /<slug>-sandbox/* but app_user_roles
  // is keyed to the base slug — try the exact slug first, then strip the
  // suffix as a fallback.
  let appRole = null;
  let appSlugOut = null;
  let appRoles = [];
  if (appSlug) {
    let app = db.prepare('SELECT id, slug, visibility FROM apps WHERE slug = ?').get(appSlug);
    if (!app && appSlug.endsWith('-sandbox')) {
      app = db.prepare('SELECT id, slug, visibility FROM apps WHERE slug = ?')
        .get(appSlug.slice(0, -'-sandbox'.length));
    }
    if (app) {
      appSlugOut = app.slug;
      if (user.kind === 'guest') {
        appRole = resolveAppRole(db, { user_id: user.id, crane_role: user.role }, app);
      } else if (user.role === 'platform_admin') {
        appRole = 'admin';
      } else {
        const r = db.prepare('SELECT app_role FROM app_user_roles WHERE app_id = ? AND user_id = ?').get(app.id, user.id);
        appRole = r?.app_role || (app.visibility === 'public' ? 'viewer' : 'none');
      }
      // v2.41.0: the roles the app defines for ITSELF, as keys. Read from their
      // own tables and never folded into appRole above — an app-defined role
      // confers nothing on AppCrane, which is why an app owner may invent them
      // freely. Note there is no admin short-circuit: grants are explicit only,
      // so a platform admin holds an app's roles only if someone granted them
      // (implicit role collapse is what once made an app deny its owner).
      //
      // Read AFTER appRole and withheld when it is 'none', matching the point
      // /api/identity/verify emits the header — after its own denial. The two
      // are one wire contract and apps are told to use either, so a person the
      // platform denies must not learn their old keys from whichever surface
      // they happened to call.
      if (appRole !== 'none') appRoles = roleKeysForUser(app.id, user.id);
    }
  }

  res.json({
    user: {
      id:       user.id,
      name:     user.name,
      email:    user.email,
      username: user.username,
      role:     user.role,
    },
    ...(appSlugOut !== null && { app: appSlugOut, app_role: appRole, app_roles: appRoles }),
  });
});

/**
 * GET /api/directory — the platform user directory (name + email of ACTIVE
 * users) for apps that need a people-picker / email autocomplete. This is the
 * corp address book, SCIM-synced from the IdP (Okta), so it stays current and
 * an app needs no IdP credentials of its own.
 *
 * Auth: same as /api/me — cc_token cookie (a proxied app frontend can just
 * `fetch('/api/directory')`), Bearer, or X-API-Key. Any authenticated platform
 * user may read it. Minimal projection ONLY — name + email, no ids, roles, or
 * IdP attributes (unlike the admin-only /api/users). Apps should cache the
 * result rather than refetch on every keystroke.
 */
router.get('/directory', (req, res) => {
  const db = getDb();
  const user = authedUser(db, req);
  if (!user) throw new AppError('Authentication required', 401, 'UNAUTHORIZED');
  // Someone from outside (services/guests.js) does not get the staff list.
  if (user.kind === 'guest') throw new AppError('Guests cannot read the directory', 403, 'FORBIDDEN');
  const users = db.prepare(
    "SELECT name, email FROM users WHERE active = 1 AND kind != 'guest' AND email IS NOT NULL AND email != '' ORDER BY name"
  ).all();
  res.json({ users, count: users.length });
});

/**
 * /api/me/claude-token — the caller's own Claude subscription token.
 *
 * Anthropic's `claude setup-token` prints a one-year OAuth token and stores it
 * nowhere; it is consumed as CLAUDE_CODE_OAUTH_TOKEN. Holding one per user is
 * what lets an agent session bill the subscription of the person who started
 * it instead of a platform-wide API key.
 *
 * THE WHOLE SECURITY MODEL IS ONE LINE: every handler below passes
 * `req.user.id` and nothing else to the store. There is deliberately no
 * `:userId` path parameter, no `user_id` body field and no `?user=` query — an
 * unused parameter is a parameter someone wires up later. A platform admin has
 * no route here either: this is a personal credential to a THIRD PARTY's
 * subscription, not platform data, and an admin who could read it could spend
 * someone's Max plan and, on Anthropic's side, act as them. Admin power over
 * this token stops at deleting the user, which cascades the row away (097).
 *
 * Write-only. GET answers `{ present, expiresAt }`; no route returns the token
 * and nothing here logs it — auditMiddleware redacts any key named `token`
 * (utils/auditRedact.js) and the 400 messages never quote what was rejected.
 */

// Resolve the caller the same way /me does on the platform host (cookie ->
// Bearer -> X-API-Key) and publish them as req.user so auditMiddleware
// attributes the entry. 401 before any body is looked at. An app session never
// reaches a personal credential, and a cookie-authenticated write has to come
// from the platform's own pages (sessionCookie.cookieWriteAllowed).
function requireMe(req, res, next) {
  const db = getDb();
  const user = resolveAppHost(db, req.headers.host) ? null : platformUser(db, req);
  if (!user) throw new AppError('Authentication required', 401, 'UNAUTHORIZED');
  if (req.authed_by_cookie && !cookieWriteAllowed(req)) {
    throw new AppError('Cross-site request refused', 403, 'CSRF_REFUSED');
  }
  req.user = user;
  next();
}

router.get('/me/claude-token', requireMe, (req, res) => {
  res.json(userClaudeTokenMeta(req.user.id));
});

router.put('/me/claude-token', requireMe, auditMiddleware('user-claude-token-set'), (req, res) => {
  const token = req.body?.token;
  // Checked here so the caller gets a 400 with the reason rather than the
  // store's 500, and checked AGAIN inside setUserClaudeToken so no other
  // caller can bypass it. The reason string is built from the shape of the
  // value, never from its bytes.
  const reason = validateUserClaudeToken(token);
  if (reason) throw new AppError(reason, 400, 'INVALID_TOKEN');

  const meta = setUserClaudeToken(req.user.id, token, req.body?.expires_at ?? null);
  res.json(meta);
});

router.delete('/me/claude-token', requireMe, auditMiddleware('user-claude-token-clear'), (req, res) => {
  const removed = clearUserClaudeToken(req.user.id);
  res.json({ removed, present: false, expiresAt: null });
});

export default router;
