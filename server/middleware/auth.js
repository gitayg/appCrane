import { agentAccessOn, agentPathAllowed, agentScopes } from '../services/agentKey.js';
import { ensureAppMembership } from '../services/platformAdminAccess.js';
import { manageRouteRefusal } from '../services/manageAccess.js';
import { getDb } from '../db.js';
import { hashApiKey } from '../services/encryption.js';
import { AppError } from '../utils/errors.js';
import { onApiKeyFailure } from '../services/signinRisk/index.js';
import { isAdmin } from '../utils/roles.js';
import { activeViewAs, effectiveUser } from '../services/viewAs.js';
import { lookupAccessToken } from '../services/oauthStore.js';
import { ACCESS_PREFIX, canonicalResource, mcpResourceOf } from '../services/oauthPolicy.js';
import { effectiveScopes, applyCredentialScopes, namesScope } from '../services/mcpBlueprints.js';
import { SCOPE, expandScopes, parseScopeString, launcherAllowed, launcherOnly } from '../services/mcpScopes.js';
import { auditExpiredUse, expiredMessage, expireUserKey, isPast } from '../services/apiKeyExpiry.js';
import { touchSession } from '../services/sessionPolicy.js';
import { userKeyIngressError } from '../utils/ingress.js';
import { recordUserKeyUse } from '../services/userKeyUse.js';
import { auditLogin } from './audit.js';
import { networkOf } from '../services/signinRisk/stuffing.js';
import { observeAuthRefusal } from '../services/mcpBehaviour/index.js';

/**
 * Authentication middleware. Accepts either:
 *   - `X-API-Key:` header (admin-key flow used by the SPA + CLI)
 *   - `Authorization: Bearer <identity_token>` (portal password / OIDC /
 *     SAML sessions persisted in the identity_sessions table)
 *
 * The Bearer fallback was added so the React panels — which now run
 * embedded in /portal via the IIFE bundle — can call admin-style
 * endpoints (/api/auth/me, etc.) using the portal user's session
 * instead of erroring with "Missing X-API-Key header" → 401.
 */
export function requireAuth(req, res, next) {
  const db = getDb();

  // Optional GitHub PAT passed via header — used by the MCP route to forward
  // github_* tool calls to the user's per-user GitHub MCP container. We just
  // attach it to req here; mcp.js handles it. Not stored, not logged.
  const ghToken = req.headers['x-github-token'];
  if (ghToken && typeof ghToken === 'string') req.github_token = ghToken;

  const apiKey = req.headers['x-api-key'];
  if (apiKey) {
    // SECURITY: personal MCP keys (dhk_mcp_*) are restricted to /api/mcp
    // paths. Without this guard a leaked key would authenticate as its
    // issuer on every REST endpoint. (App-scoped keys dhk_app_* were
    // removed entirely in v2.2.12; see auth.js below.)
    //
    // v2.10.6: also allow the staged-upload endpoints (/api/files/staged*).
    // That flow is the designed channel for large binaries an agent can't
    // inline through the JSON-RPC tool args (appcrane_set_data_blob), but it
    // was unreachable for MCP agents because of this restriction. It's
    // low-blast-radius: staged files are owner-scoped, expire, and do nothing
    // until appcrane_push_staged_file (itself MCP-only + per-app authz) lands
    // them — which a leaked MCP key could already invoke.
    const path = req.baseUrl + (req.path || '') || req.originalUrl || '';
    const isMcpPath = path.startsWith('/api/mcp') || path.startsWith('/api/files/staged');

    // Personal MCP key (user-issued; format: dhk_mcp_<random>). Authenticates
    // AS the user but is MCP-only — accessibility resolves dynamically to
    // "apps where this user is currently Owner" (see mcpTools.js).
    let mcpRow = null;
    if (apiKey.startsWith('dhk_mcp_')) {
      const keyHash = hashApiKey(apiKey);
      const row = mcpRow = db.prepare(`
        SELECT umk.id AS umk_id, umk.label, umk.expires_at, umk.revoked_at,
               umk.read_only, umk.coder_session_id, umk.app_id, umk.blueprint_id, umk.agent_access,
               u.id AS uid, u.name, u.email, u.role, u.active, u.kind, u.username,
               u.mcp_app_scope
        FROM user_mcp_keys umk
        JOIN users u ON u.id = umk.user_id
        WHERE umk.key_hash = ?
          AND umk.revoked_at IS NULL
      `).get(keyHash);
      if (row && row.coder_session_id == null && row.expires_at && isPast(row.expires_at)) {
        auditExpiredUse(row.uid, 'mcp', row.umk_id, row.expires_at, req.ip);
        return refuse(req, next, new AppError(expiredMessage(row.expires_at, 'the MCP page (rotate it there)'), 401, 'API_KEY_EXPIRED'),
          { userId: row.uid, method: 'mcp_key', reason: 'expired', keyId: row.umk_id });
      }
      if (row && (row.expires_at == null || !isPast(row.expires_at))) {
        const who = { userId: row.uid, method: 'mcp_key', keyId: row.umk_id };
        if (!row.active) return refuse(req, next, new AppError('Account is deactivated', 403, 'DEACTIVATED'), { ...who, reason: 'deactivated' });
        // An agent's short-lived key (services/agentKey.js): one app, POST /api/mcp and
        // that app's own git repository, and nothing else.
        let agent = null;
        if (row.agent_access) {
          if (!agentAccessOn(db)) return refuse(req, next, new AppError('A platform admin has turned agent access off on this server', 403, 'AGENT_ACCESS_OFF'), { ...who, reason: 'agent_access_off' });
          const app = db.prepare('SELECT slug FROM apps WHERE id = ?').get(row.app_id);
          if (!app) return refuse(req, next, new AppError('Invalid API key', 401, 'UNAUTHORIZED'), { ...who, reason: 'app_gone' });
          if (!agentPathAllowed(req.method, path, app.slug)) {
            return refuse(req, next, new AppError(`This agent access opens POST /api/mcp and the git repository of '${app.slug}' only`, 403, 'KEY_SCOPE_RESTRICTED'), { ...who, reason: 'wrong_scope' });
          }
          const ingressErr = path.startsWith('/git/') ? userKeyIngressError(req, row.uid, 'git') : null;
          if (ingressErr) return refuse(req, next, ingressErr, { ...who, reason: 'private_port_only' });
          agent = { appId: row.app_id, slug: app.slug, name: row.label };
        } else if (!isMcpPath) {
          return refuse(req, next, new AppError('Personal MCP keys (dhk_mcp_*) are restricted to /api/mcp and /api/files/staged endpoints', 403, 'KEY_SCOPE_RESTRICTED'), { ...who, reason: 'wrong_scope' });
        }
        let coder = null;
        if (row.coder_session_id != null) {
          // A coder session key: POST /api/mcp only (not staged files, not the
          // admin catalogue or GitHub-container routes beside it), one app.
          if (req.method !== 'POST' || !/^\/api\/mcp\/?$/.test(path)) {
            return refuse(req, next, new AppError('Coder session keys are restricted to POST /api/mcp', 403, 'KEY_SCOPE_RESTRICTED'), { ...who, reason: 'wrong_scope' });
          }
          const app = db.prepare('SELECT slug FROM apps WHERE id = ?').get(row.app_id);
          if (!app) return refuse(req, next, new AppError('Invalid API key', 401, 'UNAUTHORIZED'), { ...who, reason: 'app_gone' });
          coder = { sessionId: row.coder_session_id, appId: row.app_id, slug: app.slug };
        }
        try { db.prepare("UPDATE user_mcp_keys SET last_used_at = datetime('now') WHERE id = ?").run(row.umk_id); } catch (_) {}
        // SECURITY: mcp_app_scope must be carried onto req.user. This is a
        // hand-picked column list rather than `u.*`, and the column was
        // missing from it — so mcpTools.js read `user.mcp_app_scope` as
        // undefined and every scope an operator set on a dhk_mcp_* key was
        // silently ignored, including '[]' (lock out of MCP entirely). The
        // other two auth paths below select the whole users row and were
        // never affected, which is why the restriction appeared to work when
        // tested with an X-API-Key or a portal session.
        //
        // v2.44.0: user_mcp_keys.read_only travels the same path and would hit
        // the same wall, so it is stamped on BOTH views. It is a property of
        // the key, but callTool()'s userMcpKey argument is optional — a call
        // site that forgets to pass it would silently lose the restriction.
        // Either half alone is enough for the dispatcher to refuse a write.
        req.user = {
          id: row.uid, name: row.name, email: row.email,
          role: row.role, active: row.active, kind: row.kind, username: row.username,
          mcp_app_scope: coder || agent ? coderScope(row.mcp_app_scope, (coder || agent).slug) : row.mcp_app_scope,
          mcp_read_only: !!row.read_only || !!coder,
          ...(coder ? { coder_key: coder } : {}),
          ...(agent ? { agent_access: agent } : {}),
        };
        req.user_mcp_key = {
          id: row.umk_id, label: row.label, read_only: !!row.read_only || !!coder,
          ...(coder ? { coder } : {}),
          ...(agent ? { agent } : {}),
        };
        req.auth_kind = 'mcp_key';
        applyCredentialScopes(req.user, req.user_mcp_key, agent ? agentScopes() : effectiveScopes({ blueprintId: row.blueprint_id }, db));
        return next();
      }
    }

    // App-scoped MCP keys (dhk_app_*) were removed in v2.2.12. The model
    // duplicated what user keys (dhk_mcp_*) plus per-app role assignments
    // already provided. Anyone holding a `dhk_app_*` from before now gets
    // a clear migration message instead of silent rejection.
    if (apiKey.startsWith('dhk_app_')) {
      return refuse(req, next, new AppError(
        'App-scoped keys (dhk_app_*) were removed in v2.2.12. Issue a personal MCP key (dhk_mcp_*) for the user instead, and assign them the appropriate per-app role at /users.',
        410,
        'KEY_TYPE_REMOVED',
      ), { method: 'api_key', reason: 'key_type_removed' });
    }

    // v2.124.0: personal app sign-in keys (dhk_uak_*) open one app's
    // forward_auth gate and nothing on this API. Their hashes live in
    // user_app_keys, so the lookup below could never match one anyway; the
    // explicit refusal is for the person holding it, who would otherwise read
    // "Invalid API key" and assume the key is broken.
    if (apiKey.startsWith('dhk_uak_')) {
      return refuse(req, next, new AppError('App sign-in keys (dhk_uak_*) only sign in to the app they were issued for; they cannot call the AppCrane API', 403, 'KEY_SCOPE_RESTRICTED'),
        { method: 'app_sign_in_key', reason: 'wrong_scope' });
    }

    const userKeyHash = hashApiKey(apiKey);
    const user = db.prepare('SELECT * FROM users WHERE api_key_hash = ?').get(userKeyHash);
    if (!user) {
      const gone = db.prepare('SELECT id, api_key_expires_at FROM users WHERE api_key_expired_hash = ?').get(userKeyHash);
      if (gone) {
        auditExpiredUse(gone.id, 'user', gone.id, gone.api_key_expires_at, req.ip);
        return refuse(req, next, new AppError(expiredMessage(gone.api_key_expires_at), 401, 'API_KEY_EXPIRED'),
          { userId: gone.id, method: 'api_key', reason: 'expired' });
      }
      onApiKeyFailure(req.ip, userKeyHash);
      return refuse(req, next, new AppError('Invalid API key', 401, 'UNAUTHORIZED'), unknownKeyAudit(db, apiKey, userKeyHash, mcpRow));
    }
    if (!user.active) return refuse(req, next, new AppError('Account is deactivated', 403, 'DEACTIVATED'), { userId: user.id, method: 'api_key', reason: 'deactivated' });
    if (user.api_key_expires_at && isPast(user.api_key_expires_at)) {
      try { expireUserKey(db, user.id); } catch (_) {}
      auditExpiredUse(user.id, 'user', user.id, user.api_key_expires_at, req.ip);
      return refuse(req, next, new AppError(expiredMessage(user.api_key_expires_at), 401, 'API_KEY_EXPIRED'),
        { userId: user.id, method: 'api_key', reason: 'expired' });
    }
    // APPCRANE_PRIVATE_API_PORT: a personal key is refused on the public port
    // (utils/ingress.js). Ahead of the last-used stamp: a refusal is not a use.
    const ingressErr = userKeyIngressError(req, user.id, req.baseUrl === '/git' ? 'git' : 'rest');
    if (ingressErr) return refuse(req, next, ingressErr, { userId: user.id, method: 'api_key', reason: 'private_port_only' });
    recordUserKeyUse(user.id, db);
    req.user = user;
    req.auth_kind = 'api_key';
    applyViewAs(req, apiKey);
    return next();
  }

  const bearer = (req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();
  if (bearer && bearer.startsWith(ACCESS_PREFIX)) return oauthAccessToken(req, bearer, next);
  if (bearer) {
    const session = db.prepare(`
      SELECT u.*, s.id AS _session_id, s.last_seen_at AS _session_last_seen_at, s.absolute_expires_at AS _session_absolute_expires_at
      FROM identity_sessions s JOIN users u ON s.user_id = u.id
      WHERE s.token_hash = ? AND s.scope = 'platform' AND datetime(s.expires_at) > datetime('now') AND u.active = 1
    `).get(hashApiKey(bearer));
    if (!session) return refuse(req, next, new AppError('Invalid or expired session', 401, 'UNAUTHORIZED'), { method: 'session', reason: 'unknown_or_expired' });
    const { _session_id, _session_last_seen_at, _session_absolute_expires_at, ...sessionUser } = session;
    try {
      touchSession(db, { id: _session_id, last_seen_at: _session_last_seen_at, absolute_expires_at: _session_absolute_expires_at }, sessionUser);
    } catch (_) {}
    req.user = sessionUser;
    req.auth_kind = 'session';
    applyViewAs(req, bearer);
    return next();
  }

  return next(new AppError('Missing X-API-Key header or Bearer token', 401, 'UNAUTHORIZED'));
}

// View as role (services/viewAs.js). Only the two credentials a person signs
// the dashboard in with can carry one: an identity session and a user API key.
// The record is looked up by the hash of the credential actually presented and
// re-checked against the real user, so it can only ever lower what they see.
function applyViewAs(req, credential) {
  req.auth_credential_hash = hashApiKey(credential);
  const va = activeViewAs(req.auth_credential_hash, req.user);
  if (!va) return;
  req.real_user = req.user;
  req.view_as = va;
  req.user = effectiveUser(req.user, va);
}

// MCP OAuth access token (routes/oauth.js issues them). Usable on POST /api/mcp
// (and GET /api/launcher with scope mcp:launcher) only, for the resource it was issued for, with the approving user's MCP app
// scope and the grant's read-only flag, the same carriage as a dhk_mcp_* key.
function oauthAccessToken(req, token, next) {
  const row = lookupAccessToken(token);
  if (!row) return refuse(req, next, new AppError('Invalid or expired access token', 401, 'UNAUTHORIZED'), { method: 'oauth_token', reason: 'unknown_or_expired' });
  const who = { userId: row.uid, method: 'oauth_token', keyId: `oauth-${row.grant_id}` };
  if (!row.active) return refuse(req, next, new AppError('Account is deactivated', 403, 'DEACTIVATED'), { ...who, reason: 'deactivated' });
  const path = req.baseUrl + (req.path || '') || req.originalUrl || '';
  // Two doors, nothing else: POST /api/mcp, and GET /api/launcher (the list of
  // apps this person may open, routes/launcher.js) for a token whose scopes hold
  // mcp:launcher named explicitly (in the grant or its pinned blueprint; plain mcp
  // does not open it, so an existing connector token gains nothing).
  const isMcp = req.method === 'POST' && /^\/api\/mcp\/?$/.test(path);
  const isLauncher = req.method === 'GET' && /^\/api\/launcher\/?$/.test(path);
  if (!isMcp && !isLauncher) {
    return refuse(req, next, new AppError('OAuth access tokens are restricted to POST /api/mcp (and GET /api/launcher with scope mcp:launcher)', 403, 'KEY_SCOPE_RESTRICTED'), { ...who, reason: 'wrong_scope' });
  }
  if (canonicalResource(row.resource) !== canonicalResource(mcpResourceOf(req))) {
    return refuse(req, next, new AppError('This access token was issued for a different resource', 401, 'UNAUTHORIZED'), { ...who, reason: 'wrong_resource' });
  }
  const eff = effectiveScopes({ scope: row.scope, blueprintId: row.blueprint_id, appIds: row.app_ids, level: row.access_level });
  // A legacy grant (no blueprint, scope exactly mcp or mcp:read) has no
  // effective scope set; read what it was issued for.
  const held = eff ? eff.scopes : expandScopes(row.scope == null ? [SCOPE.FULL] : parseScopeString(row.scope));
  if (isLauncher && !(launcherAllowed(held) && namesScope({ scope: row.scope, blueprintId: row.blueprint_id }, SCOPE.LAUNCHER))) {
    return refuse(req, next, new AppError(`This access token was not granted scope ${SCOPE.LAUNCHER}`, 403, 'INSUFFICIENT_SCOPE'), { ...who, reason: 'wrong_scope' });
  }
  if (isMcp && launcherOnly(held)) {
    return refuse(req, next, new AppError(`This access token holds only scope ${SCOPE.LAUNCHER}, which opens GET /api/launcher and no MCP tool`, 403, 'KEY_SCOPE_RESTRICTED'), { ...who, reason: 'wrong_scope' });
  }
  req.user = {
    id: row.uid, name: row.name, email: row.email,
    role: row.role, active: row.active, kind: row.kind, username: row.username,
    mcp_app_scope: row.mcp_app_scope,
    mcp_read_only: !!row.read_only,
  };
  req.user_mcp_key = {
    id: `oauth-${row.grant_id}`, label: row.client_name, read_only: !!row.read_only,
    oauth: { grant_id: row.grant_id, client_id: row.client_id },
  };
  req.auth_kind = 'oauth';
  applyCredentialScopes(req.user, req.user_mcp_key, eff);
  return next();
}

// A credential was presented and refused: one 'login-failed' row (no row when
// no credential was sent at all, which is every anonymous request). The detail
// names the method, the reason, the address and, for a key that matched a row,
// its row id (already returned by GET /api/me/mcp-keys and written in
// api-key.expired-used rows);
// never the key, the token, its hash or a prefix. One row per minute per source
// network, per method and per key id, so a bot repeating a bad key cannot flood
// the log; the next row carries how many were folded into it.
function refuse(req, next, err, { userId = null, method, reason, keyId = null }) {
  auditLogin(userId, 'failed', { method, reason, ...(keyId != null && { key_id: keyId }), ip: req.ip || null },
    { dedupeKey: `credential:${method}:${networkOf(req.ip)}:${keyId ?? '-'}` });
  // v2.193.0: a known credential refused on an MCP path counts toward the
  // MCP behaviour detector's refusal storm (alerting only).
  observeAuthRefusal(req, { method, reason, keyId, userId });
  return next(err);
}

// An X-API-Key that matched no live user key: a revoked or an expired coder
// MCP key still has its row, so say which, with its owner and id.
function unknownKeyAudit(db, apiKey, keyHash, mcpRow) {
  if (!apiKey.startsWith('dhk_mcp_')) return { method: 'api_key', reason: 'unknown_key' };
  if (mcpRow) return { userId: mcpRow.uid, method: 'mcp_key', reason: 'expired', keyId: mcpRow.umk_id };
  const revoked = db.prepare('SELECT id, user_id FROM user_mcp_keys WHERE key_hash = ? AND revoked_at IS NOT NULL').get(keyHash);
  if (revoked) return { userId: revoked.user_id, method: 'mcp_key', reason: 'revoked', keyId: revoked.id };
  return { method: 'mcp_key', reason: 'unknown_key' };
}

// A coder key's scope is its one app, inside whatever scope its owner's keys
// already have: an owner scope that leaves the app out locks the key out.
function coderScope(ownerScope, slug) {
  if (ownerScope != null && ownerScope !== '') {
    let list = null;
    try { list = JSON.parse(ownerScope); } catch (_) { list = null; }
    if (Array.isArray(list) && !list.map(String).includes(slug)) return '[]';
  }
  return JSON.stringify([slug]);
}

/**
 * Require platform_admin. The global 'admin' tier was retired (migration 105):
 * it granted admin on every app without assignment. A leftover role = 'admin'
 * user object is refused here rather than trusted, so nothing depends on the
 * migration having caught every row.
 */
export function requireAdmin(req, res, next) {
  const role = req.user?.role;
  if (!req.user || role !== 'platform_admin') {
    return next(new AppError('Admin access required', 403, 'FORBIDDEN'));
  }
  next();
}

/**
 * Require platform_admin role specifically. Used only by endpoints that
 * mutate the role-tier system itself (assign/revoke platform_admin, etc.).
 */
export function requirePlatformAdmin(req, res, next) {
  if (!req.user || req.user.role !== 'platform_admin') {
    return next(new AppError('Platform admin access required', 403, 'FORBIDDEN_PLATFORM_ADMIN'));
  }
  next();
}

/**
 * Require user to be assigned to the app (from :slug param).
 * Admin can see app info but NOT env/data routes (enforced separately).
 */
export function requireAppAccess(req, res, next) {
  return requireAppMember(req, res, (err) => (err ? next(err) : manageGate(req, next)));
}

// Past the membership check: everything not in MEMBER_ROUTES is the owner's
// and platform admins' (services/manageAccess.js).
function manageGate(req, next) {
  const refusal = manageRouteRefusal(req, req.appRow);
  return refusal ? next(new AppError(refusal, 403, 'OWNER_ONLY')) : next();
}

/**
 * Membership alone, for a door that is not a per-app API route and does its own
 * checks (git over HTTPS). Everything else uses requireAppAccess.
 */
export function requireAppMember(req, res, next) {
  const { slug } = req.params;
  const db = getDb();

  const app = db.prepare('SELECT * FROM apps WHERE slug = ?').get(slug);
  if (!app) {
    return next(new AppError(`App '${slug}' not found`, 404, 'NOT_FOUND'));
  }

  req.appRow = app;

  const va = req.user.view_as;
  if (va && va.app_id === app.id) {
    if (va.role === 'none') return next(new AppError('You are not assigned to this app', 403, 'FORBIDDEN'));
    if (isAdmin(req.real_user)) return next();
  }

  // Platform admins can access app info (env/data still gated below)
  if (isAdmin(req.user)) {
    return next();
  }

  // Check if user is assigned to this app
  const assignment = db.prepare(
    'SELECT 1 FROM app_users WHERE app_id = ? AND user_id = ?'
  ).get(app.id, req.user.id);

  if (!assignment) {
    return next(new AppError('You are not assigned to this app', 403, 'FORBIDDEN'));
  }

  next();
}

/**
 * Require app user (or platform_admin) — for env vars, data, deploy
 * operations.
 *
 * A platform admin who is not a member of the app is added to it as one, with
 * an audit row, before the request goes on (services/platformAdminAccess.js).
 * Membership means a role row in app_user_roles; app_users is a read-only view
 * of it since v2.94.0.
 */
export function requireAppUser(req, res, next) {
  return requireAssignedAppUser(req, res, (err) => (err ? next(err) : manageGate(req, next)));
}

function requireAssignedAppUser(req, res, next) {
  const { slug } = req.params;
  const db = getDb();

  const app = db.prepare('SELECT * FROM apps WHERE slug = ?').get(slug);
  if (!app) {
    return next(new AppError(`App '${slug}' not found`, 404, 'NOT_FOUND'));
  }

  req.appRow = app;

  if (req.user.view_as?.app_id === app.id && req.user.view_as.role === 'none') {
    return next(new AppError('You are not assigned to this app', 403, 'FORBIDDEN'));
  }

  // Everyone reaching an app's own data (env vars, backups, its database) is a
  // member of it. A platform admin who is not is added here, with an audit row
  // (services/platformAdminAccess.js), so the access is never silent.
  if (ensureAppMembership(req.user, app)) return next();

  return next(new AppError('You are not assigned to this app', 403, 'FORBIDDEN'));
}
