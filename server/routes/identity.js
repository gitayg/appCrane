import { Router } from 'express';
import crypto from 'crypto';
import { auditLogin, logAudit } from '../middleware/audit.js';
import { maintenanceRow, passesMaintenance, sendMaintenance } from '../services/maintenance.js';
import { viewAsForRequest } from '../services/sandboxViewAs.js';
import { identitySecretFor, signIdentity, signIdentityV2, signIdentityV3 } from '../services/identitySignature.js';
import { sessionAuth, assertStepUpFor, WINDOW_BOUNDS } from '../services/stepUp.js';
import { sendSecurityChangeMail } from '../services/signinRisk/mail.js';
import { existsSync } from 'fs';
import { join, resolve } from 'path';
import { getDb } from '../db.js';
import { verifyPassword, generateSessionToken, hashApiKey, hashPassword } from '../services/encryption.js';
import { AppError } from '../utils/errors.js';
import { setSessionCookie, clearSessionCookie, readSessionCookie, readCookie, cookieWriteAllowed } from '../utils/sessionCookie.js';
import { APP_SESSION_COOKIE, HANDOFF_STATE_COOKIE, HANDOFF_STATE_MAX_AGE_SECONDS } from '../services/appOrigin.js';
import { refuseUnlessSsoOptional } from '../services/authPolicy.js';
import { roleKeysForUser } from '../services/appDefinedRoles.js';
import { noticeForIdentity } from '../services/aiAct/transparency.js';
import { discoverablePortalRow } from '../services/discoverableApps.js';
import log from '../utils/logger.js';
import { isSafeRedirect } from '../utils/safeRedirect.js';
import { frameAncestorsForRedirect } from '../utils/embed.js';
import { decideAccess, effectiveRules } from '../services/accessRules.js';
import { revokeAllGrantsForUser } from '../services/oauthStore.js';
import { passwordLoginMfaStep } from '../services/mfa.js';
import { touchSession } from '../services/sessionPolicy.js';
import { assertUserKeyIngress } from '../utils/ingress.js';
import { noteRequest } from '../services/envActivity.js';
import { auditTrustedSkip, clearTrustedDeviceCookie, hasTrustedDeviceCookie, revokeAllDevices, trustedDeviceFor } from '../services/trustedDevices.js';
import { guardPasswordAttempt, onPasswordFailure, onPasswordSuccess, onSignInSuccess } from '../services/signinRisk/index.js';
import { notPreview } from '../services/previews/store.js';

const ICON_DIR = resolve(process.env.DATA_DIR || './data', 'apps');
const ICON_EXTS = ['png', 'jpg', 'jpeg', 'webp', 'gif', 'svg'];
const hasIcon = (slug) => ICON_EXTS.some(ext => existsSync(join(ICON_DIR, slug, `icon.${ext}`)));

const router = Router();

const SESSION_DURATION_HOURS = parseInt(process.env.SESSION_DURATION_HOURS) || 24;

// In-memory rate limiter for login attempts: 5 per minute per IP
const _loginAttempts = new Map();
// `now` is injectable so a test can prove the window closes and the sweep
// collects, without sleeping through a real 60 seconds.
export function checkLoginRateLimit(ip, now = Date.now()) {
  const rec = _loginAttempts.get(ip);
  if (!rec || now > rec.resetAt) {
    _loginAttempts.set(ip, { count: 1, resetAt: now + 60_000 });
    return true;
  }
  if (rec.count >= 5) return false;
  rec.count++;
  return true;
}

// v2.55.1: sweep expired buckets.
//
// An entry is only ever replaced when THAT IP comes back after its window
// closes, so an address that logs in once and never returns keeps its bucket
// for the life of the process. Every distinct source IP that ever touches
// /api/identity/login costs a permanent Map entry — and the endpoint an
// attacker hits from many addresses is exactly this one, so the growth is
// fastest under the attack the limiter exists to blunt.
//
// index.js already does this for _apiRateMap; the login limiter was written
// without it. Same 5-minute cadence, deliberately: a bucket lives 60s, so this
// only ever removes entries that are already expired and can never evict one
// that is still counting.
//
// Exported so a test can run the sweep on demand rather than waiting five
// minutes, and so the timer and the tested code are the same function — two
// copies of this loop would be free to drift apart.
export function _sweepLoginAttempts(now = Date.now()) {
  for (const [ip, rec] of _loginAttempts) {
    if (now > rec.resetAt) _loginAttempts.delete(ip);
  }
  return _loginAttempts.size;
}

// unref() so the timer does not hold the event loop open. This module is
// imported directly by route tests, and a bare setInterval would keep
// `node --test` running after the assertions finish.
const _loginSweeper = setInterval(_sweepLoginAttempts, 5 * 60_000);
_loginSweeper.unref?.();

/**
 * POST /api/identity/login
 * Login with (email OR username) + password → session token
 * Body: { login: "email or username", password: "xxx", app: "slug" (optional) }
 */
router.post('/login', (req, res) => {
  const ip = req.ip || req.socket?.remoteAddress || 'unknown';
  if (!checkLoginRateLimit(ip)) {
    log.warn(`Login rate limit hit from ${ip}`);
    auditLogin(null, 'failed', { method: 'password', reason: 'rate_limited', limiter: 'ip', ip }, { dedupeKey: `rate_limited:ip:${ip}` });
    throw new AppError('Too many login attempts. Try again in a minute.', 429, 'RATE_LIMITED');
  }

  const { login, password, app } = req.body || {};

  if (!login || !password) {
    throw new AppError('login (email or username) and password are required', 400, 'VALIDATION');
  }

  const db = getDb();

  // Require SSO sign-in (services/authPolicy.js): on unless turned off, in
  // force while an SSO provider is enabled. OIDC/SAML callbacks issue sessions
  // elsewhere and are unaffected; API keys stay API credentials.
  refuseUnlessSsoOptional(db, req, { method: 'password', message: 'Password sign-in is disabled. Use single sign-on.' });

  // Find user by email or username
  const user = db.prepare(
    'SELECT * FROM users WHERE email = ? OR username = ?'
  ).get(login, login);

  const failed = (reason) => auditLogin(user?.id, 'failed', { method: 'password', reason, login: String(login).slice(0, 200), ip });
  let risk;
  try {
    risk = guardPasswordAttempt(db, req, res, { user, login, ip });
  } catch (e) {
    if (e.code === 'RATE_LIMITED') auditLogin(user?.id, 'failed', { method: 'password', reason: 'rate_limited', limiter: 'network', login: String(login).slice(0, 200), ip }, { dedupeKey: `rate_limited:net:${ip}` });
    if (e.code === 'SIGNIN_LOCKED') auditLogin(user?.id, 'failed', { method: 'password', reason: 'locked', login: String(login).slice(0, 200), ip }, { dedupeKey: `locked:${user ? `u:${user.id}` : `l:${String(login).trim().toLowerCase()}`}` });
    throw e;
  }
  if (!user) {
    failed('unknown_user');
    onPasswordFailure(db, risk, { user: null, login, ip });
    throw new AppError('Invalid credentials', 401, 'INVALID_CREDENTIALS');
  }

  if (user.active === 0) {
    failed('deactivated');
    throw new AppError('Account is deactivated. Contact your administrator.', 403, 'DEACTIVATED');
  }

  if (!user.password_hash) {
    failed('no_password');
    throw new AppError('Password not set for this user. Contact admin.', 401, 'NO_PASSWORD');
  }

  let legacyUnavailable = false;
  const passwordOk = verifyPassword(password, user.password_hash, {
    onRehash: (h) => db.prepare('UPDATE users SET password_hash = ? WHERE id = ? AND password_hash = ?').run(h, user.id, user.password_hash),
    onLegacyUnavailable: () => { legacyUnavailable = true; },
  });
  if (!passwordOk) {
    log.warn(`Failed login for "${login}" from ${ip}`);
    failed(legacyUnavailable ? 'legacy_hash_unavailable' : 'bad_password');
    if (!legacyUnavailable) onPasswordFailure(db, risk, { user, login, ip });
    if (legacyUnavailable) throw new AppError('Your password must be reset by an administrator.', 401, 'PASSWORD_RESET_REQUIRED');
    throw new AppError('Invalid credentials', 401, 'INVALID_CREDENTIALS');
  }
  onPasswordSuccess(db, risk);

  // Check app access if app specified
  let appId = null;
  let appRole = null;
  if (app) {
    const appRecord = db.prepare('SELECT * FROM apps WHERE slug = ?').get(app);
    if (appRecord) {
      appId = appRecord.id;
      // Check if user has access
      // Get app-specific role (defaults to 'none' = no access)
      const roleRecord = db.prepare('SELECT app_role FROM app_user_roles WHERE app_id = ? AND user_id = ?').get(appId, user.id);
      appRole = roleRecord?.app_role || 'none';
    }
  }

  // Only here, after the password passed: a remembered device for THIS user
  // replaces the code step, never the password.
  const trustedDevice = trustedDeviceFor(db, req, user);
  if (!trustedDevice && hasTrustedDeviceCookie(req)) clearTrustedDeviceCookie(req, res);
  const mfaStep = trustedDevice ? null : passwordLoginMfaStep(db, user, { appId });
  if (mfaStep) return res.status(401).json(mfaStep);
  if (trustedDevice) auditTrustedSkip(user, trustedDevice, ip);

  // Create session token
  const token = generateSessionToken();
  const tokenHash = hashApiKey(token);
  const expiresAt = new Date(Date.now() + SESSION_DURATION_HOURS * 60 * 60 * 1000).toISOString();

  db.prepare(
    'INSERT INTO identity_sessions (user_id, token_hash, app_id, expires_at) VALUES (?, ?, ?, ?)'
  ).run(user.id, tokenHash, appId, expiresAt);

  // Update last login
  db.prepare("UPDATE users SET last_login_at = datetime('now') WHERE id = ?").run(user.id);

  log.info(`Identity login: ${user.name} (${login})${app ? ' for app ' + app : ''}`);

  // Get all apps with this user's role, health state, and current version.
  // platform_admin counts as admin everywhere — same blast radius, same
  // capabilities. This block was the source of the v2.2.6 follow-up bug
  // where platform_admin saw the "request access" screen for private apps.
  const isAdmin = user.role === 'platform_admin';
  const apps = db.prepare(`
    SELECT a.slug, a.name, a.domain, a.description, a.public_access, a.visibility, a.category,
      -- v2.7.21: explicit per-app role wins; public-→-viewer is only the
      -- fallback for users WITHOUT an explicit row. Old shape returned
      -- 'viewer' for everyone on public apps, wiping owner/admin/user.
      COALESCE(aur.app_role, CASE WHEN a.visibility = 'public' THEN 'viewer' ELSE 'none' END) as app_role,
      CASE WHEN a.github_url IS NOT NULL AND a.github_url != '' THEN 1 ELSE 0 END as has_github,
      hp.is_down as prod_down, hp.last_status as prod_status,
      hs.is_down as sand_down, hs.last_status as sand_status,
      (SELECT version FROM deployments WHERE app_id = a.id AND env = 'production' AND status = 'live' ORDER BY finished_at DESC LIMIT 1) as prod_version,
      (SELECT version FROM deployments WHERE app_id = a.id AND env = 'sandbox'    AND status = 'live' ORDER BY finished_at DESC LIMIT 1) as sand_version
    FROM apps a
    LEFT JOIN app_user_roles aur ON a.id = aur.app_id AND aur.user_id = ?
    LEFT JOIN health_state hp ON a.id = hp.app_id AND hp.env = 'production'
    LEFT JOIN health_state hs ON a.id = hs.app_id AND hs.env = 'sandbox'
    WHERE ${notPreview('a')}
    ORDER BY a.name
  `).all(user.id).map(a => ({
    ...a,
    app_role: isAdmin && (a.app_role === 'none' || a.app_role === 'viewer') ? 'admin' : a.app_role,
    has_icon: hasIcon(a.slug),
    has_github: !!a.has_github,
  })).filter(a => isAdmin || a.visibility !== 'hidden')
    .map(a => (a.app_role === 'none' ? discoverablePortalRow(a, 'app_role') : a));

  // v2.6.18: set cc_token cookie server-side. Eliminates the class
  // of bugs where the SPA's client-side cookie write was missing
  // (direct nav, new tab, browser restart) or had wrong attributes
  // (path / SameSite), which blocked Caddy forward_auth on per-app
  // routes and bounced users to /applications.
  auditLogin(user.id, 'ok', { method: trustedDevice ? 'password+trusted_device' : 'password', ip });
  setSessionCookie(res, token, req);
  onSignInSuccess(req, res, user, { method: 'password', ip });

  res.json({
    token,
    expires_at: expiresAt,
    user: {
      id: user.id,
      name: user.name,
      email: user.email,
      username: user.username,
      avatar_url: user.avatar_url,
      phone: user.phone,
      year_of_birth: user.year_of_birth,
    },
    ...(appRole && { app_role: appRole }),
    apps,
  });
});

const escapeHtml = (v) => String(v).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

// Caddy forward_auth hands a non-2xx verify response straight to the client, so
// this is what the person sees: a page for a browser, JSON for anything else.
function refuseByRule(req, res, verdict, appLabel) {
  const malformed = verdict.reason === 'malformed';
  const status = malformed ? 400 : 403;
  const message = malformed
    ? 'This request path cannot be read unambiguously, so it was refused.'
    : `You need the ${verdict.role} role${verdict.role === 'owner' ? '' : ' or higher'} on ${appLabel} for this page.`;
  const code = malformed ? 'MALFORMED_PATH' : 'ROLE_REQUIRED';
  res.status(status);
  if (req.accepts(['json', 'html']) === 'html') {
    res.type('html').send(`<!doctype html><meta charset="utf-8"><title>Access denied</title>`
      + `<body style="font-family:system-ui,sans-serif;max-width:40rem;margin:4rem auto;padding:0 1rem">`
      + `<h1>Access denied</h1><p>${escapeHtml(message)}</p>`
      + (malformed ? '' : `<p>Ask an owner of ${escapeHtml(appLabel)} for that role.</p>`)
      + `</body>`);
    return;
  }
  res.json({ error: { code, message, ...(malformed ? {} : { required_role: verdict.role }) } });
}

// Per-app role, the one verdict every gate into an app agrees on.
// v2.7.21: correct role precedence is
//   explicit per-app row > global-admin short-circuit > public→viewer > none
// The old order put `visibility === 'public'` first and unconditionally set
// appRole = 'viewer', wiping any explicit app_user_roles entry. That meant
// an owner of a public app got 'viewer' on the wire (X-AppCrane-App-Role),
// and any in-app role gate (e.g. Settings) wrongly denied them.
// `session` is { user_id, crane_role }.
export const resolveAppRole = (db, session, appRecord) => {
  const roleRecord = db.prepare(`
    SELECT r.app_role, u.kind, e.ends_at, datetime(e.ends_at) > datetime('now') AS running
    FROM (SELECT ? AS app_id, ? AS user_id) q
    LEFT JOIN users u ON u.id = q.user_id
    LEFT JOIN app_user_roles r ON r.app_id = q.app_id AND r.user_id = q.user_id
    LEFT JOIN app_access_ends e ON e.app_id = q.app_id AND e.user_id = q.user_id
  `).get(appRecord.id, session.user_id);
  // A guest (services/guests.js) has the apps they were invited to until their
  // date, and nothing by any other route: a public app is public to members.
  if (roleRecord.kind === 'guest') return roleRecord.app_role === 'user' && roleRecord.running ? 'user' : 'none';
  // Past its end date a role no longer counts, before the sweep removes it (services/accessEnds.js).
  if (roleRecord.app_role && !(roleRecord.ends_at && !roleRecord.running)) return roleRecord.app_role; // explicit wins
  if (session.crane_role === 'platform_admin') return 'admin';
  if (appRecord.visibility === 'public') return 'viewer';        // public fallback
  return 'none';
};

// A person with no role on the app, on an app host or at the handoff: they get
// the answer here, with a link to the platform's own access-request page for
// this app (the same /login?denied=1 page the shared-host mode redirects to).
// The link goes to the platform host; nothing about the app session or the
// person is put in it, and no session is handed to the app.
export function accessRequestUrl(slug, appLabel) {
  const domain = String(process.env.CRANE_DOMAIN || '').replace(/^https?:\/\//, '').replace(/\/+$/, '').toLowerCase();
  if (!/^[a-z0-9.-]+(:\d+)?$/.test(domain) || typeof slug !== 'string' || !/^[a-z0-9][a-z0-9-]*$/.test(slug)) return null;
  const q = new URLSearchParams({ denied: '1', app: slug, ...(appLabel ? { name: String(appLabel).slice(0, 200) } : {}) });
  return `https://${domain}/login?${q}`;
}

export function refuseNoAccess(req, res, appLabel, slug = null) {
  const message = `You do not have access to ${appLabel}.`;
  const requestUrl = accessRequestUrl(slug, appLabel);
  res.status(403);
  if (req.accepts(['json', 'html']) === 'html') {
    res.type('html').send(`<!doctype html><meta charset="utf-8"><title>Access denied</title>`
      + `<body style="font-family:system-ui,sans-serif;max-width:40rem;margin:4rem auto;padding:0 1rem">`
      + `<h1>Access denied</h1><p>${escapeHtml(message)}</p>`
      + (requestUrl
        ? `<p><a href="${escapeHtml(requestUrl)}">Request access to ${escapeHtml(appLabel)}</a>. Its owners are notified.</p>`
        : `<p>Ask an owner of ${escapeHtml(appLabel)} for access.</p>`)
      + `</body>`);
    return;
  }
  res.json({ error: { code: 'FORBIDDEN', message }, ...(requestUrl && { request_access_url: requestUrl }) });
}

/**
 * GET /api/identity/verify
 * App calls this to verify a session token and get user info + app role
 * Headers: Authorization: Bearer TOKEN
 * Query: ?app=slug (optional, to get role for specific app)
 */
router.get('/verify', (req, res) => {
  const authHeader = req.headers.authorization || '';
  let token = authHeader.replace('Bearer ', '').trim();
  // v2.6.18: also accept X-API-Key (matches the rest of the AppCrane
  // API surface and lets ops tools / MCP clients hit per-app URLs
  // without juggling browser cookies). Looked up against
  // users.api_key_hash, not identity_sessions — same as the rest of
  // the codebase's middleware/auth.js path.
  const apiKey = (req.headers['x-api-key'] || '').toString().trim();
  // A page's own fetch, XHR or WebSocket cannot follow a redirect to the sign-in
  // page: the browser blocks it as cross-origin and the app sees only "Failed to
  // fetch". So those get a plain 401/403, like an API client. Opening a page
  // (navigate, iframes included) still goes to sign in, as does a browser too old
  // to send Sec-Fetch-Dest, unless it says it is an XHR.
  const background = req.headers['sec-fetch-dest']
    ? ['empty', 'websocket'].includes(req.headers['sec-fetch-dest']) && req.headers['sec-fetch-mode'] !== 'navigate' // a download link is empty + navigate
    : !!req.headers['sec-websocket-key'] || req.headers['x-requested-with'] === 'XMLHttpRequest'; // Chrome sends no Sec-Fetch-* on a WebSocket
  const isApiClient = !!(authHeader || apiKey) || background; // browsers/Caddy don't send either header

  // Per-app origins (services/appOrigin.js): Caddy calls with host=isolated
  // from an app's own host. There only a session issued for THIS app and
  // environment counts (scope 'app'), from the app host's own cookie or as a
  // Bearer; a platform session never does. Everything after authentication is
  // the same as on the platform host.
  const isolated = req.query.host === 'isolated';
  const isolatedEnv = req.query.env === 'sandbox' ? 'sandbox' : 'production';

  // Fallback: the session cookie (forwarded by Caddy forward_auth from the browser)
  if (!token && !apiKey) {
    token = (isolated ? readCookie(req, APP_SESSION_COOKIE) : readSessionCookie(req)) || '';
  }

  // v2.5.14: always build an absolute https://<crane-host>/login URL so a
  // Caddy forward_auth 302 can never produce a slug-prefixed relative
  // path. Tries CRANE_DOMAIN, then X-Forwarded-Host, then req.headers.host.
  // Strips any accidental scheme prefix on CRANE_DOMAIN (= "https://x.com"
  // would otherwise yield "https://https://x.com/login"). Falls back to
  // localhost only when no usable host is found anywhere — that means
  // we're not behind a proxy and the verify endpoint shouldn't have been
  // reachable from a browser anyway.
  function craneAbsBase() {
    const proto = req.headers['x-forwarded-proto'] || 'https';
    let host = process.env.CRANE_DOMAIN
      || req.headers['x-forwarded-host']
      || req.headers.host
      || '';
    host = String(host).replace(/^https?:\/\//, '').replace(/\/+$/, '');
    if (!host) return `http://localhost:${process.env.PORT || 5001}`;
    return `${proto}://${host}`;
  }
  const craneUrl = craneAbsBase();

  // Reconstruct original URL from Caddy forward_auth headers for post-login redirect.
  //
  // Caddy's default directive ordering runs `uri strip_prefix /<slug>` BEFORE
  // forward_auth, so X-Forwarded-Uri arrives stripped (e.g. '/' for a /<slug>
  // root request, '/sub' for /<slug>/sub). Without compensation, the post-SSO
  // redirect lands on '/' instead of '/<slug>'.
  //
  // Caddyfile generator now passes ?prefix=/<slug-or-sandbox-prefix> on the
  // verify URL — we re-prepend it here. Falls back to ?app=<slug> if prefix
  // is missing (e.g. older Caddyfile from a pre-v1.25.2 deployment).
  //
  // v2.5.14: dedupe nested `?redirect=` chains. If a previous redirect
  // loop already wrapped the URL once (e.g. login → app → forward_auth
  // fail → login again with the previous /login?redirect=… as the new
  // redirect target), unwrap until we have the innermost concrete URL.
  // Caps at 5 levels so a malicious crafted chain can't pin a CPU.
  function unwrapNestedRedirect(url) {
    let cur = url;
    for (let i = 0; i < 5; i++) {
      try {
        const u = new URL(cur);
        // Only unwrap when the URL itself points at a /login route on
        // any host — that's the loop signature. Real apps with their
        // own ?redirect= params keep their value.
        if (!/\/login\/?$/.test(u.pathname)) return cur;
        const inner = u.searchParams.get('redirect');
        if (!inner) return cur;
        cur = inner;
      } catch (_) {
        return cur;
      }
    }
    return cur;
  }

  function originalUrl() {
    const proto = req.headers['x-forwarded-proto'] || 'https';
    const host  = req.headers['x-forwarded-host']  || process.env.CRANE_DOMAIN || '';
    let uri     = req.headers['x-forwarded-uri']   || '';
    const prefix = req.query.prefix || (req.query.app ? '/' + req.query.app : '');
    if (prefix) {
      if (!uri || uri === '/') uri = prefix;
      else if (!uri.startsWith(prefix)) uri = prefix + uri;
    }
    if (!host || !uri) return '';
    const rawUrl = `${proto}://${host}${uri}`;
    return unwrapNestedRedirect(rawUrl);
  }

  // The deep link travels as a same-host PATH, not an absolute URL.
  //
  // It used to be `https://<host>/<slug>`, and every consumer downstream only
  // accepts a path: /login's forwardToLaunch runs isSafeRedirect, which refuses
  // any absolute URL (correctly — it is the open-redirect guard), so the target
  // was logged as "dropped unsafe redirect target" and discarded. Two measured
  // consequences: every signed-out visitor to an app landed on /launch instead
  // of the app they asked for, and an app embedded in an iframe on a sibling
  // host stayed blank, because the frame-ancestors relaxation for the sign-in
  // step keys on `?redirect=/<slug>` and never saw one.
  //
  // Only when the request arrived on the platform's own host. forward_auth is
  // only emitted under that host today, but a request from any other host keeps
  // the absolute form, so it is never silently re-pointed at a same-named path
  // here. A path that is not itself a safe redirect is dropped rather than sent.
  function redirectTargetFor(orig) {
    if (!orig) return '';
    try {
      const u = new URL(orig);
      if (u.host !== new URL(craneUrl).host) return orig;
      const path = u.pathname + u.search + u.hash;
      return isSafeRedirect(path) ? path : '';
    } catch (_) {
      return '';
    }
  }

  // An app host signs in through the platform host: a one-time handoff that
  // comes back to the URI the visitor asked for (forward_auth runs before any
  // rewrite there, so X-Forwarded-Uri is the original).
  // The state cookie is set on the app host (Caddy returns this response
  // there) and its hash rides along, binding the code to this browser.
  // One value per browser, reused: a value per request let a second tab, or an
  // open page polling after its session ended, replace the one a sign-in in
  // progress was waiting for. A page's fetch never gets here (`background`
  // above); a module script does and cannot finish a sign-in either, so it never
  // sets the cookie.
  function handoffRedirect() {
    const domain = String(process.env.CRANE_DOMAIN || '').replace(/^https?:\/\//, '').replace(/\/+$/, '');
    const base = domain ? `https://${domain}` : craneUrl;
    const held = readCookie(req, HANDOFF_STATE_COOKIE);
    const state = /^[\w-]{43}$/.test(held || '') ? held : crypto.randomBytes(32).toString('base64url');
    if (!['cors', 'same-origin', 'websocket'].includes(req.headers['sec-fetch-mode'])) {
      res.cookie(HANDOFF_STATE_COOKIE, state, {
        httpOnly: true, secure: true, sameSite: 'lax', path: '/', maxAge: HANDOFF_STATE_MAX_AGE_SECONDS * 1000,
      });
    }
    const p = new URLSearchParams({
      app: String(req.query.app || ''),
      env: isolatedEnv,
      state: hashApiKey(state),
      return: String(req.headers['x-forwarded-uri'] || '/'),
      ...(req.headers['x-forwarded-host'] && { site: String(req.headers['x-forwarded-host']) }),
    });
    return res.redirect(302, `${base}/api/identity/handoff?${p}`);
  }

  function signedOut(message, code) {
    res.set('Cache-Control', 'no-store');
    if (background && !authHeader && !apiKey) return new AppError('You are signed out. Reload the page to sign in again.', 401, 'SIGNED_OUT');
    return new AppError(message, 401, code);
  }

  function signIn() {
    return isolated ? handoffRedirect() : loginRedirect();
  }

  function loginRedirect(extra = {}) {
    const orig = redirectTargetFor(originalUrl());
    // This 302 is the first hop an embedded frame sees, so it carries the same
    // relaxation as /login and /launch rather than the global SAMEORIGIN.
    const fa = frameAncestorsForRedirect(getDb(), orig);
    if (fa) {
      res.removeHeader('X-Frame-Options');
      res.setHeader('Content-Security-Policy', `frame-ancestors ${fa}`);
    }
    const p = new URLSearchParams({ ...(orig && { redirect: orig }), ...extra });
    const qs = p.toString() ? '?' + p.toString() : '';
    return res.redirect(302, `${craneUrl}/login${qs}`);
  }

  if (!token && !apiKey) {
    if (!isApiClient) return signIn();
    throw signedOut('Authorization: Bearer TOKEN, X-API-Key, or cc_token cookie required', 'NO_TOKEN');
  }

  const db = getDb();

  // Resolve to a session-like row { user_id, name, email, username,
  // avatar_url, phone, year_of_birth, crane_role, user_active,
  // app_id, expires_at }. Two paths:
  //   (1) X-API-Key  → users.api_key_hash (no expiry, no app_id)
  //   (2) Bearer / cc_token → identity_sessions
  let session = null;
  if (apiKey && apiKey.startsWith('dhk_uak_')) {
    // v2.124.0: a personal app sign-in key (migration 153). It opens ONE app's
    // gate and nothing else, so the app it names must be the app being entered.
    // A request with no ?app= is a bare verify, not entering any app, and is
    // refused too — otherwise the key would answer "who am I" platform-wide.
    // What it grants is still the user's CURRENT role on that app, resolved
    // below exactly as for a browser session.
    const k = db.prepare(`
      SELECT k.id AS key_id, k.app_id AS key_app_id, a.slug AS key_app_slug,
             u.id as user_id, u.name, u.email, u.username, u.avatar_url, u.phone, u.year_of_birth,
             u.role as crane_role, u.active as user_active
      FROM user_app_keys k
      JOIN users u ON u.id = k.user_id
      JOIN apps a ON a.id = k.app_id
      WHERE k.key_hash = ?
        AND k.revoked_at IS NULL
        AND (k.expires_at IS NULL OR k.expires_at > datetime('now'))
    `).get(hashApiKey(apiKey));
    if (!k) throw new AppError('Invalid, revoked or expired app key', 401, 'INVALID_TOKEN');
    const requested = new URL(req.url, 'http://x').searchParams.get('app');
    if (!requested || requested !== k.key_app_slug) {
      throw new AppError('This key signs in only to the app it was issued for', 403, 'KEY_SCOPE_RESTRICTED');
    }
    try { db.prepare("UPDATE user_app_keys SET last_used_at = datetime('now') WHERE id = ?").run(k.key_id); } catch (_) {}
    session = {
      user_id: k.user_id, name: k.name, email: k.email, username: k.username, avatar_url: k.avatar_url,
      phone: k.phone, year_of_birth: k.year_of_birth, crane_role: k.crane_role, user_active: k.user_active,
      app_id: k.key_app_id, expires_at: null, via_app_key: true,
    };
  } else if (apiKey) {
    const keyHash = hashApiKey(apiKey);
    const u = db.prepare(`
      SELECT id as user_id, name, email, username, avatar_url, phone, year_of_birth,
             role as crane_role, active as user_active
      FROM users WHERE api_key_hash = ?
    `).get(keyHash);
    if (u) {
      // APPCRANE_PRIVATE_API_PORT: forward_auth subrequests from a public site
      // carry the public stamp, so a personal key cannot open an app host there.
      if (u.user_active !== 0) assertUserKeyIngress(req, u.user_id, 'verify');
      session = { ...u, app_id: null, expires_at: null };
    }
  } else {
    const tokenHash = hashApiKey(token);
    // SECURITY: pull u.active too so a deactivated user's lingering session
    // doesn't keep waving them through Caddy forward_auth into iframed apps
    // (security review v1.27.34 H6). Lookup remains a single query so the
    // existing redirect-when-cookie-only flow stays intact.
    const select = `
      SELECT s.*, u.id as user_id, u.name, u.email, u.username, u.avatar_url, u.phone, u.year_of_birth, u.role as crane_role, u.active as user_active, u.kind as user_kind
      FROM identity_sessions s
      JOIN users u ON s.user_id = u.id
      WHERE s.token_hash = ?`;
    session = isolated
      ? db.prepare(`${select} AND s.scope = 'app' AND s.app_env = ?
          AND s.app_id = (SELECT id FROM apps WHERE slug = ?)`).get(tokenHash, isolatedEnv, String(req.query.app || ''))
      : db.prepare(`${select} AND s.scope IN ('platform', 'guest')`).get(tokenHash);

    if (session && session.expires_at && new Date(session.expires_at) < new Date()) {
      db.prepare('DELETE FROM identity_sessions WHERE token_hash = ?').run(tokenHash);
      if (!isApiClient) return signIn();
      throw signedOut('Token expired', 'TOKEN_EXPIRED');
    }
  }

  if (!session) {
    if (!isApiClient) return signIn();
    throw signedOut('Invalid or expired token', 'INVALID_TOKEN');
  }

  // Refuse the session if the user has been deactivated since login. The
  // session row stays (so they can't slip through during cleanup) but no
  // operation is performed on their behalf.
  if (session.user_active === 0) {
    if (!isApiClient) return signIn();
    throw new AppError('Account is deactivated', 403, 'DEACTIVATED');
  }
  if (!apiKey) touchSession(db, session, { role: session.crane_role });

  // Get app role
  const url = new URL(req.url, `http://${req.headers.host}`);
  const appSlug = url.searchParams.get('app');
  let appRole = null;
  let appName = null;
  // The app whose context this verify runs in, kept so the app-defined roles
  // below are read for THAT app and no other. Set alongside appRole so the two
  // can never disagree about which app was resolved.
  let appIdForRoles = null;


  if (appSlug) {
    const appRecord = db.prepare('SELECT * FROM apps WHERE slug = ?').get(appSlug);
    if (appRecord) {
      appName = appRecord.name;
      appIdForRoles = appRecord.id;
      appRole = resolveAppRole(db, session, appRecord);
    }
  } else if (session.app_id) {
    const appRecord = db.prepare('SELECT * FROM apps WHERE id = ?').get(session.app_id);
    if (appRecord) {
      appName = appRecord.name;
      appIdForRoles = session.app_id;
      appRole = resolveAppRole(db, session, appRecord);
    }
  }

  // Deny access if user has no role for the requested app
  if (appRole === 'none') {
    if (!isApiClient && session.user_kind === 'guest') return res.redirect(302, `${craneUrl}/guest?denied=1`);
    if (isolated && (!isApiClient || background)) return refuseNoAccess(req, res, appName || appSlug, appSlug);
    if (!isApiClient) return loginRedirect({ denied: '1', app: appSlug || '', name: appName || '' });
    throw new AppError('You do not have access to this app', 403, 'FORBIDDEN');
  }

  // Maintenance (services/maintenance.js): everybody but the app's owners and
  // admins gets the owner's page. Only for a page request through Caddy.
  if (appIdForRoles && appSlug && req.headers['x-forwarded-uri'] !== undefined && !passesMaintenance(appRole)) {
    const env = isolated ? isolatedEnv : (req.query.prefix === `/${appSlug}-sandbox` ? 'sandbox' : 'production');
    const down = maintenanceRow(db, appIdForRoles, env);
    if (down) return sendMaintenance(db, req, res, db.prepare('SELECT * FROM apps WHERE id = ?').get(appIdForRoles), env, down);
  }

  // Sandbox opened as another person (services/sandboxViewAs.js): from here the app
  // is told about them. The access check above and the visit below are the real person's.
  const realUserId = session.user_id;
  let viewedBy = null;
  if (appIdForRoles && appSlug && !apiKey && (isolated ? isolatedEnv === 'sandbox' : req.query.prefix === `/${appSlug}-sandbox`)) {
    const appRecord = db.prepare('SELECT * FROM apps WHERE id = ?').get(appIdForRoles);
    const va = viewAsForRequest(db, appRecord, session, { method: req.headers['x-forwarded-method'], websocket: !!req.headers['sec-websocket-key'] });
    if (va) {
      viewedBy = realUserId;
      session = { ...session, ...va.person };
      appRole = va.sample ? 'user' : resolveAppRole(db, session, appRecord);
    }
  }

  // Path role rules (services/accessRules.js): the app's own pages and APIs
  // that need more than plain access. Only a Caddy forward_auth call carries
  // X-Forwarded-Uri, and Caddy always sets ?app=, so a direct /verify call by
  // an API client is not a page request and is not gated here.
  const forwardedUri = req.headers['x-forwarded-uri'];
  if (appIdForRoles && appSlug && forwardedUri !== undefined) {
    const sandboxMount = `/${appSlug}-sandbox`;
    const env = isolated ? isolatedEnv : (req.query.prefix === sandboxMount ? 'sandbox' : 'production');
    const verdict = decideAccess(effectiveRules(db, appIdForRoles, env), {
      method: req.headers['x-forwarded-method'],
      uri: forwardedUri,
      mountPrefix: env === 'sandbox' ? sandboxMount : `/${appSlug}`,
      appRole,
      headers: req.headers,
    });
    if (!verdict.ok) return refuseByRule(req, res, verdict, appName || appSlug);
  }

  // Record visit (one row per user/app/day via UPSERT — no-op if already exists)
  const visitAppId = appSlug ? appIdForRoles : session.app_id;
  if (visitAppId) {
    const today = new Date().toISOString().slice(0, 10);
    db.prepare('INSERT OR IGNORE INTO app_visits (user_id, app_id, day) VALUES (?, ?, ?)').run(realUserId, visitAppId, today);
  }

  // Request activity per environment (services/envActivity.js): only a Caddy
  // forward_auth call carries X-Forwarded-Uri, so a direct API call to verify
  // is not counted as use of the app.
  if (appIdForRoles && appSlug && forwardedUri !== undefined) {
    const env = isolated ? isolatedEnv : (req.query.prefix === `/${appSlug}-sandbox` ? 'sandbox' : 'production');
    noteRequest(appIdForRoles, env, realUserId ?? null);
  }

  // v2.7.19: emit X-AppCrane-* response headers so Caddy's per-app
  // forward_auth blocks can copy_headers them onto the upstream request,
  // and deployed apps read identity directly from the request — no callback
  // to /api/me needed. The matching `request_header -X-AppCrane-*` strip in
  // the Caddy generator kills client header-smuggling, so what the app
  // receives is guaranteed platform-issued. Match the documented contract:
  //   X-AppCrane-User       — email (backward-compat single identifier)
  //   X-AppCrane-User-Id    — numeric id as string
  //   X-AppCrane-User-Email — email
  //   X-AppCrane-User-Name  — display name (URL-encoded for non-Latin-1 safety)
  //   X-AppCrane-User-Role  — global role token (platform_admin / admin / user)
  //   X-AppCrane-App-Role   — per-app role (owner / admin / user / viewer)
  //   X-AppCrane-Is-Admin   — '1' / '0', see below
  //   X-AppCrane-App-Roles  — app-defined role keys, comma-separated; see below
  if (session.user_id !== undefined && session.user_id !== null) {
    res.setHeader('X-AppCrane-User-Id', String(session.user_id));
  }
  if (session.email) {
    res.setHeader('X-AppCrane-User', session.email);
    res.setHeader('X-AppCrane-User-Email', session.email);
  }
  if (session.name) {
    // HTTP headers are Latin-1; URL-encode so non-ASCII names round-trip
    // safely. App parsers should decodeURIComponent() on read.
    res.setHeader('X-AppCrane-User-Name', encodeURIComponent(session.name));
  }
  if (session.crane_role) {
    res.setHeader('X-AppCrane-User-Role', session.crane_role);
  }
  if (appRole) {
    res.setHeader('X-AppCrane-App-Role', appRole);
  }

  // v2.40.0: X-AppCrane-Is-Admin — the platform's own answer to "does this
  // person hold admin power here?", so an app never has to re-derive it from
  // two role strings whose ordering it can't see.
  //
  // The ordering is none < viewer < user < admin < owner, and 'owner' is where
  // apps kept getting it wrong: an app comparing App-Role === 'admin' denies the // role:platform-admin-skipped
  // OWNER of the app — the highest tier — from its own settings page. That is a
  // real bug we've now debugged more than once, and it is the reason this header
  // exists rather than more documentation about role ordering.
  //
  // When there IS an app context, App-Role is the whole answer — the global role
  // is deliberately NOT OR-ed in. resolveAppRole() above already folds the
  // global-admin short-circuit in as a FALLBACK, and lets an explicit
  // app_user_roles row beat it (v2.7.21). So a platform_admin an app owner has
  // deliberately seated as 'user' resolves to 'user', and this header must agree:
  // OR-ing crane_role back in would emit App-Role: user alongside Is-Admin: 1 —
  // two platform-issued headers contradicting each other about the one question
  // this header exists to settle, and it would re-grant the per-app power that
  // the explicit row was written to remove.
  //
  // Without an app context (a bare /verify with no ?app=) there is no App-Role
  // to defer to, and the global role is the only thing left to answer with.
  //
  // Always emitted on this path, '0' included: reaching this line means a
  // session WAS verified, so '0' honestly means "verified, not an admin". On the
  // headless and per-path-bypass routes /verify is never called at all, so no
  // value is emitted there — and Caddy strips any the client sent, so the header
  // is ABSENT rather than fabricated. A '0' would read as "verified, not an
  // admin" when nothing was verified, which is a worse ambiguity than the one
  // this fixes. Apps distinguish the two by reading X-AppCrane-Auth-Mode, which
  // Caddy stamps on every proxied request including those routes.
  const isPlatformAdmin = session.crane_role === 'platform_admin';
  const isAppAdmin = appRole === 'admin' || appRole === 'owner';
  res.setHeader('X-AppCrane-Is-Admin', (appRole ? isAppAdmin : isPlatformAdmin) ? '1' : '0');

  // v2.41.0: X-AppCrane-App-Roles — the roles the APP defines for itself
  // (approver, auditor, reviewer...), comma-separated. AppCrane stores and
  // issues them; the app enforces them.
  //
  // They are CARRIED, never CONSULTED. Nothing above this line reads them:
  // resolveAppRole, the Is-Admin computation and every AppCrane authz check are
  // untouched by what an app owner types into a settings form. That separation
  // is the whole feature — if these keys could reach a platform decision, an app
  // owner would author their own escalation by naming a role.
  //
  // Read for the resolved app only, and only after the appRole === 'none' denial
  // above — a person who cannot enter the app is never told what they hold in it.
  //
  // OMITTED when the set is empty rather than sent as an empty value. The app's
  // natural test is `header?.split(',')`, and an empty string splits to [''] —
  // one phantom role named '' that no app defines. Absence is unambiguous.
  const appRoleKeys = appIdForRoles ? roleKeysForUser(appIdForRoles, session.user_id) : [];
  if (appRoleKeys.length > 0) {
    res.setHeader('X-AppCrane-App-Roles', appRoleKeys.join(','));
  }

  // v2.124.0: say when the caller signed in with an app key rather than a
  // browser session, so an app can let a script do less than its person can
  // (the Work Review hub accepts an app key on its upload endpoint only).
  // Present only on that path; Caddy strips any copy a client sends. It is NOT
  // in the v1 signature: adding a header to IDENTITY_SIGNED_HEADERS changes the
  // signed string, and every deployed app on an older appcrane-tenant would
  // start rejecting every request.
  if (session.via_app_key) res.setHeader('X-AppCrane-Auth-Via', 'app-key');
  else if (viewedBy !== null) res.setHeader('X-AppCrane-Auth-Via', `view-as:${viewedBy}`);

  // Step-up (services/stepUp.js): when the person behind a browser session last
  // authenticated (sign-in or step-up, unix seconds) and with which second
  // factor, so an app can demand recent authentication itself and send the
  // person to /api/identity/step-up/app when it is too old. Only a session
  // has them; a key never authenticated interactively. Signed by v3 only:
  // adding them to v1 or v2 would change those signed strings.
  const auth = session.token_hash ? sessionAuth(db, session.token_hash) : null;
  if (auth && Number.isFinite(auth.authTimeMs)) {
    res.setHeader('X-AppCrane-Auth-Time', String(Math.floor(auth.authTimeMs / 1000)));
    res.setHeader('X-AppCrane-Auth-Mfa', auth.mfa || 'none');
  }

  // v2.97.0: sign everything above with the app's own secret, LAST, so the
  // signature covers exactly the values Caddy is about to copy. The app checks
  // it with appcrane-tenant verifyIdentity() and so can reject headers that
  // reached it some way other than through this proxy.
  if (appIdForRoles) {
    const ts = Math.floor(Date.now() / 1000);
    // Caddy sets this URL, not the client: the sandbox route passes
    // prefix=/<slug>-sandbox. Each environment signs with its own secret.
    const signEnv = isolated ? isolatedEnv
      : (appSlug && req.query.prefix === `/${appSlug}-sandbox` ? 'sandbox' : 'production');
    const secret = identitySecretFor(db, appIdForRoles, signEnv);
    res.setHeader('X-AppCrane-Identity-Ts', String(ts));
    const issued = (h) => {
      const v = res.getHeader(h);
      return v === undefined ? undefined : String(v);
    };
    // Not on a view-as: v1 leaves Auth-Via out, and that is what says who it really is.
    if (viewedBy === null) res.setHeader('X-AppCrane-Identity-Sig', signIdentity(secret, ts, issued));
    // v2.125.14: v2 also covers X-AppCrane-Auth-Via, which v1 leaves out.
    res.setHeader('X-AppCrane-Identity-Sig-V2', signIdentityV2(secret, ts, issued));
    res.setHeader('X-AppCrane-Identity-Sig-V3', signIdentityV3(secret, ts, issued));
  }

  res.json({
    user: {
      id: session.user_id,
      name: session.name,
      email: session.email,
      username: session.username,
      avatar_url: session.avatar_url,
      phone: session.phone,
      year_of_birth: session.year_of_birth,
    },
    ...(appRole && { role: appRole, app: appSlug || appName }),
    ...(appIdForRoles && { ai_notice: noticeForIdentity(db, appIdForRoles) }),
    expires_at: session.expires_at,
  });
});

// Signing out of AppCrane ends the session and every app session the sign-in
// handoff issued from it (scope 'app', parent_token_hash).
export function endPlatformSession(db, tokenHash) {
  db.prepare("DELETE FROM identity_sessions WHERE token_hash = ? AND scope IN ('platform', 'guest')").run(tokenHash);
  db.prepare("DELETE FROM identity_sessions WHERE parent_token_hash = ? AND scope = 'app'").run(tokenHash);
}

// Sign-out ends every session this request holds: the token it sent and the one
// in its cookie. A copy of the cookie would otherwise go on working until it
// expired. Another site cannot send the cookie (SameSite, cookieWriteAllowed).
export function signOut(req, res, token) {
  const tokens = new Set([token, cookieWriteAllowed(req) ? readSessionCookie(req) : null].filter(Boolean));
  for (const t of tokens) endPlatformSession(getDb(), hashApiKey(t));
  clearSessionCookie(res);
  return tokens.size > 0;
}

/**
 * POST /api/identity/logout
 * End the session of the Bearer token and of the session cookie, whichever are sent.
 */
router.post('/logout', (req, res) => {
  const bearer = (req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();
  const ended = signOut(req, res, bearer);
  res.json({ message: ended ? 'Logged out' : 'No token provided' });
});

/**
 * POST /api/identity/refresh-cookie
 * Re-establish the httpOnly cc_token cookie from a valid session Bearer.
 *
 * v2.7.8: the cookie is now httpOnly, so the SPA can no longer write it
 * itself. On load the SPA calls this with its localStorage session token so
 * Caddy's forward_auth on per-app routes has the cookie — covers sessions
 * created before the cookie was server-managed and any cookie loss. Only a
 * caller already holding a live session token can set the cookie (for that
 * same token), so there's no new auth surface.
 */
router.post('/refresh-cookie', (req, res) => {
  const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();
  if (!token) throw new AppError('Bearer session token required', 401, 'UNAUTHORIZED');

  const db = getDb();
  const row = db.prepare(`
    SELECT s.id FROM identity_sessions s
    JOIN users u ON s.user_id = u.id
    WHERE s.token_hash = ? AND s.scope = 'platform' AND s.expires_at > datetime('now') AND u.active = 1
  `).get(hashApiKey(token));
  if (!row) throw new AppError('Invalid or expired session', 401, 'UNAUTHORIZED');

  setSessionCookie(res, token, req);
  res.json({ ok: true });
});

/**
 * POST /api/identity/logout-beacon
 * navigator.sendBeacon-compatible logout. The Beacon API can't set custom
 * headers (no Authorization), so the token rides in the request body. This
 * endpoint is otherwise identical to /logout and exists purely so the SPA
 * can fire-and-forget a session invalidation that survives the immediate
 * page navigation. Fail-open on parse error — the goal is best-effort
 * cleanup, not a hard auth surface.
 */
router.post('/logout-beacon', (req, res) => {
  const token = (req.body && typeof req.body.token === 'string' && req.body.token.trim()) || '';
  try { signOut(req, res, token); } catch (_) {}
  res.status(204).end();
});

/**
 * GET /api/identity/me
 * Get current user profile from session token
 * Headers: Authorization: Bearer TOKEN
 */
router.get('/me', (req, res) => {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.replace('Bearer ', '').trim();

  if (!token) throw new AppError('Authorization: Bearer TOKEN header required', 401, 'NO_TOKEN');

  const db = getDb();
  const tokenHash = hashApiKey(token);

  const session = db.prepare(`
    SELECT u.* FROM identity_sessions s
    JOIN users u ON s.user_id = u.id
    WHERE s.token_hash = ? AND s.scope = 'platform' AND s.expires_at > datetime('now') AND u.active = 1
  `).get(tokenHash);

  if (!session) throw new AppError('Invalid or expired token', 401, 'INVALID_TOKEN');

  // Get all apps with roles, health state, and current version. Same
  // platform_admin treatment as above — global admins of either tier
  // bypass per-app role restrictions.
  const isAdmin = session.role === 'platform_admin';
  const apps = db.prepare(`
    SELECT a.slug, a.name, a.domain, a.description, a.public_access, a.visibility, a.category,
      -- v2.7.21: same precedence fix as above — explicit role wins.
      COALESCE(aur.app_role, CASE WHEN a.visibility = 'public' THEN 'viewer' ELSE 'none' END) as role,
      CASE WHEN a.github_url IS NOT NULL AND a.github_url != '' THEN 1 ELSE 0 END as has_github,
      hp.is_down as prod_down, hp.last_status as prod_status,
      hs.is_down as sand_down, hs.last_status as sand_status,
      (SELECT version FROM deployments WHERE app_id = a.id AND env = 'production' AND status = 'live' ORDER BY finished_at DESC LIMIT 1) as prod_version,
      (SELECT version FROM deployments WHERE app_id = a.id AND env = 'sandbox'    AND status = 'live' ORDER BY finished_at DESC LIMIT 1) as sand_version
    FROM apps a
    LEFT JOIN app_user_roles aur ON a.id = aur.app_id AND aur.user_id = ?
    LEFT JOIN health_state hp ON a.id = hp.app_id AND hp.env = 'production'
    LEFT JOIN health_state hs ON a.id = hs.app_id AND hs.env = 'sandbox'
    WHERE ${notPreview('a')}
    ORDER BY a.name
  `).all(session.id).map(a => ({
    ...a,
    role: isAdmin && (a.role === 'none' || a.role === 'viewer') ? 'admin' : a.role,
    has_icon: hasIcon(a.slug),
    has_github: !!a.has_github,
  })).filter(a => isAdmin || a.visibility !== 'hidden')
    .map(a => (a.role === 'none' ? discoverablePortalRow(a, 'role') : a));

  res.json({
    user: {
      id: session.id,
      name: session.name,
      email: session.email,
      username: session.username,
      avatar_url: session.avatar_url,
      phone: session.phone,
      year_of_birth: session.year_of_birth,
    },
    apps,
  });
});

// Wrong current passwords on POST /set-password, per user: 5 per 15 minutes.
// Keyed by user id, so the map is bounded by the user table and needs no sweep.
const _setPasswordFailures = new Map();
const SET_PASSWORD_MAX_FAILURES = 5;
const SET_PASSWORD_WINDOW_MS = 15 * 60_000;

export function checkSetPasswordRateLimit(userId, now = Date.now()) {
  const rec = _setPasswordFailures.get(userId);
  if (!rec || now > rec.resetAt) return true;
  return rec.count < SET_PASSWORD_MAX_FAILURES;
}

function recordSetPasswordFailure(userId, now = Date.now()) {
  const rec = _setPasswordFailures.get(userId);
  if (!rec || now > rec.resetAt) {
    _setPasswordFailures.set(userId, { count: 1, resetAt: now + SET_PASSWORD_WINDOW_MS });
  } else {
    rec.count++;
  }
}

/**
 * POST /api/identity/set-password
 *
 * Self-service: the *currently authenticated user* sets THEIR own password
 * + receives a fresh Bearer session token. Accepts either Bearer
 * (cc_identity_token) or X-API-Key auth so an admin who currently signs
 * in via dhk_admin_* can set a password and migrate to the unified login
 * without needing a different admin's help.
 *
 * Wipes all of the user's existing identity_sessions on success — any
 * Bearer that may have leaked is invalidated; the new token returned
 * here is the only valid one.
 *
 * Bridges the v2.4.0 migration off `dhk_admin_*`-only login.
 *
 * Body: { password, current_password }. current_password is required once the
 * user has a password, so a stolen session or API key cannot change it and
 * lock the owner out; a user with no password yet sets one without it, from a
 * session signed in or confirmed within the step-up window.
 */
router.post('/set-password', (req, res) => {
  const db = getDb();

  // Auth: prefer Bearer (matches /me), fall back to X-API-Key (lets a
  // dhk_admin_* / dhk_user_* paste-key user migrate themselves).
  let user = null;
  let callerAuthMs = NaN;
  let sessionHash = null;
  const bearer = (req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();
  if (bearer) {
    const tokenHash = hashApiKey(bearer);
    user = db.prepare(`
      SELECT u.* FROM identity_sessions s
      JOIN users u ON s.user_id = u.id
      WHERE s.token_hash = ? AND s.scope = 'platform' AND s.expires_at > datetime('now') AND u.active = 1
    `).get(tokenHash);
    if (user) {
      sessionHash = tokenHash;
      callerAuthMs = sessionAuth(db, tokenHash)?.authTimeMs ?? NaN;
    }
  }
  if (!user) {
    const apiKey = req.headers['x-api-key'];
    if (apiKey) {
      const keyHash = hashApiKey(apiKey);
      user = db.prepare('SELECT * FROM users WHERE api_key_hash = ? AND active = 1').get(keyHash);
      // Turning a personal key into a session would carry it past the private port.
      if (user) assertUserKeyIngress(req, user.id, 'set-password');
    }
  }
  if (!user) throw new AppError('Authentication required', 401, 'UNAUTHORIZED');
  // A first password is a new way into the account and nothing below proves who
  // is setting it, so a session has to be fresh. An API key already is the
  // account's full credential.
  if (!user.password_hash && sessionHash) assertStepUpFor({ kind: 'session', credentialHash: sessionHash, userId: user.id }, 'set_own_password');
  // A password is a sign-in path of its own, and this route also returns a
  // session: with SSO required, neither an API key nor a session may get one.
  refuseUnlessSsoOptional(db, req, { method: 'set-password', userId: user.id });

  const ip = req.ip || req.socket?.remoteAddress || 'unknown';
  const audit = (action, detail) => {
    try { logAudit(user.id, null, action, { method: 'self-service', ip, ...detail }); } catch (_) {}
  };

  const { password, current_password } = req.body || {};
  const hadPassword = !!user.password_hash;

  if (hadPassword) {
    if (!checkSetPasswordRateLimit(user.id)) {
      audit('password-change-failed', { reason: 'rate_limited' });
      throw new AppError('Too many wrong current passwords. Try again in 15 minutes.', 429, 'RATE_LIMITED');
    }
    if (!current_password || typeof current_password !== 'string') {
      throw new AppError('Enter your current password to set a new one', 400, 'CURRENT_PASSWORD_REQUIRED');
    }
    if (!verifyPassword(current_password, user.password_hash)) {
      recordSetPasswordFailure(user.id);
      audit('password-change-failed', { reason: 'bad_current_password' });
      throw new AppError('Current password is incorrect', 403, 'INVALID_CURRENT_PASSWORD');
    }
  }

  if (!password || typeof password !== 'string' || password.length < 12) {
    throw new AppError('Password must be at least 12 characters', 400, 'VALIDATION');
  }
  if (hadPassword && password === current_password) {
    throw new AppError('The new password must be different from the current one', 400, 'PASSWORD_UNCHANGED');
  }

  _setPasswordFailures.delete(user.id);
  db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(hashPassword(password), user.id);
  db.prepare('DELETE FROM identity_sessions WHERE user_id = ?').run(user.id);
  revokeAllGrantsForUser(user.id);
  revokeAllDevices(db, user.id, { actorId: user.id, reason: 'password-change', ip });

  // Issue a fresh session so the caller can drop the API-key path
  // immediately and start using Bearer (cc_identity_token) right away.
  const token = generateSessionToken();
  const expiresAt = new Date(Date.now() + SESSION_DURATION_HOURS * 3600 * 1000)
    .toISOString().slice(0, 19).replace('T', ' ');
  db.prepare(`
    INSERT INTO identity_sessions (user_id, token_hash, expires_at)
    VALUES (?, ?, ?)
  `).run(user.id, hashApiKey(token), expiresAt);
  // Without the current password nothing new was proven: the session keeps the
  // caller's own sign-in time (an API key has none), so it is not a fresh
  // authentication for step-up or OAuth consent.
  if (!hadPassword) {
    const authMs = Number.isFinite(callerAuthMs) ? callerAuthMs : Date.now() - (WINDOW_BOUNDS.max + 1) * 60_000;
    db.prepare('UPDATE identity_sessions SET created_at = ? WHERE token_hash = ?')
      .run(new Date(Math.min(authMs, Date.now())).toISOString().slice(0, 19).replace('T', ' '), hashApiKey(token));
  }

  // v2.6.18: set cc_token cookie for the fresh session — same as
  // POST /login. Without this, the user logs in via /set-password
  // (the migration path off dhk_admin_* API keys), gets a Bearer
  // token, but per-app routes still 302 to /login because no cookie
  // was set.
  setSessionCookie(res, token, req);

  audit(hadPassword ? 'password-change' : 'password-set', {});
  if (!hadPassword) sendSecurityChangeMail(db, user, 'password_set', { ip });
  log.info(`User ${user.id} (${user.email || user.username}) set their own password`);
  res.json({
    ok: true,
    token,
    expires_at: expiresAt,
    user: { id: user.id, name: user.name, email: user.email, username: user.username },
  });
});

/**
 * GET /api/identity/preview-as/:userId
 * Admin-only: returns the portal view (apps + roles) as a specific user would see it.
 * Headers: Authorization: Bearer <admin-session-token>
 */
router.get('/preview-as/:userId', (req, res) => {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.replace('Bearer ', '').trim();
  if (!token) throw new AppError('Authorization: Bearer TOKEN header required', 401, 'NO_TOKEN');

  const db = getDb();
  const tokenHash = hashApiKey(token);

  const session = db.prepare(`
    SELECT u.role FROM identity_sessions s
    JOIN users u ON s.user_id = u.id
    WHERE s.token_hash = ? AND s.scope = 'platform' AND s.expires_at > datetime('now') AND u.active = 1
  `).get(tokenHash);

  if (!session) throw new AppError('Invalid or expired token', 401, 'INVALID_TOKEN');
  if (session.role !== 'platform_admin') throw new AppError('Admin only', 403, 'FORBIDDEN');

  const targetId = Number(req.params.userId);
  const target = db.prepare('SELECT id, name, email, username, avatar_url, role FROM users WHERE id = ?').get(targetId);
  if (!target) throw new AppError('User not found', 404, 'NOT_FOUND');

  const isTargetAdmin = target.role === 'platform_admin';
  const apps = db.prepare(`
    SELECT a.slug, a.name, a.domain, a.description, a.public_access, a.visibility, a.category,
      -- v2.7.21: explicit per-app role wins; public-→-viewer is only the
      -- fallback for users WITHOUT an explicit row. Old shape returned
      -- 'viewer' for everyone on public apps, wiping owner/admin/user.
      COALESCE(aur.app_role, CASE WHEN a.visibility = 'public' THEN 'viewer' ELSE 'none' END) as app_role,
      CASE WHEN a.github_url IS NOT NULL AND a.github_url != '' THEN 1 ELSE 0 END as has_github,
      hp.is_down as prod_down, hp.last_status as prod_status,
      hs.is_down as sand_down, hs.last_status as sand_status,
      (SELECT version FROM deployments WHERE app_id = a.id AND env = 'production' AND status = 'live' ORDER BY finished_at DESC LIMIT 1) as prod_version,
      (SELECT version FROM deployments WHERE app_id = a.id AND env = 'sandbox'    AND status = 'live' ORDER BY finished_at DESC LIMIT 1) as sand_version
    FROM apps a
    LEFT JOIN app_user_roles aur ON a.id = aur.app_id AND aur.user_id = ?
    LEFT JOIN health_state hp ON a.id = hp.app_id AND hp.env = 'production'
    LEFT JOIN health_state hs ON a.id = hs.app_id AND hs.env = 'sandbox'
    WHERE ${notPreview('a')}
    ORDER BY a.name
  `).all(targetId).map(a => ({
    ...a,
    has_icon: hasIcon(a.slug),
    has_github: !!a.has_github,
  })).filter(a => isTargetAdmin || a.visibility !== 'hidden');

  res.json({ user: target, apps });
});

/**
 * GET /api/identity/app-updates/:slug
 * Returns production deployments since the user's last visit to this app,
 * then bumps last_visit_at to now.
 * Auth: Authorization: Bearer TOKEN
 */
router.get('/app-updates/:slug', (req, res) => {
  const token = (req.headers.authorization || '').replace('Bearer ', '').trim();
  if (!token) throw new AppError('Authorization required', 401, 'UNAUTHORIZED');

  const db = getDb();
  const session = db.prepare(`
    SELECT u.id as user_id FROM identity_sessions s
    JOIN users u ON s.user_id = u.id
    WHERE s.token_hash = ? AND s.scope = 'platform' AND s.expires_at > datetime('now') AND u.active = 1
  `).get(hashApiKey(token));
  if (!session) throw new AppError('Invalid or expired token', 401, 'INVALID_TOKEN');

  const app = db.prepare('SELECT id, name FROM apps WHERE slug = ?').get(req.params.slug);
  if (!app) throw new AppError('App not found', 404, 'NOT_FOUND');

  // v2.27.0 SECURITY: a valid session proves WHO, not WHAT they may see.
  // Confirm this user is actually on this app before returning its update
  // history. Admins/platform admins see every app by design.
  const viewer = db.prepare('SELECT role FROM users WHERE id = ?').get(session.user_id);
  if (viewer?.role !== 'platform_admin') {
    const access = db.prepare('SELECT 1 FROM app_users WHERE app_id = ? AND user_id = ?').get(app.id, session.user_id);
    if (!access) throw new AppError('Access denied', 403, 'FORBIDDEN');
  }

  const lastVisit = db.prepare(
    'SELECT last_visit_at FROM app_last_visit WHERE user_id = ? AND app_id = ?'
  ).get(session.user_id, app.id);

  const lastVisitAt = lastVisit ? lastVisit.last_visit_at : null;

  const updates = lastVisitAt ? db.prepare(`
    SELECT version, commit_hash, commit_message, finished_at
    FROM deployments
    WHERE app_id = ? AND env = 'production' AND status = 'live'
      AND finished_at > ?
    ORDER BY finished_at DESC
    LIMIT 10
  `).all(app.id, lastVisitAt) : [];

  db.prepare(`
    INSERT INTO app_last_visit (user_id, app_id, last_visit_at)
    VALUES (?, ?, datetime('now'))
    ON CONFLICT(user_id, app_id) DO UPDATE SET last_visit_at = datetime('now')
  `).run(session.user_id, app.id);

  res.json({ last_visit_at: lastVisitAt, is_first_visit: !lastVisitAt, updates });
});

export default router;
