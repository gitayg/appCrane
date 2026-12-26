import express, { Router } from 'express';
import crypto from 'crypto';
import { readFileSync } from 'fs';
import { getDb } from '../db.js';
import log from '../utils/logger.js';
import { clientIp } from '../utils/clientIp.js';
import { readCookie, readSessionCookie } from '../utils/sessionCookie.js';
import { parseBypassPaths } from '../utils/authBypassPaths.js';
import { hashApiKey } from '../services/encryption.js';
import { createOAuthLimiter } from '../services/oauthRateLimit.js';
import { APP_SESSION_COOKIE, isolationEnabled, parseAppHost } from '../services/appOrigin.js';
import { appSessionFor } from '../services/widgetTokens.js';
import { normalizeBeacon, stripMount } from '../services/appAnalytics/normalize.js';
import { recordBeacon, flushAnalytics } from '../services/appAnalytics/collect.js';
import { craneDomain } from './appHandoff.js';
import { resolveAppRole } from './identity.js';

// App analytics on the app's own address (services/appAnalytics/):
//
//   GET  /__appcrane/analytics.js   the script an app adds to its pages
//   POST /__appcrane/analytics      what it reports (text/plain JSON, sendBeacon)
//
// The same absolute path works wherever an app is served, because Caddy sends
// it to AppCrane with the Host header unchanged on every one of them: the
// platform host (/<slug> mounts; its catch-all), an isolated app host and a
// signed-in custom domain (their /__appcrane/* route), and a custom domain
// without sign-in (a route of its own, caddy.js). So it is always same-origin:
// no CORS, and `script-src 'self'; connect-src 'self'` is enough of a CSP.
//
// Which app is being reported on:
//   - own host or custom domain: the Host alone. Another app's page cannot send
//     here: the browser's Origin / Sec-Fetch-Site must say same-origin.
//   - /<slug> mounts: every app shares one origin with the others, so the page's
//     path names the app. The Referer must agree when there is one, but a script
//     in another app on this host can shape both. NOT proof of the sender.
// Where the app needs sign-in, the visitor's own session for it is required too,
// so the numbers of such an app can be moved only by people who can open it.
// Somebody who can open an app can always send made-up numbers for it.
//
// A beacon is not a visit: it never reaches the app, /verify or a route tagged
// for the visits log, and noteRequest is never called (Idle reclaim).
const router = Router();

const SOURCE = readFileSync(new URL('../assets/analytics.js', import.meta.url), 'utf8');
const variant = (shared) => {
  const body = SOURCE.replace("'__SHARED_HOST__'", String(shared));
  return { body, etag: `"${crypto.createHash('sha256').update(body).digest('hex').slice(0, 16)}"` };
};
const SCRIPTS = { shared: variant(true), own: variant(false) };

export const BODY_LIMIT = 2048;
export const LIMITS = Object.freeze({ perIp: { max: 600, windowMs: 60_000 }, perApp: { max: 6000, windowMs: 60_000 } });
const refuse = (res) => res.status(429).end();
const perIp = createOAuthLimiter('analytics-ip', LIMITS.perIp, { refuse });
const perApp = createOAuthLimiter('analytics-app', LIMITS.perApp, { refuse, key: (req) => `${req.analyticsSite.app.id}:${req.analyticsSite.env}` });

const stripHost = (h) => String(h || '').trim().toLowerCase().replace(/:\d+$/, '').replace(/\.$/, '');
const isPlatformHost = (host) => { const d = craneDomain(); return !d || host === d; };
const bySlug = (db, slug) => db.prepare('SELECT * FROM apps WHERE slug = ?').get(slug);

function mountOf(path) {
  const seg = /^\/([^/?#;]+)/.exec(String(path || ''))?.[1];
  return seg && /^[a-z0-9_-]{1,100}$/i.test(seg) ? seg.toLowerCase() : null;
}

function pageMount(referer, host) {
  try {
    const u = new URL(referer);
    return stripHost(u.host) === host ? mountOf(u.pathname) : null;
  } catch { return null; }
}

/** { app, env, mount, shared, signIn } for a beacon, or null. mount: the prefix its paths may carry. */
export function resolveSite(db, req, path) {
  const host = stripHost(req.headers.host);
  if (isPlatformHost(host)) {
    // Isolated, no app page is served on this host.
    if (isolationEnabled(db)) return null;
    const mount = mountOf(path);
    const from = pageMount(req.headers.referer, host);
    if (!mount || (from && from !== mount)) return null;
    const env = mount.endsWith('-sandbox') ? 'sandbox' : 'production'; // slugs never end in -sandbox
    const app = bySlug(db, mount.replace(/-sandbox$/, ''));
    return app && { app, env, mount: `/${mount}`, shared: true, signIn: app.auth_mode !== 'headless' };
  }
  const parsed = parseAppHost(db, host);
  if (parsed) {
    const app = bySlug(db, parsed.slug);
    return app && { app, env: parsed.env, mount: `/${app.slug}${parsed.env === 'sandbox' ? '-sandbox' : ''}`, shared: false, signIn: app.auth_mode !== 'headless' };
  }
  // Caddy serves a domain two apps claim for the first of them that is live.
  const app = db.prepare(`SELECT * FROM apps WHERE lower(trim(domain)) = ?
    ORDER BY EXISTS (SELECT 1 FROM deployments d WHERE d.app_id = apps.id AND d.env = 'production' AND d.status = 'live') DESC, id LIMIT 1`).get(host);
  return app ? { app, env: 'production', mount: null, shared: false, signIn: !!app.custom_domain_auth && app.auth_mode !== 'headless' } : null;
}

/** May this visitor open the page being reported? Reads the session; never extends it. */
function mayReport(db, req, site, path) {
  if (!site.signIn) return true;
  // Paths exempt from sign-in are open to anyone, and so are their numbers.
  const inApp = stripMount(path, site.mount).toLowerCase();
  if (parseBypassPaths(site.app.auth_bypass_paths).some((p) => inApp.startsWith(p.toLowerCase()))) return true;
  let session = null;
  if (site.shared) {
    const token = readSessionCookie(req);
    session = token && db.prepare(`
      SELECT u.id AS user_id, u.role AS crane_role FROM identity_sessions s JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = ? AND s.scope = 'platform' AND datetime(s.expires_at) > datetime('now') AND u.active = 1`).get(hashApiKey(token));
  } else {
    session = appSessionFor(db, site, readCookie(req, APP_SESSION_COOKIE));
  }
  return !!session && resolveAppRole(db, session, site.app) !== 'none';
}

/** Only a page on this very host: browsers send at least one of these two on a POST, and no script can set them. */
function sameOrigin(req) {
  const site = req.headers['sec-fetch-site'];
  const origin = req.headers.origin;
  if (!site && !origin) return false;
  if (site && site !== 'same-origin') return false;
  if (!origin) return true;
  try { return new URL(origin).host === String(req.headers.host || '').toLowerCase(); } catch { return false; }
}

// Crawlers and headless checks run scripts too; they are not people.
const BOT = /(?<!cu)bot\b|crawl|spider|slurp|headless|lighthouse|preview/i;

router.get('/analytics.js', (req, res) => {
  const s = isPlatformHost(stripHost(req.headers.host)) ? SCRIPTS.shared : SCRIPTS.own;
  res.setHeader('Cache-Control', 'public, max-age=3600');
  res.setHeader('ETag', s.etag);
  if (req.headers['if-none-match'] === s.etag) return res.status(304).end();
  res.type('application/javascript; charset=utf-8').send(s.body);
});

const rawBody = express.raw({ type: () => true, limit: BODY_LIMIT, inflate: false });

function readSite(req, res, next) {
  res.setHeader('Cache-Control', 'no-store');
  if (!sameOrigin(req)) return res.status(403).end();
  let body = null;
  try { body = JSON.parse(req.body.toString('utf8')); } catch { /* refused below */ }
  if (!body || typeof body !== 'object' || typeof body.p !== 'string') return res.status(400).end();
  const db = getDb();
  const site = resolveSite(db, req, body.p);
  // Unknown app, no access and a bot all get what a counted beacon gets, so the
  // answer does not say which apps exist.
  if (!site || BOT.test(req.headers['user-agent'] || '') || !mayReport(db, req, site, body.p)) return res.status(204).end();
  req.analyticsSite = site;
  req.analyticsBody = body;
  next();
}

router.post('/analytics', perIp, rawBody, readSite, perApp, (req, res) => {
  const { app, env, mount } = req.analyticsSite;
  const beacon = normalizeBeacon(req.analyticsBody, mount);
  if (!beacon) return res.status(400).end();
  recordBeacon(app.id, env, beacon);
  res.status(204).end();
});

// Too large, compressed or aborted bodies: a bare status, nothing echoed.
router.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  const status = err?.status >= 400 && err.status < 500 ? err.status : 500;
  if (status === 500) log.warn(`[app-analytics] ${err?.message}`);
  res.status(status).end();
});

// Retention also applies to an app nobody visits any more.
setInterval(() => { try { flushAnalytics(); } catch (e) { log.warn(`[app-analytics] ${e.message}`); } }, 60 * 60_000).unref?.();

export default router;
