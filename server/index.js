import express from 'express';
import { createJsonBody } from './middleware/jsonBody.js';
import { basename, dirname, join, resolve, sep } from 'path';
import { fileURLToPath } from 'url';
import { readFileSync, writeFileSync, existsSync, mkdirSync, openSync, unlinkSync } from 'fs';
import { execFileSync as runFile } from 'child_process';
import { initDb, getDb } from './db.js';
import { llmsTxt } from './services/agentDoor.js';
import { errorHandler, setErrorPageBrand, setAgentHint, notFound } from './utils/errors.js';
import log from './utils/logger.js';
import { frameAncestorsForRedirect as frameAncestorsForRedirectFor } from './utils/embed.js';
import { isSafeRedirect } from './utils/safeRedirect.js';
import { configureTrustProxy } from './utils/clientIp.js';
import { createApiRateLimit } from './middleware/apiRateLimit.js';

const __dirname = dirname(fileURLToPath(import.meta.url));

// Load .env file (no external dependency)
const envPath = join(__dirname, '..', '.env');
if (existsSync(envPath)) {
  const envContent = readFileSync(envPath, 'utf8');
  for (const line of envContent.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eqIndex = trimmed.indexOf('=');
    if (eqIndex === -1) continue;
    const key = trimmed.slice(0, eqIndex).trim();
    const value = trimmed.slice(eqIndex + 1).trim();
    if (!process.env[key]) {  // don't override existing env vars
      process.env[key] = value;
    }
  }
  log.info(`.env loaded (${envPath})`);
}

// Platform keys from AWS Secrets Manager, when configured. Before anything
// uses them; a failure stops the boot rather than falling back to .env.
try {
  const secrets = await loadPlatformSecrets({ log });
  if (secrets.active) log.info(`platform secret loaded (keys: ${secrets.keys.join(', ')})`);
} catch (e) {
  log.error(`AppCrane cannot start: the platform secret could not be loaded. ${e.message}`);
  process.exit(1);
}

const pkg = JSON.parse(readFileSync(join(__dirname, '..', 'package.json'), 'utf8'));
const VERSION = pkg.version;

// Routes
import authRoutes from './routes/auth.js';
import appsRoutes from './routes/apps.js';
import usersRoutes from './routes/users.js';
import deployRoutes from './routes/deploy.js';
import envVarsRoutes from './routes/envVars.js';
import envFilesRoutes from './routes/envFiles.js';
import healthRoutes from './routes/health.js';
import webhooksRoutes from './routes/webhooks.js';
import backupsRoutes from './routes/backups.js';
import dataImportRoutes from './routes/dataImport.js';
import appHealthDataRoutes from './routes/appHealthData.js';
import teamsBotRoutes, { messagesRouter as teamsBotMessages } from './routes/teamsBot.js';
import accessRequestRoutes from './routes/accessRequests.js';
import { sweepDataImports, failInterruptedImports } from './services/dataImport/index.js';
import { exportRoutes as appMoveExportRoutes, importRoutes as appMoveRoutes } from './routes/appMoves.js';
import { sweepAppMoves, failInterruptedMoves } from './services/moveApp/store.js';
import managedDbRoutes, { serversRouter as managedDbServersRouter } from './routes/managedDb.js';
import logsRoutes from './routes/logs.js';
import monitoringRoutes from './routes/monitoring.js';
import notificationsRoutes from './routes/notifications.js';
import appRolesRoutes from './routes/appRoles.js';
import identityRoutes from './routes/identity.js';
import appHandoffRoutes, { appHostRouter } from './routes/appHandoff.js';
import { appPickerRouter } from './routes/appPicker.js';
import { widgetsRouter } from './routes/widgets.js';
import { meSessionsRouter, adminUserSessionsRouter } from './routes/userSessions.js';
import widgetSettingsRoutes from './routes/widgetSettings.js';
import { RESERVED_APP_PATH, withAppFrames } from './services/appOrigin.js';
import settingsRoutes from './routes/settings.js';
import configRoutes from './routes/config.js';
import enhancementsRoutes from './routes/enhancements.js';
import appstudioRoutes from './routes/appstudio.js';
import oidcRoutes from './routes/oidc.js';
import samlRoutes from './routes/saml.js';
import ssoPopupRoutes from './routes/ssoPopup.js';
import scimRoutes, { scimAdminRouter } from './routes/scim.js';
import presenceRoutes from './routes/presence.js';
import askRoutes from './routes/ask.js';
import { sweepLegacyAskSessions } from './services/askClaude.js';
import planRoutes from './routes/plan.js';
import coderRoutes from './routes/coder.js';
import skillsRoutes from './routes/skills.js';
import mcpRoutes from './routes/mcp.js';
import oauthRoutes, { wellKnownRouter as oauthWellKnownRoutes } from './routes/oauth.js';
import oauthConsentRoutes from './routes/oauthConsent.js';
import viewAsRoutes from './routes/viewAs.js';
import { viewAsWriteGuard } from './middleware/viewAsGuard.js';
import userMcpKeysRoutes from './routes/userMcpKeys.js';
import userAppKeysRoutes from './routes/userAppKeys.js';
import meRoutes from './routes/me.js';
import filesRoutes, { sweepStagedFiles } from './routes/files.js';
import stagedFilesRoutes, { sweepChunkedUploads } from './routes/stagedFiles.js';
import stageUploadRoutes from './routes/stageUpload.js';
import { sweepUploadTokens } from './services/stageUpload.js';
import githubServiceRoutes from './routes/githubService.js';
import githubAppRoutes from './routes/githubApp.js';
import githubAppWebhookRoutes, { rawWebhookBody } from './routes/githubAppWebhook.js';
import appGithubAppRoutes from './routes/appGithubApp.js';
import whatsNewRoutes from './routes/whatsNew.js';
import platformWhatsNewRoutes from './routes/platformWhatsNew.js';
import serviceApiRoutes from './routes/serviceApi.js';
import noticesRoutes from './routes/notices.js';
import catalogRoutes from './routes/catalog.js';
import crewRoutes from './routes/crew.js';
import surveysRoutes from './routes/surveys.js';
import a2aRoutes, { wellKnownAgentCard } from './routes/a2a.js';
import gitHttpRoutes from './routes/gitHttp.js';
import clientErrorsRoutes, { adminRouter as clientErrorsAdminRoutes } from './routes/clientErrors.js';
import appAnalyticsIngestRoutes from './routes/appAnalyticsIngest.js';
import { refererSlug } from './utils/refererSlug.js';
import { globalNotices } from './services/platformNotices.js';
import { adminExists } from './services/adminExists.js';
import { loadPlatformSecrets } from './services/secretsProvider/index.js';
import { migratePlatformAnthropicKey } from './services/platformAnthropicKeyBoot.js';
import { scrubLegacyAuditSecrets } from './services/auditLegacyScrub.js';
import { getPlatformAnthropicKey } from './services/platformAnthropicKey.js';
import { enforceFipsAtStartup, fipsSetting } from './services/fipsMode.js';
import { warnShortHmacKeysAtStartup } from './services/fipsShortKeys.js';
import appMcpRoutes, { appMcpWellKnownRouter } from './routes/appMcp.js';

const PORT = process.env.PORT || 5001;
const HOST = process.env.HOST || '0.0.0.0';

try { enforceFipsAtStartup({ log }); } catch (e) { log.error(e.message); process.exit(1); }

// Initialize database
initDb();
// Checkpoint the WAL from a worker thread instead of inside whichever request
// commits past the threshold (services/dbCheckpoint.js has the measurements).
{
  const { startBackgroundCheckpoints } = await import('./services/dbCheckpoint.js');
  startBackgroundCheckpoints();
}
try { warnShortHmacKeysAtStartup(getDb(), { mode: fipsSetting(), log }); } catch (e) { log.warn(`[fips] short HMAC key check failed: ${e.message}`); }
// ANTHROPIC_API_KEY moves from .env / the environment into the database, and
// process.env stops carrying it (services/platformAnthropicKeyBoot.js).
migratePlatformAnthropicKey({ envPath });
scrubLegacyAuditSecrets();
sweepLegacyAskSessions();
// Anonymous daily install check-in: counts and versions only, opt out with
// APPCRANE_CHECKIN=off (services/installCheckin.js lists every field).
{
  const { startInstallCheckin } = await import('./services/installCheckin.js');
  startInstallCheckin({ version: VERSION });
}
// AppCrane Pro: licence and package status, re-checked hourly
// (server/pro/index.js). The embedding watcher re-applies Caddy within 5
// minutes when the licence lapses or returns by time alone, so an app's
// "Allowed embedders" follows it (services/embeddingLicence.js, v2.190.0).
{
  const { startProChecks } = await import('./pro/index.js');
  startProChecks();
  const { startEmbeddingLicenceWatch, checkEmbeddingLicence } = await import('./services/embeddingLicence.js');
  startEmbeddingLicenceWatch();
  const { startLicenceRequestWatch } = await import('./services/licenceRequest.js');
  startLicenceRequestWatch({ onInstalled: checkEmbeddingLicence });
}

const app = express();

// req.ip is the real client only behind a trusted local proxy — see utils/clientIp.js.
configureTrustProxy(app, process.env.TRUST_PROXY, (msg) => log.warn(msg));

// Security hardening
app.disable('x-powered-by');
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  res.setHeader('X-Permitted-Cross-Domain-Policies', 'none');
  next();
});
// CVE-2026-111497: refuse Brotli request bodies before any body parser, raw or
// JSON, can hand them to the vulnerable decoder. Must stay above every route.
app.use((await import('./middleware/brotliGuard.js')).createBrotliGuard());

/**
 * No-store on API responses (v2.35.1).
 *
 * A WAS scan found `/api/me` — which returns the caller's id, name, email and
 * role — served with no Cache-Control at all. HTML got `no-store` via
 * sendHtml() and SSE routes set their own, but ordinary JSON responses got
 * nothing, so an identity payload was cacheable by the browser and by any
 * intermediary between it and Caddy. Same applies to /api/apps (app inventory)
 * and every other authenticated read.
 *
 * Set before the routes so a handler can still override it — SSE routes do,
 * with `no-cache`. App icons are deliberately exempt: they're public,
 * unchanging and fetched once per app for every sidebar and tile render, so
 * making them uncacheable would be a pure regression for no privacy gain.
 */
app.use('/api', (req, res, next) => {
  if (!req.path.endsWith('/icon')) res.setHeader('Cache-Control', 'no-store');
  next();
});

// Global API rate limiter — see middleware/apiRateLimit.js.
const apiRateLimit = createApiRateLimit();

// MCP-E (v2.2.18): reap expired staged_files rows + their scratch dirs every
// 5 minutes. Idempotent; safe across server restarts (the row's expires_at
// is the source of truth, not in-memory state).
setInterval(() => { try { sweepStagedFiles(); } catch (_) {} try { sweepChunkedUploads(); } catch (_) {} try { sweepUploadTokens(); } catch (_) {} try { sweepDataImports(); } catch (_) {} try { sweepAppMoves(); } catch (_) {} }, 5 * 60_000);

/**
 * v2.36.0: `script-src` no longer allows 'unsafe-inline'.
 *
 * With it, a CSP gives almost no XSS protection — injected markup executes just
 * as happily as first-party code, which is what the scan's "Permissive Content
 * Security Policy" finding was pointing at. An audit of everything this policy
 * covers found NO inline scripts: the admin SPA's index.html loads one external
 * module, raiseme.html has no <script> at all, and the setup/crash pages
 * generated inline here are style-only. So dropping it costs nothing.
 *
 * `style-src` KEEPS 'unsafe-inline' deliberately. The React codebase uses
 * `style={{…}}` throughout; removing it would require refactoring every inline
 * style to a class or hashing each one, and the XSS value of blocking inline
 * *styles* is a small fraction of blocking inline *scripts*. Not worth breaking
 * the UI for a partial win.
 *
 * fonts.googleapis.com / fonts.gstatic.com stay for the webfonts.
 */
const HTML_CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; img-src 'self' data: https:; connect-src 'self'; frame-src 'self'; font-src 'self' data: https://fonts.gstatic.com; object-src 'none'; base-uri 'self'";

const htmlCsp = (csp = HTML_CSP) => withAppFrames(getDb(), csp);

function sendHtml(res, filePath) {
  res.setHeader('Content-Security-Policy', htmlCsp());
  // SPA shell HTML must always be re-fetched so the latest auth-check JS
  // runs on every navigation. Without this, browser back/forward can
  // restore a cached page that bypasses the post-logout redirect.
  // Asset bundles (hashed filenames) keep their long-cache headers.
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.setHeader('Pragma', 'no-cache');
  res.sendFile(filePath);
}

// Static files (favicon)
app.use('/public', express.static(join(__dirname, '..', 'public')));
// The pre-SPA sign-in page, removed: old links to it land on the current one.
app.get('/docs/login.html', (req, res) => forwardToLaunch(req, res));
app.use('/docs', express.static(join(__dirname, '..', 'docs'), {
  index: false,
  setHeaders(res, filePath) {
    // script-src 'self' for every page: test/csp-policy.test.js fails on inline
    // script in any page under docs/ or public/.
    if (filePath.endsWith('.html')) {
      res.setHeader('Content-Security-Policy', htmlCsp());
      if (filePath.includes(`${sep}admin-app${sep}`)) res.setHeader('Cache-Control', 'no-cache');
    } else if (filePath.includes(`${sep}admin-app${sep}assets${sep}`)) {
      // Vite names every file here by its content hash, so a URL never changes
      // meaning; a new build ships new names and index.html points at them.
      res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
    }
  },
}));
app.get('/llms.txt', (req, res) => res.type('text/plain').send(llmsTxt())); // what an AI agent that lands here should do
app.get('/favicon.svg', (req, res) => res.sendFile(join(__dirname, '..', 'public', 'favicon.svg')));
// Standard browser favicon auto-requests — redirect to the canonical SVG
for (const p of ['/favicon.ico', '/favicon.png', '/logo.svg', '/apple-touch-icon.png', '/apple-touch-icon-precomposed.png', '/logo192.png', '/logo512.png']) {
  app.get(p, (_req, res) => res.redirect(301, '/favicon.svg'));
}

/**
 * RFC 9116 security.txt (v2.35.0) — the standard place a researcher looks to
 * report a vulnerability. Flagged as missing by a WAS scan; more to the point,
 * without it someone who finds a bug in your platform has no documented channel
 * and ends up guessing at an address or posting publicly.
 *
 * The contact is CONFIGURABLE, not baked in: AppCrane is self-hosted by
 * whoever runs it, so a hardcoded address would be wrong for every operator but
 * one. Set `security_contact` in Settings, or SECURITY_CONTACT in the
 * environment — a mailto:, https: form, or tel: URI per the RFC.
 *
 * Unset ⇒ 404. Publishing a security.txt pointing at an address nobody reads is
 * worse than not publishing one: it looks like a channel and silently isn't.
 */
// v2.106.0: A2A discovery (spec §8.2 well-known URI): the public Agent Card of
// the Crew endpoint. Lists no agents; the roster needs an agent token.
app.get('/.well-known/agent-card.json', wellKnownAgentCard);

app.get('/.well-known/security.txt', (req, res) => {
  let contact = process.env.SECURITY_CONTACT || '';
  if (!contact) {
    try {
      contact = getDb().prepare("SELECT value FROM settings WHERE key = 'security_contact'").get()?.value || '';
    } catch (_) { /* pre-init or unreadable — treat as unset */ }
  }
  contact = String(contact).trim();
  if (!contact) return res.status(404).type('text/plain').send('No security contact configured.\n');

  // Reject anything that isn't a plain single-line URI: the value lands in a
  // response body, so a newline could forge additional directives.
  if (!/^(mailto:|https:\/\/|tel:)[^\s<>"]{1,300}$/.test(contact)) {
    log.warn('[security.txt] security_contact is not a valid mailto:/https:/tel: URI — not serving');
    return res.status(404).type('text/plain').send('No security contact configured.\n');
  }

  // RFC 9116 requires Expires. Roll it a year ahead of *now* so the file never
  // goes stale — a past Expires makes the whole document non-conforming.
  const expires = new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString();
  const host = req.get('host');
  res.type('text/plain').send(
    `Contact: ${contact}\n` +
    `Expires: ${expires}\n` +
    'Preferred-Languages: en\n' +
    (host ? `Canonical: https://${host}/.well-known/security.txt\n` : '')
  );
});

// Serve app icons publicly (no auth required — needed by login page and iframe topbar)
// Raster formats preferred; legacy SVG served with restrictive CSP to block inline scripts.
const ICON_EXTS = [
  { ext: 'png',  type: 'image/png' },
  { ext: 'jpg',  type: 'image/jpeg' },
  { ext: 'jpeg', type: 'image/jpeg' },
  { ext: 'webp', type: 'image/webp' },
  { ext: 'gif',  type: 'image/gif' },
  { ext: 'svg',  type: 'image/svg+xml' },
];
app.get('/api/apps/:slug/icon', (req, res) => {
  const slug = req.params.slug;
  if (!/^[a-z0-9][a-z0-9-]*$/.test(slug)) return res.status(404).end();
  const iconDir = resolve(join(process.env.DATA_DIR || './data', 'apps', slug));
  for (const { ext, type } of ICON_EXTS) {
    const iconPath = join(iconDir, `icon.${ext}`);
    if (existsSync(iconPath)) {
      if (ext === 'svg') {
        res.setHeader('Content-Security-Policy', "default-src 'none'; sandbox");
      }
      res.type(type).sendFile(iconPath);
      return;
    }
  }
  res.status(404).end();
});

// Middleware
// `application/scim+json` is listed alongside `application/json` because RFC 7644
// §3.1 registers it as the SCIM media type and both Okta and Entra send it on
// every POST/PUT/PATCH. express's default `type` is the exact string
// `application/json`, so without this the SCIM body was silently left unparsed —
// req.body arrived as {} and every provisioning write was refused as malformed.
// The list is exact on purpose: no `*/*` and no `application/*+json` wildcard, so
// nothing that is rejected today starts being parsed.
// GitHub App webhook: the signature covers the body exactly as sent, so it is
// read raw HERE, before express.json() can consume it (body-parser skips a
// stream that is already read). The handler itself is mounted with the routes.
app.use('/api/github-app/webhook', rawWebhookBody);
// v2.106.0: Crew's A2A endpoint (JSON-RPC 2.0 + SSE). Mounted before the global
// express.json() below, which accepts 50 MB for uploads: routes/a2a.js parses
// its own bodies with a 256 KB cap, and authenticates every request with a
// Crew agent token (no requireAuth — agents are not users).
app.use('/a2a', a2aRoutes);
// git clone/fetch over HTTPS for Crane-hosted apps. Before express.json(): the
// upload-pack request body is a binary (often gzipped) stream git must read raw.
app.use('/git', gitHttpRoutes);
app.use('/api/sdk', (await import('./routes/sdk.js')).default); // public helper files for app code; before every pathless requireAuth
app.use('/api/service/connections', (await import('./routes/connections.js')).default); // Connections gateway for hosted apps (service-token auth, internal-only, raw body; before the 50 MB parser)
app.use('/api/service/llm', (await import('./routes/llmGateway.js')).default); // LLM gateway for hosted apps (gateway-token auth, internal-only, own body limit; before the 50 MB parser)
app.use('/api/service/audit', (await import('./routes/appAuditService.js')).default); // app audit events write path (service-token auth, internal-only, own 32 KB parser; before the 50 MB parser)
app.use('/api/stage', stageUploadRoutes); // PUT /api/stage/upload: single-use token in Authorization is its only credential (appcrane_stage_upload_url); raw streamed body, so before both global parsers
app.use('/api/teams-bot', teamsBotMessages); // POST /api/teams-bot/messages: Microsoft's signed token is its only credential; own 256 KB parser
app.use('/api', clientErrorsRoutes); // POST /api/client-errors: browser error reports, own 8 KB parser (before the 50 MB one)
app.use(RESERVED_APP_PATH, appAnalyticsIngestRoutes); // /__appcrane/analytics[.js]: page views and page speed from app pages, own 2 KB parser
app.use(createJsonBody()); // middleware/jsonBody.js: no compressed bodies, 1 MB without a live credential, 50 MB with one
app.use(express.urlencoded({ extended: true, inflate: false }));

// CORS for dashboard — restrict to CRANE_DOMAIN when configured
const CRANE_ORIGIN = process.env.CRANE_DOMAIN ? `https://${process.env.CRANE_DOMAIN}` : null;
app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (CRANE_ORIGIN) {
    // Production: only echo the configured crane origin
    if (origin === CRANE_ORIGIN) res.header('Access-Control-Allow-Origin', CRANE_ORIGIN);
    res.header('Vary', 'Origin');
  } else {
    // No CRANE_DOMAIN (dev / direct-IP): fall back to wildcard
    res.header('Access-Control-Allow-Origin', '*');
  }
  res.header('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
  res.header('Access-Control-Allow-Headers', 'Content-Type, X-API-Key, Authorization');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

// Request logging
app.use((req, res, next) => {
  if (req.path !== '/api/server/health' && !req.path.startsWith('/dashboard')) {
    log.debug(`${req.method} ${req.path}`);
  }
  next();
});

// Guard: block everything except public routes until admin is configured
// '/api/notices' sits here alongside '/api/info' for the same reason: it
// carries platform-authored release notices that name no app and no user, and a
// breaking-change channel that goes dark on a box nobody has initialized yet is
// useless exactly when someone is deciding whether to deploy to it. The
// app-scoped variant (/api/apps/:slug/notices) is NOT listed — it is
// authenticated and per-app authorized, and pre-init there are no apps anyway.
const PUBLIC_PATHS = ['/api/info', '/api/branding', '/api/notices', '/favicon.svg', '/favicon.ico', '/favicon.png', '/logo.svg', '/apple-touch-icon.png', '/apple-touch-icon-precomposed.png', '/logo192.png', '/logo512.png', '/login', '/portal', '/api/identity/login', '/api/identity/verify', '/api/identity/logout', '/api/identity/me'];
app.use((req, res, next) => {
  // Settings GETs skip the setup guard so the login page of a not-yet-
  // initialized instance can still fetch auth_sso_only. This is NOT an
  // authorization decision: as of v2.38.0 the settings router gates every read
  // itself, per key (server/utils/settingsVisibility.js) — anonymous callers get
  // auth_sso_only and a 401 for everything else — and every write goes through
  // requireAuth + requirePlatformAdmin. All this carve-out does is let the
  // request reach that router before an admin account exists.
  const isPublicSettingsRead = req.method === 'GET' && req.path.startsWith('/api/settings');
  const isCrashPage = req.path.startsWith('/api/_crashed/') || req.path.startsWith('/api/_maintenance/');
  if (PUBLIC_PATHS.includes(req.path) || req.path.startsWith('/docs/') || isPublicSettingsRead || isCrashPage || req.method === 'OPTIONS') return next();

  if (!adminExists(getDb())) {
    const accept = req.headers.accept || '';
    if (accept.includes('text/html')) {
      return res.status(503).send(`<!DOCTYPE html><html><head><meta charset="UTF-8"><title>AppCrane - Setup</title>
<style>body{background:#0f1117;color:#e4e4e7;font-family:-apple-system,sans-serif;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
.box{background:#1a1d27;border:1px solid #3b82f6;border-radius:12px;padding:40px;max-width:500px;text-align:center}
h1{margin-bottom:8px}h1 span{color:#3b82f6}p{color:#71717a;margin:8px 0}
pre{background:#1e2130;border:1px solid #2a2d3a;border-radius:6px;padding:14px;text-align:left;font-size:13px;overflow-x:auto;margin-top:16px;color:#22c55e}</style></head>
<body><div class="box"><h1>App<span>Crane</span></h1><p>Server is running but not initialized.</p><p>SSH into the server and run:</p>
<pre>cd ~/cloudCrane
npm link
crane init --name admin --email you@example.com</pre>
<p style="margin-top:16px;font-size:13px;color:#ef4444">Init can only be run from the server itself.</p>
<p style="font-size:13px;color:#71717a">Then refresh this page.</p></div></body></html>`);
    }
    return res.status(503).json({
      error: {
        code: 'NOT_INITIALIZED',
        message: `AppCrane is not initialized. Run: curl -X POST http://${req.headers.host}/api/auth/init -H "Content-Type: application/json" -d '{"name":"admin","email":"you@example.com"}'`
      }
    });
  }
  next();
});

// Slug fallback: when an app's frontend was built without APP_BASE_PATH, its
// HTML/JS still emits root-relative URLs (/assets/foo.js, /api/state, …) and
// the browser hits AppCrane instead of the app. If the Referer shows the
// request originated inside an app's iframe at /{slug}/…, redirect (307 —
// preserves method + body) to /{slug}{originalUrl} so Caddy routes it through
// the per-app handle.
//
// Runs early — before the API routers — because some AppCrane routers
// (logsRoutes mounted at /api) install requireAuth as router-level middleware
// and would 401 unmatched /api/* paths before we got a chance to redirect.
//
// Excludes platform endpoints that apps legitimately call from inside their
// iframe. v2.7.18: added /api/me and /api/mcp — without them the slug-fallback
// 307'd browser fetches from a deployed app's frontend back into the app's own
// prefix (request never reached the platform endpoint), making the documented
// `fetch('/api/me')` pattern unreachable from any per-app browser caller.
// v2.40.0: '/api/notices' joins the list for the same reason '/api/me' did — an
// app's own frontend is a legitimate caller ("show a banner when the platform
// announces a breaking change"), and without the exemption that fetch gets
// 307'd back into the app's own /{slug} prefix and never reaches the platform.
// v2.103.0: '/api/enhancements' — an app's own "send feedback" button posts
// there from inside its page, and the fallback 307'd it into the app, which
// answered 404: requests filed from inside an app never reached the queue.
// v2.106.0: '/a2a' and '/.well-known' — both are mounted above this middleware
// so it never sees them today, but listing them keeps a future reorder from
// 307ing an agent's A2A call (or a card fetch made from inside an app page)
// into an app's prefix.
// Per-app origins: the sign-in handoff landing and sign-out on an app's own
// host (Caddy proxies /__appcrane/* there with the Host header unchanged).
// Mounted ahead of the Referer slug fallback so an app-host request is never
// re-pointed into a /<slug> prefix.
app.use(RESERVED_APP_PATH, appHostRouter);
app.use(RESERVED_APP_PATH, appPickerRouter);
app.use(RESERVED_APP_PATH, widgetsRouter); // drop-in widgets on an app host: /__appcrane/widgets.js, /widgets/token, /widgets/api/*

const APPCRANE_PASSTHROUGH = ['/api/identity', '/api/apps', '/api/info', '/api/notices', '/api/_crashed', '/api/_maintenance', '/api/me', '/api/directory', '/api/mcp', '/api/launcher', '/api/branding', '/guest', '/api/service', '/api/sdk', '/api/enhancements', '/favicon.svg', '/docs', '/a2a', '/.well-known', '/oauth'];
const APPCRANE_PAGE_SLUGS = new Set(['login', 'portal', 'dashboard', 'applications', 'users-page', 'audit-page', 'settings', 'docs', 'app', 'studio', 'appstudio']);
app.use((req, res, next) => {
  if (req.method === 'OPTIONS') return next();
  for (const prefix of APPCRANE_PASSTHROUGH) {
    if (req.path === prefix || req.path.startsWith(prefix + '/')) return next();
  }
  const refSlug = refererSlug(req.headers.referer || req.headers.referrer, req.headers.host);
  if (!refSlug) return next();
  if (APPCRANE_PAGE_SLUGS.has(refSlug)) return next();

  const baseSlug = refSlug.replace(/-sandbox$/, '');
  const db = getDb();
  const exists = db.prepare('SELECT 1 FROM apps WHERE slug = ?').get(baseSlug);
  if (!exists) return next();

  if (req.path === `/${refSlug}` || req.path.startsWith(`/${refSlug}/`)) return next();

  const target = `/${refSlug}${req.originalUrl}`;
  log.debug(`[slug-fallback] ${req.method} ${req.originalUrl} → ${target}`);
  return res.redirect(307, target);
});

// v2.7.20: surface boot-time Caddy reload outcome so silent failures (which
// used to log.warn and otherwise vanish) are visible to anyone polling
// /api/info — the same endpoint already used to verify the deployed version.
// Populated by the post-listen reload block at the bottom of this file.
let caddyReloadStatus = { ok: null, at: null, error: null, restarted: false, unchanged: false };

// Public API endpoints (no auth)
app.get('/api/info', (req, res) => {
  const db = getDb();
  const ready = adminExists(db);
  // Version is no longer auth-gated. It already leaks through
  // /api/version-check, bundle filenames, GitHub releases, and the
  // sidebar's first /api/info call (which can race auth-state setup).
  // Hiding it here was net-negative for ops without buying any security.
  res.json({
    name: 'AppCrane',
    version: VERSION,
    status: ready ? 'ready' : 'needs_init',
    description: 'Self-service app hosting and deployment',
    docs: '/docs',
    dashboard: '/dashboard',
    mcp: '/api/mcp',
    // v2.40.0: a pointer and a count, not the notices themselves.
    //
    // /api/info is the universal poll — the installer's readiness probe, the
    // CLI's `crane doctor`, deployhub.json's declared health endpoint, the SPA
    // sidebar on every page load, and the 30-minute version check all hit it,
    // and every one of them wants a single field. Inlining multi-paragraph
    // notice bodies would put the full text on all of that traffic forever.
    // A count is what actually makes a notice discoverable — a poller sees a
    // non-zero number change without anyone having known to look for a new
    // endpoint — and costs ~40 bytes. The bodies live one fetch away.
    notices: { url: '/api/notices', count: globalNotices().length },
    caddy_reload_status: caddyReloadStatus,
    ...(!ready && { init: 'POST /api/auth/init -d \'{"name":"admin","email":"you@example.com"}\'' }),
  });
});

// Semver comparison: returns 1 if a > b, -1 if a < b, 0 if equal
function compareVersions(a, b) {
  const pa = (a || '0').split('.').map(Number);
  const pb = (b || '0').split('.').map(Number);
  for (let i = 0; i < 3; i++) {
    if ((pa[i] || 0) > (pb[i] || 0)) return 1;
    if ((pa[i] || 0) < (pb[i] || 0)) return -1;
  }
  return 0;
}

// Version check endpoint (compares local vs GitHub)
let _cachedRemoteVersion = null;
let _lastVersionCheck = 0;
app.get('/api/version-check', requireAuth, requirePlatformAdmin, async (req, res) => {
  const now = Date.now();
  const { rebootStatus } = await import('./services/hostUpdate.js');
  const reboot = rebootStatus();
  // v2.6.10: `?force=1` bypasses the 5-min cache. The topbar pill's
  // manual click sends force=1 so a user-initiated check ALWAYS does
  // a real GitHub fetch — was hitting the cached old "latest" and
  // showing "already up to date" right after a real release landed.
  // Auto-poll (every 30 min from Layout.tsx) still uses the cache:
  // bandwidth-friendly when nothing's changed, and 30 min is well
  // past the cache TTL anyway.
  const force = req.query.force === '1' || req.query.force === 'true';
  if (!force && _cachedRemoteVersion && now - _lastVersionCheck < 5 * 60 * 1000) {
    const isNewer = compareVersions(_cachedRemoteVersion, VERSION) > 0;
    return res.json({ reboot, current: VERSION, latest: _cachedRemoteVersion, update_available: isNewer, cached: true });
  }
  try {
    const response = await fetch('https://raw.githubusercontent.com/gitayg/appCrane/main/package.json', { signal: AbortSignal.timeout(5000) });
    if (response.ok) {
      const remotePkg = await response.json();
      _cachedRemoteVersion = remotePkg.version;
      _lastVersionCheck = now;
      const isNewer = compareVersions(remotePkg.version, VERSION) > 0;
      res.json({ reboot, current: VERSION, latest: remotePkg.version, update_available: isNewer, cached: false });
    } else {
      res.json({ reboot, current: VERSION, latest: null, update_available: false, error: 'Could not fetch remote version' });
    }
  } catch (e) {
    res.json({ reboot, current: VERSION, latest: null, update_available: false, error: e.message });
  }
});

// Caddy reload endpoint (admin only)
import { requireAuth, requireAdmin, requirePlatformAdmin } from './middleware/auth.js';
import { reloadCaddy, generateCaddyfile } from './services/caddy.js';

// v2.21.31: an EXPLICIT admin reload always actually reloads. reloadCaddy()'s
// skip-if-unchanged compares the generated config to the file on disk, which
// says nothing about what the running Caddy process has loaded — so a drifted
// process could never be recovered through this endpoint (it just kept
// answering `unchanged: true`). Internal callers (deploy, app update) still get
// the optimization; pass ?force=0 here to opt back into it.
app.post('/api/caddy/reload', requireAuth, requireAdmin, async (req, res) => {
  const force = req.query.force !== '0';
  const result = await reloadCaddy({ force });
  res.json({ ...result, forced: force, caddyfile: generateCaddyfile() });
});

app.get('/api/caddy/config', requireAuth, requireAdmin, (req, res) => {
  res.type('text/plain').send(generateCaddyfile());
});

// The lowest Node major AppCrane supports. Kept in step with package.json's
// `engines` field and install.sh's NODE_MAJOR — all three say the same number.
const NODE_FLOOR = 24;

function selfUpdateDataDir() {
  return resolve(process.env.DATA_DIR || join(__dirname, '..', 'data'));
}

function pendingUpdateFile() {
  return join(selfUpdateDataDir(), 'self-update-pending.json');
}

function bootSentinelFile() {
  return join(selfUpdateDataDir(), 'boot-sentinel.json');
}

/**
 * If a pending self-update exists and the boot sequence just failed,
 * roll the working tree back to the previous SHA, npm install, and exit
 * so systemd restarts us on the rolled-back code. Hard cap of 3 attempts
 * (counter persisted to the pending file) so a doubly-broken state
 * doesn't loop forever.
 *
 * Returns nothing; either exits the process or returns to let the caller
 * crash with the original error.
 */
async function maybeAutoRollback(originalError) {
  const pendingPath = pendingUpdateFile();
  if (!existsSync(pendingPath)) {
    log.error('No pending self-update — cannot auto-rollback. Manual intervention required.');
    return;
  }
  let pending;
  try {
    pending = JSON.parse(readFileSync(pendingPath, 'utf8'));
  } catch (_) {
    log.error('Pending self-update file unreadable — cannot auto-rollback.');
    return;
  }
  if (process.env.APPCRANE_SAFE_BOOT === '1' && pending.health_url) {
    log.error('Leaving the rollback to scripts/safe-boot.sh, which also restores the previous dependencies and, if migrations ran, the database snapshot.');
    return;
  }
  if (pending.completed_at) {
    log.error('Pending update was already completed — boot failure is unrelated to a recent update. Cannot auto-rollback.');
    return;
  }
  if (!pending.previous_sha) {
    log.error(`Pending update lacks previous_sha (legacy format) — cannot auto-rollback. Manually: cd /path/to/appcrane && git reset --hard <sha-before-${pending.previous_version}> && npm install && systemctl restart appcrane`);
    return;
  }
  const attempts = pending.rollback_attempts || 0;
  if (attempts >= 3) {
    log.error(`Auto-rollback budget exhausted (${attempts} attempts on ${pending.previous_version} → ${pending.target_version}). Both versions failing. Manual intervention required.`);
    return;
  }

  log.error(`Triggering auto-rollback to ${pending.previous_version} @ ${pending.previous_sha.slice(0, 7)} (attempt ${attempts + 1}/3)`);
  try {
    const { execFileSync } = await import('child_process');
    const cwd = join(__dirname, '..');
    const gitOpts = { cwd, stdio: 'pipe', timeout: 30000 };

    // Persist the attempt BEFORE we do anything destructive so a crash
    // mid-rollback doesn't burn an attempt without recording it.
    writeFileSync(pendingPath, JSON.stringify({
      ...pending,
      rollback_attempts: attempts + 1,
      last_rollback_at: new Date().toISOString(),
      last_rollback_error: String(originalError?.message || originalError).slice(0, 500),
    }, null, 2));

    // Self-heal git's "dubious ownership" if uid drifts (mirrors the
    // self-update endpoint's defensive setup).
    try {
      execFileSync('git', ['config', '--global', '--add', 'safe.directory', cwd], gitOpts);
    } catch (_) { /* best-effort */ }

    execFileSync('git', ['fetch', 'origin'], gitOpts);
    execFileSync('git', ['reset', '--hard', pending.previous_sha], gitOpts);
    execFileSync('npm', ['install', '--omit=dev', '--prefer-offline'], {
      cwd, stdio: 'pipe', timeout: 120000,
    });

    log.error(`Auto-rollback to ${pending.previous_version} complete. Exiting for systemd restart.`);
    process.exit(0);
  } catch (rollbackErr) {
    log.error(`Auto-rollback ITSELF failed: ${rollbackErr.stderr?.toString?.() || rollbackErr.message}`);
    log.error('Both forward update and rollback failed — AppCrane is bricked. SSH in to recover.');
  }
}

// Self-update endpoint (admin only)
app.post('/api/self-update', requireAuth, requirePlatformAdmin, async (req, res) => {
  const cwd = join(__dirname, '..');
  try {
    // Refuse to restart while builds are in flight — interrupting docker build mid-stream
    // leaves orphan dangling layers that pruneOldImages can't clean up. Caller can pass
    // ?force=1 to override (e.g. if a build is genuinely stuck).
    // A row in flight longer than STALE_INFLIGHT_MINUTES is reported, not obeyed:
    // one hung build used to block every update until someone forced it.
    if (!req.query.force) {
      const { inflightRefusal } = await import('./services/inflightDeploys.js');
      const refusal = inflightRefusal(getDb(), 'self-update');
      if (refusal) return res.status(409).json(refusal);
    }
    // ?force=1 does not skip this: an update that fills the disk mid-npm-install
    // leaves a half-installed tree that safe-boot cannot always roll back.
    const { assertDiskHeadroom } = await import('./services/hostResources.js');
    try { await assertDiskHeadroom('self-update'); }
    catch (e) { if (e.code === 'DISK_LOW') return res.status(507).json({ error: { code: e.code, message: e.message } }); throw e; }

    // "Smart turn toward the upgrade": don't restart out from under a live MCP
    // agent. If an MCP request is in flight, or one ran very recently (the agent
    // is likely mid-turn), wait for the connection to go quiet, THEN proceed —
    // rather than either hard-refusing or cutting the agent off. Only give up
    // (409) if it never settles within the max wait. ?force=1 skips the wait;
    // ?wait=<seconds> overrides how long we'll drain (default 45s, max 300s).
    if (!req.query.force) {
      const { getMcpActivity } = await import('./services/mcpActivity.js');
      const IDLE_REQUIRED_MS = 10_000; // MCP is "quiet" after 10s with no calls
      const MAX_WAIT_MS = Math.min(300, Math.max(0, parseInt(req.query.wait, 10) || 45)) * 1000;
      const isBusy = (a) => a.inflight > 0 || a.idleMs < IDLE_REQUIRED_MS;
      const startedAt = Date.now();
      let act = getMcpActivity();
      if (isBusy(act)) {
        log.info(`Self-update: MCP active (inflight=${act.inflight}, idle=${act.idleMs}ms) — draining up to ${MAX_WAIT_MS / 1000}s before upgrade`);
        while (isBusy(act) && Date.now() - startedAt < MAX_WAIT_MS) {
          await new Promise((r) => setTimeout(r, 1000));
          act = getMcpActivity();
        }
      }
      if (isBusy(act)) {
        return res.status(409).json({
          error: {
            code: 'MCP_ACTIVE',
            message: `Refusing to self-update: an MCP agent is still active (inflight=${act.inflight}, last call ${Math.round(act.idleMs / 1000)}s ago) and didn't go idle within ${MAX_WAIT_MS / 1000}s. Wait for it to finish, retry with a longer ?wait=<seconds>, or POST with ?force=1 to upgrade anyway.`,
            mcp: { inflight: act.inflight, idle_ms: act.idleMs },
          },
        });
      }
      if (Date.now() - startedAt > 500) {
        log.info(`Self-update: MCP drained after ${Math.round((Date.now() - startedAt) / 1000)}s — proceeding`);
      }
    }

    const { execFileSync, spawn } = await import('child_process');
    const { logAudit } = await import('./middleware/audit.js');

    const gitOpts = { cwd, stdio: 'pipe', timeout: 30000 };

    // Self-heal git's "dubious ownership" check that fires when the repo
    // directory's owner uid differs from the running process's uid (common
    // after manual deploys, container restarts, or VPS console git pulls).
    // Whitelist the cwd globally so future runs don't have to re-do this.
    try {
      execFileSync('git', ['config', '--global', '--add', 'safe.directory', cwd], gitOpts);
    } catch (_) {
      // Best-effort; if it fails we'll see a clearer error from `fetch` below.
    }

    // Capture the SHA we're rolling FROM before the reset, so the boot
    // sentinel can `git reset --hard <previous_sha>` if the new version
    // crashes on first boot. SHA is more reliable than version-tag (we
    // don't tag releases).
    const previousSha = execFileSync('git', ['rev-parse', 'HEAD'], gitOpts).toString().trim();

    execFileSync('git', ['-c', 'credential.helper=', 'fetch', 'origin'], gitOpts);
    const targetSha = execFileSync('git', ['rev-parse', 'origin/main^{commit}'], gitOpts).toString().trim();

    // v2.55.2: the floor of the release being INSTALLED, read without checking
    // it out. NODE_FLOOR is a constant compiled into the running version, so
    // using it here asks the wrong question twice: it is the floor of the
    // release being replaced, and on a host whose updater predates the floor
    // entirely it does not exist at all. `git show origin/main:package.json`
    // answers from the incoming tree while the working tree is still untouched.
    let incomingFloor = NODE_FLOOR;
    try {
      const incomingPkg = JSON.parse(
        execFileSync('git', ['show', 'origin/main:package.json'], gitOpts).toString(),
      );
      const m = String(incomingPkg?.engines?.node || '').match(/(\d+)/);
      if (m) incomingFloor = Number(m[1]);
    } catch (e) {
      log.warn(`[self-update] could not read the incoming Node floor (${e.message}); using this release's floor of ${NODE_FLOOR}`);
    }

    // v2.51.0: bring the RUNTIME up before installing anything against it.
    // v2.55.2: and before the `git reset --hard` below, not after it.
    //
    // Refusing after the reset left the working tree ahead of node_modules with
    // no rollback record — the pending-update file that the boot sentinel reads
    // is written further down, past the npm install that never ran. So a host
    // that declined the upgrade was moved to the new code anyway and left one
    // restart away from booting it against the old dependencies. Ordered this
    // way, a refusal costs nothing: nothing has been touched yet.
    //
    // install.sh has always installed Node when the host is below the floor;
    // the updater never did, so a box provisioned under an older floor stayed
    // there through every update. Cosmetic until dependencies began declaring
    // `engines.node >= 22`: `npm install --omit=dev` installs them regardless,
    // and the failure surfaces later, at whatever code path first touches a
    // newer feature, on a host running dozens of apps.
    //
    // Deliberately NOT on the auto-rollback path above. That reinstalls the
    // PREVIOUS release, which by definition ran on this runtime — blocking it
    // would strand a host mid-failure with no way back.
    //
    // Deciding is separated from doing (services/nodeUpgrade.js) so the policy
    // — when is it safe to touch system packages on a live host? — is testable
    // without apt.
    {
      const { planNodeUpgrade, verifyUpgrade, verifySecurityUpgrade } = await import('./services/nodeUpgrade.js');
      const which = (bin) => {
        try {
          return execFileSync('/bin/sh', ['-c', `command -v ${bin}`], { stdio: 'pipe' }).toString().trim();
        } catch (_) { return ''; }
      };
      // The Node this service runs, not the first one on PATH: a host can carry a
      // second Node earlier on PATH (production: /usr/local/bin/node 22 ahead of
      // the unit's /usr/bin/node 24). safe-boot.sh picks Node through PATH itself.
      const runNode = process.env.APPCRANE_SAFE_BOOT === '1' ? 'node' : process.execPath;
      const { latestSecurityRelease } = await import('./services/nodeSecurity.js');
      const securityRelease = await latestSecurityRelease(Number(process.versions.node.split('.')[0]));
      let hasSudo = false;
      try { execFileSync('sudo', ['-n', 'true'], { stdio: 'pipe', timeout: 10000 }); hasSudo = true; } catch (_) {}
      const plan = planNodeUpgrade({
        currentMajor: Number(process.versions.node.split('.')[0]),
        floor: incomingFloor,
        platform: process.platform,
        isRoot: typeof process.getuid === 'function' && process.getuid() === 0,
        hasApt: !!which('apt-get'),
        nodePath: runNode === 'node' ? which('node') : runNode,
        skipEnv: process.env.APPCRANE_SKIP_NODE_UPGRADE,
        arch: process.arch,
        underSafeBoot: process.env.APPCRANE_SAFE_BOOT === '1',
        currentVersion: process.versions.node,
        securityRelease,
        hasSudo,
      });
      // A security upgrade stays on this major and never stops the update: the
      // host already runs this runtime, so a failed attempt is reported, not fatal.
      const targetMajor = plan.security ? plan.targetMajor : incomingFloor;
      const verdictFor = (installedVersion) => (plan.security
        ? verifySecurityUpgrade(installedVersion, securityRelease)
        : verifyUpgrade(Number(installedVersion.split('.')[0]), incomingFloor));
      const settle = (verdict) => {
        if (verdict.ok) return log.info(`[self-update] ${verdict.message}`);
        if (plan.security) return log.error(`[self-update] ${verdict.message}`);
        throw new Error(`Self-update aborted: ${verdict.message}`);
      };

      if (plan.upgrade && plan.method === 'bundled') {
        // v2.92.0: no root, so no apt. Download the official build into the
        // AppCrane directory, then put it first on PATH for the rest of this
        // update, so npm install and the SPA build run on the runtime the new
        // release needs. safe-boot.sh puts the same directory on PATH at the
        // restart.
        log.info(`[self-update] ${plan.message}`);
        const { installBundledNode } = await import('./services/bundledNode.js');
        let bundledNode = null;
        try {
          bundledNode = await installBundledNode({
            major: targetMajor, appcraneDir: cwd, log: (m) => log.info(`[self-update] ${m}`),
          });
        } catch (e) {
          if (!plan.security) throw e;
          log.error(`[self-update] could not download a patched Node ${targetMajor}: ${e.message}`);
        }
        if (bundledNode) {
          const { version, binDir } = bundledNode;
          process.env.PATH = `${binDir}:${process.env.PATH}`;
          settle(verdictFor(execFileSync('node', ['-v'], { stdio: 'pipe' }).toString().trim().replace(/^v/, '')));
          log.info(`[self-update] Node ${version} is on PATH for this update and every boot after it.`);
        }
      } else if (plan.upgrade) {
        log.info(`[self-update] ${plan.message}`);
        try {
          for (const [bin, args] of plan.commands) {
            execFileSync(bin, args, {
              cwd, stdio: 'pipe', timeout: 300000,
              env: { ...process.env, DEBIAN_FRONTEND: 'noninteractive', NEEDRESTART_MODE: 'l' },
            });
          }
        } catch (e) {
          if (!plan.security) throw e;
          log.error(`[self-update] the Node security upgrade failed: ${e.message}`);
        }
        // Asked of the node now on PATH, not of this process: it keeps running
        // the binary it started with and would report the old version whatever
        // apt did.
        settle(verdictFor(execFileSync(runNode, ['-v'], { stdio: 'pipe' }).toString().trim().replace(/^v/, '')));
      } else if (plan.security) {
        log.warn(`[self-update] ${plan.message}`);
      } else if (plan.blocking) {
        // Refused, not warned. A host left on the previous release is in better
        // shape than one that installed dependencies its runtime cannot run —
        // and the rollback sentinel cannot undo an npm install that left
        // node_modules unusable.
        throw new Error(`Self-update aborted: ${plan.message}`);
      } else {
        log.debug(`[self-update] ${plan.message}`);
      }
    }

    const {
      preflightUpdate, discardStaging, applyStagedRelease, buildPendingRecord,
    } = await import('./services/selfUpdate.js');
    const runNode = process.env.APPCRANE_SAFE_BOOT === '1' ? 'node' : process.execPath;
    const pathNode = execFileSync(runNode, ['-v'], { stdio: 'pipe' }).toString().trim().replace(/^v/, '');
    const preflight = preflightUpdate({
      cwd, sha: targetSha, db: getDb(), nodeVersion: pathNode, nodeBin: runNode, skipEngineCheck: !!req.query.force,
      onLog: (m) => log.info(`[self-update] ${m}`),
    });
    if (!preflight.ok) {
      discardStaging(cwd);
      log.error(`[self-update] preflight failed at ${preflight.step}: ${preflight.error}`);
      try {
        logAudit(req.user?.id, null, 'self-update-preflight-failed', {
          from: VERSION, target_sha: targetSha, step: preflight.step, error: preflight.error.slice(0, 1000),
        });
      } catch (_) {}
      return res.status(422).json({
        error: {
          code: 'PREFLIGHT_FAILED', step: preflight.step,
          message: `Update refused before anything changed (${preflight.step}): ${preflight.error}`,
        },
      });
    }
    const targetVersion = preflight.targetVersion;

    // v2.27.0: snapshot the DB + .env BEFORE anything destructive. Code
    // rollback can undo a bad commit; it cannot undo a damaged database or a
    // clobbered ENCRYPTION_KEY. Non-fatal: a failed snapshot is reported, not a
    // reason to block the upgrade.
    const { createPreUpdateSnapshot } = await import('./services/updateSnapshot.js');
    const snapshot = createPreUpdateSnapshot(cwd, {
      from: VERSION, to: targetVersion, sha: previousSha, pending: preflight.pendingMigrations,
    });

    const dataDir = selfUpdateDataDir();
    if (!existsSync(dataDir)) mkdirSync(dataDir, { recursive: true });
    const pendingInfo = buildPendingRecord({
      cwd, previousVersion: VERSION, previousSha, preflight, snapshot, pid: process.pid,
      healthUrl: `http://${HOST === '0.0.0.0' || HOST === '::' ? '127.0.0.1' : HOST}:${PORT}/api/info`,
      dbPath: getDb().name,
      hostReboot: req.query.reboot === '1',
    });
    writeFileSync(pendingUpdateFile(), JSON.stringify(pendingInfo, null, 2));

    let pullOutput;
    try {
      pullOutput = applyStagedRelease({ cwd, sha: targetSha, previousSha, spaRebuilt: preflight.spa.rebuilt });
    } catch (e) {
      writeFileSync(pendingUpdateFile(), JSON.stringify({
        ...pendingInfo, completed_at: new Date().toISOString(), success: false, outcome: 'failed',
        audited_at: new Date().toISOString(), error: e.message,
      }, null, 2));
      throw e;
    }

    // v2.29.1: past this point the update has ALREADY been applied (git reset +
    // npm install are done). An unguarded throw here would jump to the catch,
    // answer 500 UPDATE_FAILED, and — worse — skip the exit below, leaving new
    // code on disk, old code in memory, and no restart. An audit write is never
    // worth inverting the outcome of a completed upgrade, so log and continue.
    try {
      logAudit(req.user?.id, null, 'self-update-triggered', {
        from: VERSION, to: targetVersion, git: pullOutput,
        snapshot: snapshot.ok ? snapshot.id : `FAILED: ${snapshot.error}`,
      });
    } catch (e) {
      log.error(`Self-update: audit write failed (update still applied): ${e.message}`);
    }
    log.info(`Self-update: ${VERSION} → ${targetVersion} (pulled ${pullOutput})`);

    res.json({
      message: 'Update pulled. Restarting...',
      git: pullOutput,
      version: targetVersion,
      preflight: { target_sha: targetSha, pending_migrations: preflight.pendingMigrations, spa: preflight.spa },
      // Report the restore point honestly — including when there ISN'T one, so
      // an operator is never left assuming a snapshot exists that doesn't.
      snapshot: snapshot.ok
        ? { id: snapshot.id, files: snapshot.files, bytes: snapshot.bytes }
        : { error: snapshot.error, warning: 'Upgrade proceeded WITHOUT a data restore point.' },
    });

    // Exit and let systemd Restart=always re-exec us.
    setTimeout(() => {
      log.info('Self-update: exiting for systemd restart');
      process.exit(0);
    }, 1000);
  } catch (e) {
    const detail = e.stderr?.toString().trim() || e.stdout?.toString().trim() || e.message;
    res.status(500).json({ error: { code: 'UPDATE_FAILED', message: detail } });
  }
});

// Self-update status — lets clients poll whether a triggered update actually landed.
/**
 * POST /api/self-update/restart — exit so systemd re-execs on the code on disk.
 *
 * The escape hatch for a host whose update landed the files but could not
 * finish. That state is reachable and self-inflicted: the updater lives inside
 * this process, so a box below the Node floor runs an updater with no runtime
 * step, its `git reset --hard` succeeds, and `npm install` is refused by
 * engine-strict. New code on disk, old code in memory.
 *
 * scripts/safe-boot.sh reconciles the runtime on the way up (v2.55.1), so the
 * only thing standing between that host and a working install is a restart —
 * and until now the only way to get one was ssh and `systemctl restart`, or
 * POSTing a config import, which restarts as a side effect of REPLACING THE
 * DATABASE. Neither is a restart button.
 *
 * Nothing is written and nothing is fetched. It exits 0; `Restart=always`
 * brings the process back, which is the entire mechanism. If AppCrane is not
 * running under a supervisor that restarts it, this stops the server — hence
 * the explicit confirm parameter rather than a bare POST.
 */
app.post('/api/self-update/restart', requireAuth, requirePlatformAdmin, async (req, res) => {
  if (req.query.confirm !== '1') {
    return res.status(400).json({
      error: {
        code: 'CONFIRM_REQUIRED',
        message: 'This exits the process and relies on systemd (Restart=always) to bring it back. '
          + 'If AppCrane is not supervised, it will stay down. Repeat with ?confirm=1.',
      },
    });
  }

  // Same guard the self-update uses: a container mid-build does not survive the
  // build process being killed, and leaves dangling layers behind.
  if (!req.query.force) {
    const { inflightRefusal } = await import('./services/inflightDeploys.js');
    const refusal = inflightRefusal(getDb(), 'restart');
    if (refusal) return res.status(409).json(refusal);
  }

  try {
    const { logAudit } = await import('./middleware/audit.js');
    logAudit(req.user?.id, null, 'server-restart', { from_version: VERSION });
  } catch (_) { /* an audit write is never a reason to refuse the restart */ }

  log.warn(`[restart] platform admin ${req.user?.email || req.user?.id} requested a process restart`);
  res.json({
    message: 'Restarting. The process exits now and the supervisor re-execs it on the code currently on disk.',
    from_version: VERSION,
  });
  // Delay so the response flushes before the process goes away.
  setTimeout(() => {
    log.warn('[restart] exiting for supervisor restart');
    process.exit(0);
  }, 1200);
});

function headSha() {
  try { return runFile('git', ['rev-parse', 'HEAD'], { cwd: join(__dirname, '..'), stdio: 'pipe', timeout: 10000 }).toString().trim(); }
  catch (_) { return null; }
}

async function selfUpdateRollbackCheck(info) {
  const { rollbackAvailability, workDirs } = await import('./services/selfUpdate.js');
  return rollbackAvailability(info, {
    version: VERSION, headSha: headSha(), underSafeBoot: process.env.APPCRANE_SAFE_BOOT === '1',
    previousDir: workDirs(join(__dirname, '..')).previous,
  });
}

app.get('/api/self-update/status', requireAuth, requireAdmin, async (req, res) => {
  const pending = pendingUpdateFile();
  if (!existsSync(pending)) {
    return res.json({ pending: false, current_version: VERSION });
  }
  try {
    const info = JSON.parse(readFileSync(pending, 'utf8'));
    const age = Date.now() - new Date(info.started_at).getTime();
    const completed = !!info.completed_at;
    const rollback = await selfUpdateRollbackCheck(info);
    res.json({
      pending: !completed && age < 30000,
      timed_out: !completed && age >= 30000,
      success: info.success ?? null,
      current_version: VERSION,
      ...info,
      rollback_available: rollback.ok,
      rollback: rollback.ok ? rollback : { code: rollback.code, message: rollback.message },
    });
  } catch (e) {
    res.json({ pending: false, current_version: VERSION, error: 'Could not read sentinel' });
  }
});

/**
 * POST /api/self-update/rollback?confirm=1[&restore_db=1] — return to the
 * commit, dependencies and admin SPA the last self-update replaced.
 * scripts/safe-boot.sh does the work between processes, exactly as it does for
 * an update that fails its health gate; this records the request and exits.
 * The database is restored from the pre-update snapshot only on restore_db=1,
 * because everything written since that snapshot is lost with it.
 */
app.post('/api/self-update/rollback', requireAuth, requirePlatformAdmin, async (req, res) => {
  const file = pendingUpdateFile();
  const { readPending, requestRollback } = await import('./services/selfUpdate.js');
  const info = readPending(file);
  const check = await selfUpdateRollbackCheck(info);
  if (!check.ok) return res.status(409).json({ error: { code: check.code, message: check.message } });
  const restoreDb = req.query.restore_db === '1';
  if (restoreDb && !(info.snapshot?.dir && existsSync(join(info.snapshot.dir, 'deployhub.db')))) {
    return res.status(409).json({ error: { code: 'NO_SNAPSHOT', message: 'The pre-update database snapshot is gone; roll back without restore_db=1.' } });
  }
  if (req.query.confirm !== '1') {
    return res.status(400).json({
      error: {
        code: 'CONFIRM_REQUIRED',
        message: `This restarts AppCrane on v${check.previous_version} (${check.previous_sha.slice(0, 7)}). `
          + (restoreDb
            ? `The database is replaced by snapshot ${check.snapshot}; everything written since the update is lost. `
            : (check.pending_migrations.length ? `The database keeps the ${check.pending_migrations.length} migration(s) the update applied; add restore_db=1 to restore snapshot ${check.snapshot} instead. ` : ''))
          + 'Repeat with ?confirm=1.',
      },
      rollback: check,
    });
  }
  if (!req.query.force) {
    const { inflightRefusal } = await import('./services/inflightDeploys.js');
    const refusal = inflightRefusal(getDb(), 'rollback');
    if (refusal) return res.status(409).json(refusal);
  }
  requestRollback(file, info, { by: req.user?.email || req.user?.id || null, restoreDb });
  try {
    const { logAudit } = await import('./middleware/audit.js');
    logAudit(req.user?.id, null, 'self-update-rollback-requested', {
      from: VERSION, to: check.previous_version, sha: check.previous_sha, restore_db: restoreDb,
    });
  } catch (_) {}
  log.warn(`[rollback] ${req.user?.email || req.user?.id} requested a rollback to v${check.previous_version}`);
  res.json({ message: `Rolling back to v${check.previous_version}. AppCrane restarts now.`, rollback: { ...check, restore_db: restoreDb } });
  setTimeout(() => process.exit(0), 1200);
});

// API Routes
app.use('/api', apiRateLimit);
app.use('/api', viewAsWriteGuard);       // view as role is read-only: refuses every write from a previewing credential
app.use('/.well-known', oauthWellKnownRoutes); // MCP OAuth: RFC 9728 + RFC 8414 metadata
app.use('/.well-known', appMcpWellKnownRouter); // MCP front door: per-app RFC 9728 metadata
app.use('/oauth', oauthRoutes);          // MCP OAuth: register / authorize / token / revoke
{
  const agentAccess = await import('./routes/agentAccess.js');
  app.use('/api/server/reboot', (await import('./routes/serverReboot.js')).default); // restart the server itself; platform admins
  app.use('/api/agent-access', agentAccess.default); // an AI agent's way in without a connector; two routes are open
  app.use('/api/apps', agentAccess.appAgentAccess); // /api/apps/:slug/agent-access
}
app.use('/api/oauth', oauthConsentRoutes); // MCP OAuth consent data + connected clients (signed-in)
app.use('/api/launcher', (await import('./routes/launcher.js')).default); // GET /api/launcher: apps the caller may open (OAuth scope mcp:launcher, session or user key); before any pathless /api requireAuth
app.use('/api/auth', authRoutes);
app.use('/api/auth', viewAsRoutes);      // /api/auth/view-as, /view-as-options, /stop-viewing-as
app.use('/api/auth/oidc', oidcRoutes);
app.use('/api/auth/saml', samlRoutes);
app.use('/api/auth/popup', ssoPopupRoutes); // popup sign-in completion script (framed sign-in)
app.use('/api/auth/scim', scimAdminRouter);
app.use('/api/scim/v2', scimRoutes);
// Mounted above every router that installs a pathless requireAuth at '/api'
// (see the notes below): Caddy strips AppCrane's session cookie before it
// proxies to an app, so the handle_errors rewrite here is never signed in, and
// registered below them every wake of a sleeping env answered 401 instead.
// Friendly crash page. Caddy's handle_errors rewrites failed app proxy requests
// to /api/_crashed<original-uri> so we can identify the app from the URL and
// render a useful page instead of a blank upstream error.
// Maintenance page for app routes without sign-in (services/maintenance.js), above the auth walls for the same reason.
app.all('/api/_maintenance/:target', (await import('./services/maintenance.js')).maintenanceRoute);
app.all('/api/_crashed/*splat', async (req, res) => {
  const { handleSleepingRequest, tokenOk, WAKE_HEADER } = await import('./services/sleepWakeHandler.js');
  if (await handleSleepingRequest(req, res)) return;
  // Reachable without signing in (see above), so without Caddy's token nothing
  // about the app is named: not whether the slug exists, not its name.
  let fromCaddy = false;
  try { fromCaddy = tokenOk(getDb(), req.headers[WAKE_HEADER]); } catch (_) {}
  if (!fromCaddy) {
    return res.status(503).set('Cache-Control', 'no-store').type('html')
      .send('<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>App unavailable</title></head><body style="background:#0f1117;color:#e4e4e7;font-family:system-ui,sans-serif;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0"><p>This app is not available right now.</p></body></html>');
  }
  const rawSplat = req.params.splat;
  const rest = Array.isArray(rawSplat) ? rawSplat.join('/') : (rawSplat || '');
  const firstSeg = rest.split(/[/?#]/).filter(Boolean)[0] || '';
  const envSuffix = firstSeg.endsWith('-sandbox') ? 'sandbox' : 'production';
  const slug = firstSeg.replace(/-sandbox$/, '');
  let appName = slug || 'Unknown app';
  try {
    const db = getDb();
    const row = slug ? db.prepare('SELECT name FROM apps WHERE slug = ?').get(slug) : null;
    if (row?.name) appName = row.name;
    const { handleUnsignedDomainCrash } = await import('./services/sleepWakeHandler.js');
    if (handleUnsignedDomainCrash(db, req, res, slug)) return;
  } catch (_) {}

  const esc = (s) => String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');

  res.status(503).type('html').send(`<!DOCTYPE html>
<html lang="en"><head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>${esc(appName)} is unavailable</title>
<style>
body{background:#0f1117;color:#e4e4e7;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px}
.card{background:#1a1d27;border:1px solid #2a2d3a;border-radius:12px;padding:40px;max-width:520px;width:100%;text-align:center}
.icon{font-size:48px;margin-bottom:12px}
h1{margin:0 0 8px;font-size:1.4rem;font-weight:600}
.env{display:inline-block;font-size:.7rem;color:#a1a1aa;background:#2a2d3a;border-radius:4px;padding:2px 8px;margin-left:6px;vertical-align:middle;text-transform:uppercase;letter-spacing:.5px}
p{color:#a1a1aa;line-height:1.55;margin:8px 0}
code{background:#0f1117;border:1px solid #2a2d3a;border-radius:4px;padding:2px 6px;font-size:.85rem;color:#e4e4e7}
.actions{margin-top:24px;display:flex;gap:8px;justify-content:center;flex-wrap:wrap}
.btn{background:#3b82f6;color:#fff;padding:8px 16px;border-radius:6px;text-decoration:none;font-size:.9rem;font-weight:500}
.btn:hover{background:#2563eb}
.btn-ghost{background:transparent;color:#a1a1aa;border:1px solid #2a2d3a}
.btn-ghost:hover{border-color:#3b82f6;color:#e4e4e7}
.hint{font-size:.78rem;color:#71717a;margin-top:16px}
</style></head>
<body>
<div class="card">
  <div class="icon">⚠️</div>
  <h1>${esc(appName)}<span class="env">${esc(envSuffix)}</span></h1>
  <p>This app is currently unreachable — the container isn't responding.</p>
  <p>Most likely causes:</p>
  <p style="text-align:left;display:inline-block;font-size:.85rem">
    • The app crashed on startup (check the deploy log)<br>
    • The container hit its restart cap and stopped<br>
    • A recent deploy is still in progress
  </p>
  <div class="actions">
    <a class="btn" href="/app?slug=${esc(slug)}">Open app manager</a>
    <a class="btn btn-ghost" href="/dashboard">Dashboard</a>
  </div>
  <div class="hint">If you're an admin, check <code>journalctl -u appcrane</code> or the deploy log on the dashboard.</div>
</div>
</body></html>`);
});

// GET /api/managed-db/servers — platform-wide status of the shared Postgres /
// MariaDB servers. Its own prefix and its own router on purpose: the managed-db
// default export is mounted at /api/apps below, where `/:slug/database` would
// read 'servers' as an app slug. Mounted HERE, above every router that installs
// a pathless requireAuth at the bare '/api', for the reason the note under
// noticesRoutes spells out.
app.use('/api/managed-db', managedDbServersRouter);
// Platform notices. Mounted at the bare '/api' and BEFORE every router that
// installs a pathless `router.use(requireAuth)` — appsRoutes (line ~75 of
// apps.js), userMcpKeysRoutes, logsRoutes, monitoringRoutes. Each of those
// 401s any /api/* request that merely reaches it, whether or not the path is
// theirs, and that ordering trap has already broken two anonymous endpoints in
// this codebase. GET /api/notices must answer without credentials, and
// GET /api/apps/:slug/notices must reach its own requireAppAccess rather than
// appsRoutes' blanket auth, so this goes first. noticesRoutes itself installs
// no router-level middleware, so anything it doesn't match falls straight
// through to the routers below.
app.use('/api', noticesRoutes);          // /api/notices, /api/apps/:slug/notices
app.use('/api/apps', appsRoutes);
app.use('/api/apps', deployRoutes);     // /api/apps/:slug/deploy/:env
app.use('/api/apps', (await import('./routes/productionApproval.js')).default); // /api/apps/:slug/production-approval, /promotion-requests/:id/*
app.use('/api/apps', (await import('./routes/appMcpToolReviews.js')).default); // /api/apps/:slug/mcp-tool-reviews, /:id/approve|reject
app.use('/api/apps', envVarsRoutes);     // /api/apps/:slug/env/:env
app.use('/api/apps', (await import('./routes/appSecretConnections.js')).default); // /api/apps/:slug/secret-connections
app.use('/api/apps', (await import('./routes/appChatDestinations.js')).default); // /api/apps/:slug/chat-destinations (Slack / Teams)
app.use('/api/apps', (await import('./routes/agentHint.js')).default); // /api/apps/:slug/agent-hint (AGENTS.md says the app is hosted here)
app.use('/api/apps', envFilesRoutes);    // /api/apps/:slug/env-files — stored .env files of a Crane-hosted app
app.use('/api/apps', healthRoutes);      // /api/apps/:slug/health/:env
app.use('/api/apps', backupsRoutes);     // /api/apps/:slug/backup/:env
app.use('/api/apps', (await import('./routes/accessRules.js')).default); // /api/apps/:slug/access-rules[/:env]: path role rules
app.use('/api', (await import('./routes/needCheck.js')).default); // /api/apps/:slug/need-check, /api/need-check/settings
app.use('/api', (await import('./routes/appNotices.js')).default); // /api/apps/:slug/maintenance, message(s), uptime
app.use('/api', (await import('./routes/launchPage.js')).default); // /api/apps/:slug/about, tags, screenshots, copy
app.use('/api', (await import('./routes/sandboxViewAs.js')).default); // /api/apps/:slug/sandbox-view-as
app.use('/api', (await import('./routes/sleep.js')).default); // /api/apps/:slug/sleep[/:env/wake], /api/sleep/defaults
app.use('/api', (await import('./routes/usage.js')).default); // /api/apps/:slug/usage[/settings], /api/usage/apps
app.use('/api', (await import('./routes/appAnalytics.js')).default); // GET /api/apps/:slug/analytics (owner, platform admin)
app.use('/api', (await import('./routes/releases.js')).default); // /api/apps/:slug/releases[/:id/label] (owner, app admin)
app.use('/api', (await import('./routes/restartIncidents.js')).default); // /api/apps/:slug/incidents?env= (members; log tail owner or platform admin)
app.use('/api', (await import('./routes/apiKeys.js')).default); // /api/me/api-key, /api/me/api-key/rotate, /api/api-key-policy
app.use('/api', (await import('./routes/intake.js')).default); // /api/apps/:slug/intake[/review], /api/apps/:slug/classification, /api/intake/queue, /api/data-classification/{policy,apps}
app.use('/api', (await import('./routes/releaseCheck.js')).default); // /api/apps/:slug/release-check[/run|/exceptions]
app.use('/api', (await import('./routes/githubSyncStatus.js')).default); // /api/apps/:slug/github-sync: GitHub vs AppCrane copy of the deploy branch
app.use('/api', (await import('./routes/previews.js')).default); // /api/apps/:slug/previews: a pull request or branch at its own URL
app.use('/api', (await import('./routes/appComments.js')).default); // /api/apps/:slug/comments: pinned on the sandbox and on previews
app.use('/api', (await import('./routes/githubPull.js')).default); // /api/apps/:slug/github-pull[/run]: pull a Crane-hosted app from GitHub with the owner's token, sandbox deploy
app.use('/api', (await import('./routes/githubExport.js')).default); // POST /api/apps/:slug/github-export: push a Crane-hosted repo to its GitHub repo, fast-forward only, verified
app.use('/api', (await import('./routes/aiAct.js')).default); // /api/apps/:slug/{ai-act,ai-use,ai-notice}, /api/ai-act/{literacy,inventory,retention}
app.use('/api', (await import('./routes/imageTrust.js')).default); // /api/apps/:slug/attestations, /api/apps/:slug/deployments/:id/attestation[/:doc], /api/image-trust/*
app.use('/api', (await import('./routes/licenseFindings.js')).default); // /api/apps/:slug/license-findings, /api/image-trust/license-findings
app.use('/api', (await import('./routes/autoPatch.js')).default); // /api/auto-patch/policy, /api/apps/:slug/auto-patch
app.use('/api', (await import('./routes/accessReviews.js')).default); // /api/access-reviews/*: periodic access reviews
app.use('/api', (await import('./routes/appOwnership.js')).default); // /api/apps/:slug/ownership|owner-transfers|owner, /api/owner-transfers/*, /api/admin/orphaned-apps
app.use('/api', (await import('./routes/appCosts.js')).default); // /api/admin/costs[.csv|/settings|/teams/:slug], /api/apps/:slug/costs
app.use('/api', (await import('./routes/ownershipReport.js')).default); // /api/admin/ownership-report[.csv]: owners, dormant owners, orphans
app.use('/api', (await import('./routes/governance.js')).default); // /api/governance/overview: CISO overview
app.use('/api', (await import('./routes/navAttention.js')).default); // GET /api/nav/attention: sidebar badge counts for the caller
app.use('/api', (await import('./routes/needsAttention.js')).default); // GET /api/needs-attention: everything waiting for a platform admin (platform admin)
app.use('/api', (await import('./routes/attestation.js')).default); // /api/attestation/report[.html], /verify: signed configuration report
app.use('/api', (await import('./routes/auditChain.js')).default); // /api/audit-chain/*: tamper-evident audit
app.use('/api/state-reconcile', (await import('./routes/stateReconcile.js')).default); // deployment records vs Docker and disk: findings, one-click fixes, trash (platform admin)
app.use('/api/adopt', (await import('./routes/adopt.js')).default); // Adopt an app: analyse a GitHub repo or zip, adopt to sandbox
app.use('/api/llm-gateway', (await import('./routes/llmGateway.js')).adminRouter); // LLM gateway config + usage (platform admin)
app.use('/api/apps', (await import('./routes/llmGateway.js')).appRouter); // /api/apps/:slug/llm-gateway[/overrides|/usage]
app.use('/api/connections', (await import('./routes/connections.js')).adminRouter); // platform connections: register, rotate, delete, usage (platform admin)
app.use('/api/apps', (await import('./routes/connections.js')).appRouter); // /api/apps/:slug/connections: grants + usage (owner, app admin)
app.use('/api/egress', (await import('./routes/egress.js')).adminRouter); // egress allow-list platform mode (platform admin)
app.use('/api/apps', (await import('./routes/egress.js')).appRouter); // /api/apps/:slug/egress
setErrorPageBrand((await import('./services/branding.js')).errorPageBrand);
setAgentHint((await import('./services/agentDoor.js')).agentHint);
app.use('/api/setup', (await import('./routes/setup.js')).default); // first steps of a new server: sign-in link (open, the token is the proof), Get started card, demo app
app.use('/api/branding', (await import('./routes/branding.js')).default); // the customer's name, logo and colour (reads are open: the sign-in page asks)
app.use('/api/pro', (await import('./routes/pro.js')).default); // AppCrane Pro licence + status (platform admin)
app.use('/api/container-runtime', (await import('./routes/containerRuntime.js')).adminRouter); // gVisor runtime platform default (platform admin)
app.use('/api/apps', (await import('./routes/containerRuntime.js')).appRouter); // /api/apps/:slug/runtime
app.use('/api/apps', (await import('./routes/appDisk.js')).appRouter); // /api/apps/:slug/disk[/:env[/convert|/old-copy]]: per-app disk limits
app.use('/api/platform', (await import('./routes/appDisk.js')).platformRouter); // /api/platform/app-disks (platform admin)
app.use('/api', (await import('./routes/capabilities.js')).default); // capability approvals (migration 200)
app.use('/api/building-blocks', (await import('./routes/buildingBlocks.js')).default); // approved starting code for new apps
app.use('/api/apps', (await import('./routes/buildingBlocks.js')).appRouter); // /api/apps/:slug/building-blocks: offer this app's code
app.use('/api/apps', appHealthDataRoutes);  // /api/apps/:slug/jobs, /errors
app.use('/api/apps', accessRequestRoutes);  // /api/apps/:slug/access-requests/:id[/decide]
app.use('/api/settings', teamsBotRoutes);  // /api/settings/teams-bot: approve from Teams (platform admin)
app.use('/api/apps', appMoveExportRoutes); // /api/apps/:slug/move-exports: one app as a file
app.use('/api/app-moves', appMoveRoutes);  // that file brought in here
app.use('/api/apps', dataImportRoutes);  // /api/apps/:slug/data-imports
app.use('/api/apps', managedDbRoutes);   // /api/apps/:slug/database — shared Postgres/MariaDB, one DB + one user per app
app.use('/api/apps', notificationsRoutes); // /api/apps/:slug/notifications
// /api/apps/:slug/app-roles — the roles an app defines for ITSELF. Distinct
// from /api/apps/:slug/roles (usersRoutes, mounted at line ~854), which sets
// AppCrane's own per-app tier. Safe anywhere among the /api/apps routers: this
// one installs no router-level middleware, and no earlier router registers a
// pattern that would swallow /:slug/app-roles.
app.use('/api/apps', appRolesRoutes);
app.use('/api/catalog', catalogRoutes);  // Curated self-hostable app catalogue (requireAuth — every logged-in user)
app.use('/api/crew', crewRoutes);        // Crew: platform-wide agent hub (requireAuth; per-row ownership in services/crew.js)
// Mount identity FIRST so its routes don't get caught by other middleware
app.use('/api/identity/step-up', (await import('./routes/stepUp.js')).default); // recent-authentication step-up (services/stepUp.js)
app.use('/api/identity/mfa', (await import('./routes/mfa.js')).default); // local MFA second step + self-service + sign-in policy
app.use('/api/signin-security', (await import('./routes/signinSecurity.js')).default); // sign-in risk signals (platform admin) + public "not you?" link
app.use('/api/behaviour-alerts', (await import('./routes/behaviourAlerts.js')).default); // MCP behaviour alerts (platform admin): list, acknowledge
app.use('/api/identity', appHandoffRoutes); // GET /handoff (sign-in into an app host), GET /tls-ask (Caddy on-demand TLS)
app.use('/api/identity', identityRoutes);
app.use('/api/enhancements', enhancementsRoutes); // Enhancement requests (Bearer auth, must be before logsRoutes)
app.use('/api/service/tasks', (await import('./routes/tasksService.js')).default); // Tasks API for hosted apps (service-token auth, internal-only)
app.use('/api/tasks', (await import('./routes/tasks.js')).default); // My tasks: per-user inbox across apps (requireAuth; party-only in services/tasks.js)
app.use('/api/service', serviceApiRoutes); // v2.8.0 internal app service API (service-token auth, internal-only)
app.use('/api/appstudio', appstudioRoutes); // AppStudio plan/code/build pipeline
app.use('/api/skills', skillsRoutes);       // Skill bundles loaded by all CLI agents via ~/.claude/skills/
app.use('/api/webhooks', webhooksRoutes); // Public webhook endpoint (no auth — must be before logsRoutes)
app.use('/api/presence', presenceRoutes); // Bearer auth (identity) — must be before logsRoutes (which installs X-API-Key requireAuth at /api)
app.use('/api/ask', askRoutes);           // Ask Claude (Bearer auth)
app.use('/api/plan', planRoutes);         // Plan panel (Bearer auth)
app.use('/api/coder', coderRoutes);       // AppCrane Studio (API key + Bearer auth)
// '/api/agents' is gone (v2.83.0). It was a second coder surface, wire-
// compatible with AIDE, and GitHub-only: its ship route pushed a branch to a
// remote, which the Crane-hosted apps /api/coder now serves do not have. It had
// no reachable client either — studio-web/src/api.ts was the only caller, and
// nothing rendered the App.tsx that imported it. AIDE talks this shape to its
// own server, not to AppCrane. /api/coder is the coder surface.
app.use('/api/mcp/apps', appMcpRoutes);  // MCP front door for hosted apps
app.use('/api/mcp', mcpRoutes);          // Model Context Protocol endpoint (JSON-RPC + admin catalog)
// MUST precede every router mounted at the bare '/api' — userMcpKeysRoutes,
// logsRoutes and monitoringRoutes each do a pathless `router.use(requireAuth)`,
// so from their mount point down they 401 any /api/* request that reaches them,
// whether or not it is theirs. That swallowed GET /api/settings/auth_sso_only,
// which the login page fetches WITHOUT credentials to decide whether to render
// the password form: Login.tsx read `value` off the 401 body, got undefined,
// and left ssoOnly false — so an SSO-only instance still showed the password
// form. Anonymous settings GETs are also deliberately let past the not-yet-
// initialized guard above, which is what made the 401 look like a real answer.
//
// Safe to hoist ONLY because settingsRoutes now carries its own per-key auth
// (v2.38.0). Before that, this accidental ordering WAS its protection, and
// moving it would have made every setting world-readable.
app.use('/api/settings/protected', (await import('./routes/protectedSettings.js')).default); // protected settings with no route of their own (platform admin; before /api/settings/:key)
app.use('/api/settings', (await import('./routes/platformChat.js')).default); // /api/settings/teams-alerts: AppCrane's own alerts in Teams (platform admin)
app.use('/api/settings', (await import('./routes/jobHealth.js')).default); // /api/settings/job-health (platform admin)
app.use('/api/settings', (await import('./routes/hostHardening.js')).default); // /api/settings/host-hardening: Host limits (platform admin)
app.use('/api/platform', (await import('./routes/hostNetwork.js')).default); // /api/platform/host-network (platform admin)
app.use('/api/settings/client-errors', clientErrorsAdminRoutes); // aggregated browser errors (platform admin)
app.use('/api/settings/secrets-provider', (await import('./routes/secretsProviderStatus.js')).default); // AWS Secrets Manager status (platform admin)
app.use('/api/secret-connections', (await import('./routes/secretConnections.js')).default); // Vault / Infisical / 1Password / AWS SSM connections (platform admin)
app.use('/api/settings', (await import('./routes/restoreDrills.js')).default); // /api/settings/restore-drills (platform admin)
app.use('/api/evidence-packs', (await import('./routes/evidencePack.js')).default); // compliance evidence packs (platform admin)
app.use('/api/settings', (await import('./routes/siem.js')).default); // /api/settings/siem: SIEM and log streaming (platform admin)
const itSetupRoutes = await import('./routes/itSetup.js');
app.use('/api/it-setup', itSetupRoutes.itRouter); // IT setup page API: cc_itsetup cookie (path /api/it-setup) + CSRF header, per-link scopes
{
  const guests = await import('./routes/guests.js');
  app.use('/api/apps', guests.appRouter); // /api/apps/:slug/guests (invite), /api/apps/:slug/access-end (owner or platform admin)
  app.use('/api/guest-access', guests.adminRouter); // who may invite guests, and all of them (platform admin)
}
app.use('/api', itSetupRoutes.adminRouter); // /api/it-setup-links, /api/sso-domains (platform admin)
app.use('/api/settings', settingsRoutes); // General settings (branding, etc.)

// v2.7.17: meRoutes MUST come before userMcpKeysRoutes. userMcpKeys's
// router.use(requireAuth) runs on every request entering it (including
// /api/me), and requireAuth only accepts Bearer / X-API-Key — so a
// cookie-only request to /api/me was 401'd before me.js's cookie handler
// could run. Mounting meRoutes first lets GET /api/me match meRoutes,
// and /api/me/mcp-keys/* still falls through to userMcpKeysRoutes: meRoutes
// matches GET /me and the three /me/claude-token methods, none of which
// collide with /me/mcp-keys/*.
app.use('/api', meRoutes);               // /api/me — proxied-app identity endpoint (cookie/Bearer/X-API-Key)
app.use('/api/admin/mcp-keys', (await import('./routes/adminMcpKeys.js')).default); // every user's MCP keys: list, revoke, revoke-unused (platform admin)
app.use('/api', userMcpKeysRoutes);      // /api/me/mcp-keys — personal MCP keys
app.use('/api/files/staged', stagedFilesRoutes);   // chunked staged uploads: POST /chunked, PUT /:handle?offset=N, POST /:handle/finalize
app.use('/api/me/app-keys', userAppKeysRoutes); // personal app sign-in keys (dhk_uak_*), v2.124.0
app.use('/api/me/sessions', meSessionsRouter); // the caller's own sign-in sessions: list, revoke
app.use('/api/me/alert-prefs', (await import('./routes/alertPrefs.js')).default); // which operational alert mail the caller gets, per app
app.use('/api/apps', widgetSettingsRoutes); // /api/apps/:slug/widget-scopes: per-app opt-in for the members/app-keys widgets
app.use('/api/files', filesRoutes);      // /api/files/staged — staged uploads for MCP-E
app.use('/api/github-service', githubServiceRoutes); // service-account config + verify (admin)
app.use('/api/github-app/webhook', githubAppWebhookRoutes); // GitHub App webhook receiver (no auth: X-Hub-Signature-256 only) — must precede the admin router below
app.use('/api/github-app', githubAppRoutes);         // per-instance GitHub App: manifest flow + status (platform admin)
app.use('/api/apps', appGithubAppRoutes);           // /api/apps/:slug/github-app — attach an app to an installation
app.use('/api/apps', whatsNewRoutes);     // /api/apps/:slug/whats-new — per-user version dialog state
app.use('/api/whats-new', platformWhatsNewRoutes); // /api/whats-new/platform — AppCrane update dialog (platform admins)
app.use('/api/surveys', surveysRoutes);    // /api/surveys — in-app NPS surveys: pending card, answers, results, admin config
app.use('/api', (await import('./routes/events.js')).default); // /api/events, /api/apps/:slug/events, /api/me/events: shared event store
app.use('/api', (await import('./routes/appAudit.js')).default); // /api/apps/:slug/audit-events|audit-streams, /api/app-audit-events, /api/app-audit/settings (own guards per route)

app.use('/api', logsRoutes);             // /api/audit, /api/:slug/audit, /api/:slug/logs/:env
app.use('/api', monitoringRoutes);       // /api/server/health
app.use('/api/users', adminUserSessionsRouter); // /api/users/:id/sessions (platform admin)
app.use('/api/users', usersRoutes);
app.use('/api/apps', webhooksRoutes);     // /api/apps/:slug/webhook config
app.use('/api/apps', usersRoutes);        // /api/apps/:slug/roles, /api/apps/:slug/identity/users (admin)
app.use('/api/config', configRoutes);     // Instance config export/import (migration)

// Login page
// When the in-iframe SSO step targets an app with custom frame_ancestors, drop
// the global X-Frame-Options + emit a per-app frame-ancestors CSP so the login
// step renders inside exactly the embedders an admin listed for that app.

// Derive an embeddable app's admin-configured frame_ancestors from a login/SSO
// `redirect` target (e.g. /snc, /snc-sandbox, /snc/…). Returns the policy
// string, or null when the redirect doesn't resolve to an app that opted into
// embedding.
function frameAncestorsForRedirect(redirectRaw) {
  try { return frameAncestorsForRedirectFor(getDb(), redirectRaw); } catch (_) { return null; }
}

// Relax the frame headers for an SSO bounce whose redirect targets an
// embeddable app: drop X-Frame-Options and emit frame-ancestors. Returns true
// when applied. No-op (false) otherwise, so the global SAMEORIGIN stands for
// the ordinary dashboard. v2.24.5: the SSO login step now happens in the SPA
// (/applications), so this must run there too — not just on the legacy login
// page — or the in-iframe /login → /applications bounce lands on a
// SAMEORIGIN-locked SPA shell and the frame comes up blank.
function applyEmbedHeaders(req, res) {
  const fa = frameAncestorsForRedirect(req.query.redirect);
  if (!fa) return false;
  res.removeHeader('X-Frame-Options');
  res.setHeader('Content-Security-Policy', `${htmlCsp()}; frame-ancestors ${fa}`);
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.setHeader('Pragma', 'no-cache');
  return true;
}

// v2.5.14: collapse the dual-login UX. /login and /portal forward to
// /applications, which renders the SPA's <Login> when unauthenticated.
// The SPA handles the SSO query params (`sso_code`, `sso_error`,
// `saml_error`, `redirect`) that docs/login.html used to.
//
// /login-legacy and /docs/login.html, the page before the SPA, forward here too:
// that page was removed in v2.201.0.
// v2.33.0: sign-in lands on /launch — the app picker — rather than
// /applications (the Manage table). /launch already renders the SPA's <Login>
// when unauthenticated, exactly as /applications did, so this only changes
// where you arrive AFTER authenticating: the tiles you can open, which is the
// first thing most users want. Query string is preserved so the SSO
// ?sso_code=… / ?redirect=… handoff still works.
// v2.35.0: strip an unsafe `redirect` before forwarding it. The SPA now
// validates it too (utils/safeRedirect.ts), but this endpoint is what a
// phishing link actually targets — `/login?redirect=//attacker.com` — and it
// should not echo a cross-origin target back into the next URL at all.
// `//host` and `/\host` are absolute cross-origin URLs that merely begin with
// a slash, which is what defeated the original startsWith('/') check.
function forwardToLaunch(req, res) {
  const qs = req.url.includes('?') ? req.url.slice(req.url.indexOf('?')) : '';
  let out = qs;
  if (qs) {
    const params = new URLSearchParams(qs.slice(1));
    const r = params.get('redirect');
    // v2.38.0: was an inline regex here — a THIRD copy of the rule, and it had
    // already drifted: it also rejected \s, so a legitimate deep link containing
    // a space (`?redirect=/apps/foo?q=a+b`, which Express decodes to a real
    // space) passed the SSO callbacks and was then silently dropped here and
    // logged as an attack. Now that the callbacks actually forward deep links
    // again, that drift is user-visible. Share the module instead — the whole
    // finding was copies of a check that each looked correct in isolation.
    if (r !== null && !isSafeRedirect(r)) {
      log.warn(`[login] dropped unsafe redirect target: ${r.slice(0, 120)}`);
      params.delete('redirect');
      const rest = params.toString();
      out = rest ? `?${rest}` : '';
    }
  }
  // The 302 hop carries the same relaxation as /launch when the redirect names
  // an embeddable app. Whether a browser enforces X-Frame-Options on a
  // redirect response inside an iframe is not something this code should have
  // to depend on, and the policy is identical to the one /launch then serves,
  // so relaxing it here adds no exposure. An unsafe redirect was already
  // removed above, and frameAncestorsForRedirect only matches `^/<slug>`, so a
  // dropped absolute target cannot relax anything.
  applyEmbedHeaders(req, res);
  res.redirect(302, '/launch' + out);
}
app.get('/login',  forwardToLaunch);
app.get('/portal', forwardToLaunch);
app.get('/login-legacy', forwardToLaunch);

// Admin SPA — all admin routes served by the React admin-app bundle
// Static marketing page for RAISEME (the managed AI-security app hosted on this platform).
app.get('/raiseme', (req, res) => sendHtml(res, join(__dirname, '..', 'public', 'raiseme.html')));
app.use((await import('./routes/guests.js')).pageRouter); // /guest: people from outside sign in with an e-mailed code (plain forms, own CSP)
app.use(itSetupRoutes.pageRouter); // /it-setup: the IT contact's setup page (own CSP, no dashboard)

const adminSpa = join(__dirname, '..', 'docs', 'admin-app', 'index.html');

// Serve the admin SPA shell, frameable when the request is an SSO bounce whose
// `redirect` targets an app that opted into embedding (frame_ancestors set).
// This is the render target of the /login → /applications bounce, so it's where
// the in-iframe SSO/login step actually paints — it must carry the per-app
// frame-ancestors, or a cross-origin embed of an SSO-gated app stays blank.
function sendAdminSpa(req, res) {
  if (applyEmbedHeaders(req, res)) return res.sendFile(adminSpa);
  sendHtml(res, adminSpa);
}

app.get('/dashboard', (req, res) => sendHtml(res, adminSpa));
app.get('/applications', sendAdminSpa);
app.get('/users-page', (req, res) => sendHtml(res, adminSpa));
app.get('/audit-page', (req, res) => sendHtml(res, adminSpa));
app.get('/enhancements-page', (req, res) => sendHtml(res, adminSpa));
// AppStudio collapsed in v1.27.38: Requests + Builders are top-level
// SPA routes; the React router redirects /appstudio → /requests.
app.get('/requests', (req, res) => sendHtml(res, adminSpa));
// One request's own page; the dependency digest links here.
app.get('/requests/*splat', (req, res) => sendHtml(res, adminSpa));
// v2.16.0: personal "My Requests" view (any signed-in user, see + delete own).
app.get('/my-requests', (req, res) => sendHtml(res, adminSpa));
app.get('/builders', (req, res) => sendHtml(res, adminSpa)); // legacy — SPA redirects to /requests
app.get('/appstudio', (req, res) => sendHtml(res, adminSpa));
app.get('/settings', (req, res) => sendHtml(res, adminSpa));
// v2.188.0: Your account (the account menu's page; was Settings > Account).
app.get('/account', (req, res) => sendHtml(res, adminSpa));
// v2.62.1: the catalogue shipped in v2.61.0 with a nav entry but no server
// route. Clicking the entry worked, because React Router handles that
// client-side and never asks the server — but loading /catalog directly, or
// refreshing while on it, fell through every route here to the API 404 and
// showed the user raw JSON. Every SPA path needs a line in this block; there is
// no catch-all, deliberately, so that an app slug is never shadowed by a typo'd
// SPA route. test/spa-routes.test.js now fails when a route is added to the SPA
// and not to this list.
app.get('/catalog', (req, res) => sendHtml(res, adminSpa));
app.get('/reconcile', (req, res) => sendHtml(res, adminSpa));
app.get('/needs-attention', (req, res) => sendHtml(res, adminSpa));
// v2.66.0: /audit is the permission-scoped audit view — no longer admin-only,
// so it is reachable (and shareable as a link) by anyone holding
// app.audit.view on at least one app. Same rule as every entry in this block.
app.get('/audit', (req, res) => sendHtml(res, adminSpa));
// v2.105.0: Crew, the agent hub. The first-contact e-mail links to /crew#log.
app.get('/crew', (req, res) => sendHtml(res, adminSpa));
app.get('/events', (req, res) => sendHtml(res, adminSpa)); // Events timeline
app.get('/adopt', (req, res) => sendHtml(res, adminSpa));
app.get('/intake', (req, res) => sendHtml(res, adminSpa));
app.get('/access-reviews', (req, res) => sendHtml(res, adminSpa));
app.get('/access-reviews/campaigns', (req, res) => sendHtml(res, adminSpa));
app.get('/access-reviews/campaigns/:id', (req, res) => sendHtml(res, adminSpa));
app.get('/audit-integrity', (req, res) => sendHtml(res, adminSpa));
app.get('/owner-transfers', (req, res) => sendHtml(res, adminSpa));
app.get('/decide', (req, res) => sendHtml(res, adminSpa)); // one release or access request, from a mail or a Teams card
app.get('/governance', (req, res) => sendHtml(res, adminSpa));
app.get('/ownership', (req, res) => sendHtml(res, adminSpa));
app.get('/costs', (req, res) => sendHtml(res, adminSpa));
app.get('/capability-approvals', (req, res) => sendHtml(res, adminSpa));
app.get('/step-up', (req, res) => sendHtml(res, adminSpa)); // step-up confirmation (hosted-app return, agent grants)
app.get('/tasks', (req, res) => sendHtml(res, adminSpa)); // My tasks; task e-mails link to /tasks?task=<id>
app.get('/surveys', (req, res) => sendHtml(res, adminSpa)); // NPS & surveys; survey e-mails link to /surveys?app=<slug>
// Found by the same test: /skills is a client-side redirect to /settings#skills,
// but a direct load never reaches React to be redirected.
app.get('/skills', (req, res) => sendHtml(res, adminSpa));
app.get('/mcp', (req, res) => sendHtml(res, adminSpa));
app.get('/mcp/agent', (req, res) => sendHtml(res, adminSpa)); // approve an agent's ask for access
app.get('/mcp/authorize', (req, res) => sendHtml(res, adminSpa)); // MCP OAuth consent screen
app.get('/studio', (req, res) => res.redirect(301, '/appstudio'));
app.get('/studio/*splat', (req, res) => res.redirect(301, '/appstudio'));
app.get('/coder', (req, res) => res.redirect(301, '/studio')); // legacy redirect

// App manager (app user)
app.get('/app', (req, res) => sendHtml(res, adminSpa));

// v2.13.0: launcher merged into the nav — apps open inline at /launch/:slug,
// owner self-service at /manage. Serve the SPA on direct nav / refresh / Back
// (otherwise these single-segment paths fall through to the app-slug proxy).
// sendAdminSpa (not sendHtml): /launch is now the sign-in landing target, so
// it must carry the per-app frame-ancestors headers that make the in-iframe
// SSO step render — the v2.24.5 fix, which previously only had to cover
// /applications because that was where /login bounced to.
app.get('/launch', sendAdminSpa);
app.use('/launch', (await import('./routes/installApp.js')).installAppRouter); // app.webmanifest, app-icon.svg
app.get('/launch/*splat', (req, res) => sendHtml(res, adminSpa));

// Root redirects to login
app.get('/', (req, res) => res.redirect('/login'));

// Docs page (now part of admin SPA)
app.get('/docs', (req, res) => sendHtml(res, adminSpa));

// v2.5.24: agent guides are MCP-only. Both /agent-guide (legacy) and an
// /api/guides/:topic HTTP endpoint were considered and rejected — the
// content is for agents operating through MCP, not for humans reading
// docs. Agents call appcrane_get_guide(topic="onboarding"|"operations")
// to fetch from server/services/guides/. No HTTP surface, no curl path.

// Error handling
app.use(notFound);
app.use(errorHandler);

// Phase 3: move GitHub-backed managed apps onto this host BEFORE listening, one
// at a time (services/repoMigration.js). It cannot reject and is bounded by its
// per-app timeout and total budget; the dynamic import sits inside the try so
// even a module that fails to load leaves boot going.
try {
  const { migrateManagedReposAtBoot } = await import('./services/repoMigration.js');
  await migrateManagedReposAtBoot();
} catch (e) {
  log.error(`[repo-migration] could not run, boot continues: ${e.message}`);
}

// Uploaded apps become Crane-hosted (a local repo built from the release each
// environment runs), AFTER the repo migration and BEFORE listening, one at a
// time (services/uploadConversion.js). Same shape and bounds as above: it cannot
// reject, and a module that fails to load leaves boot going.
try {
  const { convertUploadedAppsAtBoot } = await import('./services/uploadConversion.js');
  await convertUploadedAppsAtBoot();
} catch (e) {
  log.error(`[upload-conversion] could not run, boot continues: ${e.message}`);
}

// Earlier versions cloned with the GitHub token in the URL, which git keeps in
// each working copy's .git/config. Remove what is already on disk; the clone
// paths no longer write it.
try {
  const { scrubGitCredentialsAtBoot } = await import('./services/gitCredentialScrub.js');
  scrubGitCredentialsAtBoot();
} catch (e) {
  log.error(`[git-credential-scrub] could not run, boot continues: ${e.message}`);
}

// Containers started before guaranteed memory existed get their reservation now,
// live, so memory admission counts them at half their cap instead of all of it
// (services/memoryReservationBackfill.js). Not awaited: Docker may be slow.
//
// The host swapfile is sized first (services/hostSwap.js), so the backfill
// gives running containers the swap allowance that matches it; then every six
// hours, which picks up apps added or deleted since.
import('./services/hostSwap.js')
  .then(async ({ ensureHostSwap }) => {
    await ensureHostSwap();
    setInterval(() => { ensureHostSwap(); }, 6 * 60 * 60 * 1000).unref();
  })
  .catch((e) => log.error(`[host-swap] could not run, boot continues: ${e.message}`))
  .then(() => import('./services/memoryReservationBackfill.js'))
  .then(({ backfillMemoryReservationsAtBoot }) => backfillMemoryReservationsAtBoot())
  .catch((e) => log.error(`[memory-reservation] could not run, boot continues: ${e.message}`))
  // Then usage-based guarantees (services/memoryGuaranteePass.js), and once a day.
  .then(() => import('./services/memoryGuaranteePass.js'))
  .then(({ startMemoryGuarantees }) => startMemoryGuarantees())
  .catch((e) => log.error(`[memory-guarantee] could not run, boot continues: ${e.message}`));

// Start server
app.listen(PORT, HOST, async () => {
  log.info('');
  log.info(`  AppCrane v${VERSION} - Self-service app hosting and deployment`);
  log.info(`  API:       http://${HOST}:${PORT}`);
  log.info(`  Dashboard: http://${HOST}:${PORT}/dashboard`);
  log.info(`  Docs:      http://${HOST}:${PORT}/docs`);
  log.info('');

  // v2.50.0: the platform's Node floor, checked where an operator will see it.
  //
  // install.sh provisions the baseline, but it only upgrades a host that is
  // BELOW it — and self-update is `git reset --hard` + `npm install`, which
  // never touches the runtime. So a box installed when the floor was 20 stays
  // on 20 through every update, and nothing said so: package.json declared no
  // `engines` at all, so npm did not even warn when a dependency needed 22.
  //
  // A warning, not an exit. Refusing to boot would take a running platform down
  // on upgrade, which is a worse failure than the mismatch it reports — and the
  // mismatch is usually harmless right up until the moment it is not. Loud, on
  // every boot, is enough to get it fixed on purpose rather than at 3am.
  const nodeMajor = Number(process.versions.node.split('.')[0]);
  if (nodeMajor < NODE_FLOOR) {
    log.warn(`  ⚠ Node ${process.versions.node} is below AppCrane's supported floor (>=${NODE_FLOOR}).`);
    log.warn(`    Dependencies now declare engines.node >=${NODE_FLOOR}; npm will install them anyway and they may`);
    log.warn('    fail at runtime rather than at install. Upgrade the host runtime:');
    log.warn(`      curl -fsSL https://deb.nodesource.com/setup_${NODE_FLOOR}.x | sudo bash - && sudo apt-get install -y nodejs`);
    log.warn('    Node 20 left long-term support in April 2026 and receives no security patches.');
    log.warn('');
  }
  for (const line of (await import('./services/nodeSecurityCheck.js')).bootSecurityWarnings()) log.warn(line);

  // Boot sentinel — confirms this process actually started with this version.
  // Also reconciles any pending self-update left by a previous process exit.
  try {
    const dataDir = selfUpdateDataDir();
    if (!existsSync(dataDir)) mkdirSync(dataDir, { recursive: true });
    writeFileSync(bootSentinelFile(), JSON.stringify({
      pid: process.pid,
      version: VERSION,
      boot_time: new Date().toISOString(),
    }, null, 2));
  } catch (e) {
    log.warn('Boot sentinel write failed: ' + e.message);
  }

  // First run check — initialize DB (which runs migrations). If migrations
  // fail AND a pending self-update is present, that's almost certainly a bad
  // release that just landed; auto-rollback to the previous SHA and let
  // systemd restart us on the working version. The reconcile of the pending
  // file moves AFTER this point so 'success: true' is only recorded when
  // the DB is genuinely healthy.
  let db;
  try {
    const { getDb } = await import('./db.js');
    db = getDb();
  } catch (e) {
    log.error(`DB initialization failed during boot: ${e.message}`);
    if (e.stack) log.error(e.stack);
    await maybeAutoRollback(e);
    // If maybeAutoRollback returned without exiting, no rollback was attempted.
    // Bail loudly so systemd doesn't restart us in a tight loop.
    process.exit(1);
  }

  // Reconcile a pending self-update — only AFTER DB is healthy, otherwise
  // we'd mark a broken release "success: true" before its migrations have
  // even run. Under safe-boot.sh the health gate gives the verdict, and
  // watchUpdateOutcome audits it once it lands.
  try {
    const { reconcilePendingUpdate, watchUpdateOutcome } = await import('./services/selfUpdate.js');
    const { logAudit } = await import('./middleware/audit.js');
    const audit = (action, detail) => logAudit(null, null, action, detail);
    const outcome = reconcilePendingUpdate({
      file: pendingUpdateFile(), version: VERSION, underSafeBoot: process.env.APPCRANE_SAFE_BOOT === '1', audit,
    });
    if (outcome) log.info(`Self-update reconciled at v${VERSION}: ${outcome}`);
    // The host half (Caddy, a pending reboot) waits for the update to be confirmed.
    const { afterSelfUpdate } = await import('./services/hostUpdateJob.js');
    const hostUpdate = () => { void afterSelfUpdate({ file: pendingUpdateFile(), db: getDb(), audit }); };
    if (outcome === 'verifying') watchUpdateOutcome({ file: pendingUpdateFile(), audit, onUpdated: hostUpdate });
    if (outcome === 'updated') hostUpdate();
  } catch (e) {
    log.warn('Pending self-update reconcile failed: ' + e.message);
  }

  const userCount = db.prepare('SELECT COUNT(*) as count FROM users').get().count;
  if (userCount === 0) {
    log.warn('No users found. Initialize with: POST /api/auth/init');
    log.warn('Or run: crane init');
  }

  // v2.5.13: backfill app_user_roles owners for apps created before
  // v2.5.12 (when the create-paths started writing the owner row). Done
  // as a tolerant runtime task instead of a SQL migration so a hiccup
  // doesn't tank boot — the previous attempt (migration 055) caused a
  // 502 on self-update because boot rolled back when the migration
  // tripped on edge-case data.
  try {
    const { backfillAppOwners } = await import('./services/ownerBackfill.js');
    backfillAppOwners();
  } catch (e) {
    log.warn(`[owner-backfill] startup hook failed (continuing): ${e.message}`);
  }

  // Boot-time SPA freshness check. Catches operators who pulled new server
  // code (manual `git pull` + restart, no /api/self-update) without
  // rebuilding the admin bundle. By default we just warn so a misbuild
  // doesn't keep the server from booting; opt into auto-rebuild via
  // APPCRANE_SPA_AUTOBUILD=1 in the systemd unit env.
  try {
    const { ensureSpaBuilt } = await import('./services/spaBuilder.js');
    const force = process.env.APPCRANE_SPA_AUTOBUILD === '1';
    const repoDir = join(__dirname, '..');
    if (force) {
      const spa = ensureSpaBuilt(repoDir, { onLog: (m) => log.info(`[boot] ${m}`) });
      if (spa.rebuilt) {
        log.info(`Boot: SPA rebuilt (${spa.reason}) in ${spa.durationMs}ms`);
      } else if (spa.reason !== 'up-to-date') {
        log.warn(`Boot: SPA rebuild attempted but failed: ${spa.error}. Serving existing bundle.`);
      }
    } else {
      // Quick stamp check, no build.
      const { execFileSync } = await import('child_process');
      let sourceHash = null;
      try {
        sourceHash = execFileSync(
          'git', ['-C', repoDir, 'log', '-1', '--format=%H', '--', 'studio-web'],
          { stdio: 'pipe', timeout: 5000 }
        ).toString().trim();
      } catch (_) {}
      let stampHash = null;
      const stampPath = join(repoDir, 'docs', 'admin-app', '.built-from');
      try { stampHash = readFileSync(stampPath, 'utf8').trim(); } catch (_) {}
      if (sourceHash && stampHash && sourceHash !== stampHash) {
        log.warn(
          `Admin SPA bundle may be stale: source=${sourceHash.slice(0, 7)} ` +
          `stamp=${stampHash.slice(0, 7)}. Run \`cd studio-web && npm run build:admin\` ` +
          `or set APPCRANE_SPA_AUTOBUILD=1 in the systemd unit env to auto-rebuild on boot.`
        );
      }
    }
  } catch (e) {
    log.warn('SPA freshness check skipped: ' + e.message);
  }

  // Mark orphaned in-flight deployments as failed
  const orphaned = db.prepare(`
    UPDATE deployments
    SET status = 'failed', finished_at = datetime('now'),
        log = COALESCE(log || char(10), '') || '[Deployment interrupted by service restart]'
    WHERE status IN ('deploying', 'building', 'pending')
  `).run();
  if (orphaned.changes > 0) {
    log.warn(`Marked ${orphaned.changes} orphaned deployment(s) as failed (interrupted by restart)`);
  }

  try { failInterruptedMoves(); } catch (e) { log.warn('App move cleanup skipped: ' + e.message); }
  try { failInterruptedImports(); } catch (e) { log.warn('Data import cleanup skipped: ' + e.message); }

  // Wipe any leftover per-app shared containers + workspaces from a prior
  // process. Must run BEFORE coder session orphan recovery so the latter
  // sees a clean slate to mark sessions paused against.
  try {
    const { recoverOrphans: recoverAppContainers } = await import('./services/builder/appContainer.js');
    recoverAppContainers();
  } catch (e) {
    log.warn('App container orphan cleanup skipped: ' + e.message);
  }

  // Recover any coder sessions that were active when the server last restarted
  try {
    const { recoverOrphans } = await import('./services/builder/builderSession.js');
    recoverOrphans();
  } catch (e) {
    log.warn('Coder orphan recovery skipped: ' + e.message);
  }

  // Sweep stale per-call skills runtime dirs (24h+) left behind by killed processes.
  try {
    const { sweepStaleRuntimes } = await import('./services/skills.js');
    sweepStaleRuntimes();
  } catch (_) {}

  // Containers left by a pre-flight check that was killed mid-way. Not awaited.
  try {
    const { startPreflightSweep } = await import('./services/preflightSweep.js');
    startPreflightSweep();
  } catch (e) {
    log.warn('Pre-flight sweep skipped: ' + e.message);
  }

  // Start health checker
  try {
    const { startHealthChecker } = await import('./services/healthChecker.js');
    startHealthChecker();

    // Deliberately still keyed on the platform API key (v2.81.0). Every other
    // AI entry point now accepts the acting user's own Claude subscription
    // token, but this is a background queue: at boot there is no acting user,
    // and a per-user token that appears (or is revoked) after boot would not
    // move a gate that is only read once. Starting the worker on "some user
    // somewhere has a token" would be a guess, not a check — so the honest
    // state is that an enhancement queued against a user token alone sits
    // unprocessed on a platform with no ANTHROPIC_API_KEY. Fixing it properly
    // means the worker resolving a credential PER JOB (from
    // enhancement_requests.user_id) and starting unconditionally.
    if (getPlatformAnthropicKey()) {
      const { startWorker } = await import('./services/appstudio/worker.js');
      startWorker();
    }

    // GitHub PR poller — closes the request lifecycle (Closes appcrane#N).
    // Outbound only, safe in firewalled installs. Set APPCRANE_PR_POLL_DISABLED=1
    // to skip if you don't want it.
    if (process.env.APPCRANE_PR_POLL_DISABLED !== '1') {
      const { startGithubPoller } = await import('./services/githubPoller.js');
      startGithubPoller();
    }

    // Per-user GitHub MCP container manager — spawns github-mcp-server on
    // demand when an MCP client passes X-Github-Token, idle-reaps after
    // settings.github_mcp_idle_timeout. Set APPCRANE_GH_MCP_DISABLED=1 to
    // skip (for envs without docker).
    if (process.env.APPCRANE_GH_MCP_DISABLED !== '1') {
      const { startContainerManager } = await import('./services/githubMcpContainers.js');
      startContainerManager();
    }
  } catch (e) {
    log.warn('Health checker startup deferred');
  }

  // Reload Caddy on startup so config changes (e.g. after self-update) take effect.
  // v2.7.20: log.error (not warn) on failure + record outcome in
  // caddyReloadStatus so /api/info surfaces it. Silent boot-time reload
  // failures were the foot-gun behind v2.7.19's "binary updated but Caddyfile
  // never regenerated" symptom — operators saw `/api/info` happily reporting
  // the new version while the live config was still the old one.
  try {
    const { reloadCaddy } = await import('./services/caddy.js');
    const result = await reloadCaddy();
    const at = new Date().toISOString();
    if (result.mock) {
      log.info('Caddy config generated (mock mode)');
      caddyReloadStatus = { ok: true, at, mock: true };
    } else if (result.success) {
      log.info(`Caddy reloaded on startup${result.unchanged ? ' (unchanged)' : ''}${result.restarted ? ' (escalated to restart)' : ''}`);
      caddyReloadStatus = { ok: true, at, unchanged: !!result.unchanged, restarted: !!result.restarted, error: null };
    } else {
      log.error('Caddy reload on startup FAILED — live config is stale: ' + result.error);
      caddyReloadStatus = { ok: false, at, error: result.error || 'unknown', unchanged: false, restarted: false };
    }
  } catch (e) {
    log.error('Caddy reload on startup THREW — live config is stale: ' + e.message);
    caddyReloadStatus = { ok: false, at: new Date().toISOString(), error: e.message, unchanged: false, restarted: false };
  }

  // v2.7.26: start the cron scheduler. Reads enabled rows from app_cron_jobs
  // every minute and `docker exec`s due jobs against the app's container.
  // Failure here is logged but boot continues — cron jobs are nice-to-have,
  // they shouldn't block the main API from coming up.
  try {
    const { startCronScheduler } = await import('./services/cronScheduler.js');
    startCronScheduler();
  } catch (e) {
    log.error('Cron scheduler failed to start: ' + e.message);
  }
  try { (await import('./services/appWorkers.js')).startAppWorkers(); } catch (e) { log.error('App workers failed to start: ' + e.message); }
  try { (await import('./services/teamsBot/post.js')).startTeamsCardSweep(); } catch (e) { log.error('Teams card sweep failed to start: ' + e.message); }
  try { (await import('./services/weeklySummary.js')).startWeeklySummary(); } catch (e) { log.error('Weekly summary failed to start: ' + e.message); }
  try { (await import('./services/needCheck.js')).startNeedCheck(); } catch (e) { log.error('Need check failed to start: ' + e.message); }
  try { (await import('./services/appErrors/index.js')).startAppErrorScan(); } catch (e) { log.error('App error scan failed to start: ' + e.message); }

  try {
    const { startEnvSleeper } = await import('./services/envSleeper.js');
    startEnvSleeper();
  } catch (e) {
    log.error('Environment sleeper failed to start: ' + e.message);
  }

  try {
    const { startDomainVerifier } = await import('./services/domainVerification.js');
    startDomainVerifier();
  } catch (e) {
    log.error('Domain verification job failed to start: ' + e.message);
  }

  // v2.8.0: start the email queue worker. Drains email_queue, sends via Graph
  // (or SMTP), retries with backoff, dead-letters to the platform admin.
  // Failure here is logged but boot continues.
  try {
    const { startEmailWorker } = await import('./services/emailQueue.js');
    startEmailWorker();
  } catch (e) {
    log.error('Email worker failed to start: ' + e.message);
  }

  // Mail a person when their access to an app changes (migration 171 triggers).
  try {
    const { startAppAccessMailWorker } = await import('./services/appAccessMail.js');
    startAppAccessMailWorker();
  } catch (e) {
    log.error('App access mail worker failed to start: ' + e.message);
  }

  // Guests and other access with an end date (migration 362).
  try {
    const { startAccessEndWorker } = await import('./services/accessEnds.js');
    startAccessEndWorker();
  } catch (e) {
    log.error('Access end-date worker failed to start: ' + e.message);
  }

  // Required owner: flag apps whose last active owner left (migration 176).
  try {
    const { startAppOwnershipWorker } = await import('./services/appOwnership.js');
    startAppOwnershipWorker();
  } catch (e) {
    log.error('App owner sweep failed to start: ' + e.message);
  }

  // Capability approvals: end grants past their expiry (migration 200).
  try {
    const { startCapabilityGrantsWorker } = await import('./services/capabilities/sweeper.js');
    startCapabilityGrantsWorker();
  } catch (e) {
    log.error('Capability grants sweep failed to start: ' + e.message);
  }

  // Egress allow-list: the proxy (and relay) for enforced containers already running.
  try {
    await (await import('./services/egress/container.js')).resumeEgress();
  } catch (e) {
    log.error('Egress proxy failed to start; enforced app containers have no way out until it does: ' + e.message);
  }

  // v2.25.2: probe platform integration credentials (Graph mail secret, GitHub
  // service-account PAT) every 15m and email platform admins when one fails.
  try {
    const { startCredentialChecker } = await import('./services/credentialChecker.js');
    startCredentialChecker();
  } catch (e) {
    log.error('Credential checker failed to start: ' + e.message);
  }

  // v2.14.2: daily digest to app owners of requests awaiting their action.
  try {
    const { startRequestDigestScheduler } = await import('./services/requestDigest.js');
    startRequestDigestScheduler();
  } catch (e) {
    log.error('Request-digest scheduler failed to start: ' + e.message);
  }

  // v2.181.0: daily Needs attention mail to platform admins (08:00 server-local by default).
  try {
    const { startAttentionDigestScheduler } = await import('./services/needsAttention.js');
    startAttentionDigestScheduler();
  } catch (e) {
    log.error('Needs-attention digest scheduler failed to start: ' + e.message);
  }

  // v2.21.8: sample per-app CPU/memory into metrics_history for Manage charts.
  try {
    const { startMetricsSampler } = await import('./services/metricsSampler.js');
    startMetricsSampler();
  } catch (e) {
    log.error('Metrics sampler failed to start: ' + e.message);
  }

  // Server memory and disk for Job Health, with alerts to platform admins.
  try {
    const { startHostResourceMonitor } = await import('./services/hostResources.js');
    startHostResourceMonitor();
    try { const { startApiKeyExpiryJob } = await import('./services/apiKeyExpiry.js'); startApiKeyExpiryJob(); } catch (e) { log.error('API key expiry job failed to start: ' + e.message); }
    try { const { startEventRetention } = await import('./services/eventRetention.js'); startEventRetention(); } catch (e) { log.error('Event retention job failed to start: ' + e.message); }
    try { const { startIncidentRetention } = await import('./services/restartIncidents.js'); startIncidentRetention(); } catch (e) { log.error('Restart incident retention failed to start: ' + e.message); }
    try { const { startRestartWatcher } = await import('./services/restartWatcher.js'); startRestartWatcher(); } catch (e) { log.error('Restart watcher failed to start: ' + e.message); }
    try { const { startHostFirewall } = await import('./services/hostFirewall/index.js'); startHostFirewall(); } catch (e) { log.error('Host firewall sync failed to start: ' + e.message); }
    try { const { startHostHardeningAuto } = await import('./services/hostHardeningAuto.js'); startHostHardeningAuto({ version: VERSION }); } catch (e) { log.error('Host limits auto-apply failed to start: ' + e.message); }
    try { const { startHostGatewayCheck } = await import('./services/hostGateway.js'); startHostGatewayCheck(); } catch (e) { log.error('Host gateway check failed to start: ' + e.message); }
    try { const { startDockerVersionCheck } = await import('./services/dockerVersionCheck.js'); startDockerVersionCheck(); } catch (e) { log.error('Docker version check failed to start: ' + e.message); }
    try { const { startManagedDbLoginsCheck } = await import('./services/managedDbPasswordOnly.js'); startManagedDbLoginsCheck(); } catch (e) { log.error('Managed DB logins check failed to start: ' + e.message); }
    try { const { startDeployLogRetention } = await import('./services/deployLogRetention.js'); startDeployLogRetention(); } catch (e) { log.error('Deploy log retention job failed to start: ' + e.message); }
    try { const { startBuildCachePrune } = await import('./services/buildCachePrune.js'); startBuildCachePrune(); } catch (e) { log.error('Build cache prune job failed to start: ' + e.message); }
    try { const { startStudioImageReaper } = await import('./services/appstudio/studioImageReaper.js'); await startStudioImageReaper(); } catch (e) { log.error('Coder agent image reaper failed to start: ' + e.message); }
    try { const { startTrustedDevicePurge } = await import('./services/trustedDevicePurge.js'); startTrustedDevicePurge(); } catch (e) { log.error('Trusted device purge failed to start: ' + e.message); }
    try { const { startStaleSweep } = await import('./services/signinRisk/stale.js'); startStaleSweep(); } catch (e) { log.error('Stale account sweep failed to start: ' + e.message); }
    try { const { startAuditChain } = await import('./services/auditChain.js'); startAuditChain(); } catch (e) { log.error('Audit chain job failed to start: ' + e.message); }
    try { const { startMongoKernelCheck } = await import('./services/mongoKernelCheck.js'); startMongoKernelCheck(); } catch (e) { log.error('MongoDB kernel check failed to start: ' + e.message); }
    try { const { startNodeSecurityCheck } = await import('./services/nodeSecurityCheck.js'); startNodeSecurityCheck(); } catch (e) { log.error('Node.js security check failed to start: ' + e.message); }
    try { const { startAccessReviews } = await import('./services/accessReviews/index.js'); startAccessReviews(); } catch (e) { log.error('Access review job failed to start: ' + e.message); }
    try { (await import('./services/siem/delivery.js')).startSiemDelivery(); } catch (e) { log.error('SIEM delivery failed to start: ' + e.message); }
    try { (await import('./services/appAudit/delivery.js')).startAppAuditDelivery(); } catch (e) { log.error('App audit streams failed to start: ' + e.message); }
    try { (await import('./services/appAudit/retention.js')).startAppAuditRetention(); } catch (e) { log.error('App audit retention failed to start: ' + e.message); }
    try { (await import('./services/identityUpgradeRequests.js')).startIdentityUpgradeRequests(); } catch (e) { log.error('Identity upgrade requests failed to start: ' + e.message); }
  } catch (e) {
    log.error('Host resource monitor failed to start: ' + e.message);
  }

  // Ask the kernel to kill app containers before AppCrane under whole-host OOM.
  try {
    const { protectFromOom } = await import('./services/oomSelfProtect.js');
    const r = protectFromOom();
    if (r.status === 'set') log.info(`OOM priority: oom_score_adj set to ${r.value} (was ${r.previous})`);
    else if (r.status === 'not-permitted' || r.status === 'failed') log.warn(`OOM priority unchanged: ${r.reason}`);
  } catch (e) {
    log.warn('OOM priority check failed: ' + e.message);
  }

  // Give Caddy, sshd and AppCrane CPU weight over app containers (cpuPriority.js).
  try {
    const { ensureHostCpuPriority, recordHostCpuPriority } = await import('./services/cpuPriority.js');
    const r = recordHostCpuPriority(ensureHostCpuPriority());
    if (r.status === 'set') log.info(`CPU priority: CPUWeight drop-in written for ${r.written.join(', ')}`);
    else if (r.status === 'not-permitted' || r.status === 'failed') log.warn(`CPU priority unchanged: ${r.reason}`);
  } catch (e) {
    log.warn('CPU priority check failed: ' + e.message);
  }

  // v2.21.9: nightly off-site (S3) backup — no-op until configured in Settings.
  try {
    const { startBackupScheduler } = await import('./services/backupScheduler.js');
    startBackupScheduler();
  } catch (e) {
    log.error('Backup scheduler failed to start: ' + e.message);
  }

  // v2.79.0: nightly LOCAL backup of deployhub.db + .env — ON BY DEFAULT.
  // The off-site schedule above does nothing until someone enters credentials,
  // and on a measured production instance nobody had: no copy of the database
  // existed anywhere. This one needs no destination and no decision, and it
  // covers the failure that needs neither — the single SQLite file being
  // corrupted, deleted or replaced by a bad restore. It is not a substitute for
  // off-site, which is why every status surface keeps saying so.
  try {
    const { startLocalBackupScheduler } = await import('./services/localBackup.js');
    startLocalBackupScheduler();
    try { const { startRestoreDrillScheduler } = await import('./services/restoreDrills.js'); startRestoreDrillScheduler(); } catch (e) { log.error('Restore drill scheduler failed to start: ' + e.message); }
    try { const { startAutoPatchWorker } = await import('./services/autoPatch/worker.js'); startAutoPatchWorker(); } catch (e) { log.error('Auto-patch worker failed to start: ' + e.message); }
    try { const { startRuntimePatchWorker } = await import('./services/autoPatch/runtimeWorker.js'); startRuntimePatchWorker(); } catch (e) { log.error('Runtime patch worker failed to start: ' + e.message); }
    try { const { startImagePatchWorker } = await import('./services/autoPatch/imageWorker.js'); startImagePatchWorker(); } catch (e) { log.error('Image patch worker failed to start: ' + e.message); }
    try { const { startPromotionRequestSweeper } = await import('./services/productionApproval.js'); startPromotionRequestSweeper(); } catch (e) { log.error('Promotion request expiry sweeper failed to start: ' + e.message); }
    // AppCrane has no setup wizard — boot IS first run. So the state gets said
    // once, in the log every new install reads, rather than waiting for someone
    // to open Settings → Backup. One line per boot, not a standing banner: the
    // fix is a deliberate decision about where secrets may be copied to, and a
    // permanent nag on every page trains admins to ignore the one alert that
    // matters.
    const { offSiteState } = await import('./services/backupScheduler.js');
    const offSite = offSiteState();
    if (offSite.notice) log.warn(`[backup] ${offSite.notice} Configure a destination in Settings → Backup.`);
  } catch (e) {
    log.error('Local backup scheduler failed to start: ' + e.message);
  }

  // v2.52.0: daily dependency scan of every hosted app, then the digest email.
  // Report-only — it never blocks a deploy — and the daily pass is the half
  // that matters: it catches an advisory published for code that was already
  // deployed and has not changed since.
  try {
    const { startVulnScheduler } = await import('./services/vulnDigest.js');
    startVulnScheduler();
    import('./services/imageScan.js').then(m => m.warmScannerImage()).catch(e => log.warn('Scanner image warm-up failed: ' + e.message));
  } catch (e) {
    log.error('Vulnerability scan scheduler failed to start: ' + e.message);
  }
  try {
    const { startHostVulnScheduler } = await import('./services/hostVulnsNotify.js');
    startHostVulnScheduler();
  } catch (e) {
    log.error('Host vulnerability check scheduler failed to start: ' + e.message);
  }

  // After an upgrade, mail app owners and platform admins what changed, once
  // per release (services/whatsNewMail.js). Runs off the startup path.
  try {
    const { scheduleWhatsNewMail } = await import('./services/whatsNewMail.js');
    scheduleWhatsNewMail();
  } catch (e) {
    log.error('What\'s New mail failed to schedule: ' + e.message);
  }

  // Failed-login alerts for the managed databases: reads the shared servers'
  // own logs every few minutes and alerts platform admins when one login keeps
  // failing (services/dbAuthAlerts.js). Reads logs only; starts nothing.
  // Crew (v2.105.0): delete agent-to-agent task history older than 30 days,
  // once a day. Audit rows are kept; they never held message bodies.
  try {
    const { startCrewRetentionScheduler } = await import('./services/crew.js');
    startCrewRetentionScheduler();
  } catch (e) {
    log.error('Crew retention scheduler failed to start: ' + e.message);
  }
  // Crew app coders: every Crane-hosted app is addressable as "<slug>-coder";
  // a task let through by Crew's rules runs that app's coder session, billed
  // to the app coder's owner. After coder orphan recovery (above), so a turn a
  // restart cut off is failed rather than waited on.
  try {
    const { startCrewAppCoder } = await import('./services/crewAppCoder.js');
    startCrewAppCoder();
  } catch (e) {
    log.error('Crew app coders failed to start: ' + e.message);
  }
  // v2.106.0: A2A push notifications for Crew tasks (SSRF-guarded webhooks).
  try {
    const { startCrewPush } = await import('./services/crewPush.js');
    startCrewPush();
  } catch (e) {
    log.error('Crew push notifications failed to start: ' + e.message);
  }

  // One mail per person for a round of comments (services/appComments/mail.js).
  try {
    const { startCommentMail } = await import('./services/appComments/mail.js');
    startCommentMail();
  } catch (e) {
    log.error('Comment mail failed to start: ' + e.message);
  }

  // Pull request and branch previews: finish what the restart cut off, remove
  // expired and merged ones (services/previews/).
  try {
    const { startPreviewSweep } = await import('./services/previews/index.js');
    startPreviewSweep();
  } catch (e) {
    log.error('Preview sweep failed to start: ' + e.message);
  }

  // Automatic pulls from GitHub into Crane-hosted apps that turned them on
  // (services/githubPull.js); a moved branch deploys to sandbox only.
  try {
    const { startGithubPullScheduler } = await import('./services/githubPull.js');
    startGithubPullScheduler();
  } catch (e) {
    log.error('GitHub pull scheduler failed to start: ' + e.message);
  }

  try {
    const { startDbAuthAlertScheduler } = await import('./services/dbAuthAlerts.js');
    startDbAuthAlertScheduler();
  } catch (e) {
    log.error('Managed database login-alert scheduler failed to start: ' + e.message);
  }

  // MariaDB data-at-rest encryption: rewrite the (wrapped) key file from the
  // copy in deployhub.db, so a host restored from a backup has it before
  // anything starts MariaDB again (services/managedDbEncryption.js). Files
  // only; starts nothing.
  try {
    const { syncKeyFileAtBoot } = await import('./services/managedDbEncryption.js');
    if (syncKeyFileAtBoot(getDb())) log.info('Managed MariaDB encryption key file written');
  } catch (e) {
    log.error('Managed MariaDB encryption key file could not be written: ' + e.message);
  }

  // Bulk-redeploy sentinel — written by the upgrade script's cleanup phase
  // when it kills a PM2 daemon, because those apps are now offline and need
  // to be rebuilt as Docker containers. In-process, no API key needed.
  try {
    const dataDir = selfUpdateDataDir();
    const sentinel = join(dataDir, 'needs-bulk-redeploy');
    if (existsSync(sentinel)) {
      const { deployApp } = await import('./services/deployer.js');
      const { getPortsForSlot } = await import('./services/portAllocator.js');
      const allApps = db.prepare('SELECT * FROM apps').all();
      log.info(`Bulk-redeploy sentinel found — queueing ${allApps.length} app(s) for production deploy`);
      for (const app of allApps) {
        try {
          const ports = getPortsForSlot(app.slot);
          const r = db.prepare(`
            INSERT INTO deployments (app_id, env, status, log)
            VALUES (?, 'production', 'pending', 'auto-queued after PM2 cleanup')
          `).run(app.id);
          log.info(`  → ${app.slug} (deploy id ${r.lastInsertRowid})`);
          const live = db.prepare("SELECT commit_sha, commit_hash FROM deployments WHERE app_id = ? AND env = 'production' AND status = 'live' ORDER BY id DESC LIMIT 1").get(app.id) || {};
          const liveCommit = [live.commit_sha, live.commit_hash].find(c => /^[0-9a-f]{7,40}$/i.test(String(c || '')));
          deployApp(r.lastInsertRowid, app, 'production', ports, liveCommit ? { releaseCheck: 'skip', targetCommit: liveCommit } : {}).catch(err => {
            log.error(`     ${app.slug} failed: ${err.message}`);
          });
        } catch (e) {
          log.error(`  ${app.slug}: ${e.message}`);
        }
      }
      // Delete the sentinel so subsequent boots don't re-trigger
      try { unlinkSync(sentinel); } catch (_) {}
    }
  } catch (e) {
    log.warn('Bulk-redeploy sentinel check failed: ' + e.message);
  }

  // Container recovery (services/containerRecovery.js): a live release with no
  // container up is run again, at boot once Docker answers and every 10 minutes
  // after. Replaces the boot-only auto-heal that used to live here.
  try {
    const { startContainerRecovery } = await import('./services/containerRecovery.js');
    startContainerRecovery();
  } catch (e) {
    log.error('Container recovery failed to start: ' + e.message);
  }
  try { (await import('./services/reconcileState.js')).startStateReconcile(); } catch (e) { log.error('State reconcile failed to start: ' + e.message); }

  // Orphan check — warn if Docker containers are running but not tracked in the DB
  try {
    const { getOrphanedSlugs } = await import('./services/reconcile.js');
    const orphans = getOrphanedSlugs();
    if (orphans.length > 0) {
      log.warn('');
      log.warn(`  ⚠  ${orphans.length} orphaned container(s) found — running but not in DB:`);
      for (const slug of orphans) log.warn(`       ${slug}`);
      log.warn('  Run: crane reconcile   (or POST /api/apps/reconcile)');
      log.warn('');
    }
  } catch (e) {}
});
