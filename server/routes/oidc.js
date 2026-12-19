import { Router } from 'express';
import { onSignInSuccess } from '../services/signinRisk/index.js';
import { auditLogin, logAudit } from '../middleware/audit.js';
import { findOrLinkSsoUser } from '../services/ssoLink.js';
import { ssoProviderConfigured, SSO_SETTING_KEY } from '../services/authPolicy.js';
import { ssoLicensed, ssoLicence, assertSsoLicensed, SSO_SIGNIN_HELP } from '../services/ssoLicence.js';
import { isPublicProvider, parseAllowedDomains, signupRefusal, publicProviderVouches } from '../services/ssoSignupDomains.js';
import { recordSignupRequest, listSignupRequests, approveSignupRequest, denySignupRequest } from '../services/ssoSignupRequests.js';
import { idpDidMfa, ssoLoginMfaStep } from '../services/ssoMfa.js';
import { effectiveAllowedDomains, registerListedDomains, domainWarnings } from '../services/domainVerification.js';
import { browserHoldsRequestSession, finishIdpStepUp, liveRequestByHash, markSessionMfa, requireStepUp, stepUpHandleHash } from '../services/stepUp.js';
import crypto from 'crypto';
import { getDb } from '../db.js';
import { encrypt, decrypt, generateSessionToken, hashApiKey } from '../services/encryption.js';
import { idpFetch } from '../services/idpFetch.js';
import { requireAuth, requirePlatformAdmin } from '../middleware/auth.js';
import { setSessionCookie, readCookie, readSessionCookie, platformCookieSecure } from '../utils/sessionCookie.js';
import { safeRedirectTarget } from '../utils/safeRedirect.js';
import { POPUP_MODE, requestedMode, sendPopupComplete, sendPopupFailed, popupFailure, idpErrorCode, loginErrorCode } from '../utils/ssoPopup.js';
import log from '../utils/logger.js';

const router = Router();
const SESSION_DURATION_HOURS = parseInt(process.env.SESSION_DURATION_HOURS) || 24;

// ---------------------------------------------------------------------------
// Discovery + JWKS caches (5 min / 10 min TTL)
// ---------------------------------------------------------------------------
const _discoveryCache = new Map();
const _jwksCache = new Map();

export async function getDiscovery(baseUrl) {
  const now = Date.now();
  const cached = _discoveryCache.get(baseUrl);
  if (cached && now - cached.ts < 5 * 60 * 1000) return cached.doc;

  const url = baseUrl.endsWith('/.well-known/openid-configuration')
    ? baseUrl
    : baseUrl.replace(/\/$/, '') + '/.well-known/openid-configuration';

  const r = await idpFetch(url, { trusted: baseUrl });
  if (!r.ok) throw new Error(`OIDC discovery failed (${r.status}): ${url}`);
  const doc = await r.json();
  _discoveryCache.set(baseUrl, { doc, ts: now });
  return doc;
}

async function getJwks(jwksUri, trusted) {
  const now = Date.now();
  const cached = _jwksCache.get(jwksUri);
  if (cached && now - cached.ts < 10 * 60 * 1000) return cached.keys;
  const r = await idpFetch(jwksUri, { trusted });
  if (!r.ok) throw new Error(`JWKS fetch failed (${r.status})`);
  const { keys } = await r.json();
  _jwksCache.set(jwksUri, { keys, ts: now });
  return keys;
}

async function verifyIdToken(idToken, jwksUri, clientId, issuer, trusted) {
  const parts = idToken.split('.');
  if (parts.length !== 3) throw new Error('Malformed id_token');

  const header  = JSON.parse(Buffer.from(parts[0], 'base64url').toString());
  const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString());

  // Validate standard claims
  if (payload.iss !== issuer) throw new Error(`Token issuer mismatch: expected ${issuer}, got ${payload.iss}`);
  const aud = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!aud.includes(clientId)) throw new Error('Token audience does not include client_id');
  if (payload.exp < Math.floor(Date.now() / 1000)) throw new Error('id_token expired');

  // Find matching JWK (by kid, then by alg, then first key)
  const keys = await getJwks(jwksUri, trusted);
  const jwk = keys.find(k => k.kid === header.kid)
    || keys.find(k => k.alg === header.alg)
    || keys[0];
  if (!jwk) throw new Error('No matching JWK found for kid=' + header.kid);

  // Verify RS256 / RS384 / RS512 / PS256 / PS384 / PS512
  const alg = header.alg || 'RS256';
  const hashAlg = alg.includes('256') ? 'SHA256' : alg.includes('384') ? 'SHA384' : 'SHA512';
  const publicKey = crypto.createPublicKey({ key: jwk, format: 'jwk' });
  const sigInput = Buffer.from(parts[0] + '.' + parts[1]);
  const sig = Buffer.from(parts[2], 'base64url');

  const valid = alg.startsWith('PS')
    ? crypto.verify(
        { name: 'RSA-PSS', saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST },
        sigInput,
        { key: publicKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST },
        sig
      )
    : crypto.verify(hashAlg, sigInput, publicKey, sig);

  if (!valid) throw new Error('id_token signature verification failed');
  return payload;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
export function getOidcConfig() {
  const db = getDb();
  const rows = db.prepare("SELECT key, value FROM settings WHERE key LIKE 'oidc_%'").all();
  const cfg = Object.fromEntries(rows.map(r => [r.key, r.value]));
  return {
    enabled:        cfg.oidc_enabled === '1',
    discovery_url:  cfg.oidc_discovery_url || '',
    client_id:      cfg.oidc_client_id || '',
    client_secret:  cfg.oidc_client_secret_enc ? (() => { try { return decrypt(cfg.oidc_client_secret_enc); } catch { return ''; } })() : '',
    client_secret_set: !!cfg.oidc_client_secret_enc,
    provider_name:  cfg.oidc_provider_name || 'SSO',
    auto_provision: cfg.oidc_auto_provision === '1',
    allowed_domains: parseAllowedDomains(cfg.oidc_allowed_domains),
  };
}

function craneBaseUrl() {
  return process.env.CRANE_DOMAIN
    ? 'https://' + process.env.CRANE_DOMAIN
    : 'http://localhost:' + (process.env.PORT || 5001);
}

// ---------------------------------------------------------------------------
// Browser binding: an SSO login finishes only in the browser that started it.
//
// A valid signature on the state or response only proves AppCrane or the IdP made
// it, not that this browser asked for it: an attacker can start a login, complete
// it as themselves and hand the victim the last step, signing the victim in as the
// attacker (login CSRF). So /start leaves a random value in an HttpOnly cookie and
// puts a hash of it in what comes back through the IdP.
//
// The value is reused while the cookie lives, so two sign-ins open in one browser
// (two tabs, a retried popup) both finish. Over https the name carries __Host-: an
// app host under the platform's domain could otherwise set the cookie for that
// domain and choose the value (see the note in utils/sessionCookie.js).
//
// Measured in Chrome 157 behind TLS, with the IdP on another site: SameSite=Lax is
// sent on the OIDC callback, a top-level GET, including in a popup opened from a
// cross-site iframe (a popup is first-party). It is not set or sent for an IdP step
// run inside a cross-site iframe; there the sign-in fails with the message below.
// ---------------------------------------------------------------------------
const BIND_TTL_MS = 10 * 60 * 1000;
const BIND_VALUE = /^[A-Za-z0-9_-]{32}$/;
const BROWSER_MISMATCH = 'Sign-in must finish in the browser that started it, with cookies allowed. Start again from the sign-in page.';

export function readBrowserBinding(req, name) {
  const value = readCookie(req, name);
  return value && BIND_VALUE.test(value) ? value : null;
}

export function ensureBrowserBinding(req, res, { name, secure, sameSite }) {
  const value = readBrowserBinding(req, name) || crypto.randomBytes(24).toString('base64url');
  res.cookie(name, value, { httpOnly: true, secure, sameSite, path: '/', maxAge: BIND_TTL_MS });
  return value;
}

export function browserMismatch() {
  return popupFailure('browser_mismatch', BROWSER_MISMATCH);
}

// ---------------------------------------------------------------------------
// SSO handoff: how the SPA gets its session token.
//
// The API authenticates a Bearer, not the cookie, so the SPA still needs the token
// after the callback. A token in the redirect URL could be replayed by anyone:
// /login?oidc_token=<attacker's token> signed the victim in as the attacker. The
// URL now carries a code that is single-use, lives a minute, and only redeems in
// the browser holding the login's binding cookie. Kept in memory: a restart loses
// a code in flight, the cookie stays valid, and signing in again fixes it.
//
// A user with AppCrane MFA enrolled gets no session from the callback: the code
// carries the second step (services/ssoMfa.js) instead of a token, so only this
// browser receives the mfa_token for POST /api/identity/mfa/verify. In popup
// mode the popup goes to the sign-in page for it (sso_popup=1), and that page
// tells the frame once the code is accepted.
// ---------------------------------------------------------------------------
export const SSO_HANDOFF_TTL_MS = 60_000;
export const SSO_HANDOFF_MAX = 5000;
const ssoHandoffs = new Map(); // sha256(code) -> record, oldest first

export function issueSsoHandoff(token, cookieName, binding, mfaStep = null, deviceCheck = null) {
  const now = Date.now();
  for (const [k, rec] of ssoHandoffs) {
    if (now <= rec.expiresAt && ssoHandoffs.size < SSO_HANDOFF_MAX) break;
    ssoHandoffs.delete(k);
  }
  const code = crypto.randomBytes(16).toString('base64url');
  ssoHandoffs.set(bindingHash(code), { token, mfaStep, deviceCheck, cookieName, binding: bindingHash(binding), expiresAt: now + SSO_HANDOFF_TTL_MS });
  return code;
}

// The token, or null. A failed attempt does not use the code up: someone else
// trying it must not be able to spoil the real browser's sign-in.
export function redeemSsoHandoff(req, code) {
  return redeemSsoHandoffRecord(req, code)?.token || null;
}

function redeemSsoHandoffRecord(req, code) {
  if (typeof code !== 'string') return null;
  const key = bindingHash(code);
  const rec = ssoHandoffs.get(key);
  if (!rec) return null;
  if (Date.now() > rec.expiresAt) { ssoHandoffs.delete(key); return null; }
  const value = readBrowserBinding(req, rec.cookieName);
  if (!value || !safeEqual(bindingHash(value), rec.binding)) return null;
  ssoHandoffs.delete(key);
  return rec;
}

function oidcBindCookie(req) {
  const secure = platformCookieSecure(req) || craneBaseUrl().startsWith('https://');
  return { name: secure ? '__Host-cc_oidc_bind' : 'cc_oidc_bind', secure, sameSite: 'lax' };
}

function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

const bindingHash = (value) => crypto.createHash('sha256').update(value).digest('base64url');

function stateIsThisBrowsers(req, stateData) {
  const value = readBrowserBinding(req, oidcBindCookie(req).name);
  return !!value && safeEqual(bindingHash(value), stateData.b);
}

// The HMAC proves AppCrane made the state; `b` ties it to the browser. Payload:
// { r: redirect, n: OIDC nonce, b: binding hash, t: timestamp, m?: 'popup' }
function makeState(redirect, mode, binding, nonce, stepUp = null) {
  const payload = Buffer.from(JSON.stringify({ r: redirect || '', n: nonce, b: bindingHash(binding), t: Date.now(), ...(mode === POPUP_MODE && { m: POPUP_MODE }), ...(stepUp && { su: stepUp }) })).toString('base64url');
  const sig = crypto.createHmac('sha256', process.env.ENCRYPTION_KEY).update(payload).digest('base64url');
  return payload + '.' + sig;
}

function parseState(state) {
  const dot = state.lastIndexOf('.');
  if (dot === -1) throw new Error('Invalid state format');
  const payload = state.slice(0, dot);
  const sig = state.slice(dot + 1);
  const expected = crypto.createHmac('sha256', process.env.ENCRYPTION_KEY).update(payload).digest('base64url');
  if (!crypto.timingSafeEqual(Buffer.from(sig, 'base64url'), Buffer.from(expected, 'base64url'))) {
    throw new Error('State signature mismatch — possible CSRF');
  }
  const data = JSON.parse(Buffer.from(payload, 'base64url').toString());
  if (Date.now() - data.t > 10 * 60 * 1000) throw popupFailure('expired', 'State expired (> 10 min)');
  return data;
}

// The mode inside a state whose signature verifies, ignoring its age: a failed
// callback uses it to answer a popup with the failure page. '' when the state
// is missing, garbled or not signed by this instance.
function signedStateMode(state) {
  try {
    if (typeof state !== 'string') return '';
    const dot = state.lastIndexOf('.');
    if (dot === -1) return '';
    const payload = state.slice(0, dot);
    const sig = Buffer.from(state.slice(dot + 1), 'base64url');
    const expected = crypto.createHmac('sha256', process.env.ENCRYPTION_KEY).update(payload).digest();
    if (sig.length !== expected.length || !crypto.timingSafeEqual(sig, expected)) return '';
    return JSON.parse(Buffer.from(payload, 'base64url').toString()).m === POPUP_MODE ? POPUP_MODE : '';
  } catch {
    return '';
  }
}

function createIdentitySession(userId) {
  const db = getDb();
  const token = generateSessionToken();
  const tokenHash = hashApiKey(token);
  const expiresAt = new Date(Date.now() + SESSION_DURATION_HOURS * 3600 * 1000).toISOString();
  db.prepare('INSERT INTO identity_sessions (user_id, token_hash, app_id, expires_at) VALUES (?, ?, ?, ?)').run(userId, tokenHash, null, expiresAt);
  db.prepare("UPDATE users SET last_login_at = datetime('now') WHERE id = ?").run(userId);
  return token;
}

function upsertSetting(db, key, value, adminId) {
  db.prepare(`INSERT INTO settings (key, value, updated_by, updated_at) VALUES (?, ?, ?, datetime('now'))
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = datetime('now')`)
    .run(key, String(value ?? ''), adminId);
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

/**
 * GET /api/auth/oidc/config — public, returns only what the login page needs
 */
router.get('/config', (req, res) => {
  const cfg = getOidcConfig();
  const on = cfg.enabled && !!cfg.discovery_url && !!cfg.client_id;
  // Without a licence the button is hidden (services/ssoLicence.js); a saved
  // provider adds the reason and what to do, for people who used it.
  if (!ssoLicensed()) {
    return res.json({ enabled: false, provider_name: cfg.provider_name, google: false, ...(on && { reason: 'unlicensed', help: SSO_SIGNIN_HELP }) });
  }
  res.json({ enabled: on, provider_name: cfg.provider_name, google: isPublicProvider(cfg.discovery_url) });
});

/** Without a licence: 402 PRO_REQUIRED before anything else (step-up included). */
export function requireSsoLicence(_req, _res, next) {
  assertSsoLicensed();
  next();
}

/** /start and /callback without a licence: the sign-in page or the popup says why. */
export function refuseUnlicensedSignIn(res, { popup, base, param = 'sso_error' }) {
  if (popup) return sendPopupFailed(res, 'unlicensed');
  res.redirect(302, `${base}/login?${param}=unlicensed`);
}

/**
 * GET /api/auth/oidc/admin-config — admin: full config for settings page
 */
router.get('/admin-config', requireAuth, requirePlatformAdmin, (req, res) => {
  const cfg = getOidcConfig();
  res.json({
    enabled:           cfg.enabled,
    discovery_url:     cfg.discovery_url,
    client_id:         cfg.client_id,
    client_secret_set: cfg.client_secret_set,
    provider_name:     cfg.provider_name,
    auto_provision:    cfg.auto_provision,
    allowed_domains:   cfg.allowed_domains.join(', '),
    domain_warnings:   domainWarnings(cfg.allowed_domains),
    redirect_uri:      craneBaseUrl() + '/api/auth/oidc/callback',
    sso_licence:       ssoLicence(),
  });
});

/**
 * PUT /api/auth/oidc/config — admin: save OIDC settings
 */
router.put('/config', requireAuth, requirePlatformAdmin, requireSsoLicence, requireStepUp('security_settings'), (req, res) => {
  const { enabled, discovery_url, client_id, client_secret, provider_name, auto_provision, allowed_domains } = req.body || {};
  const domains = parseAllowedDomains(allowed_domains);
  // A provider turned on with no client ID cannot sign anyone in, yet it still
  // switches "Require SSO sign-in" into force and refuses passwords.
  if (enabled && (!String(discovery_url || '').trim() || !String(client_id || '').trim())) {
    return res.status(400).json({ error: { code: 'VALIDATION', message: 'Enter the discovery URL and client ID before turning SSO sign-in on.' } });
  }
  const db = getDb();
  const save = (k, v) => upsertSetting(db, k, v, req.user.id);
  const hadProvider = ssoProviderConfigured(db);

  save('oidc_enabled',        enabled ? '1' : '0');
  save('oidc_discovery_url',  discovery_url || '');
  save('oidc_client_id',      client_id || '');
  save('oidc_provider_name',  provider_name || 'SSO');
  save('oidc_auto_provision', auto_provision ? '1' : '0');
  save('oidc_allowed_domains', domains.join(','));
  registerListedDomains(domains, req.user.id, db);
  if (client_secret) save('oidc_client_secret_enc', encrypt(client_secret));

  // The first provider turned on leaves password sign-in working, so the admin
  // can try SSO before relying on it; "Require SSO sign-in" is theirs to turn
  // on afterwards. A provider that does not work would otherwise lock everyone
  // out. Only the default (no stored value) is filled in: a value an admin
  // stored is never overwritten, and instances that had a provider keep theirs.
  const storedSsoOnly = db.prepare('SELECT 1 FROM settings WHERE key = ?').get(SSO_SETTING_KEY);
  const ssoOnlyTurnedOff = !storedSsoOnly && !hadProvider && ssoProviderConfigured(db);
  if (ssoOnlyTurnedOff) {
    save(SSO_SETTING_KEY, 'false');
    logAudit(req.user.id, null, 'sso-enforce-set', { value: 'false', reason: 'first-provider' });
  }

  // Invalidate discovery cache when config changes
  _discoveryCache.clear();

  res.json({ message: 'OIDC settings saved', sso_only_turned_off: ssoOnlyTurnedOff });
});

/**
 * Sign-up requests: people outside the allowed list waiting for a platform admin.
 */
router.get('/signup-requests', requireAuth, requirePlatformAdmin, (req, res) => {
  const status = ['pending', 'approved', 'denied'].includes(req.query.status) ? req.query.status : 'pending';
  res.json({ requests: listSignupRequests(getDb(), status) });
});

for (const [action, fn] of [['approve', approveSignupRequest], ['deny', denySignupRequest]]) {
  router.post(`/signup-requests/:id/${action}`, requireAuth, requirePlatformAdmin, (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ error: { code: 'VALIDATION', message: 'Invalid id' } });
    try {
      res.json(fn(getDb(), id, req.user.id, { email: req.body?.email }));
    } catch (e) {
      if (!e.status) throw e;
      res.status(e.status).json({ error: { code: e.code, message: e.message } });
    }
  });
}

/**
 * POST /api/auth/oidc/test — admin: verify discovery URL is reachable
 */
router.post('/test', requireAuth, requirePlatformAdmin, requireSsoLicence, async (req, res) => {
  const { discovery_url } = req.body || {};
  if (!discovery_url) return res.status(400).json({ error: { code: 'VALIDATION', message: 'discovery_url required' } });
  try {
    const doc = await getDiscovery(discovery_url);
    res.json({ ok: true, issuer: doc.issuer, authorization_endpoint: doc.authorization_endpoint });
  } catch (e) {
    res.status(400).json({ ok: false, error: { code: 'UNREACHABLE', message: e.message } });
  }
});

/**
 * GET /api/auth/oidc/start — redirect user to IdP
 */
router.get('/start', async (req, res) => {
  if (!ssoLicensed()) {
    auditLogin(null, 'failed', { method: 'oidc', reason: 'unlicensed', ip: req.ip }, { dedupeKey: `sso-unlicensed:oidc:${req.ip}` });
    return refuseUnlicensedSignIn(res, { popup: requestedMode(req.query) === POPUP_MODE, base: craneBaseUrl() });
  }
  const cfg = getOidcConfig();
  if (!cfg.enabled || !cfg.discovery_url || !cfg.client_id) {
    return res.status(400).send('OIDC not configured');
  }
  try {
    const discovery = await getDiscovery(cfg.discovery_url);
    const redirectUri = craneBaseUrl() + '/api/auth/oidc/callback';
    // The old guard here was startsWith('/') && !startsWith('//'), which let
    // through '/\host' and '/<TAB>/host' — both cross-origin once a browser
    // normalizes them. '' means "no deep link", so the fallback is empty
    // rather than the module default. CWE-601.
    const safeRedirect = safeRedirectTarget(req.query.redirect, '');
    const binding = ensureBrowserBinding(req, res, oidcBindCookie(req));
    const nonce = crypto.randomBytes(16).toString('hex');
    const state = makeState(safeRedirect, requestedMode(req.query), binding, nonce);
    const params = new URLSearchParams({
      response_type: 'code',
      client_id:     cfg.client_id,
      redirect_uri:  redirectUri,
      scope:         'openid email profile',
      state,
      nonce,
    });
    res.redirect(302, discovery.authorization_endpoint + '?' + params.toString());
  } catch (e) {
    log.error('OIDC start error: ' + e.message);
    if (requestedMode(req.query) === POPUP_MODE) return sendPopupFailed(res, 'unavailable');
    res.redirect(302, craneBaseUrl() + '/login?sso_error=unavailable');
  }
});

/**
 * Step-up re-login (services/stepUp.js): the same authorize request with
 * prompt=login and max_age=0, so the IdP must authenticate the person again
 * and report when (auth_time). The signed state carries the hash of the
 * step-up handle; the callback finishes the step-up instead of signing in.
 */
export async function startOidcStepUp(req, res, handle) {
  assertSsoLicensed();
  const cfg = getOidcConfig();
  if (!cfg.enabled || !cfg.discovery_url || !cfg.client_id) throw new Error('OIDC not configured');
  const discovery = await getDiscovery(cfg.discovery_url);
  const binding = ensureBrowserBinding(req, res, oidcBindCookie(req));
  const nonce = crypto.randomBytes(16).toString('hex');
  const params = new URLSearchParams({
    response_type: 'code',
    client_id:     cfg.client_id,
    redirect_uri:  craneBaseUrl() + '/api/auth/oidc/callback',
    scope:         'openid email profile',
    state:         makeState('', POPUP_MODE, binding, nonce, stepUpHandleHash(handle)),
    nonce,
    prompt:        'login',
    max_age:       '0',
  });
  res.redirect(302, discovery.authorization_endpoint + '?' + params.toString());
}

/**
 * GET /api/auth/oidc/callback — IdP posts back here with ?code=&state=
 */
router.get('/callback', async (req, res) => {
  const base = craneBaseUrl();
  // Decided before anything can fail, from the signed state only; see ssoPopup.js.
  const popup = signedStateMode(req.query.state) === POPUP_MODE;
  // No code is exchanged and no account is looked up without a licence.
  if (!ssoLicensed()) {
    auditLogin(null, 'failed', { method: 'oidc', reason: 'unlicensed', ip: req.ip }, { dedupeKey: `sso-unlicensed:oidc:${req.ip}` });
    return refuseUnlicensedSignIn(res, { popup, base });
  }
  try {
    const { code, state, error, error_description } = req.query;
    if (error) throw popupFailure(idpErrorCode(error), error_description || error);
    if (!code || !state) throw new Error('Missing code or state in callback');

    const stateData = parseState(state);
    if (!stateIsThisBrowsers(req, stateData)) throw browserMismatch();
    const cfg = getOidcConfig();
    if (!cfg.enabled) throw new Error('OIDC is not enabled');

    const discovery   = await getDiscovery(cfg.discovery_url);
    const redirectUri = base + '/api/auth/oidc/callback';

    // Exchange authorization code for tokens
    const tokenRes = await idpFetch(discovery.token_endpoint, {
      trusted: cfg.discovery_url,
      method:  'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type:    'authorization_code',
        code,
        redirect_uri:  redirectUri,
        client_id:     cfg.client_id,
        client_secret: cfg.client_secret,
      }).toString(),
      timeoutMs: 15000,
    });

    if (!tokenRes.ok) {
      const body = await tokenRes.text();
      throw new Error('Token exchange failed: ' + body.slice(0, 120));
    }

    const tokens = await tokenRes.json();
    if (!tokens.id_token) throw new Error('No id_token in token response');

    // Verify and decode the ID token
    const claims = await verifyIdToken(tokens.id_token, discovery.jwks_uri, cfg.client_id, discovery.issuer, cfg.discovery_url);
    if (!safeEqual(claims.nonce, stateData.n)) throw new Error('id_token nonce mismatch');
    const { sub, email, name, given_name, family_name } = claims;
    if (!sub) throw new Error('id_token missing sub claim');

    if (stateData.su) {
      const db = getDb();
      const request = liveRequestByHash(db, stateData.su, ['oidc']);
      if (!request) throw popupFailure('step_up_expired', 'Step-up request expired');
      if (!browserHoldsRequestSession(readSessionCookie(req), request)) throw popupFailure('step_up_wrong_browser', 'Step-up finished outside the session that asked for it');
      const authInstantMs = typeof claims.auth_time === 'number' ? claims.auth_time * 1000 : NaN;
      const r = finishIdpStepUp(db, request, { subjectColumn: 'sso_sub', subject: sub, authInstantMs, mfa: idpDidMfa(claims.amr) ? 'idp' : null });
      logAudit(request.user_id, null, r.ok ? 'step-up' : 'step-up-refused', { method: 'oidc', ...(r.ok ? {} : { reason: r.code }), ip: req.ip });
      if (!r.ok) throw popupFailure(r.code, `OIDC step-up refused: ${r.code}`);
      return sendPopupComplete(res);
    }

    const displayName = name
      || [given_name, family_name].filter(Boolean).join(' ')
      || email
      || sub;

    // Find or create user
    const db = getDb();
    // Security audit 2026-10-06, M4: link by e-mail only when the IdP verified
    // it, and never move an account already bound to another sub.
    const emailVerified = claims.email_verified === true || claims.email_verified === 'true';
    let user = findOrLinkSsoUser(db, {
      column: 'sso_sub', subject: sub, email, emailVerified,
      allowUnverified: process.env.OIDC_ALLOW_UNVERIFIED_EMAIL_LINK === '1',
      linkByEmail: !isPublicProvider(cfg.discovery_url) || publicProviderVouches({ email, hostedDomain: claims.hd }),
    });

    // Sync display name — and the email claim — from the IdP on every login,
    // so IdP-side corrections propagate automatically. `email` here is a real
    // OIDC claim (not a NameID fallback), so it's safe to sync. Guarded
    // against the email UNIQUE collision (another user already has it).
    if (user) {
      if (displayName && displayName !== user.name) {
        db.prepare('UPDATE users SET name = ? WHERE id = ?').run(displayName, user.id);
      }
      if (email && emailVerified && /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) &&
          email.toLowerCase() !== (user.email || '').toLowerCase()) {
        try {
          db.prepare('UPDATE users SET email = ? WHERE id = ?').run(email, user.id);
          log.info(`OIDC: synced email for sub ${sub} → ${email}`);
        } catch (e) {
          log.warn(`OIDC: email sync skipped for sub ${sub} (${email}): ${e.message}`);
        }
      }
    }

    let refusal = null;
    if (!user && cfg.auto_provision) {
      // A domain entry admits only once DNS-verified (or legacy); a list whose
      // every entry is unverified admits nobody, it does not become "no list".
      const allowed = effectiveAllowedDomains(cfg.allowed_domains, db);
      // A public provider with no list sends every new person to approval.
      refusal = (isPublicProvider(cfg.discovery_url) || cfg.allowed_domains.length) && !allowed.length
        ? (email && emailVerified ? 'domain_not_allowed' : 'email_unverified')
        : signupRefusal({
          email, emailVerified, allowed,
          hostedDomain: claims.hd, requireHostedDomain: isPublicProvider(cfg.discovery_url),
        });
      if (refusal === 'domain_not_allowed') {
        const outcome = recordSignupRequest(db, { provider: 'oidc', subject: sub, email, name: displayName, ip: req.ip });
        refusal = { pending: 'pending_approval', denied: 'signup_denied', limited: 'signup_rate_limited' }[outcome] || 'domain_not_allowed';
      }
    }
    if (!user && cfg.auto_provision && !refusal) {
      // No API key: a person gets one only by asking (Your account (/account)).
      const result = db.prepare(
        "INSERT INTO users (name, email, role, sso_sub, created_at) VALUES (?, ?, 'user', ?, datetime('now'))"
      ).run(displayName, email || null, sub);
      user = db.prepare('SELECT * FROM users WHERE id = ?').get(result.lastInsertRowid);
      log.info(`OIDC: auto-provisioned user "${displayName}" (${email || sub})`);
    }

    if (!user) {
      const reason = refusal || 'no_account';
      log.warn(`OIDC: no account for sub=${sub} email=${email}, ${refusal ? `sign-up refused (${refusal})` : 'auto-provision disabled'}`);
      auditLogin(null, 'failed', { method: 'oidc', reason, email: email || null, ip: req.ip });
      if (popup) return sendPopupFailed(res, reason);
      return res.redirect(302, base + '/login?sso_error=' + reason);
    }

    // AppCrane's own MFA comes first for a user who enrolled it, unless the
    // verified id_token's amr says the IdP already did MFA.
    const idpMfa = idpDidMfa(claims.amr);
    const mfaStep = idpMfa ? null : ssoLoginMfaStep(db, user, { method: 'oidc' });
    let token = null;
    log.info(`OIDC login: ${user.name} (${email || sub})${mfaStep ? ', AppCrane MFA step next' : ''}`);
    if (!mfaStep) {
      // Create session and hand token back to the browser via login page JS
      token = createIdentitySession(user.id);
      if (idpMfa) markSessionMfa(db, token, 'idp');
      auditLogin(user.id, 'ok', { method: 'oidc', ip: req.ip, ...(idpMfa && { idp_amr: claims.amr }) });
      onSignInSuccess(req, res, user, { method: 'oidc', ip: req.ip });

      // v2.6.18: set cc_token cookie server-side on the redirect response, so a
      // browser that goes straight into a per-app route after the callback, without
      // the SPA running, is signed in. The SPA's own Bearer comes from the handoff
      // code below; the cookie does not depend on it.
      setSessionCookie(res, token, req);

      // Popup mode comes from the signed state only, never from this request's query.
      if (stateData.m === POPUP_MODE) return sendPopupComplete(res);
    }

    // Always go through /login so it sets the cookie, then forward to redirect target.
    // Re-validate rather than trusting `start`: the value round-trips through the
    // IdP inside `state`, and the deep link must be a same-origin path here too.
    // (This gate previously read startsWith('http'), which `start` never
    // produced — so the deep link was always dropped and SSO always landed on
    // the default page. Restoring it is only safe with the check below.)
    // '/login' is excluded so the forward can't bounce back into the login page.
    const target = safeRedirectTarget(stateData.r, '');
    const bindCookie = oidcBindCookie(req).name;
    const p = new URLSearchParams({ sso_code: issueSsoHandoff(token, bindCookie, readBrowserBinding(req, bindCookie), mfaStep) });
    if (stateData.m === POPUP_MODE) {
      p.set('sso_popup', '1');
    } else if (target && !target.includes('/login')) {
      p.set('redirect', target);
    }
    res.redirect(302, `${base}/login?${p.toString()}`);
  } catch (e) {
    log.error('OIDC callback error: ' + e.message);
    auditLogin(null, 'failed', { method: 'oidc', reason: e.popupCode || 'error', message: String(e.message).slice(0, 200), ip: req.ip });
    // The IdP's error_description and exception text stay in the log and audit:
    // a crafted link controls them, so the page gets a fixed code only.
    if (popup) return sendPopupFailed(res, e.popupCode || 'failed');
    res.redirect(302, base + '/login?sso_error=' + loginErrorCode(e));
  }
});

/**
 * POST /api/auth/oidc/handoff — the SPA trades its sso_code for the session token.
 * Shared with SAML, whose callback issues the same code bound to its own cookie.
 */
router.post('/handoff', (req, res) => {
  const rec = redeemSsoHandoffRecord(req, req.body?.code);
  if (!rec) return res.status(401).json({ error: { code: 'SSO_HANDOFF_REFUSED', message: BROWSER_MISMATCH } });
  // SAML's callback is a cross-site POST, which carries no SameSite=Lax device
  // cookie, so its device check runs here, on the same-origin redeem.
  if (rec.deviceCheck) {
    const user = getDb().prepare('SELECT * FROM users WHERE id = ?').get(rec.deviceCheck.userId);
    if (user) onSignInSuccess(req, res, user, { method: rec.deviceCheck.method, ip: req.ip });
  }
  res.json(rec.mfaStep || { token: rec.token });
});

export default router;
