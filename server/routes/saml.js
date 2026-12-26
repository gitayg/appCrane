import { parkPopupDeviceCheck } from '../services/signinRisk/popupDeviceCheck.js';
import { Router } from 'express';
import { auditLogin, logAudit } from '../middleware/audit.js';
import { findOrLinkSsoUser } from '../services/ssoLink.js';
import { clearAdminHold } from '../services/ssoAdminHold.js';
import { SAML } from '@node-saml/node-saml';
import crypto from 'crypto';
import { getDb } from '../db.js';
import { encrypt, decrypt, generateSessionToken, hashApiKey } from '../services/encryption.js';
import { requireAuth, requirePlatformAdmin } from '../middleware/auth.js';
import { setSessionCookie, readCookie } from '../utils/sessionCookie.js';
import { readBrowserBinding, ensureBrowserBinding, browserMismatch, issueSsoHandoff, requireSsoLicence, refuseUnlicensedSignIn } from './oidc.js';
import { ssoLicensed, ssoLicence, assertSsoLicensed, SSO_SIGNIN_HELP } from '../services/ssoLicence.js';
import { safeRedirectTarget } from '../utils/safeRedirect.js';
import { precheckSamlResponse } from '../services/samlPrecheck.js';
import { POPUP_MODE, requestedMode, makePopupRelayState, isPopupRelayState, sendPopupComplete, sendPopupFailed, loginErrorCode } from '../utils/ssoPopup.js';
import { ssoLoginMfaStep } from '../services/ssoMfa.js';
import { finishIdpStepUp, liveRequestByHash, requireStepUp } from '../services/stepUp.js';
import log from '../utils/logger.js';

const router = Router();
const SESSION_DURATION_HOURS = parseInt(process.env.SESSION_DURATION_HOURS) || 24;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
function craneBaseUrl() {
  return process.env.CRANE_DOMAIN
    ? 'https://' + process.env.CRANE_DOMAIN
    : 'http://localhost:' + (process.env.PORT || 5001);
}

function getSamlConfig() {
  const db = getDb();
  const rows = db.prepare("SELECT key, value FROM settings WHERE key LIKE 'saml_%'").all();
  const cfg  = Object.fromEntries(rows.map(r => [r.key, r.value]));
  const cert = cfg.saml_idp_cert_enc
    ? (() => { try { return decrypt(cfg.saml_idp_cert_enc); } catch { return ''; } })()
    : '';
  return {
    enabled:        cfg.saml_enabled === '1',
    idp_sso_url:    cfg.saml_idp_sso_url || '',
    idp_cert:       cert,
    idp_cert_set:   !!cfg.saml_idp_cert_enc,
    provider_name:  cfg.saml_provider_name || 'Okta',
    auto_provision: cfg.saml_auto_provision === '1',
  };
}

// Browser binding for SAML: see the note in oidc.js. RelayState is unsigned and
// the attacker's to choose, so the binding goes where the IdP's signature covers
// it: the AuthnRequest ID, echoed as the signed response's InResponseTo.
//
// The IdP answers with a cross-site POST. Measured in Chrome 157: a SameSite=Lax
// cookie is not sent on it, so this one is SameSite=None. It grants nothing by
// itself, it is only ever compared, so being sent cross-site costs nothing. None
// requires Secure, which SAML here already implies: the callback is https, or
// http://localhost, where Chrome accepts Secure.
const SAML_BIND_COOKIE = { name: '__Host-cc_saml_bind', secure: true, sameSite: 'none' };
// Set when an unsolicited response is sent back through /start. An IdP that never
// echoes InResponseTo would otherwise bounce the browser forever.
const SAML_RESTART_COOKIE = `${SAML_BIND_COOKIE.name}_restart`;
const SAML_RESTART_OPTS = { httpOnly: true, secure: true, sameSite: 'none', path: '/' };
const REQUEST_ID = /^_([0-9a-f]{16})([0-9a-f]{32})$/;

function requestIdSignature(random, binding) {
  return crypto.createHmac('sha256', process.env.ENCRYPTION_KEY)
    .update(`saml-request|${random}|${binding}`).digest('hex').slice(0, 32);
}

function makeRequestId(binding) {
  const random = crypto.randomBytes(8).toString('hex');
  return `_${random}${requestIdSignature(random, binding)}`;
}

function requestIdIsThisBrowsers(req, id) {
  const binding = readBrowserBinding(req, SAML_BIND_COOKIE.name);
  const m = binding && REQUEST_ID.exec(id);
  if (!m) return false;
  return crypto.timingSafeEqual(Buffer.from(m[2]), Buffer.from(requestIdSignature(m[1], binding)));
}

const acsUrl = () => craneBaseUrl() + '/api/auth/saml/callback';

function buildSaml(cfg, extra = {}) {
  const base = craneBaseUrl();
  return new SAML({
    ...extra,
    callbackUrl:            acsUrl(),
    entryPoint:             cfg.idp_sso_url,
    issuer:                 base + '/api/auth/saml/metadata',
    idpCert:                cfg.idp_cert,
    wantAuthnResponseSigned: true,
    wantAssertionsSigned:    true,
    signatureAlgorithm:     'sha256',
    digestAlgorithm:        'sha256',
  });
}

function createIdentitySession(userId) {
  const db = getDb();
  const token    = generateSessionToken();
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
 * GET /api/auth/saml/config — public, for login page button
 */
router.get('/config', (req, res) => {
  const cfg = getSamlConfig();
  // Without a licence the button is hidden (services/ssoLicence.js).
  if (!ssoLicensed()) {
    return res.json({ enabled: false, provider_name: cfg.provider_name, ...(cfg.enabled && { reason: 'unlicensed', help: SSO_SIGNIN_HELP }) });
  }
  res.json({ enabled: cfg.enabled, provider_name: cfg.provider_name });
});

/**
 * GET /api/auth/saml/admin-config — admin, for settings page
 */
router.get('/admin-config', requireAuth, requirePlatformAdmin, (req, res) => {
  const cfg = getSamlConfig();
  res.json({
    enabled:        cfg.enabled,
    idp_sso_url:    cfg.idp_sso_url,
    idp_cert_set:   cfg.idp_cert_set,
    provider_name:  cfg.provider_name,
    auto_provision: cfg.auto_provision,
    sso_licence:    ssoLicence(),
  });
});

/**
 * PUT /api/auth/saml/config — admin: save SAML settings
 */
router.put('/config', requireAuth, requirePlatformAdmin, requireSsoLicence, requireStepUp('security_settings'), (req, res) => {
  const { enabled, idp_sso_url, idp_cert, provider_name, auto_provision } = req.body || {};
  const db = getDb();
  const save = (k, v) => upsertSetting(db, k, v, req.user.id);

  // Another provider, chosen by a platform admin: nothing from an IT setup link is left to confirm.
  if (idp_cert) clearAdminHold(db, 'saml');

  save('saml_enabled',        enabled ? '1' : '0');
  save('saml_idp_sso_url',    idp_sso_url || '');
  save('saml_provider_name',  provider_name || 'Okta');
  save('saml_auto_provision', auto_provision ? '1' : '0');
  if (idp_cert) save('saml_idp_cert_enc', encrypt(idp_cert.trim()));

  res.json({ message: 'SAML settings saved' });
});

/**
 * GET /api/auth/saml/metadata — SP metadata XML (import this URL into Okta)
 */
router.get('/metadata', (req, res) => {
  const cfg  = getSamlConfig();
  const base = craneBaseUrl();

  // Return minimal SP metadata even if SAML is not fully configured yet —
  // admins need the ACS URL and entity ID before they can configure Okta.
  let samlInstance;
  try {
    samlInstance = buildSaml({ ...cfg, idp_cert: cfg.idp_cert || 'placeholder', idp_sso_url: cfg.idp_sso_url || 'https://placeholder' });
  } catch (e) {
    return res.status(500).type('text/plain').send('SAML not configured: ' + e.message);
  }

  const metadata = samlInstance.generateServiceProviderMetadata(null, null);
  res.type('application/xml').send(metadata);
});

/**
 * GET /api/auth/saml/start — redirect user to Okta
 */
router.get('/start', async (req, res) => {
  if (!ssoLicensed()) {
    auditLogin(null, 'failed', { method: 'saml', reason: 'unlicensed', ip: req.ip }, { dedupeKey: `sso-unlicensed:saml:${req.ip}` });
    return refuseUnlicensedSignIn(res, { popup: requestedMode(req.query) === POPUP_MODE, base: craneBaseUrl(), param: 'saml_error' });
  }
  const cfg = getSamlConfig();
  if (!cfg.enabled || !cfg.idp_sso_url || !cfg.idp_cert) {
    return res.status(400).send('SAML not configured');
  }
  try {
    const binding  = ensureBrowserBinding(req, res, SAML_BIND_COOKIE);
    const saml     = buildSaml(cfg, { generateUniqueId: () => makeRequestId(binding) });
    // RelayState comes back verbatim in the callback and is echoed to the
    // browser as /login?redirect=…, so it must be a validated same-origin path
    // before it ever leaves here. '' means "no deep link". CWE-601.
    const relayState = safeRedirectTarget(req.query.redirect, '');
    // Popup mode travels as a signed RelayState; a popup never forwards to a
    // deep link (the framed page reloads itself), so none is carried.
    const popup = requestedMode(req.query) === POPUP_MODE;
    const url = await saml.getAuthorizeUrlAsync(
      popup ? makePopupRelayState() : relayState,
      req.headers.host,
      {}
    );
    res.redirect(url);
  } catch (e) {
    log.error('SAML start error: ' + e.message);
    if (requestedMode(req.query) === POPUP_MODE) return sendPopupFailed(res, 'unavailable');
    res.redirect(302, craneBaseUrl() + '/login?saml_error=unavailable');
  }
});

/**
 * Step-up re-login (services/stepUp.js): an AuthnRequest with ForceAuthn, so
 * the IdP must authenticate the person again. Its ID is recorded on the
 * step-up request; the signed response's InResponseTo finds it again.
 */
export async function startSamlStepUp(req, res, request) {
  assertSsoLicensed();
  const cfg = getSamlConfig();
  if (!cfg.enabled || !cfg.idp_sso_url || !cfg.idp_cert) throw new Error('SAML not configured');
  const binding = ensureBrowserBinding(req, res, SAML_BIND_COOKIE);
  const requestId = makeRequestId(binding);
  getDb().prepare('UPDATE step_up_requests SET idp_request_id = ? WHERE id = ?').run(requestId, request.id);
  const saml = buildSaml(cfg, { generateUniqueId: () => requestId, forceAuthn: true });
  res.redirect(await saml.getAuthorizeUrlAsync(makePopupRelayState(), req.headers.host, {}));
}

function authnInstantMs(profile) {
  const m = /AuthnInstant="([^"]+)"/.exec(profile.getAssertionXml?.() || '');
  return m ? Date.parse(m[1]) : NaN;
}

/**
 * POST /api/auth/saml/callback — Okta posts SAMLResponse here
 */
router.post('/callback', async (req, res) => {
  const base = craneBaseUrl();
  // A failure page only needs to know this is a popup, so an expired but
  // genuine RelayState counts here; the success path below still requires a
  // fresh one. See ssoPopup.js.
  const popupFailing = isPopupRelayState(req.body?.RelayState, { allowExpired: true });
  // No response is validated and no account is looked up without a licence.
  if (!ssoLicensed()) {
    auditLogin(null, 'failed', { method: 'saml', reason: 'unlicensed', ip: req.ip }, { dedupeKey: `sso-unlicensed:saml:${req.ip}` });
    return refuseUnlicensedSignIn(res, { popup: popupFailing, base, param: 'saml_error' });
  }
  try {
    const cfg = getSamlConfig();
    if (!cfg.enabled) throw new Error('SAML not enabled');

    // The library only warns about a wrong Destination or Recipient and SHA-1;
    // services/samlPrecheck.js refuses those (and more) before it runs.
    precheckSamlResponse(req.body?.SAMLResponse, acsUrl());
    const saml = buildSaml(cfg);
    const { profile } = await saml.validatePostResponseAsync(req.body);

    // An IdP tile sends a signed response nobody here asked for, which is exactly
    // what an attacker would hand a victim. It never signs in: this browser starts
    // a login of its own instead, and the user lands where the tile pointed.
    if (!profile.inResponseTo) {
      if (popupFailing || readCookie(req, SAML_RESTART_COOKIE)) throw browserMismatch();
      res.cookie(SAML_RESTART_COOKIE, '1', { ...SAML_RESTART_OPTS, maxAge: 60_000 });
      const restart = safeRedirectTarget(req.body.RelayState, '');
      return res.redirect(303, base + '/api/auth/saml/start' + (restart ? '?' + new URLSearchParams({ redirect: restart }) : ''));
    }
    if (!requestIdIsThisBrowsers(req, profile.inResponseTo)) throw browserMismatch();

    const stepUpRow = getDb().prepare("SELECT handle_hash FROM step_up_requests WHERE idp_request_id = ? AND kind = 'saml'").get(profile.inResponseTo);
    if (stepUpRow) {
      const db = getDb();
      const request = liveRequestByHash(db, stepUpRow.handle_hash, ['saml']);
      if (!request) throw Object.assign(new Error('Step-up request expired'), { popupCode: 'step_up_expired' });
      const r = finishIdpStepUp(db, request, { subjectColumn: 'saml_name_id', subject: profile.nameID, authInstantMs: authnInstantMs(profile) });
      logAudit(request.user_id, null, r.ok ? 'step-up' : 'step-up-refused', { method: 'saml', ...(r.ok ? {} : { reason: r.code }), ip: req.ip });
      if (!r.ok) throw Object.assign(new Error(`SAML step-up refused: ${r.code}`), { popupCode: r.code });
      return sendPopupComplete(res);
    }

    // Extract identity from SAML attributes
    const nameId     = profile.nameID;                              // Okta default: email
    // v2.21.2: keep a REAL email attribute separate from the NameID fallback.
    // The NameID is often the Okta login/username (a compound surname gets
    // shortened, e.g. "rafael.hernandez@…" for rafael.hernandezlopez), so it
    // must never be synced over the stored mailbox — only an explicit email
    // attribute may. `email` keeps the old fallback for lookup / provisioning.
    const assertedEmail = profile.email || profile['urn:oid:1.2.840.113549.1.9.1'] || null;
    const email      = assertedEmail || (nameId?.includes('@') ? nameId : null);
    const firstName  = profile.firstName || profile['urn:oid:2.5.4.42'] || '';
    const lastName   = profile.lastName  || profile['urn:oid:2.5.4.4']  || '';
    const displayName = [firstName, lastName].filter(Boolean).join(' ') || email || nameId;

    if (!nameId) throw new Error('SAMLResponse missing nameID');

    // Find or create user
    const db = getDb();
    // Security audit 2026-10-06, M4: never move an account already bound to
    // another NameID. The assertion is IdP-signed, so its e-mail counts as
    // verified for a first link.
    let user = findOrLinkSsoUser(db, { column: 'saml_name_id', subject: nameId, email, emailVerified: true });

    // Sync display name — and a REAL email attribute — from Okta on every
    // login, so IdP-side corrections (e.g. fixing a shortened surname) flow in
    // automatically. Email syncs ONLY from an explicit attribute, never the
    // NameID fallback, so a corrected mailbox isn't re-clobbered by the login
    // form. Guarded against the email UNIQUE collision (another user has it).
    if (user) {
      if (displayName && displayName !== user.name) {
        db.prepare('UPDATE users SET name = ? WHERE id = ?').run(displayName, user.id);
      }
      if (assertedEmail && /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(assertedEmail) &&
          assertedEmail.toLowerCase() !== (user.email || '').toLowerCase()) {
        try {
          db.prepare('UPDATE users SET email = ? WHERE id = ?').run(assertedEmail, user.id);
          log.info(`SAML: synced email for nameID ${nameId} → ${assertedEmail}`);
        } catch (e) {
          log.warn(`SAML: email sync skipped for ${nameId} (${assertedEmail}): ${e.message}`);
        }
      }
    }

    if (!user && cfg.auto_provision) {
      // No API key: a person gets one only by asking (Your account (/account)).
      const result = db.prepare(
        "INSERT INTO users (name, email, role, saml_name_id, created_at) VALUES (?, ?, 'user', ?, datetime('now'))"
      ).run(displayName, email || null, nameId);
      user = db.prepare('SELECT * FROM users WHERE id = ?').get(result.lastInsertRowid);
      log.info(`SAML: auto-provisioned user "${displayName}" (${email || nameId})`);
    }

    if (!user) {
      log.warn(`SAML: no account for nameID=${nameId}, auto-provision disabled`);
      auditLogin(null, 'failed', { method: 'saml', reason: 'no_account', email: email || null, ip: req.ip });
      if (popupFailing) return sendPopupFailed(res, 'no_account');
      return res.redirect(302, base + '/login?saml_error=no_account');
    }

    // AppCrane's own MFA comes first for a user who enrolled it; see the SSO
    // handoff in oidc.js.
    const mfaStep    = ssoLoginMfaStep(db, user, { method: 'saml' });
    const token      = mfaStep ? null : createIdentitySession(user.id);
    if (token) {
      auditLogin(user.id, 'ok', { method: 'saml', ip: req.ip });
      // v2.6.18: set cc_token cookie server-side on the redirect — see
      // matching block in oidc.js callback for the full rationale.
      setSessionCookie(res, token, req);
    }
    res.clearCookie(SAML_RESTART_COOKIE, SAML_RESTART_OPTS);

    // RelayState arrives on this POST from the browser, unsigned and outside the
    // SAMLResponse signature — an attacker can supply any value without ever
    // passing through /start, so validate here regardless of what /start did.
    // The gate here previously read startsWith('http'), an INVERTED filter: it
    // forwarded exactly the absolute cross-origin values a browser can POST and
    // dropped exactly the same-origin paths a real deep link uses. (Unlike OIDC,
    // where the equivalent value came out of signed `state` that /start built
    // from a '/'-prefixed input, so it genuinely never matched.) The only reason
    // it was not exploitable end-to-end was forwardToLaunch in server/index.js,
    // added in v2.35.0, stripping the absolute target one hop later at /login.
    // '/login' is excluded so the forward can't bounce back into the login page.
    log.info(`SAML login: ${user.name} (${nameId})${mfaStep ? ', AppCrane MFA step next' : ''}`);
    // Only a RelayState signed by /start selects popup mode; a forged one is
    // just an unsafe redirect that safeRedirectTarget below drops.
    const popup       = isPopupRelayState(req.body.RelayState);
    if (popup && !mfaStep) {
      parkPopupDeviceCheck(token, user.id, 'saml');
      return sendPopupComplete(res);
    }

    const relayTarget = safeRedirectTarget(req.body.RelayState, '');
    // See SSO handoff in oidc.js: a code, never the session token, in the URL.
    const p           = new URLSearchParams({ sso_code: issueSsoHandoff(token, SAML_BIND_COOKIE.name, readBrowserBinding(req, SAML_BIND_COOKIE.name), mfaStep, token ? { userId: user.id, method: 'saml' } : null) });
    if (popup) {
      p.set('sso_popup', '1');
    } else if (relayTarget && !relayTarget.includes('/login')) {
      p.set('redirect', relayTarget);
    }

    res.redirect(302, `${base}/login?${p.toString()}`);
  } catch (e) {
    log.error('SAML callback error: ' + e.message);
    auditLogin(null, 'failed', { method: 'saml', reason: e.auditReason || e.popupCode || 'error', message: String(e.message).slice(0, 200), ip: req.ip });
    if (popupFailing) return sendPopupFailed(res, loginErrorCode(e));
    res.redirect(302, base + '/login?saml_error=' + loginErrorCode(e));
  }
});

export default router;
