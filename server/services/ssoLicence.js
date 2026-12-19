import { has, requirePro, LICENCE_REQUEST_URL, REQUIRED_MESSAGES } from '../pro/index.js';

// Sign-in through an outside identity provider is the second feature a licence
// unlocks (v2.189.0, the owner's decision of 2026-12-19), after backups. It
// covers OIDC (the "Set up Google sign-in" preset, Microsoft, Okta, any
// discovery URL), SAML and SCIM provisioning. Without a valid licence (trial and
// the 14-day grace count as valid):
//   - /api/auth/oidc/start and /callback, /api/auth/saml/start and /callback
//     send the browser to /login?sso_error=unlicensed (or the popup's failure
//     page), and the public /config routes report enabled:false, reason
//     'unlicensed', so the sign-in page hides the SSO buttons;
//   - saving OIDC, SAML or SCIM settings, the OIDC connection test, a SCIM
//     token, a SCIM group mapping, and staging or confirming an OIDC, SAML or
//     SCIM change from an IT setup link refuse with 402 PRO_REQUIRED;
//   - the SCIM API answers 402 (a SCIM error body) to a valid token;
//   - "Require SSO sign-in" is not in force (authPolicy.ssoProviderConfigured
//     counts a provider only while licensed), so password sign-in, the
//     API-key "set a password" step and an admin setting a password all work.
// Saved settings are never deleted: SSO resumes when a licence is added.
//
// Never gated: AppCrane's own sign-in (password + two-factor, API keys, MCP
// keys and OAuth tokens, the forward_auth / identity headers in front of every
// app, custom-domain auth), AppCrane acting as an OAuth server for MCP clients
// (oauth.js), and ID-JAG (oauthIdJag.js), which reads the saved OIDC settings
// directly. The SAML SP metadata, the sign-up request list and the SSO code
// handoff are not gated either: they configure or finish nothing on their own.

export const SSO_LICENCE_NOTICE = REQUIRED_MESSAGES.sso;
export const LICENCE_PAGE_PATH = '/settings#security';

/**
 * What the sign-in page tells someone who used to sign in through SSO. The only
 * ways in are ones that already exist: a password a platform admin sets
 * (Users > Set password, PUT /api/users/:id/password), and "Have an API key?"
 * on the sign-in page, which signs in once with an API key and sets a password.
 */
export const SSO_SIGNIN_HELP = 'Single sign-on is off on this server: it needs an AppCrane Pro licence. Sign in with your AppCrane password and two-factor code. If you always signed in through single sign-on and have no AppCrane password, ask a platform admin to set one for you, or use "Have an API key?" below with your API key to set one.';

/** Whether sign-in through an outside identity provider may run now. */
export function ssoLicensed() {
  return has('sso');
}

/** The block admin SSO payloads carry. */
export function ssoLicence() {
  const licensed = ssoLicensed();
  return { licensed, notice: licensed ? null : SSO_LICENCE_NOTICE, contact_url: LICENCE_REQUEST_URL, licence_page: LICENCE_PAGE_PATH };
}

/** Throws 402 PRO_REQUIRED without a valid licence. */
export function assertSsoLicensed() {
  requirePro('sso');
}
