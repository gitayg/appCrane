// 2. Identity and access: SSO, two-factor, sessions, lockout, API key expiry,
// stale accounts and who holds platform admin. Each value is read through the
// service that enforces it, so the report shows the effective value (defaults
// and clamping applied), not the raw setting row.

import { isSsoOnly, ssoProviderConfigured, ssoProviderSaved, ssoRequired } from '../../authPolicy.js';
import { requiredLevel } from '../../mfa.js';
import { readPolicy as sessionPolicy } from '../../sessionPolicy.js';
import { readPolicy as signinPolicy } from '../../signinRisk/config.js';
import { listStale } from '../../signinRisk/stale.js';
import { getPolicy as apiKeyPolicy } from '../../apiKeyExpiry.js';
import { item } from '../item.js';

const mins = (n) => (n % 60 === 0 ? `${n / 60} h` : `${n} min`);

export function identitySection(db) {
  const provider = ssoProviderConfigured(db);
  // Saved but off: outside sign-in needs a licence (v2.189.0, services/ssoLicence.js).
  const savedUnlicensed = !provider && ssoProviderSaved(db);
  const required = ssoRequired(db);
  const level = requiredLevel(db);
  const admins = db.prepare(`SELECT u.id, COALESCE(u.kind, 'human') AS kind,
      EXISTS (SELECT 1 FROM user_mfa m WHERE m.user_id = u.id AND m.enabled_at IS NOT NULL) AS mfa
    FROM users u WHERE u.role = 'platform_admin' AND u.active = 1`).all();
  const humans = admins.filter((a) => a.kind === 'human');
  const enrolled = humans.filter((a) => a.mfa).length;
  const sp = sessionPolicy(db);
  const risk = signinPolicy(db);
  const keys = apiKeyPolicy(db);
  const stale = listStale(db, risk.stale_days);

  return [
    item({
      id: 'identity.sso_provider', label: 'Single sign-on provider', source: 'authPolicy.ssoProviderConfigured',
      value: provider ? 'configured (OIDC or SAML enabled)' : savedUnlicensed ? 'saved, but off: this server has no valid AppCrane Pro licence' : 'none configured', status: provider ? 'ok' : 'attention',
      detail: provider ? null : 'People sign in with an AppCrane password.',
    }),
    item({
      id: 'identity.sso_required', label: 'Require SSO sign-in', source: 'authPolicy.isSsoOnly + ssoRequired',
      value: required ? 'in force' : isSsoOnly(db) ? 'on, but no provider is configured, so not in force' : 'off',
      status: required ? 'ok' : provider ? 'attention' : 'info',
      detail: required ? 'Password sign-in and password changes are refused; API keys still work as API credentials.' : null,
    }),
    item({
      id: 'identity.mfa_required', label: 'Two-factor sign-in required for', source: 'mfa.requiredLevel (auth_mfa_required)',
      value: level === 'admins' ? 'platform admins' : level, status: level === 'off' ? 'attention' : 'ok',
      detail: 'Applies to AppCrane password sign-in; an SSO sign-in carries the IdP\'s own multi-factor claim.',
    }),
    item({
      id: 'identity.admin_mfa', label: 'Platform admins with AppCrane two-factor enrolled', source: 'users + user_mfa (enabled_at)',
      value: `${enrolled} of ${humans.length}`,
      status: enrolled === humans.length ? 'ok' : required ? 'info' : 'attention',
      detail: enrolled === humans.length ? null : required
        ? 'SSO sign-in is required, so these admins sign in through the IdP and its multi-factor policy applies.'
        : 'Platform admins without two-factor can sign in with a password alone until they enrol.',
    }),
    item({
      id: 'identity.platform_admins', label: 'Active platform admins', source: "users (role = 'platform_admin', active = 1)",
      value: `${humans.length} people, ${admins.length - humans.length} agents`, status: 'info',
    }),
    item({
      id: 'identity.session_policy', label: 'Session timeouts', source: 'sessionPolicy.readPolicy',
      value: `admins ${mins(sp.admin.absolute)} absolute, ${mins(sp.admin.idle)} idle; users ${mins(sp.user.absolute)} absolute, ${mins(sp.user.idle)} idle`,
      status: 'ok',
    }),
    item({
      id: 'identity.lockout', label: 'Failed sign-in lockout', source: 'signinRisk/config.readPolicy',
      value: `${risk.lockout_threshold} failures in ${risk.lockout_window_minutes} min lock the account for ${risk.lockout_base_minutes} min, up to ${mins(risk.lockout_max_minutes)}`,
      status: 'ok',
    }),
    item({
      id: 'identity.api_key_expiry', label: 'API key maximum age', source: 'apiKeyExpiry.getPolicy',
      value: `${keys.max_age_days} days${keys.mcp_oauth_only ? '; MCP accepts OAuth only' : ''}`, status: 'ok',
      detail: 'Covers personal API keys, MCP keys and Crew agent tokens.',
    }),
    item({
      id: 'identity.stale_accounts', label: 'Stale accounts', source: 'signinRisk/stale.listStale + signinRisk/config.readPolicy',
      value: `${stale.length} people with no sign-in for ${risk.stale_days} days; automatic deactivation ${risk.stale_deactivate_days ? `after ${risk.stale_deactivate_days} days` : 'off'}`,
      status: stale.length === 0 ? 'ok' : risk.stale_deactivate_days ? 'info' : 'attention',
    }),
  ];
}
