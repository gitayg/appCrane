// An identity provider set or changed through an IT setup link may not sign
// anyone in as a platform admin until a platform admin confirms it.
//
// The link's holder has no AppCrane account, yet the provider they point at
// decides who a person is: whoever runs it can assert any e-mail address or
// subject, a platform admin's included. So the change goes live for everyone
// else, and for platform admin accounts it waits (accounts already bound to a
// subject too: the new provider can assert that subject).
//
// The hold is a settings row holding the change's id, one per provider kind. It
// is part of the rows an IT-link change records, so a rollback puts back the
// hold that was there before. Cleared by POST /api/it-setup-links/:id/confirm-idp,
// by a platform admin saving another provider of that kind, or on the server
// with `crane sso confirm-idp`.

export const HOLD_KEYS = Object.freeze({ oidc: 'oidc_admin_hold', saml: 'saml_admin_hold' });
const KIND_OF_COLUMN = Object.freeze({ sso_sub: 'oidc', saml_name_id: 'saml' });

export const TRUST_KEYS = Object.freeze({
  oidc: Object.freeze(['oidc_discovery_url', 'oidc_client_id']),
  saml: Object.freeze(['saml_idp_sso_url', 'saml_idp_cert_enc']),
});

/** The id of the unconfirmed IT-link change behind this kind of provider, or null. */
export function adminHold(db, kind) {
  return db.prepare('SELECT value FROM settings WHERE key = ?').get(HOLD_KEYS[kind])?.value || null;
}

/** May this account sign in through the provider that owns `column` (users.sso_sub / saml_name_id)? */
export function heldForAdmins(db, column, user) {
  return user?.role === 'platform_admin' && adminHold(db, KIND_OF_COLUMN[column]) !== null;
}

/** Lift the hold. Returns whether there was one. */
export function clearAdminHold(db, kind) {
  return db.prepare('DELETE FROM settings WHERE key = ?').run(HOLD_KEYS[kind]).changes > 0;
}
