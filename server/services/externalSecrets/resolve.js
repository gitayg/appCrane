// Turning one ref+ reference into its value, for one app. Called only while a
// container's environment is being built; the value goes back to the caller
// and nowhere else. A failure is a fixed reason plus at most an HTTP status.
import { PROVIDERS, MALFORMED_EXTERNAL, parseExternalRef, prefixAllows } from './refs.js';
import { connectionForRef, openConnection } from './connections.js';
import { getDb } from '../../db.js';
import * as vault from './providers/vault.js';
import * as infisical from './providers/infisical.js';
import * as onepassword from './providers/onepassword.js';
import * as awsssm from './providers/awsssm.js';

const READERS = { vault, infisical, onepassword, awsssm };

/** The connection row a reference would use, checked against its path_prefix. Throws with a reason. No network call. */
export function checkExternalRef(app, plain) {
  const ref = parseExternalRef(plain);
  if (!ref) throw Object.assign(new Error(MALFORMED_EXTERNAL), { code: 'SECRET_REF_MALFORMED' });
  const row = connectionForRef(app, ref);
  const settings = openConnection({ ...row, credentials_enc: null }).settings;
  if (!prefixAllows(settings.path_prefix, ref.canonical, app.slug)) {
    throw Object.assign(new Error(`connection ${row.name} only allows paths under ${settings.path_prefix.split('{slug}').join(app.slug)}`), { code: 'SECRET_REF_OUTSIDE_PREFIX' });
  }
  if (typeof settings.path_prefix === 'string' && settings.path_prefix.includes('{slug}') && slugHeldBefore(app)) {
    throw Object.assign(new Error(`connection ${row.name} is scoped by slug, and another app held the slug ${app.slug} before this one, so its paths may hold that app's secrets. Use an app connection, or ask a platform admin to list this app in a connection's allowed_apps`), { code: 'SECRET_REF_SLUG_REUSED' });
  }
  return { ref, row };
}

/** True when another app held this app's slug (deleted, or renamed away) before this app was created. */
export function slugHeldBefore(app, db = getDb()) {
  if (!Number.isInteger(app?.id)) return false;
  const created = db.prepare('SELECT created_at FROM apps WHERE id = ?').get(app.id)?.created_at;
  if (!created) return false;
  return !!(db.prepare('SELECT 1 FROM retired_app_slugs WHERE slug = ? AND (app_id IS NULL OR app_id <> ?) AND retired_at <= ? LIMIT 1').get(app.slug, app.id, created)
    || db.prepare('SELECT 1 FROM app_slug_renames WHERE old_slug = ? AND app_id <> ? AND renamed_at <= ? LIMIT 1').get(app.slug, app.id, created));
}

/** { value, provider, connection } — or throws an Error whose message is safe to show and log. */
export async function resolveExternalRef(app, plain, sessions = new Map()) {
  const { ref, row } = checkExternalRef(app, plain);
  const conn = openConnection(row);
  if (!sessions.has(conn.id)) sessions.set(conn.id, {});
  let value;
  try {
    // A store that also takes ids (1Password) checks the names they resolve to.
    const allows = (canonical) => prefixAllows(conn.settings.path_prefix, canonical, app.slug);
    value = await READERS[ref.provider].read(conn, ref, { session: sessions.get(conn.id), guarded: conn.scope === 'app', allows });
  } catch (e) {
    const reason = e?.name === 'StoreError' ? e.message : 'the store could not be read';
    throw Object.assign(new Error(`${PROVIDERS[ref.provider].label} (connection ${conn.name}): ${reason}`), { provider: ref.provider, connection: conn.name });
  }
  if (typeof value === 'number' || typeof value === 'boolean') value = String(value);
  if (typeof value !== 'string') {
    throw Object.assign(new Error(`${PROVIDERS[ref.provider].label} (connection ${conn.name}): the value is not text`), { provider: ref.provider, connection: conn.name });
  }
  return { value, provider: ref.provider, connection: conn.name };
}
