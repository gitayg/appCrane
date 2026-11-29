// Stored HMAC keys the OpenSSL FIPS provider would refuse (shorter than 112
// bits, hmacKeys.js), listed so they can be rotated before FIPS mode is turned
// on. Outside FIPS they keep working. Each item names where the key lives,
// never the key or its length.

import { decrypt } from './encryption.js';
import { FIPS_HMAC_MIN_KEY_BYTES, hmacKeyBytes } from './hmacKeys.js';

const FIX = {
  'app-webhook': '"Rotate secret" (here, or in the app\'s GitHub settings) stores a new 32-byte secret and updates the repository webhook on GitHub, or shows the new secret to set there',
  'github-app-webhook': 'Settings -> GitHub App -> "Send webhook settings to GitHub" replaces it with a new 32-byte secret',
  'app-service-token': 'clear the app\'s stored service token and redeploy; the deploy issues a new 32-byte one',
  'app-identity-secret': 'delete this app environment\'s identity secret row and redeploy; a new 32-byte one is created on first use',
  'backup-s3-secret': 'create an access key with a secret of at least 10 characters at the storage provider and save it in Settings -> Backup',
  'siem-s3-secret': 'create an access key with a secret of at least 10 characters at the storage provider and save it on this SIEM sink',
};

function rows(db, sql) {
  try { return db.prepare(sql).all(); } catch (e) {
    if (/no such table/.test(e.message)) return [];
    throw e;
  }
}

/** { count, unreadable, items: [{ kind, app?, env?, sink?, fix }] } for keys under 14 bytes. */
export function shortHmacKeys(db) {
  const items = [];
  let unreadable = 0;
  const short = (key) => hmacKeyBytes(key) < FIPS_HMAC_MIN_KEY_BYTES;
  const open = (enc) => { try { return decrypt(enc); } catch { unreadable++; return null; } };
  const add = (kind, where) => items.push({ kind, ...where, fix: FIX[kind] });

  for (const r of rows(db, 'SELECT a.slug, wc.secret FROM webhook_configs wc JOIN apps a ON a.id = wc.app_id WHERE wc.secret IS NOT NULL')) {
    if (short(r.secret)) add('app-webhook', { app: r.slug });
  }
  for (const r of rows(db, 'SELECT webhook_secret_enc FROM github_app_config WHERE webhook_secret_enc IS NOT NULL')) {
    const s = open(r.webhook_secret_enc);
    if (s != null && short(s)) add('github-app-webhook', {});
  }
  for (const r of rows(db, 'SELECT slug, service_token_encrypted FROM apps WHERE service_token_encrypted IS NOT NULL')) {
    const s = open(r.service_token_encrypted);
    if (s != null && short(s)) add('app-service-token', { app: r.slug });
  }
  for (const r of rows(db, 'SELECT a.slug, s.env, s.secret_encrypted FROM app_identity_secrets s JOIN apps a ON a.id = s.app_id')) {
    const s = open(r.secret_encrypted);
    if (s != null && short(s)) add('app-identity-secret', { app: r.slug, env: r.env });
  }
  for (const r of rows(db, "SELECT value FROM settings WHERE key = 'backup_s3_secret_enc' AND value != ''")) {
    const s = open(r.value);
    if (s != null && short(`AWS4${s}`)) add('backup-s3-secret', {});
  }
  for (const r of rows(db, "SELECT name, secrets_enc FROM siem_sinks WHERE type = 's3' AND secrets_enc IS NOT NULL")) {
    const s = open(r.secrets_enc);
    let secret = null;
    try { secret = s == null ? null : JSON.parse(s).secret_access_key; } catch { unreadable++; }
    if (secret && short(`AWS4${secret}`)) add('siem-s3-secret', { sink: r.name });
  }
  return { count: items.length, unreadable, items };
}

/** One startup warning, with counts per kind, when FIPS is asked for and short keys are stored. Never refuses. */
export function warnShortHmacKeysAtStartup(db, { mode, log }) {
  if (mode !== 'prefer' && mode !== 'require') return null;
  const r = shortHmacKeys(db);
  if (!r.count) return r;
  const byKind = {};
  for (const i of r.items) byKind[i.kind] = (byKind[i.kind] || 0) + 1;
  const counts = Object.entries(byKind).map(([k, n]) => `${k}: ${n}`).join(', ');
  log.warn(`[fips] APPCRANE_FIPS=${mode}: ${r.count} stored HMAC key(s) are shorter than ${FIPS_HMAC_MIN_KEY_BYTES} bytes and are refused by the FIPS provider (${counts}). Rotate them; Settings -> Cryptography lists each one.`);
  return r;
}
