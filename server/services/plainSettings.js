// Plain settings (v2.216.0): a variable the app owner marked "not a secret", such
// as a region or a feature switch. Everyone with access to the app, and their
// agents, can then see its value. Everything else stays a secret, and so does a
// new variable until somebody marks it.
//
// A name or value that looks like a credential is never a plain setting. That is
// checked when it is marked AND every time it is shown, so a password saved later
// under a marked name is a secret again by itself, whatever path wrote it.
import { getDb } from '../db.js';
import { AppError } from '../utils/errors.js';
import { logAudit } from '../middleware/audit.js';
import { decrypt } from './encryption.js';
import { isSecretRef } from './secretRefs.js';
import { userHasAppPermission } from './permissions.js';

const ENVS = ['sandbox', 'production'];
const SECRET_NAME = /(?:^|_)(?:API_?KEY|KEYS?|SECRETS?|TOKENS?|PASS(?:WORD|WD|PHRASE|CODE)?|PWD|CREDENTIALS?|CREDS|PRIVATE|CERT|DSN|SALT|SIGNATURE|COOKIE|BEARER|WEBHOOK|PIN)(?:_|$)/i;
const KNOWN_PREFIX = /(?:^|[^A-Za-z0-9])(?:sk-|sk_|pk_|rk_|gh[opsur]_|github_pat_|glpat-|xox[a-z]-|AKIA|ASIA|AIza|eyJ|dhk_|SG\.|hf_|npm_)[A-Za-z0-9_-]{6,}/;
const MAX_VALUE = 500;

/** Why this variable cannot be shown, in plain words, or null. */
export function plainRefusal(key, value) {
  const v = String(value ?? '');
  if (isSecretRef(v)) return 'its value is kept in a secret store';
  if (SECRET_NAME.test(key)) return 'its name says it holds a credential';
  if (v.length > MAX_VALUE) return `its value is longer than ${MAX_VALUE} characters`;
  if (/-----BEGIN /.test(v)) return 'its value is a certificate or key';
  if (/:\/\/[^/\s@]*:[^/\s@]*@/.test(v) || /[?&](?:sig|signature|token|key|api_?key|password|secret|code)=/i.test(v)) return 'its value is an address with a credential in it';
  if (KNOWN_PREFIX.test(v)) return 'its value looks like an API key or token';
  for (const run of v.match(/[A-Za-z0-9+_=-]{20,}/g) || []) {
    if (/^[0-9a-f-]{32,}$/i.test(run) || (/\d/.test(run) && /[a-z]/.test(run) && /[A-Z]/.test(run))) return 'its value looks like a random key';
  }
  return null;
}

/** Whether a stored row is shown: marked, and nothing about it says credential. */
export const isShown = (row, plain) => row.not_secret === 1 && plain != null && !plainRefusal(row.key, plain);

/** Marks one variable as a plain setting, or as a secret again. */
export function setShown({ user, app, env, key, shown }, db = getDb()) {
  if (!ENVS.includes(env)) throw new AppError('env must be production or sandbox', 400, 'VALIDATION');
  if (typeof shown !== 'boolean') throw new AppError('not_secret must be true or false', 400, 'VALIDATION');
  if (env === 'production' && !userHasAppPermission(user, app, 'env.write.production')) {
    throw new AppError('Changing production variables is not permitted by your role on this app', 403, 'FORBIDDEN');
  }
  const row = db.prepare('SELECT id, value_encrypted, not_secret FROM env_vars WHERE app_id = ? AND env = ? AND key = ?').get(app.id, env, key);
  if (!row) throw new AppError(`Env var '${key}' not found in ${env}`, 404, 'NOT_FOUND');
  if (shown) {
    let value; try { value = decrypt(row.value_encrypted); } catch { throw new AppError(`${key} cannot be read, so it stays a secret.`, 409, 'DECRYPT_FAILED'); }
    const why = plainRefusal(key, value);
    if (why) throw new AppError(`${key} stays a secret: ${why}.`, 422, 'LOOKS_LIKE_A_SECRET');
  }
  if ((row.not_secret === 1) !== shown) {
    db.prepare('UPDATE env_vars SET not_secret = ? WHERE id = ?').run(shown ? 1 : 0, row.id);
    logAudit(user.id, app.id, shown ? 'env-shown' : 'env-hidden', { env, key });
  }
  return { env, key, not_secret: shown };
}

/** The plain settings of an app, for anyone who may use it. Names of secrets are never in it. */
export function plainSettings(app, db = getDb()) {
  const out = { sandbox: {}, production: {} };
  for (const r of db.prepare('SELECT env, key, value_encrypted, not_secret FROM env_vars WHERE app_id = ? AND not_secret = 1 ORDER BY key').all(app.id)) {
    let v = null; try { v = decrypt(r.value_encrypted); } catch { continue; }
    if (out[r.env] && isShown(r, v)) out[r.env][r.key] = v;
  }
  return out;
}
