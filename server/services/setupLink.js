// The link the installer prints so the first admin signs in by choosing a
// password instead of pasting an API key. Made only on the server ("crane
// signin-link", which already needs the database file), for an active platform
// admin who has no password yet; single use, one hour. Redeeming it sets the
// password and nothing else: the person then signs in like everyone, two-factor
// included. The token travels in the URL's fragment, which browsers never send.
import crypto from 'crypto';
import { hashPassword } from './encryption.js';
import { AppError } from '../utils/errors.js';

export const SETUP_LINK_MINUTES = 60;
const sha = (t) => crypto.createHash('sha256').update(String(t)).digest('hex');
const ELIGIBLE = "u.active = 1 AND u.role = 'platform_admin' AND COALESCE(u.kind, 'human') = 'human' AND COALESCE(u.password_hash, '') = ''";

/** { token, user } for the oldest platform admin (or `email`), or { refusal }. */
export function createSetupLink(db, { email = null } = {}) {
  const user = email
    ? db.prepare('SELECT * FROM users WHERE lower(email) = lower(?)').get(email)
    : db.prepare("SELECT * FROM users u WHERE role = 'platform_admin' AND active = 1 ORDER BY id LIMIT 1").get();
  if (!user) return { refusal: email ? `No user with the e-mail ${email}.` : 'There is no platform admin yet. Run crane init first.' };
  if (!db.prepare(`SELECT 1 FROM users u WHERE u.id = ? AND ${ELIGIBLE}`).get(user.id)) {
    return { refusal: user.password_hash
      ? `${user.email} already has a password. Sign in with it, or get a new key with crane regenerate-key.`
      : `${user.email} is not an active platform admin.` };
  }
  const token = crypto.randomBytes(32).toString('base64url');
  db.transaction(() => {
    db.prepare('DELETE FROM setup_links WHERE user_id = ? OR expires_at <= datetime(\'now\')').run(user.id);
    db.prepare("INSERT INTO setup_links (token_hash, user_id, expires_at) VALUES (?, ?, datetime('now', ?))").run(sha(token), user.id, `+${SETUP_LINK_MINUTES} minutes`);
  })();
  return { token, user };
}

/** Whose link this is: { id, name, email }, or null. */
export function setupLinkUser(db, token) {
  if (typeof token !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(token)) return null;
  return db.prepare(`SELECT u.id, u.name, u.email FROM setup_links l JOIN users u ON u.id = l.user_id
    WHERE l.token_hash = ? AND l.used_at IS NULL AND l.expires_at > datetime('now') AND ${ELIGIBLE}`).get(sha(token)) || null;
}

/** Spend the link: sets the password and returns whose it was. */
export function redeemSetupLink(db, token, password) {
  if (typeof password !== 'string' || password.length < 12) throw new AppError('Password must be at least 12 characters', 400, 'VALIDATION');
  const hash = hashPassword(password);
  return db.transaction(() => {
    const user = setupLinkUser(db, token);
    if (!user) throw new AppError('This link was used already or is too old. Get a new one on the server: crane signin-link', 410, 'SETUP_LINK_INVALID');
    db.prepare("UPDATE setup_links SET used_at = datetime('now') WHERE token_hash = ?").run(sha(token));
    db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(hash, user.id);
    return user;
  })();
}
