// How a guest signs in: an e-mailed code, typed into the browser that asked.
//
// The code is 8 characters of a 28-letter alphabet (about 38 bits), stored as a
// hash, good for 10 minutes, one use and 5 tries, and only together with the
// cookie of the browser that asked for it. So a code read over a shoulder or
// asked for by someone else opens nothing. Asking always gives the same answer:
// whether an address is a guest here is not said.

import crypto from 'crypto';
import { hashApiKey, generateSessionToken } from './encryption.js';
import { sqlUtc } from './sessionPolicy.js';
import { setSessionCookie } from '../utils/sessionCookie.js';
import { logAudit } from '../middleware/audit.js';
import { guestApps, guestPolicy } from './guests.js';
import { sendCode } from './guestMail.js';

const ALPHABET = '23456789BCDFGHJKLMNPQRSTVWXZ'; // no vowels, 0, 1 or Y
export const CODE_LENGTH = 8;
export const CODE_TTL_MIN = 10;
export const MAX_ATTEMPTS = 5;
export const CODES_PER_HOUR = 8;
export const SESSION_HOURS = 12;

const newCode = () => Array.from({ length: CODE_LENGTH }, () => ALPHABET[crypto.randomInt(ALPHABET.length)]).join('');
export const normaliseCode = (raw) => String(raw ?? '').toUpperCase().replace(/[^0-9A-Z]/g, '').slice(0, 32);

const guestByEmail = (db, email) => (guestPolicy(db) === 'off' ? null : db.prepare("SELECT * FROM users WHERE lower(email) = ? AND kind = 'guest' AND active = 1")
  .get(String(email ?? '').trim().toLowerCase().slice(0, 254)));

/** True when the sign-in page is of use to someone: the main sign-in page links to it then. */
export const guestSigninInUse = (db) => guestPolicy(db) !== 'off' && !!db.prepare("SELECT 1 FROM users WHERE kind = 'guest' AND active = 1 LIMIT 1").get();

/** Mail a code if this address is a guest with something to open. Says nothing either way. */
export function requestCode(db, { email, browser, ip }) {
  const user = guestByEmail(db, email);
  if (!user || !guestApps(db, user.id).length) return;
  const recent = db.prepare("SELECT COUNT(*) AS n FROM guest_signin_codes WHERE user_id = ? AND created_at > datetime('now', '-1 hour')").get(user.id).n;
  if (recent >= CODES_PER_HOUR) return void logAudit(user.id, null, 'guest-sign-in-failed', { reason: 'too_many_codes', ip });
  const code = newCode();
  db.transaction(() => {
    // One live code for a browser; another browser's stays, so nobody can cancel a guest's sign-in from outside.
    db.prepare("UPDATE guest_signin_codes SET used_at = datetime('now') WHERE user_id = ? AND browser_hash = ? AND used_at IS NULL").run(user.id, hashApiKey(browser));
    db.prepare('INSERT INTO guest_signin_codes (user_id, code_hash, browser_hash, expires_at) VALUES (?, ?, ?, ?)')
      .run(user.id, hashApiKey(`guest:${user.id}:${code}`), hashApiKey(browser), sqlUtc(Date.now() + CODE_TTL_MIN * 60_000));
    sendCode(db, { guest: user, code: `${code.slice(0, 4)}-${code.slice(4)}`, minutes: CODE_TTL_MIN });
  })();
}

/** The guest signed in, with the session cookie set, or null. */
export function redeemCode(db, req, res, { email, code: raw, browser, ip }) {
  const code = normaliseCode(raw);
  const user = guestByEmail(db, email);
  if (!user || !browser || code.length !== CODE_LENGTH) return null;
  const row = db.prepare(`SELECT id, code_hash FROM guest_signin_codes
    WHERE user_id = ? AND browser_hash = ? AND used_at IS NULL AND attempts < ? AND datetime(expires_at) > datetime('now')
    ORDER BY id DESC LIMIT 1`).get(user.id, hashApiKey(browser), MAX_ATTEMPTS);
  if (!row) return null;
  const right = crypto.timingSafeEqual(Buffer.from(row.code_hash), Buffer.from(hashApiKey(`guest:${user.id}:${code}`)));
  if (!right) {
    db.prepare('UPDATE guest_signin_codes SET attempts = attempts + 1 WHERE id = ?').run(row.id);
    logAudit(user.id, null, 'guest-sign-in-failed', { reason: 'wrong_code', ip });
    return null;
  }
  if (!guestApps(db, user.id).length) return null;
  const token = generateSessionToken();
  db.transaction(() => {
    db.prepare("UPDATE guest_signin_codes SET used_at = datetime('now') WHERE user_id = ? AND used_at IS NULL").run(user.id);
    // The session policy's trigger may shorten this, never lengthen it.
    db.prepare("INSERT INTO identity_sessions (user_id, token_hash, expires_at, scope) VALUES (?, ?, ?, 'guest')")
      .run(user.id, hashApiKey(token), sqlUtc(Date.now() + SESSION_HOURS * 3600_000));
    db.prepare("UPDATE users SET last_login_at = datetime('now') WHERE id = ?").run(user.id);
    logAudit(user.id, null, 'guest-sign-in', { method: 'email_code', ip });
  })();
  setSessionCookie(res, token, req);
  return user;
}

/** The guest behind this browser's session cookie, or null. */
export function guestFromSession(db, token) {
  if (!token) return null;
  return db.prepare(`SELECT u.id, u.name, u.email FROM identity_sessions s JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ? AND s.scope = 'guest' AND u.kind = 'guest' AND u.active = 1 AND datetime(s.expires_at) > datetime('now')`)
    .get(hashApiKey(token)) || null;
}
