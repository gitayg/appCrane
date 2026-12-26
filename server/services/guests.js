// Guests: a client, supplier or auditor who may use the apps they were invited
// to until a date, and nothing else of AppCrane.
//
// A guest is a users row with kind 'guest'. What keeps them out of everything
// else is not a list of refusals but the session they get: scope 'guest'
// (services/guestSignin.js). Every other authenticator asks for scope
// 'platform', so a route nobody thought of refuses a guest too; only
// /api/identity/verify and the app sign-in handoff also take 'guest'. The
// triggers of migration 362 refuse a platform session, a key, a password, an
// SSO identity, platform admin and any app role above 'user', whatever code
// tries it.

import { getDb } from '../db.js';
import { AppError } from '../utils/errors.js';
import { isAdmin } from '../utils/roles.js';
import { roleForUserOnApp } from './permissions.js';
import { applyAppRole } from './appRoleChange.js';
import { parseEnd, accessEnd } from './accessEnds.js';
import { previewOf } from './previews/store.js';
import { isGraphConfigured } from './graphMailer.js';
import { sendInvite } from './guestMail.js';

export const GUEST_POLICY_SETTING = 'guest_access_policy';
export const GUEST_POLICIES = Object.freeze(['off', 'platform_admins', 'app_owners']);

/** Who may invite guests. Platform admins only until one of them says otherwise. */
export function guestPolicy(db = getDb()) {
  const v = db.prepare('SELECT value FROM settings WHERE key = ?').get(GUEST_POLICY_SETTING)?.value;
  return GUEST_POLICIES.includes(v) ? v : 'platform_admins';
}

export function setGuestPolicy(db, value, actorId) {
  if (!GUEST_POLICIES.includes(value)) throw new AppError(`policy must be one of: ${GUEST_POLICIES.join(', ')}`, 400, 'VALIDATION');
  db.prepare(`INSERT INTO settings (key, value, updated_at, updated_by) VALUES (?, ?, datetime('now'), ?)
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by`)
    .run(GUEST_POLICY_SETTING, value, actorId ?? null);
  // Off means off for the guests there are, too: signed out here, and refused a new sign-in (guestSignin.js).
  if (value === 'off') db.prepare("DELETE FROM identity_sessions WHERE user_id IN (SELECT id FROM users WHERE kind = 'guest')").run();
  return value;
}

export const mailReady = () => isGraphConfigured() || !!process.env.SMTP_HOST;

/** Why this person may not invite a guest to this app, or null. */
export function guestInviteRefusal(db, actor, app) {
  const policy = guestPolicy(db);
  if (policy === 'off') return 'Guests are turned off on this server.';
  if (!isAdmin(actor)) {
    if (roleForUserOnApp(actor, app) !== 'owner') return 'Only the app owner can invite guests.';
    if (policy !== 'app_owners') return 'Only a platform admin can invite guests on this server.';
  }
  if (previewOf(app.id, db)) return 'Invite guests to the app itself, not to a preview.';
  if (!mailReady()) return 'Guests sign in with an e-mailed code, and this server has no outgoing mail set up yet.';
  return null;
}

export function assertNotGuest(db, userId) {
  if (db.prepare('SELECT kind FROM users WHERE id = ?').get(userId)?.kind === 'guest') {
    throw new AppError('This person is a guest. Make them a member first.', 409, 'GUEST_ACCOUNT');
  }
}

const EMAIL = /^[^@\s<>"',;:\\()[\]]{1,64}@[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/;

function cleanEmail(raw) {
  const email = String(raw ?? '').trim().toLowerCase();
  if (email.length > 254 || !EMAIL.test(email)) throw new AppError('Enter one e-mail address', 400, 'BAD_EMAIL');
  return email;
}

/** A guest is from outside. Your own verified domain signs in through your own sign-in. */
function assertOutsider(db, email) {
  const domain = email.slice(email.indexOf('@') + 1);
  if (db.prepare("SELECT 1 FROM sso_domains WHERE domain = ? AND status IN ('verified', 'legacy')").get(domain)) {
    throw new AppError(`${domain} is your company's own domain. Ask them to sign in to AppCrane, then give them access here with an end date.`, 409, 'COMPANY_ADDRESS');
  }
}

/**
 * Give someone outside the company one app until a date and mail them the link.
 * An address that is already a guest gets this app too (or a new date for it);
 * one that belongs to a member is refused, since they have an account.
 */
export async function inviteGuest(db, actor, app, { email: rawEmail, name: rawName, ends_at: rawEnd } = {}) {
  const refusal = guestInviteRefusal(db, actor, app);
  if (refusal) throw new AppError(refusal, 403, 'GUESTS_NOT_ALLOWED');
  const email = cleanEmail(rawEmail);
  const name = String(rawName ?? '').replace(/[\u0000-\u001f\u007f<>]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 100) || email.slice(0, email.indexOf('@'));
  if (rawEnd == null || rawEnd === '') throw new AppError('Choose the date this guest\'s access ends', 400, 'GUEST_NEEDS_END');
  const endsAt = parseEnd(rawEnd, { kind: 'guest' });

  let user = db.prepare('SELECT * FROM users WHERE lower(email) = ? ORDER BY id LIMIT 1').get(email);
  if (user && user.kind !== 'guest') {
    throw new AppError(`${email} already has an AppCrane account. Give them access in the member list; you can set an end date there.`, 409, 'ALREADY_MEMBER');
  }
  if (user && !user.active) throw new AppError('This guest was deactivated. A platform admin can delete them under Users.', 409, 'GUEST_DEACTIVATED');
  const created = !user;
  if (created) {
    assertOutsider(db, email);
    const id = db.prepare("INSERT INTO users (name, email, role, kind) VALUES (?, ?, 'user', 'guest')").run(name, email).lastInsertRowid;
    user = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
  }
  await applyAppRole(db, actor.id, app, user.id, 'user', { cause: 'guest-invite', endsAt: rawEnd });
  sendInvite(db, { app, guest: user, inviter: actor, endsAt });
  return { id: user.id, name: user.name, email: user.email, access_ends_at: accessEnd(db, app.id, user.id), created };
}

/** The apps a guest can open now. */
export function guestApps(db, userId) {
  return db.prepare(`SELECT a.id, a.slug, a.name, a.description, e.ends_at FROM app_user_roles r
    JOIN apps a ON a.id = r.app_id
    JOIN app_access_ends e ON e.app_id = r.app_id AND e.user_id = r.user_id
    WHERE r.user_id = ? AND r.app_role = 'user' AND datetime(e.ends_at) > datetime('now')
    ORDER BY a.name COLLATE NOCASE`).all(userId);
}

/** Every guest, for platform admins. */
export function listGuests(db) {
  const apps = db.prepare(`SELECT r.user_id, a.slug, a.name, e.ends_at, s.name AS set_by FROM app_user_roles r
    JOIN users u ON u.id = r.user_id AND u.kind = 'guest' JOIN apps a ON a.id = r.app_id
    LEFT JOIN app_access_ends e ON e.app_id = r.app_id AND e.user_id = r.user_id
    LEFT JOIN users s ON s.id = e.set_by
    WHERE NOT EXISTS (SELECT 1 FROM app_previews pv WHERE pv.app_id = r.app_id) ORDER BY a.name`).all();
  return db.prepare("SELECT id, name, email, active, created_at, last_login_at FROM users WHERE kind = 'guest' ORDER BY name COLLATE NOCASE, id").all()
    .map((g) => ({ ...g, active: !!g.active, apps: apps.filter((a) => a.user_id === g.id).map(({ user_id: _, ...a }) => a) }));
}

/** The person joined the company: an ordinary account from here on. Their end dates stay. */
export function makeMember(db, userId) {
  const u = db.prepare('SELECT id, name, email, kind FROM users WHERE id = ?').get(userId);
  if (!u) throw new AppError('User not found', 404, 'NOT_FOUND');
  if (u.kind !== 'guest') throw new AppError('This person is not a guest', 409, 'NOT_A_GUEST');
  db.transaction(() => {
    db.prepare('DELETE FROM identity_sessions WHERE user_id = ?').run(userId);
    db.prepare('DELETE FROM guest_signin_codes WHERE user_id = ?').run(userId);
    db.prepare("UPDATE users SET kind = 'human' WHERE id = ?").run(userId);
  })();
  return { id: u.id, name: u.name, email: u.email };
}
