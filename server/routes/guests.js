import { Router } from 'express';
import crypto from 'crypto';
import { getDb } from '../db.js';
import { requireAuth, requireAppAccess, requirePlatformAdmin } from '../middleware/auth.js';
import { logAudit } from '../middleware/audit.js';
import { AppError } from '../utils/errors.js';
import { clientIp } from '../utils/clientIp.js';
import { isSafeRedirect } from '../utils/safeRedirect.js';
import { cookieWriteAllowed, platformCookieSecure, readCookie, readSessionCookie } from '../utils/sessionCookie.js';
import { createOAuthLimiter } from '../services/oauthRateLimit.js';
import { requireStepUp } from '../services/stepUp.js';
import { canManageAppRoles } from '../services/appRoleChange.js';
import { setAccessEnd } from '../services/accessEnds.js';
import { errorPageBrand } from '../services/branding.js';
import { appUrl } from '../services/appOrigin.js';
import { GUEST_POLICIES, guestApps, guestPolicy, inviteGuest, listGuests, mailReady, makeMember, setGuestPolicy } from '../services/guests.js';
import { CODE_TTL_MIN, guestFromSession, guestSigninInUse, redeemCode, requestCode } from '../services/guestSignin.js';
import { day } from '../services/guestMail.js';
import { signOut } from './identity.js';

// Guests and end dates (services/guests.js, accessEnds.js, guestSignin.js).
//
//  appRouter  /api/apps/:slug/guests       POST  invite someone from outside
//             /api/apps/:slug/access-end   PUT   { user_id, ends_at | null }
//  adminRouter /api/guest-access           GET   policy and every guest (platform admins)
//             /api/guest-access/policy     PUT   { policy }
//             /api/guest-access/guests/:user/make-member  POST
//  pageRouter /guest                       the sign-in page, plain forms, no script

export const appRouter = Router();
appRouter.use('/:slug/guests', requireAuth);
appRouter.use('/:slug/access-end', requireAuth);

appRouter.post('/:slug/guests', requireAppAccess, async (req, res) => {
  const { email, name, ends_at } = req.body || {};
  const guest = await inviteGuest(getDb(), req.user, req.appRow, { email, name, ends_at });
  logAudit(req.user.id, req.appRow.id, 'guest-invite', { target_user_id: guest.id, email: guest.email, ends_at: guest.access_ends_at, new_guest: guest.created });
  res.status(201).json({ guest });
});

appRouter.put('/:slug/access-end', requireAppAccess, (req, res) => {
  const db = getDb();
  if (!canManageAppRoles(req.user, req.appRow)) throw new AppError('Only the app owner can manage users on this app.', 403, 'FORBIDDEN');
  const userId = Number(req.body?.user_id);
  if (!Number.isInteger(userId) || userId <= 0) throw new AppError('user_id is required', 400, 'VALIDATION');
  if (req.body.ends_at === undefined) throw new AppError('ends_at is required (null for no end date)', 400, 'VALIDATION');
  const endsAt = setAccessEnd(db, req.user.id, req.appRow, userId, req.body.ends_at);
  logAudit(req.user.id, req.appRow.id, 'access-end-set', { target_user_id: userId, ends_at: endsAt });
  res.json({ user_id: userId, access_ends_at: endsAt });
});

export const adminRouter = Router();
adminRouter.use(requireAuth, requirePlatformAdmin);

adminRouter.get('/', (req, res) => {
  const db = getDb();
  res.json({ policy: guestPolicy(db), policies: GUEST_POLICIES, mail_ready: mailReady(), guests: listGuests(db) });
});

adminRouter.put('/policy', requireStepUp('security_settings'), (req, res) => {
  const db = getDb();
  const from = guestPolicy(db);
  const policy = setGuestPolicy(db, req.body?.policy, req.user.id);
  logAudit(req.user.id, null, 'guest-policy-set', { from, to: policy });
  res.json({ policy });
});

adminRouter.post('/guests/:user/make-member', requireStepUp('security_settings'), (req, res) => {
  const who = makeMember(getDb(), Number(req.params.user));
  logAudit(req.user.id, null, 'guest-make-member', { target_user_id: who.id, email: who.email });
  res.json({ user: who });
});

// ---------------------------------------------------------------------------
// /guest
// ---------------------------------------------------------------------------
export const pageRouter = Router();
const ASK_COOKIE = 'cc_guest_ask';
const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

const CSS = `:root{color-scheme:light dark;--bg:#f1f5f9;--card:#fff;--text:#0f172a;--dim:#5b6779;--line:#cbd5e1;--bad:#b91c1c}
@media (prefers-color-scheme:dark){:root{--bg:#0f1117;--card:#1a1d27;--text:#e4e4e7;--dim:#a1a1aa;--line:#3a3d4a;--bad:#f87171}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;background:var(--bg);color:var(--text);font:16px/1.5 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif}
main{width:100%;max-width:400px;background:var(--card);border:1px solid var(--line);border-radius:12px;padding:32px}
.b{font-weight:800;font-size:1.15rem;margin:0 0 20px}h1{font-size:1.3rem;margin:0 0 8px}p{margin:0 0 16px;color:var(--dim);font-size:.95rem}
label{display:block;font-size:.9rem;font-weight:600;margin:0 0 6px}input[type=email],input[type=text]{width:100%;font:inherit;padding:10px 12px;border:1px solid var(--line);border-radius:8px;background:var(--bg);color:var(--text);margin:0 0 16px}
.code{font-size:1.3rem!important;letter-spacing:.2em;text-align:center;text-transform:uppercase;font-family:ui-monospace,Menlo,Consolas,monospace!important}
button,.go{display:block;width:100%;text-align:center;font:inherit;font-weight:600;padding:11px;border:0;border-radius:8px;background:ACCENT;color:#fff;cursor:pointer;text-decoration:none}
button.t{background:none;color:var(--dim);font-weight:400;font-size:.9rem;text-decoration:underline;margin-top:10px;padding:6px}
:focus-visible{outline:3px solid ACCENT;outline-offset:2px}.e{color:var(--bad)}ul{list-style:none;margin:0 0 16px;padding:0;display:grid;gap:10px}
li a{display:block;border:1px solid var(--line);border-radius:8px;padding:12px 14px;color:var(--text);text-decoration:none;font-weight:600}li span{display:block;color:var(--dim);font-size:.85rem;font-weight:400}`;

function page(res, status, title, body, { goTo = null } = {}) {
  const b = errorPageBrand();
  const css = CSS.replaceAll('ACCENT', b?.accent && /^#[0-9a-f]{6}$/i.test(b.accent) ? b.accent : '#2563eb');
  const hash = crypto.createHash('sha256').update(css).digest('base64');
  res.set({
    'Cache-Control': 'no-store', 'Referrer-Policy': 'same-origin', 'X-Frame-Options': 'DENY',
    'Content-Security-Policy': `default-src 'none'; style-src 'sha256-${hash}'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`,
  });
  const name = esc(b?.name || 'AppCrane');
  res.status(status).type('html').send(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">`
    // A page and not a 302: form-action also covers where a form's answer redirects, and an app may be on another host.
    + (goTo ? `<meta http-equiv="refresh" content="0;url=${esc(goTo)}">` : '')
    + `<title>${esc(title)} · ${name}</title><style>${css}</style></head><body><main><div class="b">${name}</div>${body}</main></body></html>`);
}

const str = (v) => (typeof v === 'string' ? v : '');
const wanted = (src) => ({
  app: /^[a-z0-9][a-z0-9-]{0,62}$/.test(str(src?.app)) ? src.app : '',
  redirect: isSafeRedirect(str(src?.redirect)) && !src.redirect.includes('\\') && src.redirect.length <= 2000 ? src.redirect : '',
});
const hidden = (w) => ['app', 'redirect'].filter((k) => w[k]).map((k) => `<input type="hidden" name="${k}" value="${esc(w[k])}">`).join('');
const signOutForm = '<form method="post" action="/guest/sign-out"><button class="t">Sign out</button></form>';

function emailStep(res, w, { error = '', status = 200 } = {}) {
  page(res, status, 'Guest sign-in', `<h1>Guest sign-in</h1><p>For people invited to an app from outside the company. We mail you a code; there is no password.</p>`
    + (error ? `<p class="e" role="alert">${esc(error)}</p>` : '')
    + `<form method="post" action="/guest/code">${hidden(w)}<label for="email">E-mail address</label>`
    + '<input id="email" name="email" type="email" required maxlength="254" autocomplete="email" autofocus><button>Send me a code</button></form>');
}

function codeStep(res, w, email, { error = '', status = 200 } = {}) {
  page(res, status, 'Enter your code', `<h1>Enter your code</h1><p>If ${esc(email)} has guest access, a code is on its way. It works for ${CODE_TTL_MIN} minutes, in this browser only.</p>`
    + (error ? `<p class="e" role="alert">${esc(error)}</p>` : '')
    + `<form method="post" action="/guest/sign-in">${hidden(w)}<input type="hidden" name="email" value="${esc(email)}"><label for="code">Code</label>`
    + '<input id="code" class="code" name="code" type="text" required maxlength="12" autocomplete="one-time-code" autocapitalize="characters" spellcheck="false" autofocus><button>Sign in</button></form>'
    + `<form method="post" action="/guest/code">${hidden(w)}<input type="hidden" name="email" value="${esc(email)}"><button class="t">Send another code</button></form>`);
}

/** Where a signed-in guest goes: what they asked for, their only app, or null for the list. */
function destination(db, guest, w) {
  const apps = guestApps(db, guest.id);
  const byslug = (s) => apps.find((a) => a.slug === s);
  // Only the two targets AppCrane itself sends people here for: the app sign-in handoff, and an app's own path.
  if (w.redirect) {
    const path = w.redirect.split(/[?#]/)[0];
    if (path === '/api/identity/handoff' || byslug(path.split('/')[1]?.replace(/-sandbox$/, ''))) return w.redirect;
  }
  const app = byslug(w.app) || (apps.length === 1 && !w.app ? apps[0] : null);
  return app ? appUrl(db, app.slug, 'production') : null;
}

function appList(res, db, guest, note = '') {
  const apps = guestApps(db, guest.id);
  page(res, 200, 'Your apps', `<h1>${apps.length ? 'Your apps' : 'No apps'}</h1><p>Signed in as ${esc(guest.email)}.</p>${note ? `<p class="e" role="alert">${esc(note)}</p>` : ''}`
    + (apps.length ? `<ul>${apps.map((a) => `<li><a href="${esc(appUrl(db, a.slug, 'production'))}">${esc(a.name || a.slug)}<span>Until ${esc(day(a.ends_at))}</span></a></li>`).join('')}</ul>` : '<p>You have no access at the moment. Ask the person who invited you.</p>')
    + signOutForm);
}

const slowDown = (req, res) => page(res, 429, 'Too many tries', '<h1>Too many tries</h1><p>Wait a quarter of an hour, then try again.</p>');
const refuse = (res) => slowDown(null, res);
export const GUEST_LIMITS = Object.freeze({ code: { max: 10, windowMs: 15 * 60_000 }, signIn: { max: 30, windowMs: 15 * 60_000 } });
const codeLimit = createOAuthLimiter('guest-code', GUEST_LIMITS.code, { refuse });
const signInLimit = createOAuthLimiter('guest-sign-in', GUEST_LIMITS.signIn, { refuse });
export function _resetGuestLimitsForTests() { codeLimit.buckets.clear(); signInLimit.buckets.clear(); }

// With apps on their own hosts one of them is same-site with this page, so SameSite alone does not keep it out.
pageRouter.post(['/guest/code', '/guest/sign-in', '/guest/sign-out'], (req, res, next) => {
  if (!cookieWriteAllowed(req)) throw new AppError('Cross-site request refused', 403, 'CSRF_REFUSED');
  next();
});

pageRouter.get('/guest', (req, res) => {
  const db = getDb();
  const w = wanted(req.query);
  const guest = guestFromSession(db, readSessionCookie(req));
  if (!guest) return emailStep(res, w);
  if (req.query.denied) return appList(res, db, guest, 'You do not have access to that app, or your access has ended.');
  const to = (w.app || w.redirect) && destination(db, guest, w);
  if (to) return res.redirect(302, to);
  appList(res, db, guest, w.app ? 'You do not have access to that app, or your access has ended.' : '');
});

// The main sign-in page asks, to link here only on a server that has guests.
pageRouter.get('/guest/in-use', (req, res) => { res.set('Cache-Control', 'no-store').json({ in_use: guestSigninInUse(getDb()) }); });

// Another site can post here only to start a sign-in it cannot finish (the code
// is mailed) or to be refused: the ask cookie is SameSite=Strict.
pageRouter.post('/guest/code', codeLimit, (req, res) => {
  const w = wanted(req.body);
  const email = str(req.body?.email).trim().toLowerCase().slice(0, 254);
  if (!/^[^@\s]+@[^@\s]+$/.test(email)) return emailStep(res, w, { error: 'Enter your e-mail address.', status: 400 });
  let browser = readCookie(req, ASK_COOKIE);
  if (!/^[0-9a-f]{64}$/.test(browser || '')) browser = crypto.randomBytes(32).toString('hex');
  res.cookie(ASK_COOKIE, browser, { httpOnly: true, sameSite: 'strict', secure: platformCookieSecure(req), path: '/guest', maxAge: 60 * 60_000 });
  requestCode(getDb(), { email, browser, ip: clientIp(req) });
  codeStep(res, w, email);
});

pageRouter.post('/guest/sign-in', signInLimit, (req, res) => {
  const db = getDb();
  const w = wanted(req.body);
  const email = str(req.body?.email).trim().toLowerCase().slice(0, 254);
  const guest = redeemCode(db, req, res, { email, code: str(req.body?.code), browser: readCookie(req, ASK_COOKIE), ip: clientIp(req) });
  if (!guest) return codeStep(res, w, email, { error: 'That code is wrong, already used or too old. Check the newest mail, or send another code.', status: 400 });
  res.clearCookie(ASK_COOKIE, { path: '/guest' });
  const to = destination(db, guest, w);
  if (!to) return appList(res, db, guest, w.app ? 'You do not have access to that app, or your access has ended.' : '');
  page(res, 200, 'Signed in', `<h1>You are signed in</h1><p>Opening your app.</p><a class="go" href="${esc(to)}">Open it now</a>`, { goTo: to }); // nosemgrep: raw-html-format — the only value in the page is an app address, escaped by esc()
});

pageRouter.post('/guest/sign-out', (req, res) => {
  signOut(req, res, null);
  page(res, 200, 'Signed out', '<h1>You are signed out</h1><a class="go" href="/guest">Sign in again</a>');
});
