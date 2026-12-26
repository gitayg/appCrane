import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import http from 'http';
import express from 'express';

// Guests (services/guests.js), their e-mailed code (services/guestSignin.js)
// and access with an end date for anyone (services/accessEnds.js), driven over
// HTTP with a real Host header, on both hosting modes.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-guests-'));
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.CRANE_DOMAIN = 'crane.example.test';
process.env.SMTP_HOST = 'mail.example.test';

const { initDb, getDb } = await import('../server/db.js');
const { hashApiKey } = await import('../server/services/encryption.js');
initDb();
const db = getDb();
const PLATFORM = 'crane.example.test';

const mkApp = (slug, slot, visibility = 'private') => db.prepare(
  "INSERT INTO apps (name,slug,slot,source_type,auth_mode,visibility) VALUES (?,?,?,'managed','forward_auth',?)").run(slug.toUpperCase(), slug, slot, visibility).lastInsertRowid;
const PORTAL = mkApp('portal', 1);
const OTHER = mkApp('other', 2);
const PUBLIC = mkApp('notices', 3, 'public');
const mkUser = (name, role = 'user') => {
  const id = db.prepare('INSERT INTO users (name,email,role,active,api_key_hash) VALUES (?,?,?,1,?)').run(name, `${name}@example.test`, role, hashApiKey(`key-${name}`)).lastInsertRowid;
  db.prepare("INSERT INTO identity_sessions (user_id, token_hash, expires_at) VALUES (?, ?, datetime('now','+1 day'))").run(id, hashApiKey(`sess-${name}`));
  return id;
};
const admin = mkUser('admin0', 'platform_admin');
const owner = mkUser('olga');
const staff = mkUser('sam');
const setRole = (app, user, role) => db.prepare('INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,?)').run(app, user, role);
setRole(PORTAL, owner, 'owner'); setRole(OTHER, owner, 'owner'); setRole(PORTAL, staff, 'user');

const identityRouter = (await import('../server/routes/identity.js')).default;
const handoff = await import('../server/routes/appHandoff.js');
const guests = await import('../server/routes/guests.js');
const { errorHandler } = await import('../server/utils/errors.js');
const { requireAuth } = await import('../server/middleware/auth.js');
const ends = await import('../server/services/accessEnds.js');
const { guestPolicy } = await import('../server/services/guests.js');
const { normaliseCode } = await import('../server/services/guestSignin.js');

const api = express();
api.set('trust proxy', 'loopback');
api.use(express.json());
api.use(express.urlencoded({ extended: true }));
api.use('/__appcrane', handoff.appHostRouter);
api.use('/api/identity', handoff.default);
api.use('/api/identity', identityRouter);
api.get('/api/probe', requireAuth, (req, res) => res.json({ id: req.user.id }));
api.use('/api', (await import('../server/routes/me.js')).default);
api.use('/api/apps', guests.appRouter);
api.use('/api/guest-access', guests.adminRouter);
api.use('/api/users', (await import('../server/routes/users.js')).default);
api.use('/api/apps', (await import('../server/routes/users.js')).default);
api.use(guests.pageRouter);
api.use(errorHandler);
const server = await new Promise((r) => { const s = api.listen(0, '127.0.0.1', () => r(s)); });
after(() => { server.closeAllConnections?.(); server.close(); });
const PORT = server.address().port;

function call(path, { method = 'GET', host = PLATFORM, headers = {}, body, form } = {}) {
  return new Promise((resolve, reject) => {
    const data = form ? new URLSearchParams(form).toString() : body === undefined ? null : JSON.stringify(body);
    const r = http.request({
      host: '127.0.0.1', port: PORT, path, method,
      headers: { Host: host, Accept: form ? 'text/html' : 'application/json', ...(data != null && { 'Content-Type': form ? 'application/x-www-form-urlencoded' : 'application/json', 'Content-Length': Buffer.byteLength(data) }), ...headers },
    }, (res) => {
      let text = '';
      res.on('data', (c) => { text += c; });
      res.on('end', () => { let json = null; try { json = JSON.parse(text); } catch (_) {} resolve({ status: res.statusCode, headers: res.headers, body: text, json }); });
    });
    r.on('error', reject);
    r.end(data ?? undefined);
  });
}
const as = (name) => ({ Authorization: `Bearer sess-${name}` });
const inDays = (n) => new Date(Date.now() + n * 86400_000).toISOString();
const invite = (who, slug, body) => call(`/api/apps/${slug}/guests`, { method: 'POST', headers: as(who), body });
const cookieOf = (res, name) => (res.headers['set-cookie'] || []).map((c) => c.split(';')[0]).find((c) => c.startsWith(`${name}=`) && c.length > name.length + 1);
const lastCode = (email) => {
  const m = db.prepare("SELECT body_text FROM email_queue WHERE to_email = ? AND source = 'guest-code' ORDER BY id DESC LIMIT 1").get(email);
  return m ? /code: ([0-9A-Z]{4}-[0-9A-Z]{4})/.exec(m.body_text)[1] : null;
};
async function signIn(email, extra = {}) {
  const asked = await call('/guest/code', { method: 'POST', form: { email, ...extra } });
  const ask = cookieOf(asked, 'cc_guest_ask');
  const res = await call('/guest/sign-in', { method: 'POST', headers: { Cookie: ask }, form: { email, code: lastCode(email), ...extra } });
  return { res, ask, session: cookieOf(res, 'cc_token') };
}
const verify = (cookie, slug, headers = {}) => call(`/api/identity/verify?app=${slug}`, { headers: { Cookie: cookie, ...headers } });
beforeEach(() => guests._resetGuestLimitsForTests());

test('a platform admin invites; owners only once a platform admin allows it', async () => {
  assert.equal(guestPolicy(db), 'platform_admins');
  assert.equal((await invite('olga', 'portal', { email: 'x@client.test', ends_at: inDays(10) })).status, 403);
  assert.equal((await invite('sam', 'portal', { email: 'x@client.test', ends_at: inDays(10) })).status, 403);
  assert.equal((await call('/api/guest-access/policy', { method: 'PUT', headers: as('olga'), body: { policy: 'app_owners' } })).status, 403);
  assert.equal((await call('/api/guest-access/policy', { method: 'PUT', headers: as('admin0'), body: { policy: 'everyone' } })).status, 400);
  assert.equal((await call('/api/guest-access/policy', { method: 'PUT', headers: as('admin0'), body: { policy: 'app_owners' } })).status, 200);
  assert.equal((await invite('sam', 'portal', { email: 'x@client.test', ends_at: inDays(10) })).status, 403, 'a member never can');

  const r = await invite('olga', 'portal', { email: ' Nina@Client.test ', name: 'Nina <b>', ends_at: inDays(30) });
  assert.equal(r.status, 201, r.body);
  assert.equal(r.json.guest.email, 'nina@client.test');
  assert.equal(r.json.guest.name, 'Nina b');
  const mail = db.prepare("SELECT * FROM email_queue WHERE to_email = 'nina@client.test'").get();
  assert.match(mail.subject, /olga invited you to PORTAL/);
  assert.match(mail.body_text, /https:\/\/crane\.example\.test\/guest\?app=portal/);
  assert.ok(db.prepare("SELECT 1 FROM audit_log WHERE action = 'guest-invite' AND app_id = ?").get(PORTAL));
});

test('an invitation needs an end date in range, an outside address and nobody\'s existing account', async () => {
  const no = async (body, status, code) => { const r = await invite('admin0', 'portal', body); assert.equal(r.status, status, r.body); assert.equal(r.json.error.code, code); };
  await no({ email: 'a@client.test' }, 400, 'GUEST_NEEDS_END');
  await no({ email: 'a@client.test', ends_at: inDays(-1) }, 400, 'BAD_END_DATE');
  await no({ email: 'a@client.test', ends_at: inDays(400) }, 400, 'BAD_END_DATE');
  await no({ email: 'a@client.test', ends_at: '2027-02-31' }, 400, 'BAD_END_DATE');
  await no({ email: 'a@client.test, b@client.test', ends_at: inDays(3) }, 400, 'BAD_EMAIL');
  await no({ email: 'SAM@example.test', ends_at: inDays(3) }, 409, 'ALREADY_MEMBER');
  db.prepare("INSERT INTO sso_domains (domain, token, status) VALUES ('ourco.test', 't', 'verified')").run();
  await no({ email: 'new@ourco.test', ends_at: inDays(3) }, 409, 'COMPANY_ADDRESS');
  assert.equal(db.prepare("SELECT COUNT(*) n FROM users WHERE email LIKE '%a@client.test' AND email NOT LIKE 'nina%'").get().n, 0, 'nothing is left behind');
  delete process.env.SMTP_HOST;
  await no({ email: 'a@client.test', ends_at: inDays(3) }, 403, 'GUESTS_NOT_ALLOWED');
  process.env.SMTP_HOST = 'mail.example.test';
});

test('the code signs a guest in to their app and to nothing else', async () => {
  const { res, session } = await signIn('nina@client.test', { app: 'portal' });
  assert.equal(res.status, 200, res.body);
  assert.match(res.body, /url=\/portal"/);
  assert.ok(session);

  const ok = await verify(session, 'portal');
  assert.equal(ok.status, 200);
  assert.equal(ok.headers['x-appcrane-app-role'], 'user');
  assert.equal(ok.headers['x-appcrane-is-admin'], '0');
  assert.equal(ok.headers['x-appcrane-user-email'], 'nina@client.test');
  assert.equal((await verify(session, 'other')).status, 302);
  assert.equal((await verify(session, 'notices')).status, 302, 'a public app is public to members, not to guests');
  const page = await verify(session, 'other', { Accept: 'text/html' });
  assert.equal(page.status, 302);
  assert.match(page.headers.location, /\/guest\?denied=1$/, 'no request-access page for a guest');

  const token = session.split('=')[1];
  for (const headers of [{ Cookie: session }, { Authorization: `Bearer ${token}` }, { 'X-API-Key': token }]) {
    for (const p of ['/api/probe', '/api/me', '/api/directory', '/api/identity/me', '/api/users', '/api/apps/portal/identity/users']) {
      const r = await call(p, { headers });
      assert.ok(r.status === 401 || r.status === 403, `${p}: ${r.status}`);
    }
  }
  assert.equal((await call('/api/identity/refresh-cookie', { method: 'POST', headers: { Authorization: `Bearer ${token}` } })).status, 401);

  const list = await call('/guest', { headers: { Cookie: session, Accept: 'text/html' } });
  assert.match(list.body, /PORTAL/);
  assert.doesNotMatch(list.body, /OTHER|NOTICES/);
  const out = await call('/guest/sign-out', { method: 'POST', headers: { Cookie: session }, form: {} });
  assert.equal(out.status, 200);
  assert.match((await verify(session, 'portal')).headers.location, /\/login\?/);
});

test('a code works once, in the browser that asked, for five tries and ten minutes', async () => {
  const email = 'nina@client.test';
  const a = await signIn(email);
  const again = await call('/guest/sign-in', { method: 'POST', headers: { Cookie: a.ask }, form: { email, code: lastCode(email) } });
  assert.equal(again.status, 400, 'a used code');

  const asked = await call('/guest/code', { method: 'POST', form: { email } });
  const mine = cookieOf(asked, 'cc_guest_ask');
  const code = lastCode(email);
  const theirs = cookieOf(await call('/guest/code', { method: 'POST', form: { email: 'nobody@client.test' } }), 'cc_guest_ask');
  assert.equal((await call('/guest/sign-in', { method: 'POST', headers: { Cookie: theirs }, form: { email, code } })).status, 400, 'another browser');
  assert.equal((await call('/guest/sign-in', { method: 'POST', form: { email, code } })).status, 400, 'no cookie');
  for (let i = 0; i < 5; i++) assert.equal((await call('/guest/sign-in', { method: 'POST', headers: { Cookie: mine }, form: { email, code: 'BBBB-BBBB' } })).status, 400);
  assert.equal((await call('/guest/sign-in', { method: 'POST', headers: { Cookie: mine }, form: { email, code } })).status, 400, 'after five wrong tries');

  await call('/guest/code', { method: 'POST', headers: { Cookie: mine }, form: { email } });
  db.prepare("UPDATE guest_signin_codes SET expires_at = '2020-01-01 00:00:00Z' WHERE used_at IS NULL").run();
  assert.equal((await call('/guest/sign-in', { method: 'POST', headers: { Cookie: mine }, form: { email, code: lastCode(email) } })).status, 400, 'an old code');
  assert.equal(normaliseCode(' bcdf-2345 '), 'BCDF2345');
  assert.ok(!db.prepare('SELECT code_hash FROM guest_signin_codes').all().some((r) => r.code_hash.includes(normaliseCode(code))));
});

test('asking says nothing about who is a guest, mails only guests, and is limited', async () => {
  db.prepare('DELETE FROM guest_signin_codes').run();
  const count = () => db.prepare("SELECT COUNT(*) n FROM email_queue WHERE source = 'guest-code'").get().n;
  const text = (r, e) => r.body.replaceAll(e, 'X');
  const before = count();
  const known = await call('/guest/code', { method: 'POST', form: { email: 'nina@client.test' } });
  assert.equal(count(), before + 1);
  for (const e of ['stranger@client.test', 'sam@example.test', 'admin0@example.test']) {
    const r = await call('/guest/code', { method: 'POST', form: { email: e } });
    assert.equal(r.status, known.status);
    assert.equal(text(r, e), text(known, 'nina@client.test'));
    assert.ok(cookieOf(r, 'cc_guest_ask'));
  }
  assert.equal(count(), before + 1);
  for (let i = 0; i < 20; i++) await call('/guest/code', { method: 'POST', headers: { 'X-Forwarded-For': `203.0.113.${i}` }, form: { email: 'nina@client.test' } });
  assert.equal(count(), before + 8, 'eight codes an hour for one guest, from any number of addresses');
  guests._resetGuestLimitsForTests();
  let last;
  for (let i = 0; i < 11; i++) last = await call('/guest/code', { method: 'POST', form: { email: `n${i}@client.test` } });
  assert.equal(last.status, 429);
  db.prepare('DELETE FROM guest_signin_codes').run();
});

test('the page keeps script and other sites out, and never redirects off this server', async () => {
  const r = await call('/guest?redirect=//evil.test/&app=%22%3E%3Cscript%3E', { headers: { Accept: 'text/html' } });
  assert.match(r.headers['content-security-policy'], /default-src 'none'.*form-action 'self'.*frame-ancestors 'none'/);
  assert.doesNotMatch(r.body, /evil|<script/);
  const bad = await signIn('nina@client.test', { redirect: '/launch' });
  assert.match(bad.res.body, /url=\/portal"/, 'a page that is not theirs is dropped for their own app');
  const deep = await signIn('nina@client.test', { redirect: '/portal/reports?q=1' });
  assert.match(deep.res.body, /url=\/portal\/reports\?q=1"/);
});

test('on their own hosts, apps open through the handoff, and the app session is as narrow', async () => {
  db.prepare("INSERT INTO settings (key, value) VALUES ('app_isolation_domain', 'apps.example.test')").run();
  const asked = await call('/guest/code', { method: 'POST', headers: { 'Sec-Fetch-Site': 'same-origin' }, form: { email: 'nina@client.test' } });
  assert.equal((await call('/guest/code', { method: 'POST', headers: { 'Sec-Fetch-Site': 'same-site' }, form: { email: 'nina@client.test' } })).status, 403, 'not from an app host');
  const res = await call('/guest/sign-in', { method: 'POST', headers: { 'Sec-Fetch-Site': 'same-origin', Cookie: cookieOf(asked, 'cc_guest_ask') }, form: { email: 'nina@client.test', code: lastCode('nina@client.test') } });
  assert.match(res.body, /url=https:\/\/portal\.apps\.example\.test\/"/);
  const session = cookieOf(res, '__Host-cc_token');

  const first = await call('/api/identity/verify?app=portal&host=isolated&env=production', { headers: { Accept: 'text/html', 'X-Forwarded-Uri': '/x', 'X-Forwarded-Host': 'portal.apps.example.test' } });
  const state = cookieOf(first, '__Host-cc_handoff');
  const start = new URL(first.headers.location);
  const denied = await call(`/api/identity/handoff?app=other&env=production&state=${'a'.repeat(64)}`, { headers: { Cookie: session } });
  assert.equal(denied.headers.location, '/guest?denied=1');
  const go = await call(start.pathname + start.search, { headers: { Cookie: session } });
  assert.equal(go.status, 302, go.body);
  const back = new URL(go.headers.location);
  assert.equal(back.host, 'portal.apps.example.test');
  const land = await call(back.pathname + back.search, { host: back.host, headers: { Cookie: state } });
  const appSession = cookieOf(land, '__Host-cc_app');
  assert.ok(appSession, land.body);
  const me = await call('/api/me', { host: back.host, headers: { Cookie: appSession } });
  assert.equal(me.status, 200, me.body);
  assert.equal(me.json.user?.email ?? me.json.email, 'nina@client.test');
  assert.equal((await call('/api/directory', { host: back.host, headers: { Cookie: appSession } })).status, 403, 'not the staff list');
  db.prepare("DELETE FROM settings WHERE key = 'app_isolation_domain'").run();
});

test('the database refuses what a guest can never be', async () => {
  const nina = db.prepare("SELECT id FROM users WHERE email = 'nina@client.test'").get().id;
  const refused = (sql, ...a) => assert.throws(() => db.prepare(sql).run(...a), /guest/i, sql);
  refused("UPDATE users SET role = 'platform_admin' WHERE id = ?", nina);
  refused("UPDATE users SET api_key_hash = 'x' WHERE id = ?", nina);
  refused("UPDATE users SET password_hash = 'x' WHERE id = ?", nina);
  refused("UPDATE users SET sso_sub = 'x' WHERE id = ?", nina);
  refused("UPDATE app_user_roles SET app_role = 'owner' WHERE user_id = ?", nina);
  refused("INSERT INTO app_user_roles (app_id, user_id, app_role) VALUES (?, ?, 'admin')", OTHER, nina);
  refused("INSERT INTO identity_sessions (user_id, token_hash, expires_at) VALUES (?, 'h', datetime('now','+1 day'))", nina);
  const put = (body) => call('/api/apps/portal/roles', { method: 'PUT', headers: as('admin0'), body: { user_id: nina, ...body } });
  assert.equal((await put({ app_role: 'owner' })).json.error.code, 'GUEST_USER_ONLY');
  assert.equal((await call('/api/apps/other/roles', { method: 'PUT', headers: as('admin0'), body: { user_id: nina, app_role: 'user' } })).json.error.code, 'GUEST_NEEDS_END');
  const set = (p, method, body) => call(`/api/users/${nina}/${p}`, { method, headers: as('admin0'), body });
  assert.equal((await set('role', 'PUT', { role: 'platform_admin' })).json.error.code, 'GUEST_ACCOUNT');
  assert.equal((await set('regenerate-key?confirm=true', 'POST', {})).json.error.code, 'GUEST_ACCOUNT');
  assert.equal((await set('password', 'PUT', { password: 'long enough password' })).json.error.code, 'GUEST_ACCOUNT');
  const { findOrLinkSsoUser } = await import('../server/services/ssoLink.js');
  assert.throws(() => findOrLinkSsoUser(db, { column: 'sso_sub', subject: 's1', email: 'NINA@client.test', emailVerified: true }), (e) => e.code === 'guest_account' || /guest/.test(e.message));
});

test('at the end date the door closes that second, and the sweep signs the guest out', async () => {
  const nina = db.prepare("SELECT id FROM users WHERE email = 'nina@client.test'").get().id;
  const { session } = await signIn('nina@client.test');
  assert.equal((await verify(session, 'portal')).status, 200);
  db.prepare("UPDATE app_access_ends SET ends_at = '2026-01-01 00:00:00Z' WHERE user_id = ?").run(nina);
  assert.match((await verify(session, 'portal')).headers.location, /guest\?denied/, 'before any sweep');
  await ends.endExpiredAccess(db);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM app_user_roles WHERE user_id = ?').get(nina).n, 0);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM app_access_ends WHERE user_id = ?').get(nina).n, 0);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM identity_sessions WHERE user_id = ?').get(nina).n, 0);
  assert.match(db.prepare("SELECT subject FROM email_queue WHERE to_email = 'nina@client.test' ORDER BY id DESC").get().subject, /has ended/);
  assert.ok(db.prepare("SELECT 1 FROM audit_log WHERE action = 'access-ended' AND app_id = ?").get(PORTAL));
  const n = db.prepare("SELECT COUNT(*) n FROM email_queue WHERE source = 'guest-code'").get().n;
  await call('/guest/code', { method: 'POST', form: { email: 'nina@client.test' } });
  assert.equal(db.prepare("SELECT COUNT(*) n FROM email_queue WHERE source = 'guest-code'").get().n, n, 'no code once there is nothing to open');
  assert.equal((await invite('admin0', 'portal', { email: 'nina@client.test', ends_at: inDays(5) })).json.guest.created, false, 'the same guest can come back');
});

test('an owner gives staff an end date, moves it and clears it; owners have none', async () => {
  const put = (body, who = 'olga') => call('/api/apps/portal/access-end', { method: 'PUT', headers: as(who), body: { user_id: staff, ...body } });
  assert.equal((await put({ ends_at: inDays(20) }, 'sam')).status, 403);
  assert.equal((await put({ ends_at: inDays(20) })).status, 200);
  assert.equal((await put({ ends_at: inDays(20), user_id: owner })).json.error.code, 'OWNER_NO_END');
  assert.equal((await put({ ends_at: inDays(20), user_id: admin })).json.error.code, 'NO_ACCESS');
  const roles = await call('/api/apps/portal/identity/users', { headers: as('olga') });
  const row = roles.json.users.find((u) => u.id === staff);
  assert.ok(row.access_ends_at);
  assert.equal((await put({ ends_at: null })).json.access_ends_at, null);
  assert.equal((await put({ ends_at: null, user_id: db.prepare("SELECT id FROM users WHERE email='nina@client.test'").get().id })).json.error.code, 'GUEST_NEEDS_END');

  // Given with the role, kept when the tier changes, dropped for an owner.
  const role = (body) => call('/api/apps/portal/roles', { method: 'PUT', headers: as('olga'), body: { user_id: staff, ...body } });
  assert.equal((await role({ app_role: 'user', ends_at: inDays(2) })).status, 200);
  assert.equal((await role({ app_role: 'admin' })).status, 200);
  assert.ok(ends.accessEnd(db, PORTAL, staff));
  assert.equal((await role({ app_role: 'owner', ends_at: inDays(2) })).status, 400);
  assert.equal((await role({ app_role: 'owner' })).status, 200);
  assert.equal(ends.accessEnd(db, PORTAL, staff), null);
  assert.equal((await role({ app_role: 'user' })).status, 200);
});

test('staff past the date fall back to what they would have without the role, then lose it', async () => {
  const { processAppAccessChanges } = await import('../server/services/appAccessMail.js');
  setRole(PUBLIC, staff, 'user');
  processAppAccessChanges(db, { debounceSeconds: 0 });
  for (const a of [PORTAL, PUBLIC]) db.prepare("INSERT INTO app_access_ends (app_id,user_id,ends_at) VALUES (?,?,'2026-01-01 00:00:00Z')").run(a, staff);
  const role = async (s) => (await call(`/api/identity/verify?app=${s}`, { headers: as('sam') })).headers['x-appcrane-app-role'];
  assert.equal(await role('portal'), undefined);
  assert.equal(await role('notices'), 'viewer');
  assert.equal(await ends.endExpiredAccess(db), 2);
  assert.equal(await role('notices'), 'viewer');
  assert.ok(db.prepare('SELECT 1 FROM users WHERE id = ? AND active = 1').get(staff), 'the account itself stays');
  processAppAccessChanges(db, { debounceSeconds: 0 });
  assert.match(db.prepare("SELECT body_text FROM email_queue WHERE to_email = 'sam@example.test' AND subject LIKE '%PORTAL was removed%' ORDER BY id DESC").get().body_text, /on the end date set for your access/);
});

test('three days before, the person and the owners hear once', async () => {
  setRole(OTHER, staff, 'user');
  const count = (to) => db.prepare("SELECT COUNT(*) n FROM email_queue WHERE to_email = ? AND subject LIKE '%ends on%'").get(to).n;
  const [s, o] = [count('sam@example.test'), count('olga@example.test')];
  ends.setAccessEnd(db, owner, { id: OTHER }, staff, inDays(10));
  assert.equal(await ends.warnEndingAccess(db), 0);
  db.prepare('UPDATE app_access_ends SET ends_at = ? WHERE user_id = ?').run(inDays(2), staff);
  assert.equal(await ends.warnEndingAccess(db), 1);
  assert.equal(await ends.warnEndingAccess(db), 0);
  assert.equal(count('sam@example.test'), s + 1);
  assert.equal(count('olga@example.test'), o + 1);
});

test('access a directory group gives has no end date, and a group that came later is respected', async () => {
  const g = db.prepare("INSERT INTO scim_groups (display_name) VALUES ('Finance')").run().lastInsertRowid;
  db.prepare('INSERT INTO scim_group_members (group_id, user_id) VALUES (?, ?)').run(g, staff);
  db.prepare("INSERT INTO scim_group_app_roles (group_id, app_id, app_role) VALUES (?, ?, 'user')").run(g, PORTAL);
  const { reconcileGroupAccess } = await import('../server/services/scimGroupAccess.js');
  await reconcileGroupAccess(db);
  assert.throws(() => ends.setAccessEnd(db, owner, { id: PORTAL }, staff, inDays(5)), { code: 'DIRECTORY_GROUP_ACCESS' });
  // OTHER: given by hand with a date (previous test), then the group gives it too.
  db.prepare("INSERT INTO scim_group_app_roles (group_id, app_id, app_role) VALUES (?, ?, 'user')").run(g, OTHER);
  await reconcileGroupAccess(db);
  db.prepare("UPDATE app_access_ends SET ends_at = '2026-01-01 00:00:00Z' WHERE app_id = ?").run(OTHER);
  await ends.endExpiredAccess(db);
  assert.ok(db.prepare('SELECT 1 FROM app_user_roles WHERE app_id = ? AND user_id = ?').get(OTHER, staff));
  db.prepare('DELETE FROM scim_group_members WHERE group_id = ?').run(g);
  await reconcileGroupAccess(db);
  assert.ok(!db.prepare('SELECT 1 FROM app_user_roles WHERE app_id = ? AND user_id = ?').get(OTHER, staff), 'leaving the group ends it');
});

test('an app may mail its own guests and no other app\'s', async () => {
  const { enqueueEmail } = await import('../server/services/emailQueue.js');
  const m = (appId) => () => enqueueEmail({ appId, to: 'nina@client.test', subject: 's', text: 't' });
  assert.doesNotThrow(m(PORTAL));
  assert.throws(m(OTHER), /not a platform user/);
});

test('turned off, guests are signed out and cannot sign in or be invited', async () => {
  const set = (policy) => call('/api/guest-access/policy', { method: 'PUT', headers: as('admin0'), body: { policy } });
  const { session } = await signIn('nina@client.test');
  assert.equal((await call('/guest/in-use')).json.in_use, true);
  assert.equal((await set('off')).status, 200);
  assert.match((await verify(session, 'portal')).headers.location, /\/login\?/);
  assert.equal((await call('/guest/in-use')).json.in_use, false);
  const n = db.prepare("SELECT COUNT(*) n FROM email_queue WHERE source = 'guest-code'").get().n;
  await call('/guest/code', { method: 'POST', form: { email: 'nina@client.test' } });
  assert.equal(db.prepare("SELECT COUNT(*) n FROM email_queue WHERE source = 'guest-code'").get().n, n);
  assert.equal((await invite('admin0', 'portal', { email: 'p@client.test', ends_at: inDays(5) })).status, 403);
  await set('platform_admins');
});

test('a platform admin sees every guest and can make one a member', async () => {
  const l = await call('/api/guest-access', { headers: as('admin0') });
  assert.equal(l.status, 200);
  const nina = l.json.guests.find((g) => g.email === 'nina@client.test');
  assert.equal(nina.apps[0].slug, 'portal');
  assert.equal((await call('/api/guest-access', { headers: as('olga') })).status, 403);
  const { session } = await signIn('nina@client.test');
  const r = await call(`/api/guest-access/guests/${nina.id}/make-member`, { method: 'POST', headers: as('admin0'), body: {} });
  assert.equal(r.status, 200, r.body);
  assert.equal(db.prepare('SELECT kind FROM users WHERE id = ?').get(nina.id).kind, 'human');
  assert.match((await verify(session, 'portal')).headers.location, /\/login\?/, 'the guest session is over');
  assert.ok(ends.accessEnd(db, PORTAL, nina.id), 'the date stays');
});
