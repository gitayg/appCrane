import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// Maintenance mode, messages to an app's users and uptime history (v2.213.0).
const ROOT = mkdtempSync(join(tmpdir(), 'crane-maint-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.CRANE_DOMAIN = 'crane.test.local';
process.env.LOG_LEVEL = 'silent';

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
const M = await import('../server/services/maintenance.js');
const U = await import('../server/services/uptime.js');
const A = await import('../server/services/appMessages.js');
const { generateCaddyfile } = await import('../server/services/caddy.js');
const { wakeToken } = await import('../server/services/sleepPolicy.js');
const { callTool } = await import('../server/services/mcpTools.js');

const user = (name, role = 'user', kind = 'human') => {
  const key = generateApiKey('dhk_user');
  const id = Number(db.prepare('INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES (?,?,?,?,1,?)').run(name, `${name}@t.test`, role, hashApiKey(key), kind).lastInsertRowid);
  db.prepare("INSERT INTO identity_sessions (user_id, token_hash, expires_at) VALUES (?, ?, datetime('now', '+1 day'))").run(id, hashApiKey(`tok-${name}`));
  return { id, key, name, row: () => db.prepare('SELECT * FROM users WHERE id = ?').get(id) };
};
const owner = user('owner'), admin = user('appadmin'), member = user('member'), outsider = user('outsider'), root = user('root', 'platform_admin');
let slot = 700;
function mkApp(slug, extra = {}) {
  const id = Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type,auth_mode) VALUES (?,?,?,'managed','authenticated')").run(`App ${slug}`, slug, slot++).lastInsertRowid);
  for (const [k, v] of Object.entries(extra)) db.prepare(`UPDATE apps SET ${k} = ? WHERE id = ?`).run(v, id);
  for (const [u, r] of [[owner, 'owner'], [admin, 'admin'], [member, 'user']]) db.prepare('INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,?)').run(id, u.id, r);
  for (const env of ['production', 'sandbox']) db.prepare("INSERT INTO deployments (app_id, env, version, status) VALUES (?, ?, '1', 'live')").run(id, env);
  return db.prepare('SELECT * FROM apps WHERE id = ?').get(id);
}

const api = express();
api.use(express.json());
api.all('/api/_maintenance/:target', M.maintenanceRoute);
api.use('/api/identity', (await import('../server/routes/identity.js')).default);
api.use('/api', (await import('../server/routes/appNotices.js')).default);
api.use((await import('../server/utils/errors.js')).errorHandler);
const srv = api.listen(0);
const BASE = `http://127.0.0.1:${srv.address().port}`;
after(() => { srv.close(); rmSync(ROOT, { recursive: true, force: true }); });
beforeEach(() => { for (const t of ['email_queue', 'app_maintenance', 'app_messages', 'app_uptime_days', 'app_outages', 'app_visits', 'deployments', 'app_user_roles', 'apps']) db.prepare(`DELETE FROM ${t}`).run(); });

const verify = (who, app, { env = 'production', accept = 'text/html', method = 'GET', forwarded = true } = {}) => {
  const prefix = `/${app.slug}${env === 'sandbox' ? '-sandbox' : ''}`;
  return fetch(`${BASE}/api/identity/verify?app=${app.slug}&prefix=${prefix}`, { redirect: 'manual', headers: { Accept: accept, ...(who ? { Authorization: `Bearer tok-${who.name}` } : {}), ...(forwarded ? { 'x-forwarded-uri': `${prefix}/x`, 'x-forwarded-method': method } : {}) } });
};
const call = async (who, method, path, body) => {
  const r = await fetch(`${BASE}/api/apps/${path}`, { method, headers: { 'X-API-Key': who.key, 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
  return { status: r.status, json: await r.json() };
};

test('in maintenance a member gets the page, owners, app admins and platform admins the app, in that environment only', async () => {
  const app = mkApp('orders');
  assert.equal((await verify(member, app)).status, 200);
  await M.setMaintenance(db, app, owner, 'production', { on: true, message: 'New <b>database</b>\nBack soon', minutes: 30 });
  const r = await verify(member, app);
  const html = await r.text();
  assert.equal(r.status, 503);
  assert.match(r.headers.get('content-type'), /text\/html/);
  assert.equal(r.headers.get('cache-control'), 'no-store');
  assert.ok(Number(r.headers.get('retry-after')) > 60);
  assert.match(html, /App orders is down for maintenance/);
  assert.match(html, /New &lt;b&gt;database&lt;\/b&gt;/);
  assert.match(html, /about 30 minutes/);
  assert.equal(r.headers.get('x-frame-options'), null, 'the dashboard shows it in the app frame');
  for (const who of [owner, admin, root]) assert.equal((await verify(who, app)).status, 200, who.name);
  assert.equal((await verify(member, app, { env: 'sandbox' })).status, 200);
  assert.equal((await verify(member, app, { forwarded: false })).status, 200, 'a sign-in check that is not a page request is unchanged');
  // Somebody without access, or signed out, learns nothing about it.
  assert.doesNotMatch(await (await verify(outsider, app)).text(), /maintenance|database/i);
  assert.doesNotMatch(await (await verify(null, app)).text(), /maintenance|database/i);
  await M.setMaintenance(db, app, owner, 'production', { on: false });
  assert.equal((await verify(member, app)).status, 200);
});

test('a program gets JSON, and a wrong value is refused', async () => {
  const app = mkApp('json');
  await M.setMaintenance(db, app, owner, 'production', { on: true });
  for (const o of [{ accept: 'application/json' }, { method: 'POST' }]) {
    const r = await verify(member, app, o);
    assert.equal(r.status, 503);
    assert.equal((await r.json()).error.code, 'MAINTENANCE');
  }
  const put = (body, env = 'production') => call(owner, 'PUT', `json/maintenance/${env}`, body);
  for (const b of [{}, { on: 'yes' }, { on: true, minutes: 0 }, { on: true, minutes: 1.5 }, { on: true, message: 'x'.repeat(501) }]) assert.equal((await put(b)).status, 400, JSON.stringify(b));
  assert.equal((await put({ on: true }, 'staging')).status, 400);
  const kept = db.prepare('SELECT started_at FROM app_maintenance').get().started_at;
  assert.equal((await put({ on: true, message: 'Changed' })).json.maintenance.production.message, 'Changed');
  assert.equal(db.prepare('SELECT started_at FROM app_maintenance').get().started_at, kept);
});

test('only the owner and platform admins manage these; anybody with access reads the message', async () => {
  mkApp('gate');
  const paths = [['GET', 'maintenance'], ['PUT', 'maintenance/production', { on: true }], ['GET', 'messages'], ['POST', 'messages', { body: 'x' }], ['DELETE', 'messages/current'], ['GET', 'uptime']];
  for (const who of [member, admin, outsider]) for (const [m, p, b] of paths) assert.equal((await call(who, m, `gate/${p}`, b)).status, 403, `${who.name} ${m} ${p}`);
  for (const who of [owner, root]) for (const [m, p, b] of paths) assert.ok((await call(who, m, `gate/${p}`, b)).status < 300, `${who.name} ${m} ${p}`);
  assert.equal((await call(member, 'GET', 'gate/message')).status, 200);
  assert.equal((await call(outsider, 'GET', 'gate/message')).status, 403);
  for (const [tool, args] of [['appcrane_get_uptime', {}], ['appcrane_set_maintenance', { env: 'sandbox', on: true }], ['appcrane_message_users', { message: 'x' }]]) {
    await assert.rejects(callTool(admin.row(), tool, { slug: 'gate', ...args }), undefined, tool);
    await callTool(owner.row(), tool, { slug: 'gate', ...args });
  }
});

test('Caddy sends the routes without sign-in to the page, and only those, only while it is on', () => {
  const token = wakeToken(db);
  const headless = mkApp('hl', { auth_mode: 'headless' });
  const hook = mkApp('hook', { auth_bypass_paths: JSON.stringify(['/in']) });
  const domain = mkApp('dom', { domain: 'dom.example.test' });
  const plain = mkApp('plain');
  const before = generateCaddyfile();
  assert.ok(!before.includes('_maintenance'));
  const set = (a, env) => db.prepare("INSERT INTO app_maintenance (app_id, env, started_at) VALUES (?, ?, '2026-12-28 09:00:00')").run(a.id, env);
  for (const a of [headless, hook, domain, plain]) set(a, 'production');
  const text = generateCaddyfile();
  const block = (start) => { const i = text.indexOf(start); assert.ok(i >= 0, start); return text.slice(i, text.indexOf('\n    }', i)); };
  for (const [start, slug] of [['    handle /hl* {', 'hl'], ['    handle /hook/in* {', 'hook']]) {
    const b = block(start);
    assert.ok(b.includes(`rewrite * /api/_maintenance/${slug}\n`) && b.includes(token), b);
    assert.ok(!/log_name|forward_auth/.test(b), 'not a visit, no sign-in');
    assert.equal(b.match(/reverse_proxy/g).length, 1, 'nothing goes to the app');
  }
  const site = text.slice(text.indexOf('dom.example.test'));
  assert.ok(site.includes('rewrite * /api/_maintenance/dom\n'));
  assert.ok(!text.includes('_maintenance/plain') && block('    handle /plain* {').includes('forward_auth'), 'sign-in answers for the rest');
  assert.ok(!text.includes('_maintenance/hl-sandbox'));
  db.prepare('DELETE FROM app_maintenance').run();
  assert.equal(generateCaddyfile(), before);
  // Per-app origins: the same routes on the app's own host.
  db.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('app_isolation_domain', 'apps.test.local')").run();
  const isoBefore = generateCaddyfile();
  set(headless, 'production'); set(hook, 'sandbox');
  const iso = generateCaddyfile();
  assert.ok(iso.includes('_maintenance/hl\n') && iso.includes('_maintenance/hook-sandbox\n') && !iso.includes('_maintenance/hook\n'));
  const count = (t, a) => t.split(`127.0.0.1:${a}`).length;
  assert.notEqual(count(iso, ''), 0);
  db.prepare('DELETE FROM app_maintenance').run();
  assert.equal(generateCaddyfile(), isoBefore);
  db.prepare("DELETE FROM settings WHERE key = 'app_isolation_domain'").run();
});

test('the page for those routes names the app only to Caddy', async () => {
  const app = mkApp('secretapp');
  db.prepare("INSERT INTO app_maintenance (app_id, env, message, started_at) VALUES (?, 'sandbox', 'Hush', '2026-12-28 09:00:00')").run(app.id);
  const get = (t, h = {}) => fetch(`${BASE}/api/_maintenance/${t}`, { headers: { Accept: 'text/html', ...h } });
  for (const h of [{}, { 'X-AppCrane-Wake': 'wrong' }]) {
    const r = await get('secretapp-sandbox', h);
    assert.equal(r.status, 503);
    assert.doesNotMatch(await r.text(), /secretapp|Hush/i);
  }
  assert.match(await (await get('secretapp-sandbox', { 'X-AppCrane-Wake': wakeToken(db) })).text(), /App secretapp[\s\S]*Hush/);
  assert.doesNotMatch(await (await get('secretapp', { 'X-AppCrane-Wake': wakeToken(db) })).text(), /Hush/);
});

test('uptime: up, down, planned and asleep are kept apart, and an outage opens and closes', () => {
  const app = mkApp('up');
  const c = { app_id: app.id, env: 'production', interval_sec: 30 };
  const T = Date.parse('2026-12-28T10:00:00Z');
  for (let i = 0; i < 97; i++) U.noteCheck(c, 'up', { now: T + i * 30_000 });
  for (let i = 1; i <= 3; i++) U.noteCheck(c, 'down', { now: T + 3_600_000 + i * 30_000, isDown: i >= 3, fails: i });
  let v = U.uptimeView(db, app, T + 3_700_000).production;
  assert.equal(v.uptime.d1, 97);
  assert.equal(v.uptime.d90, 97);
  assert.equal(v.outages.length, 1);
  assert.equal(v.outages[0].started_at, '2026-12-28 11:00:30', 'from the first failed check');
  assert.equal(v.outages[0].ended_at, null);
  U.noteCheck(c, 'up', { now: T + 3_900_000 });
  U.noteCheck(c, 'asleep', { now: T + 4_000_000 });
  db.prepare("INSERT INTO app_maintenance (app_id, env, started_at) VALUES (?, 'production', '2026-12-28 12:00:00')").run(app.id);
  U.noteCheck(c, 'down', { now: T + 7_200_000, isDown: true, fails: 9 });
  v = U.uptimeView(db, app, T + 7_300_000).production;
  assert.equal(v.outages.length, 1, 'maintenance is no outage');
  assert.ok(v.outages[0].seconds > 200);
  const day = v.days.at(-1);
  assert.deepEqual([day.up_sec, day.down_sec, day.planned_sec, day.asleep_sec], [98 * 30, 90, 30, 30]);
  assert.equal(v.days.length, 90);
  assert.equal(v.days[0].percent, null, 'not measured is not 100%');
  assert.equal(U.uptimeView(db, app, T).sandbox.uptime.d90, null);
  assert.equal(U.percent(99_999, 1), 99.99, 'never rounded up to 100');
});

test('a message is shown until it ends, one at a time, and mailed only to people who use the app', () => {
  const app = mkApp('msg', { visibility: 'public' });
  const NOW = Date.parse('2026-12-28T10:00:00Z');
  const bot = user('bot', 'user', 'agent'), expired = user('expired'), visitor = user('visitor'), oldVisitor = user('oldvisitor'), blocked = user('blocked');
  const role = (u, r) => db.prepare('INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,?)').run(app.id, u.id, r);
  role(bot, 'user'); role(expired, 'user'); role(blocked, 'none');
  db.prepare("INSERT INTO app_access_ends (app_id, user_id, ends_at) VALUES (?, ?, '2026-12-01 00:00:00')").run(app.id, expired.id);
  for (const [u, day] of [[visitor, '2026-12-20'], [blocked, '2026-12-20'], [expired, '2026-12-20'], [oldVisitor, '2026-10-01']]) db.prepare('INSERT INTO app_visits (app_id, user_id, day) VALUES (?, ?, ?)').run(app.id, u.id, day);
  assert.deepEqual(A.messageRecipients(db, app, NOW).map((r) => r.name).sort(), ['appadmin', 'member', 'owner', 'visitor']);

  A.sendMessage(db, app, owner.row(), { body: 'First', hours: 4 }, NOW);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM email_queue').get().n, 0, 'no mail unless asked');
  const r = A.sendMessage(db, app, owner.row(), { body: 'Costs need <receipts>', hours: 4, email: true }, NOW + 1000);
  assert.equal(r.mailed, 4);
  assert.equal(A.currentMessage(db, app, NOW + 2000).body, 'Costs need <receipts>');
  assert.equal(A.currentMessage(db, app, NOW + 5 * 3_600_000), null);
  const m = db.prepare("SELECT * FROM email_queue WHERE to_email = 'member@t.test'").get();
  assert.match(m.body_text, /Costs need <receipts>/);
  assert.match(m.body_html, /Costs need &lt;receipts&gt;/);
  assert.match(m.body_html, /You get this because you use App msg/);
  assert.equal(m.reply_to, 'owner@t.test');
  assert.equal(JSON.stringify(A.currentMessage(db, app, NOW + 2000)).includes('@'), false, 'members see no address');

  A.sendMessage(db, app, owner.row(), { body: 'b', email: true }, NOW + 3000); A.sendMessage(db, app, owner.row(), { body: 'c', email: true }, NOW + 4000);
  assert.throws(() => A.sendMessage(db, app, owner.row(), { body: 'd', email: true }, NOW + 5000), /3 times/);
  A.sendMessage(db, app, owner.row(), { body: 'e' }, NOW + 6000);
  assert.equal(A.endMessage(db, app, NOW + 7000), true);
  assert.equal(A.currentMessage(db, app, NOW + 8000), null);
  for (const b of [{ body: ' ' }, { body: 'x'.repeat(1001) }, { body: 'x', hours: 0 }, { body: 'x', hours: 721 }, { body: 'x', email: 'yes' }]) assert.throws(() => A.sendMessage(db, app, owner.row(), b, NOW), undefined, JSON.stringify(b));
});
