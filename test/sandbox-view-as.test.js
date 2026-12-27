import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import express from 'express';

// Open an app's sandbox as another person (services/sandboxViewAs.js).
process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-vas-'));
process.env.ENCRYPTION_KEY = 'c'.repeat(64);
process.env.CRANE_DOMAIN = 'crane.test.local';

const { initDb, getDb } = await import('../server/db.js');
const { encrypt, hashApiKey } = await import('../server/services/encryption.js');
initDb();
const db = getDb();
const { identitySecretFor } = await import('../server/services/identitySignature.js');
const { verifyIdentity } = await import('../packages/tenant/index.js');
const { verifyPassedIdentity } = await import('../server/services/passedIdentity.js');
const { verifyForwardedIdentity } = await import('../server/services/appAudit/identity.js');
const { SANDBOX_TENANT } = await import('../server/services/sandboxDb.js');
const { errorHandler } = await import('../server/utils/errors.js');

const mkUser = (name, role = 'user', kind = 'human') => {
  const id = Number(db.prepare('INSERT INTO users (name,email,role,active,kind) VALUES (?,?,?,1,?)').run(name, `${name.toLowerCase()}@acme.test`, role, kind).lastInsertRowid);
  db.prepare("INSERT INTO identity_sessions (user_id, token_hash, scope, expires_at) VALUES (?,?,'platform',datetime('now','+1 day'))").run(id, hashApiKey(`tok-${name}`));
  return id;
};
let slot = 0;
const mkApp = (slug) => Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type,auth_mode,visibility) VALUES (?,?,?,'managed','forward_auth','private')").run(slug, slug, ++slot).lastInsertRowid);
const role = (app, user, r) => db.prepare('INSERT OR REPLACE INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,?)').run(app, user, r);

const APP = mkApp('orders'); const OTHER = mkApp('other');
const olga = mkUser('Olga'); const mia = mkUser('Mia'); const adam = mkUser('Adam'); const zed = mkUser('Zed'); const root = mkUser('Root', 'platform_admin');
role(APP, olga, 'owner'); role(APP, mia, 'user'); role(APP, adam, 'admin'); role(OTHER, olga, 'owner'); role(OTHER, mia, 'user');

const api = express();
api.use(express.json());
api.use('/api/identity', (await import('../server/routes/identity.js')).default);
api.use('/api', (await import('../server/routes/sandboxViewAs.js')).default);
api.use(errorHandler);
const server = await new Promise((r) => { const s = api.listen(0, '127.0.0.1', () => r(s)); });
after(() => { server.closeAllConnections?.(); server.close(); });
const BASE = `http://127.0.0.1:${server.address().port}`;

const call = async (method, who, person, slug = 'orders') => {
  const r = await fetch(`${BASE}/api/apps/${slug}/sandbox-view-as`, { method, headers: { Authorization: `Bearer tok-${who}`, 'content-type': 'application/json' }, ...(person !== undefined && { body: JSON.stringify({ person }) }) });
  return { status: r.status, body: await r.json() };
};
const open = async (who, { slug = 'orders', env = 'sandbox', method = 'GET', headers = {}, uri = '/' } = {}) => {
  const mount = env === 'sandbox' ? `/${slug}-sandbox` : `/${slug}`;
  const r = await fetch(`${BASE}/api/identity/verify?app=${slug}&prefix=${mount}`, { redirect: 'manual', headers: { Authorization: `Bearer tok-${who}`, 'x-forwarded-uri': mount + uri, 'x-forwarded-method': method, ...headers } });
  const h = Object.fromEntries([...r.headers].filter(([k]) => k.startsWith('x-appcrane-')));
  return { status: r.status, h, body: await r.json().catch(() => null) };
};

test('only the app owner and platform admins may start it, and only as somebody who can open the app', async () => {
  for (const who of ['Mia', 'Adam', 'Zed']) assert.equal((await call('POST', who, 'sample')).status, 403, who);
  assert.equal((await call('POST', 'Olga', zed)).status, 404);
  assert.equal((await call('POST', 'Olga', olga)).status, 400);
  assert.equal((await call('POST', 'Olga', 'nobody')).status, 400);
  const s = await call('GET', 'Olga');
  assert.equal(s.body.active, null);
  assert.deepEqual(s.body.people.map((p) => p.name), ['Adam', 'Mia', 'Olga']);
  assert.equal((await call('POST', 'Root', 'sample')).status, 200);
  await call('DELETE', 'Root');
});

test('the sandbox is told about the other person; production and other apps are not', async () => {
  const r = await call('POST', 'Olga', mia);
  assert.equal(r.status, 200);
  assert.equal(r.body.active.person.name, 'Mia');
  const s = await open('Olga');
  assert.equal(s.h['x-appcrane-user-email'], 'mia@acme.test');
  assert.equal(s.h['x-appcrane-app-role'], 'user');
  assert.equal(s.h['x-appcrane-is-admin'], '0');
  assert.equal(s.body.user.email, 'mia@acme.test');
  for (const o of [{ env: 'production' }, { slug: 'other' }]) assert.equal((await open('Olga', o)).h['x-appcrane-user-email'], 'olga@acme.test');
  // Somebody else's sign-in is untouched, and so is the owner's own API access.
  assert.equal((await open('Adam')).h['x-appcrane-user-email'], 'adam@acme.test');
});

test('the signature says who it really is, and AppCrane counts the real person', async () => {
  const { h } = await open('Olga');
  assert.equal(h['x-appcrane-auth-via'], `view-as:${olga}`);
  assert.equal(h['x-appcrane-identity-sig'], undefined, 'v1 does not cover Auth-Via');
  const who = verifyIdentity(h, { secret: identitySecretFor(db, APP, 'sandbox'), requireV3: true });
  assert.equal(who.userId, String(mia));
  assert.equal(who.authVia, `view-as:${olga}`);
  const passed = verifyPassedIdentity(db, APP, h, { envs: ['sandbox'] });
  assert.equal(passed.userId, String(olga));
  assert.equal(passed.email, 'olga@acme.test');
  assert.equal(verifyForwardedIdentity(db, APP, h).userId, olga);
  // Dropping the header, or the newer signatures, passes nothing on as Mia.
  const { 'x-appcrane-auth-via': _v, ...noVia } = h;
  assert.equal(verifyPassedIdentity(db, APP, noVia, { envs: ['sandbox'] }), false);
  const { 'x-appcrane-identity-sig-v3': _3, 'x-appcrane-identity-sig-v2': _2, ...noSigs } = h;
  assert.ok(!verifyPassedIdentity(db, APP, noSigs, { envs: ['sandbox'] }));
  assert.equal(db.prepare('SELECT COUNT(*) n FROM app_visits WHERE user_id = ?').get(mia).n, 0);
  assert.ok(db.prepare('SELECT COUNT(*) n FROM app_visits WHERE user_id = ?').get(olga).n > 0);
});

test('changes are off while the sandbox may be on production data', async () => {
  assert.equal((await open('Olga', { method: 'POST' })).status, 200);
  const env = (e, v) => db.prepare("INSERT INTO env_vars (app_id, env, key, value_encrypted) VALUES (?,?,'DATABASE_URL',?)").run(APP, e, encrypt(v));
  env('sandbox', 'postgres://u:p@db/one'); env('production', 'postgres://u:p@db/one');
  assert.match((await call('GET', 'Olga')).body.view_only, /same database address/);
  const no = await open('Olga', { method: 'POST' });
  assert.equal(no.status, 403);
  assert.equal(no.body.error.code, 'VIEW_AS_READ_ONLY');
  assert.equal((await open('Olga', { headers: { 'sec-websocket-key': 'x' } })).status, 403);
  assert.equal((await open('Olga')).status, 200);
  assert.equal((await open('Olga', { env: 'production', method: 'POST' })).status, 200);
  db.prepare("DELETE FROM env_vars WHERE app_id = ? AND env = 'sandbox'").run(APP);
  assert.equal((await open('Olga', { method: 'POST' })).status, 200);
});

test('a managed database: separate when the sandbox has its own', async () => {
  const { sharedDataReason } = await import('../server/services/sandboxViewAs.js');
  const id = mkApp('dbapp'); const app = () => db.prepare('SELECT * FROM apps WHERE id = ?').get(id);
  const cols = db.prepare("SELECT name, type, \"notnull\" nn, dflt_value d FROM pragma_table_info('managed_databases')").all().filter((c) => c.nn && c.d === null && !['id', 'app_id', 'tenant', 'engine'].includes(c.name));
  const add = (tenant) => db.prepare(`INSERT INTO managed_databases (app_id, tenant, engine${cols.map((c) => ',' + c.name).join('')}) VALUES (?,?,'postgres'${cols.map(() => ',?').join('')})`).run(id, tenant, ...cols.map((c) => (c.type === 'INTEGER' ? 1 : `${c.name}_${tenant.slice(0, 1) || 'p'}`)));
  assert.equal(sharedDataReason(db, app()), null);
  add('');
  assert.match(sharedDataReason(db, app()), /production's database/);
  add(SANDBOX_TENANT);
  assert.equal(sharedDataReason(db, app()), null);
});

test('it ends: stopped, expired, the person lost access, or the owner is no longer one', async () => {
  const is = async (email) => assert.equal((await open('Olga')).h['x-appcrane-user-email'], email);
  await is('mia@acme.test');
  role(APP, mia, 'none'); await is('olga@acme.test'); role(APP, mia, 'user'); await is('mia@acme.test');
  role(APP, olga, 'user'); await is('olga@acme.test'); role(APP, olga, 'owner');
  db.prepare("UPDATE sandbox_view_as SET expires_at = datetime('now','-1 minute')").run(); await is('olga@acme.test');
  await call('POST', 'Olga', 'sample');
  const s = await open('Olga');
  assert.equal(s.h['x-appcrane-user-email'], 'sam.sample@example.invalid');
  assert.equal(s.h['x-appcrane-app-role'], 'user');
  assert.equal((await call('DELETE', 'Olga')).body.active, null); await is('olga@acme.test');
  const a = db.prepare("SELECT action FROM audit_log WHERE action LIKE 'sandbox-view-as%'").all().map((r) => r.action);
  assert.ok(a.includes('sandbox-view-as-start') && a.includes('sandbox-view-as-stop'));
});

test('an app-host session follows the platform session it came from', async () => {
  await call('POST', 'Olga', mia);
  db.prepare("INSERT INTO identity_sessions (user_id, token_hash, scope, app_id, app_env, parent_token_hash, expires_at) VALUES (?,?,'app',?,'sandbox',?,datetime('now','+1 day'))").run(olga, hashApiKey('host-tok'), APP, hashApiKey('tok-Olga'));
  const r = await fetch(`${BASE}/api/identity/verify?app=orders&host=isolated&env=sandbox`, { headers: { Authorization: 'Bearer host-tok', 'x-forwarded-uri': '/', 'x-forwarded-method': 'GET' } });
  assert.equal(r.headers.get('x-appcrane-user-email'), 'mia@acme.test');
});
