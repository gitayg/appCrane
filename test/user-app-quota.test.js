import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import express from 'express';

// v2.182.0. The per-person app quota (protected setting apps_per_user_limit,
// services/appLimit.js): on an install anyone can sign up to, one person may hold
// at most N apps, counted as the apps they created or own. 0 or unset is no
// quota; platform admins are not counted. Refused with 403 USER_APP_LIMIT through
// POST /api/apps and appcrane_create_app alike, and shown on GET /api/auth/me.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-user-quota-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'f'.repeat(64);
process.env.CRANE_DOMAIN = 'crane.test.local';
process.env.LOG_LEVEL = 'error';

const { initDb, getDb } = await import('../server/db.js');
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
initDb();
const db = getDb();
const limit = await import('../server/services/appLimit.js');
const appsRoutes = (await import('../server/routes/apps.js')).default;
const authRoutes = (await import('../server/routes/auth.js')).default;
const { SPEC } = await import('../server/routes/protectedSettings.js');
const { errorHandler } = await import('../server/utils/errors.js');
const { callTool } = await import('../server/services/mcpTools.js');

function addUser(name, role) {
  const key = generateApiKey(role === 'platform_admin' ? 'dhk_admin' : 'dhk_user');
  const id = db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES (?,?,?,?,1,'human')")
    .run(name, `${name}@t.test`, role, hashApiKey(key)).lastInsertRowid;
  return { key, user: db.prepare('SELECT * FROM users WHERE id = ?').get(id) };
}
const alice = addUser('alice', 'user');
const bob = addUser('bob', 'user');
const admin = addUser('root', 'platform_admin');
db.prepare(`INSERT INTO role_permissions (permission, role, granted) VALUES ('platform.create_app', 'user', 1)
  ON CONFLICT(permission, role) DO UPDATE SET granted = 1`).run();

const api = express();
api.use(express.json());
api.use('/api/apps', appsRoutes);
api.use('/api/auth', authRoutes);
api.use(errorHandler);
const server = await new Promise((r) => { const s = api.listen(0, '127.0.0.1', () => r(s)); });
const BASE = `http://127.0.0.1:${server.address().port}`;
after(async () => {
  const { stopHealthChecker } = await import('../server/services/healthChecker.js');
  stopHealthChecker();
  server.closeAllConnections?.();
  server.close();
  limit._setAppLimitForTests(null);
  rmSync(ROOT, { recursive: true, force: true });
});

async function req(key, method, path, body) {
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers: { 'Content-Type': 'application/json', 'X-API-Key': key },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  return { status: res.status, body: await res.json() };
}
const create = (who, slug) => req(who.key, 'POST', '/api/apps', { name: slug, slug, github_url: `https://github.com/example-owner/${slug}` });
const setQuota = (v) => db.prepare(`INSERT INTO settings (key, value) VALUES ('apps_per_user_limit', ?)
  ON CONFLICT(key) DO UPDATE SET value = excluded.value`).run(String(v));

beforeEach(() => {
  limit._setAppLimitForTests({ source: 'licence', limit: null });
  db.prepare("DELETE FROM settings WHERE key = 'apps_per_user_limit'").run();
  db.prepare('DELETE FROM apps').run();
});

test('with no quota set, a person may create as many apps as the server allows', async () => {
  for (let i = 1; i <= 4; i++) assert.equal((await create(alice, `free-${i}`)).status, 201);
});

test('a quota of 2 refuses the third app with 403 USER_APP_LIMIT; another person is not affected', async () => {
  setQuota(2);
  assert.equal((await create(alice, 'a-1')).status, 201);
  assert.equal((await create(alice, 'a-2')).status, 201);
  const third = await create(alice, 'a-3');
  assert.equal(third.status, 403);
  assert.equal(third.body.code ?? third.body.error?.code, 'USER_APP_LIMIT', JSON.stringify(third.body));
  assert.match(JSON.stringify(third.body), /2 apps, and this server allows 2 per person/);
  assert.equal(db.prepare("SELECT COUNT(*) n FROM apps WHERE slug = 'a-3'").get().n, 0, 'nothing was inserted');
  assert.equal((await create(bob, 'b-1')).status, 201);
});

test('the MCP tool is refused the same way', async () => {
  setQuota(1);
  assert.equal((await create(alice, 'm-1')).status, 201);
  await assert.rejects(
    callTool(alice.user, 'appcrane_create_app', { name: 'm-2', slug: 'm-2', github_url: 'https://github.com/example-owner/m-2' }),
    (e) => /per person/.test(e.message),
  );
});

test('an app the person owns but did not create counts; deleting one frees a slot', async () => {
  setQuota(1);
  const slot = db.prepare('SELECT COALESCE(MAX(slot), 100) + 1 AS s FROM apps').get().s;
  const id = db.prepare("INSERT INTO apps (name,slug,slot,source_type,github_url,branch,created_by) VALUES ('given','given',?,'github','https://github.com/example-owner/g','main',?)")
    .run(slot, admin.user.id).lastInsertRowid;
  db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(id, alice.user.id);
  assert.equal((await create(alice, 'o-1')).status, 403);
  db.prepare('DELETE FROM apps WHERE id = ?').run(id);
  assert.equal((await create(alice, 'o-1')).status, 201);
});

test('platform admins are not counted against the quota', async () => {
  setQuota(1);
  assert.equal((await create(admin, 'p-1')).status, 201);
  assert.equal((await create(admin, 'p-2')).status, 201);
});

test('GET /api/auth/me shows the quota', async () => {
  setQuota(3);
  await create(alice, 'q-1');
  const me = await req(alice.key, 'GET', '/api/auth/me');
  assert.deepEqual(me.body.user.app_quota, { count: 1, limit: 3, at_limit: false });
  const adminMe = await req(admin.key, 'GET', '/api/auth/me');
  assert.equal(adminMe.body.user.app_quota.limit, null, 'no quota applies to a platform admin');
});

test('the setting is protected: 0 and a higher number weaken it, a lower number does not', () => {
  const s = SPEC.apps_per_user_limit;
  assert.ok(s, 'apps_per_user_limit is a protected setting');
  assert.equal(s.effective(null), 0);
  assert.equal(s.weakens(0, 5), false, 'turning a quota on is not weaker');
  assert.equal(s.weakens(5, 3), false);
  assert.equal(s.weakens(3, 5), true);
  assert.equal(s.weakens(5, 0), true, 'turning it off is weaker');
  assert.throws(() => s.parse(-1));
});
