import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import express from 'express';

// Favorite apps (migration 346): a per-user star, set only on an app the caller
// may open, reported per caller in GET /api/apps, and gone with the app.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-favorites-'));
process.env.ENCRYPTION_KEY = 'f'.repeat(64);
process.env.CRANE_DOMAIN = 'crane.test.local';
process.env.LOG_LEVEL = 'error';

const { initDb, getDb } = await import('../server/db.js');
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
initDb();
const db = getDb();

function user(name) {
  const key = generateApiKey('dhk_user');
  const id = db.prepare(
    "INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES (?,?,'user',?,1,'human')"
  ).run(name, `${name}@t.test`, hashApiKey(key)).lastInsertRowid;
  return { id, key };
}
const alice = user('alice');
const bob = user('bob');

const appId = (slug, slot) =>
  db.prepare("INSERT INTO apps (name,slug,slot,source_type) VALUES (?,?,?,'managed')").run(slug, slug, slot).lastInsertRowid;
const shared = appId('fav-shared', 1);
const alicesOnly = appId('fav-alice', 2);
for (const [app, u] of [[shared, alice], [shared, bob], [alicesOnly, alice]]) {
  db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'user')").run(app, u.id);
}

const appsRoutes = (await import('../server/routes/apps.js')).default;
const { errorHandler } = await import('../server/utils/errors.js');
const api = express();
api.use(express.json());
api.use('/api/apps', appsRoutes);
api.use(errorHandler);
const server = await new Promise((resolve) => { const s = api.listen(0, '127.0.0.1', () => resolve(s)); });
const BASE = `http://127.0.0.1:${server.address().port}`;
after(async () => {
  const { stopHealthChecker } = await import('../server/services/healthChecker.js');
  stopHealthChecker();
  server.closeAllConnections?.();
  server.unref();
  server.close();
});

async function req(who, method, path) {
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers: { 'Content-Type': 'application/json', 'X-API-Key': who.key },
    ...(method === 'PUT' ? { body: '{}' } : {}),
  });
  return { status: res.status, body: await res.json() };
}
async function favoritesOf(who) {
  const r = await req(who, 'GET', '/api/apps');
  assert.equal(r.status, 200, JSON.stringify(r.body));
  return Object.fromEntries(r.body.apps.map(a => [a.slug, a.favorite]));
}

test('every app in the list says whether this caller starred it; nothing is starred at first', async () => {
  assert.deepEqual(await favoritesOf(alice), { 'fav-shared': false, 'fav-alice': false });
});

test('a star is per user: alice starring an app does not star it for bob', async () => {
  const r = await req(alice, 'PUT', '/api/apps/fav-shared/favorite');
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.deepEqual(r.body, { slug: 'fav-shared', favorite: true });
  assert.equal((await favoritesOf(alice))['fav-shared'], true);
  assert.equal((await favoritesOf(bob))['fav-shared'], false);
});

test('starring twice is harmless and unstarring removes it', async () => {
  assert.equal((await req(alice, 'PUT', '/api/apps/fav-shared/favorite')).status, 200);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM user_app_favorites WHERE user_id = ?').get(alice.id).n, 1);
  const r = await req(alice, 'DELETE', '/api/apps/fav-shared/favorite');
  assert.equal(r.status, 200);
  assert.equal(r.body.favorite, false);
  assert.equal((await favoritesOf(alice))['fav-shared'], false);
});

test('an app the caller is not assigned to cannot be starred', async () => {
  const r = await req(bob, 'PUT', '/api/apps/fav-alice/favorite');
  assert.equal(r.status, 403, JSON.stringify(r.body));
  assert.equal(db.prepare('SELECT COUNT(*) n FROM user_app_favorites WHERE user_id = ?').get(bob.id).n, 0);
  assert.equal((await req(bob, 'PUT', '/api/apps/no-such-app/favorite')).status, 404);
});

test('deleting the app removes its stars', async () => {
  assert.equal((await req(alice, 'PUT', '/api/apps/fav-alice/favorite')).status, 200);
  db.prepare('DELETE FROM apps WHERE id = ?').run(alicesOnly);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM user_app_favorites WHERE app_id = ?').get(alicesOnly).n, 0);
});
