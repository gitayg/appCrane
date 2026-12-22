import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import express from 'express';

// Image auto-patch runs over HTTP (routes/autoPatch.js): GET /api/image-patch
// (platform admin, every app) and the app's own runs in
// GET /api/apps/:slug/auto-patch (image_runs, the app's owner and platform admins).

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-image-api-'));
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.LOG_LEVEL = 'error';

const { initDb, getDb } = await import('../server/db.js');
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
const { errorHandler } = await import('../server/utils/errors.js');
initDb();
const db = getDb();

function mkUser(name, role = 'user') {
  const key = generateApiKey(role === 'platform_admin' ? 'dhk_admin' : 'dhk_user');
  const id = Number(db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES (?,?,?,?,1,'human')")
    .run(name, `${name}@t.test`, role, hashApiKey(key)).lastInsertRowid);
  return { id, key };
}
const admin = mkUser('admin', 'platform_admin');
const ownerA = mkUser('ownera');
const memberA = mkUser('membera');
const ownerB = mkUser('ownerb');
const mkApp = (slug, slot) => Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type,image_ref) VALUES (?,?,?,'image',?)").run(slug, slug, slot, `vendor/${slug}:1.0`).lastInsertRowid);
const appA = mkApp('img-a', 811);
const appB = mkApp('img-b', 812);
const role = db.prepare('INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,?)');
role.run(appA, ownerA.id, 'owner');
role.run(appA, memberA.id, 'user');
role.run(appB, ownerB.id, 'owner');

const run = db.prepare(`INSERT INTO image_patch_runs (app_id, advisory_key, advisories_json, advisory_kind, env, from_ref, from_image, to_ref, status, reason, method, fixed_json, remaining_json)
  VALUES (?, ?, ?, 'rce', 'production', ?, 'x@sha256:1', ?, ?, ?, ?, ?, ?)`);
const runA = Number(run.run(appA, 'ka', '["CVE-1","CVE-2"]', 'vendor/img-a:1.0', 'vendor/img-a:1.0 with curl 8.9', 'applied', '2 of 2 advisories are gone.', 'packages', '["CVE-1","CVE-2"]', '[]').lastInsertRowid);
const runB = Number(run.run(appB, 'kb', '["CVE-3"]', 'vendor/img-b:1.0', 'vendor/img-b:1.1', 'fallback', 'release check did not pass', null, null, null).lastInsertRowid);
run.run(appB, 'kc', '["CVE-4"]', 'vendor/img-b:1.0', null, 'ineligible', 'off', null, null, null);

const api = express();
api.use(express.json());
api.use('/api', (await import('../server/routes/autoPatch.js')).default);
api.use(errorHandler);
const server = await new Promise((r) => { const s = api.listen(0, '127.0.0.1', () => r(s)); });
const BASE = `http://127.0.0.1:${server.address().port}`;
after(() => { server.closeAllConnections?.(); server.unref(); server.close(); });
const get = async (path, who) => {
  const r = await fetch(`${BASE}${path}`, { headers: { 'X-API-Key': who.key } });
  return { status: r.status, body: await r.json().catch(() => null) };
};

test('platform admin: every app\'s runs, with method (tag or packages), from → to, advisories gone and remaining; ineligible left out', async () => {
  const r = await get('/api/image-patch', admin);
  assert.equal(r.status, 200);
  assert.deepEqual(r.body.recent.map((x) => x.id), [runB, runA]);
  const a = r.body.recent.find((x) => x.id === runA);
  assert.equal(a.slug, 'img-a');
  assert.equal(a.method, 'packages');
  assert.equal(a.to_ref, 'vendor/img-a:1.0 with curl 8.9');
  assert.deepEqual(a.advisories, ['CVE-1', 'CVE-2']);
  assert.deepEqual(a.fixed, ['CVE-1', 'CVE-2']);
  assert.deepEqual(a.remaining, []);
  const b = r.body.recent.find((x) => x.id === runB);
  assert.equal(b.method, 'tag', 'a run with no method recorded is a tag move');
  assert.equal(b.fixed, null);
});

test('a non-admin cannot list every app\'s image runs', async () => {
  assert.equal((await get('/api/image-patch', ownerA)).status, 403);
});

test('an app\'s owner sees that app\'s image runs and only those; a member is refused', async () => {
  const r = await get('/api/apps/img-a/auto-patch', ownerA);
  assert.equal(r.status, 200);
  assert.deepEqual(r.body.image_runs.map((x) => x.id), [runA]);
  assert.equal(r.body.image_runs[0].method, 'packages');
  const m = await get('/api/apps/img-a/auto-patch', memberA);
  assert.equal(m.status, 403);
  assert.equal(m.body.error.code, 'OWNER_ONLY');
  assert.equal(m.body.image_runs, undefined);
  const b = await get('/api/apps/img-b/auto-patch', ownerB);
  assert.deepEqual(b.body.image_runs.map((x) => x.id), [runB], 'the ineligible run is left out, as for dependency runs');
});

test('another app\'s user cannot see this app\'s image runs', async () => {
  const r = await get('/api/apps/img-a/auto-patch', ownerB);
  assert.ok([403, 404].includes(r.status), `status ${r.status}`);
  assert.equal(r.body?.image_runs, undefined);
});

test('a platform admin sees any app\'s image runs on its page', async () => {
  const r = await get('/api/apps/img-b/auto-patch', admin);
  assert.equal(r.status, 200);
  assert.deepEqual(r.body.image_runs.map((x) => x.id), [runB]);
});

test('an image app is in scope as an image app, so its page shows the opt-out and no npm-only note', async () => {
  const r = await get('/api/apps/img-a/auto-patch', ownerA);
  assert.equal(r.status, 200);
  assert.equal(r.body.in_scope, true);
  assert.equal(r.body.source, 'image');
  assert.equal(r.body.can_change, true);
  assert.doesNotMatch(r.body.reason, /hosted by AppCrane/);
});
