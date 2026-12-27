import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import express from 'express';

// The Launch page: tags, screenshots, copying an app, an app on a phone
// (services/launchPage.js, services/copyApp.js, routes/installApp.js).
const DATA = process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-launch-'));
process.env.ENCRYPTION_KEY = 'c'.repeat(64);
process.env.CRANE_DOMAIN = 'crane.test.local';

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { encrypt, hashApiKey } = await import('../server/services/encryption.js');
const git = await import('../server/services/localGit.js');
const { errorHandler } = await import('../server/utils/errors.js');
const { _setAppLimitForTests } = await import('../server/services/appLimit.js');
_setAppLimitForTests({ source: 'licence', limit: null });
db.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('container_runtime_default', 'runc')").run();

const mkUser = (name, role = 'user') => {
  const id = Number(db.prepare("INSERT INTO users (name,email,role,active,kind) VALUES (?,?,?,1,'human')").run(name, `${name.toLowerCase()}@acme.test`, role).lastInsertRowid);
  db.prepare("INSERT INTO identity_sessions (user_id, token_hash, scope, expires_at) VALUES (?,?,'platform',datetime('now','+1 day'))").run(id, hashApiKey(`tok-${name}`));
  return id;
};
const olga = mkUser('Olga'); const mia = mkUser('Mia'); mkUser('Zed'); mkUser('Root', 'platform_admin');
const mkApp = (slug, cols = {}) => {
  const all = { name: slug, slug, slot: db.prepare('SELECT COALESCE(MAX(slot), 0) + 1 AS n FROM apps').get().n, source_type: 'managed', repo_backend: 'local', auth_mode: 'forward_auth', visibility: 'private', branch: 'main', ...cols };
  const id = Number(db.prepare(`INSERT INTO apps (${Object.keys(all)}) VALUES (${Object.keys(all).map(() => '?')})`).run(...Object.values(all)).lastInsertRowid);
  db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner'),(?,?,'user')").run(id, olga, id, mia);
  mkdirSync(join(DATA, 'apps', slug), { recursive: true });
  return id;
};

const api = express();
api.use(express.json());
api.use('/launch', (await import('../server/routes/installApp.js')).installAppRouter);
api.use('/api', (await import('../server/routes/launchPage.js')).default);
api.use('/api/apps', (await import('../server/routes/apps.js')).default);
api.use(errorHandler);
const srv = api.listen(0, '127.0.0.1');
await new Promise((r) => srv.once('listening', r));
const { stopHealthChecker } = await import('../server/services/healthChecker.js');
after(() => { stopHealthChecker(); srv.close(); srv.closeAllConnections(); });
const raw = (who, method, path, body, headers = {}) => fetch(`http://127.0.0.1:${srv.address().port}${path}`, {
  method, headers: { ...(who && { authorization: `Bearer tok-${who}`, cookie: `cc_token=tok-${who}` }), ...(body && !(body instanceof FormData) && { 'content-type': 'application/json' }), ...headers },
  body: body instanceof FormData ? body : body && JSON.stringify(body),
});
const call = async (...a) => { const r = await raw(...a); return { status: r.status, body: await r.json().catch(() => null) }; };

const PNG = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), Buffer.alloc(64)]);
const picture = (buf, caption) => { const f = new FormData(); f.append('screenshot', new Blob([buf], { type: 'image/png' }), 'a.png'); if (caption) f.append('caption', caption); return f; };

const ORDERS = mkApp('orders', { name: 'Orders', description: 'Buy things', category: 'Finance' });

test('tags: the owner sets them, members read them, bad ones are refused', async () => {
  const r = await call('Olga', 'PUT', '/api/apps/orders/tags', { tags: ['Finance', 'finance', '  weekly   report ', ''] });
  assert.deepEqual(r.body, { tags: ['Finance', 'weekly report'] });
  assert.equal((await call('Mia', 'PUT', '/api/apps/orders/tags', { tags: ['x'] })).status, 403);
  assert.equal((await call('Zed', 'PUT', '/api/apps/orders/tags', { tags: ['x'] })).status, 403);
  for (const tags of ['x', [1], ['<b>'], ['a'.repeat(25)], Array.from({ length: 9 }, (_, i) => `t${i}`)]) assert.equal((await call('Olga', 'PUT', '/api/apps/orders/tags', { tags })).status, 400, JSON.stringify(tags));
  const list = (await call('Mia', 'GET', '/api/apps')).body.apps.find((a) => a.slug === 'orders');
  assert.deepEqual(list.tags, ['Finance', 'weekly report']);
  const about = (await call('Mia', 'GET', '/api/apps/orders/about')).body.about;
  assert.equal(about.can_edit, false); assert.equal(about.copy, undefined); assert.deepEqual(about.owners, ['Olga']);
  assert.equal((await call('Zed', 'GET', '/api/apps/orders/about')).status, 403);
});

test('screenshots: checked by their bytes, up to four, seen only by people with access', async () => {
  const add = await call('Olga', 'POST', '/api/apps/orders/screenshots', picture(PNG, 'The list'));
  assert.equal(add.status, 201); const id = add.body.screenshots[0].id;
  const img = await raw('Mia', 'GET', `/api/apps/orders/screenshots/${id}`);
  assert.equal(img.status, 200); assert.equal(img.headers.get('content-type'), 'image/png'); assert.match(img.headers.get('content-security-policy'), /sandbox/);
  assert.equal((await raw('Zed', 'GET', `/api/apps/orders/screenshots/${id}`)).status, 403);
  mkApp('other');
  assert.equal((await raw('Olga', 'GET', `/api/apps/other/screenshots/${id}`)).status, 404, 'not through another app');
  assert.equal((await call('Olga', 'DELETE', `/api/apps/other/screenshots/${id}`)).status, 404);
  assert.equal((await call('Mia', 'POST', '/api/apps/orders/screenshots', picture(PNG))).status, 403);
  assert.equal((await call('Mia', 'DELETE', `/api/apps/orders/screenshots/${id}`)).status, 403);
  assert.equal((await call('Olga', 'POST', '/api/apps/orders/screenshots', picture(Buffer.from(`<svg onload="x()">${' '.repeat(80)}</svg>`)))).status, 400);
  assert.equal((await call('Olga', 'POST', '/api/apps/orders/screenshots', picture(Buffer.concat([PNG, Buffer.alloc(2 * 1024 * 1024)])))).status, 400);
  for (let i = 0; i < 3; i++) assert.equal((await call('Olga', 'POST', '/api/apps/orders/screenshots', picture(PNG))).status, 201);
  assert.equal((await call('Olga', 'POST', '/api/apps/orders/screenshots', picture(PNG))).status, 409);
  assert.equal((await call('Olga', 'DELETE', `/api/apps/orders/screenshots/${id}`)).body.screenshots.length, 3);
  assert.equal(existsSync(join(DATA, 'apps/orders/screenshots', `${id}.png`)), false);
});

test('copy: the code, tags and icon come along; .env files, values, members and history do not', async () => {
  await git.createAppRepo('orders');
  await git.pushFilesToManagedRepo('orders', [{ path: 'index.js', content: 'v1' }, { path: '.env', content: 'TOKEN=abc' }, { path: 'web/.env.local', content: 'K=1' }], { message: 'one' });
  await git.pushFilesToManagedRepo('orders', [{ path: 'index.js', content: 'v2' }, { path: 'bin/run.sh', content: '#!/bin/sh' }], { message: 'two' });
  writeFileSync(join(DATA, 'apps/orders/icon.png'), PNG);
  db.prepare("INSERT INTO env_vars (app_id, env, key, value_encrypted) VALUES (?, 'production', 'API_TOKEN', ?)").run(ORDERS, encrypt('s3cret-value'));

  assert.equal((await call('Mia', 'POST', '/api/apps/orders/copy', { name: 'Mine', slug: 'mine' })).status, 403);
  const root = await call('Root', 'POST', '/api/apps/orders/copy', { name: 'Orders North', slug: 'orders-north' });
  assert.equal(root.status, 201, JSON.stringify(root.body));
  assert.deepEqual(root.body.copy.variables_to_set, ['API_TOKEN']);
  assert.equal(root.body.copy.code_from, 'repository');
  assert.ok(!JSON.stringify(root.body).includes('s3cret-value'));

  const copy = db.prepare("SELECT * FROM apps WHERE slug = 'orders-north'").get();
  assert.equal(copy.category, 'Finance'); assert.equal(copy.description, 'Buy things'); assert.equal(copy.visibility, 'private');
  assert.equal(copy.last_managed_push_sha, root.body.copy.commit);
  assert.equal(await git.getBranchHeadSha('orders-north', 'main'), root.body.copy.commit);
  const g = (...a) => execFileSync('git', ['-c', 'safe.directory=*', '--git-dir', git.repoPath('orders-north'), ...a], { encoding: 'utf8' });
  assert.deepEqual(g('ls-tree', '-r', '--name-only', 'main').trim().split('\n').sort().filter((f) => f !== 'README.md'), ['bin/run.sh', 'index.js']);
  assert.equal(g('rev-list', '--count', 'main').trim(), '1');
  assert.equal(g('show', 'main:index.js'), 'v2');
  assert.deepEqual(db.prepare('SELECT tag FROM app_tags WHERE app_id = ? ORDER BY tag').all(copy.id).map((r) => r.tag), ['Finance', 'weekly report']);
  assert.ok(existsSync(join(DATA, 'apps/orders-north/icon.png')));
  assert.equal(db.prepare('SELECT COUNT(*) n FROM env_vars WHERE app_id = ?').get(copy.id).n, 0);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM app_user_roles WHERE app_id = ? AND user_id = ?').get(copy.id, mia).n, 0);
  assert.equal(readdirSync(join(DATA, 'tmp')).length, 0, 'nothing left in tmp');
  // The first app is untouched, and its address cannot be taken again.
  assert.equal((await call('Root', 'POST', '/api/apps/orders/copy', { name: 'x', slug: 'orders-north' })).status, 409);
  assert.ok((await call('Root', 'POST', '/api/apps/orders/copy', { name: 'x', slug: 'api' })).status >= 400);
});

test('copy: a live release is what is copied, and what cannot be copied says why', async () => {
  const id = mkApp('live1', { name: 'Live', source_type: 'github', repo_backend: null, github_url: 'https://github.com/acme/live' });
  const refused = await call('Root', 'POST', '/api/apps/live1/copy', { name: 'L', slug: 'live2' });
  assert.equal(refused.status, 409); assert.match(refused.body.error.message, /Deploy it first/);
  const rel = join(DATA, 'apps/live1/production/releases/r1'); mkdirSync(rel, { recursive: true });
  const g = (...a) => execFileSync('git', ['-c', 'user.name=x', '-c', 'user.email=x@x.test', '-C', rel, ...a]);
  g('init', '-q', '-b', 'main'); writeFileSync(join(rel, 'app.py'), 'print(1)'); g('add', '.'); g('commit', '-qm', 'secret history');
  writeFileSync(join(rel, 'untracked.key'), 'k'); // what a deploy adds is not the app's code
  db.prepare("INSERT INTO deployments (app_id, env, status, release_path) VALUES (?, 'production', 'live', ?)").run(id, rel);
  const r = await call('Root', 'POST', '/api/apps/live1/copy', { name: 'L', slug: 'live2' });
  assert.equal(r.status, 201, JSON.stringify(r.body)); assert.equal(r.body.copy.code_from, 'production');
  assert.equal((await git.readManagedRepoFile('live2', 'app.py')).content, 'print(1)');
  await assert.rejects(() => git.readManagedRepoFile('live2', 'untracked.key'));
  mkApp('zip', { source_type: 'upload', repo_backend: null });
  assert.match((await call('Root', 'POST', '/api/apps/zip/copy', { name: 'Z', slug: 'zip2' })).body.error.message, /uploaded/);
  assert.equal(db.prepare("SELECT 1 FROM apps WHERE slug = 'zip2'").get(), undefined);
});

test('phone: the manifest is for people who may open the app; the icon says nothing', async () => {
  const ok = await raw('Mia', 'GET', '/launch/orders/app.webmanifest');
  assert.equal(ok.status, 200); assert.match(ok.headers.get('content-type'), /application\/manifest\+json/);
  const m = await ok.json();
  assert.equal(m.name, 'Orders'); assert.equal(m.start_url, '/orders/'); assert.equal(m.display, 'standalone');
  for (const who of [null, 'Zed']) assert.equal((await raw(who, 'GET', '/launch/orders/app.webmanifest')).status, 404, String(who));
  assert.equal((await raw('Mia', 'GET', '/launch/nothere/app.webmanifest')).status, 404);
  const icon = await (await raw(null, 'GET', '/launch/orders/app-icon.svg')).text();
  assert.match(icon, /data:image\/png;base64,/);
  assert.match(await (await raw(null, 'GET', '/launch/nothere/app-icon.svg')).text(), />N</);
});
