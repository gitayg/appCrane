import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { mkdtempSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import express from 'express';

// The free app limit (server/services/appLimit.js): at most 5 apps without a
// licence. Only creating an app is refused; apps already over the limit keep
// working. Key pairs are generated here and thrown away.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-app-limit-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'f'.repeat(64);
process.env.CRANE_DOMAIN = 'crane.test.local';
process.env.LOG_LEVEL = 'error';

const { initDb, getDb } = await import('../server/db.js');
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
initDb();
const db = getDb();
const { installId } = await import('../server/services/installCheckin.js');
const pro = await import('../server/pro/index.js');
const limit = await import('../server/services/appLimit.js');
const appsRoutes = (await import('../server/routes/apps.js')).default;
const { errorHandler } = await import('../server/utils/errors.js');
const { callTool } = await import('../server/services/mcpTools.js');

function keyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return { privateKey, pub: publicKey.export({ format: 'der', type: 'spki' }).subarray(12).toString('base64') };
}
const MAIN = keyPair();
const TRIAL = keyPair();
const ID = installId(ROOT);
const DAY = 86400000;
function sign(over = {}, key = MAIN.privateKey) {
  const bytes = Buffer.from(JSON.stringify({ licensee: 'Example Co', install_id: ID, features: [], issued_at: '2026-01-01T00:00:00Z', expires_at: '2099-01-01T00:00:00Z', ...over }));
  return `appcrane-pro-1.${bytes.toString('base64url')}.${crypto.sign(null, bytes, key).toString('base64url')}`;
}
const setLicence = (t) => db.prepare("INSERT INTO settings (key, value) VALUES ('pro_licence', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(t);

const key = generateApiKey('dhk_admin');
const adminId = db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES ('admin','admin@t.test','platform_admin',?,1,'human')").run(hashApiKey(key)).lastInsertRowid;
const admin = db.prepare('SELECT * FROM users WHERE id = ?').get(adminId);

function insertApp(slug) {
  const slot = db.prepare('SELECT COALESCE(MAX(slot), 100) + 1 AS s FROM apps').get().s;
  const id = db.prepare("INSERT INTO apps (name,slug,slot,source_type,github_url,branch) VALUES (?,?,?,'github','https://github.com/example-owner/r','main')").run(slug, slug, slot).lastInsertRowid;
  db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(id, adminId);
  return id;
}
const count = () => db.prepare('SELECT COUNT(*) AS n FROM apps').get().n;

const api = express();
api.use(express.json());
api.use('/api/apps', appsRoutes);
api.use(errorHandler);
const server = await new Promise((r) => { const s = api.listen(0, '127.0.0.1', () => r(s)); });
const BASE = `http://127.0.0.1:${server.address().port}`;
after(async () => {
  const { stopHealthChecker } = await import('../server/services/healthChecker.js');
  stopHealthChecker();
  server.closeAllConnections?.();
  server.close();
  pro._setProForTests(null);
  rmSync(ROOT, { recursive: true, force: true });
});

async function req(method, path, body) {
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers: { 'Content-Type': 'application/json', 'X-API-Key': key },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  return { status: res.status, body: await res.json() };
}
const create = (slug) => req('POST', '/api/apps', { name: slug, slug, github_url: `https://github.com/example-owner/${slug}` });
const mcpCreate = (slug) => callTool(admin, 'appcrane_create_app', { name: slug, slug, github_url: `https://github.com/example-owner/${slug}` });

beforeEach(() => {
  pro._setProForTests({ publicKeys: [MAIN.pub], trialKeys: [TRIAL.pub] });
  limit._setAppLimitForTests(null);
  db.prepare("DELETE FROM settings WHERE key = 'pro_licence'").run();
  db.prepare('DELETE FROM apps').run();
});

test('5 apps are allowed; the 6th is refused with 402 APP_LIMIT through POST /api/apps', async () => {
  for (let i = 1; i <= 4; i++) assert.equal((await create(`lim-${i}`)).status, 201, `app ${i}`);
  const near = limit.appLimitStatus();
  assert.deepEqual(near, { count: 4, limit: 5, unlimited: false, source: 'free', near_limit: true, at_limit: false });
  assert.equal((await create('lim-5')).status, 201, 'the 5th app');
  assert.equal(limit.appLimitStatus().at_limit, true);
  const r = await create('lim-6');
  assert.equal(r.status, 402, JSON.stringify(r.body));
  assert.equal(r.body.error.code, 'APP_LIMIT');
  assert.equal(r.body.error.message,
    'This server has 5 apps. Without a licence AppCrane allows 5; existing apps keep running and deploying. To add more, start a 30-day trial or request a licence key: https://appcrane.dev/contact.html#pro-licence');
  assert.equal(r.body.error.limit, 5);
  assert.equal(r.body.error.count, 5);
  assert.equal(r.body.error.contact_url, 'https://appcrane.dev/contact.html#pro-licence');
  assert.equal(count(), 5);
  assert.equal(existsSync(join(ROOT, 'apps', 'lim-6')), false, 'no directories for a refused app');
});

test('the MCP tools refuse the 6th app with the same message, before any repo is created', async () => {
  const { repoPath } = await import('../server/services/localGit.js');
  for (let i = 1; i <= 3; i++) insertApp(`mcp-${i}`);
  await mcpCreate('mcp-4');
  await callTool(admin, 'appcrane_create_managed_app', { name: 'Managed ok', slug: 'mcp-managed-ok' });
  assert.equal(existsSync(repoPath('mcp-managed-ok')), true, 'control: a managed app under the limit gets its repo');
  assert.equal(count(), 5);
  await assert.rejects(mcpCreate('mcp-6'), (e) => e.code === 'APP_LIMIT' && e.status === 402 && /^This server has 5 apps\. Without a licence AppCrane allows 5;/.test(e.message));
  await assert.rejects(callTool(admin, 'appcrane_create_managed_app', { name: 'Managed', slug: 'mcp-managed' }),
    (e) => e.code === 'APP_LIMIT' && /This server has 5 apps/.test(e.message));
  assert.equal(count(), 5);
  assert.equal(existsSync(repoPath('mcp-managed')), false, 'no repo for a refused managed app');
});

test('over the limit (grandfathered): existing apps update; creating is refused; delete frees a slot', async () => {
  for (let i = 1; i <= 7; i++) insertApp(`old-${i}`);
  assert.equal(limit.appLimitStatus().at_limit, true);
  const upd = await req('PUT', '/api/apps/old-3', { description: 'still editable' });
  assert.equal(upd.status, 200, JSON.stringify(upd.body));
  const mcpUpd = await callTool(admin, 'appcrane_update_app', { slug: 'old-4', description: 'via mcp' });
  assert.ok(mcpUpd, 'MCP update works');
  assert.equal(db.prepare("SELECT description FROM apps WHERE slug = 'old-4'").get().description, 'via mcp');
  assert.equal((await create('new-1')).status, 402);
  const { deleteApp } = await import('../server/services/appDelete.js');
  for (const s of ['old-1', 'old-2']) await deleteApp(db.prepare('SELECT * FROM apps WHERE slug = ?').get(s));
  assert.equal(count(), 5, 'delete removes the row');
  assert.equal((await create('new-1')).status, 402, 'still at 5');
  await deleteApp(db.prepare("SELECT * FROM apps WHERE slug = 'old-3'").get());
  assert.equal((await create('new-1')).status, 201, 'a freed slot can be used');
});

test('a valid licence lifts the limit; max_apps sets it; a trial counts; an expired licence falls back to 5', async () => {
  for (let i = 1; i <= 6; i++) insertApp(`lic-${i}`);
  setLicence(sign());
  assert.deepEqual(limit.appLimitStatus(), { count: 6, limit: null, unlimited: true, source: 'licence', near_limit: false, at_limit: false });
  assert.equal((await create('lic-7')).status, 201);

  setLicence(sign({ max_apps: 10 }));
  let s = limit.appLimitStatus();
  assert.equal(s.limit, 10);
  assert.equal(s.source, 'licence');
  for (let i = 8; i <= 10; i++) assert.equal((await create(`lic-${i}`)).status, 201);
  assert.equal((await create('lic-11')).status, 402);

  setLicence(sign({ max_apps: 2 }));
  assert.equal(limit.appLimitStatus().limit, 5, 'max_apps never lowers the free limit');

  const now = Date.now();
  setLicence(sign({ trial: true, issued_at: new Date(now - DAY).toISOString(), expires_at: new Date(now + 29 * DAY).toISOString() }, TRIAL.privateKey));
  s = limit.appLimitStatus();
  assert.equal(s.source, 'trial');
  assert.equal(s.unlimited, true);
  assert.equal((await create('lic-trial')).status, 201);

  setLicence(sign({ issued_at: '2025-01-01T00:00:00Z', expires_at: '2025-06-01T00:00:00Z' }));
  s = limit.appLimitStatus();
  assert.equal(s.source, 'free');
  assert.equal(s.limit, 5);
  assert.equal((await create('lic-expired')).status, 402);
});

test('the test override and a licence for another install', async () => {
  insertApp('x-1');
  setLicence(sign({ install_id: 'another-server' }));
  assert.equal(limit.appLimitStatus().source, 'free');
  limit._setAppLimitForTests({ source: 'licence', limit: null });
  assert.equal(limit.appLimitStatus().unlimited, true);
});
