import { test, after, before } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync, readFileSync } from 'fs';
import { execFileSync, spawnSync } from 'child_process';
import { tmpdir } from 'os';
import { dirname, join } from 'path';
import crypto from 'crypto';
import express from 'express';

// A new server's first steps: the one-time sign-in link, the Get started card
// and the demo app, over HTTP on a real database and a real repository. Not
// real: the container build of the demo app (deployApp is replaced).

const ROOT = mkdtempSync(join(tmpdir(), 'crane-setup-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'd'.repeat(64);
process.env.LOG_LEVEL = 'error';
process.env.CRANE_DOMAIN = '203-0-113-7.sslip.io';

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { generateApiKey, hashApiKey, verifyPassword } = await import('../server/services/encryption.js');
const { createSetupLink } = await import('../server/services/setupLink.js');
const { addDemoApp, demoAppState, DEMO_SLUG } = await import('../server/services/demoApp.js');
const { setupStatus } = await import('../server/services/setupStatus.js');
const { renderScaffoldTemplate, SCAFFOLD_TEMPLATE_IDS, DEMO_TEMPLATE_ID } = await import('../server/services/scaffoldTemplates.js');

const adminKey = generateApiKey('dhk_admin');
const admin = db.prepare("INSERT INTO users (name,email,role,active,kind,api_key_hash) VALUES ('Ada','ada@t.test','platform_admin',1,'human',?)").run(hashApiKey(adminKey)).lastInsertRowid;
const userKey = generateApiKey('dhk_user');
const adminRow = () => db.prepare('SELECT * FROM users WHERE id = ?').get(admin);

let server, base;
before(async () => {
  const app = express();
  app.use(express.json());
  app.use('/api/setup', (await import('../server/routes/setup.js')).default);
  app.use((err, req, res, next) => res.status(err.statusCode || err.status || 500).json({ error: { code: err.code, message: err.message } })); // eslint-disable-line no-unused-vars
  await new Promise((r) => { server = app.listen(0, '127.0.0.1', r); });
  base = `http://127.0.0.1:${server.address().port}/api/setup`;
});
after(async () => {
  (await import('../server/services/healthChecker.js')).stopHealthChecker(); // creating an app schedules its checks
  server?.close(); rmSync(ROOT, { recursive: true, force: true });
});

const call = async (method, path, body, key) => {
  const r = await fetch(base + path, { method, headers: { 'content-type': 'application/json', ...(key ? { 'x-api-key': key } : {}) }, body: body && JSON.stringify(body) });
  return { status: r.status, body: await r.json() };
};

test('the link is stored hashed, works once, sets the password and signs nobody in', async () => {
  const { token } = createSetupLink(db);
  assert.equal(db.prepare('SELECT token_hash FROM setup_links').get().token_hash, crypto.createHash('sha256').update(token).digest('hex'));
  assert.equal((await call('POST', '/link/check', { token: 'x'.repeat(43) })).status, 410);
  assert.deepEqual((await call('POST', '/link/check', { token })).body, { name: 'Ada', email: 'ada@t.test' });
  assert.equal((await call('POST', '/link', { token, password: 'short' })).status, 400);
  const r = await call('POST', '/link', { token, password: 'a long enough one' });
  assert.deepEqual([r.status, r.body], [200, { email: 'ada@t.test' }]);
  assert.ok(await verifyPassword('a long enough one', adminRow().password_hash));
  assert.equal(db.prepare('SELECT COUNT(*) n FROM identity_sessions').get().n, 0);
  assert.equal((await call('POST', '/link', { token, password: 'another long one' })).status, 410);
  assert.ok(db.prepare("SELECT 1 FROM audit_log WHERE action = 'setup-link-used'").get());
  assert.match(createSetupLink(db).refusal, /already has a password/);
});

test('an old, replaced or deactivated admin\'s link does not work', async () => {
  db.prepare('UPDATE users SET password_hash = NULL WHERE id = ?').run(admin);
  const first = createSetupLink(db).token;
  const second = createSetupLink(db).token;
  assert.equal((await call('POST', '/link/check', { token: first })).status, 410, 'replaced');
  db.prepare('UPDATE users SET active = 0 WHERE id = ?').run(admin);
  assert.equal((await call('POST', '/link', { token: second, password: 'a long enough one' })).status, 410, 'deactivated');
  db.prepare('UPDATE users SET active = 1 WHERE id = ?').run(admin);
  db.prepare("UPDATE setup_links SET expires_at = datetime('now', '-1 minute')").run();
  assert.equal((await call('POST', '/link', { token: second, password: 'a long enough one' })).status, 410, 'expired');
});

test('only a platform admin sees the card, adds the demo app or hides the card', async () => {
  db.prepare("INSERT INTO users (name,email,role,active,kind,api_key_hash) VALUES ('Uma','uma@t.test','user',1,'human',?)").run(hashApiKey(userKey));
  for (const [m, p, b] of [['GET', '/status'], ['POST', '/demo-app', {}], ['PUT', '/card', { hidden: true }]]) {
    assert.equal((await call(m, p, b)).status, 401, p);
    assert.equal((await call(m, p, b, userKey)).status, 403, p);
  }
  const { body } = await call('GET', '/status', null, adminKey);
  assert.equal(body.show, true);
  assert.equal(body.trial_address, true);
  assert.deepEqual(body.steps, { app: false, agent: false, domain: false, mail: false, backup: false, people: true });
  assert.equal(setupStatus(db, { CRANE_DOMAIN: 'crane.example.com' }).steps.domain, true);
  assert.equal((await call('PUT', '/card', { hidden: true }, adminKey)).body.show, false);
  assert.equal((await call('PUT', '/card', { hidden: false }, adminKey)).body.show, true);
});

test('the demo app: its own repository, one sandbox deploy, and a second click makes no second app', async () => {
  const deploys = [];
  const deployApp = async (id, app, env) => { deploys.push([app.slug, env]); db.prepare("UPDATE deployments SET status = 'failed' WHERE id = ?").run(id); };
  await addDemoApp(adminRow(), { deployApp });
  assert.equal(demoAppState(db).status, 'failed');
  await addDemoApp(adminRow(), { deployApp });
  assert.deepEqual(deploys, [[DEMO_SLUG, 'sandbox'], [DEMO_SLUG, 'sandbox']]);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM apps').get().n, 1);
  const app = db.prepare('SELECT * FROM apps').get();
  const { readManagedRepoFile } = await import('../server/services/managedRepo.js');
  assert.ok(await readManagedRepoFile(app, 'server/identity.js'));
  db.prepare("UPDATE deployments SET status = 'live' WHERE id = (SELECT MAX(id) FROM deployments)").run();
  await addDemoApp(adminRow(), { deployApp });
  assert.equal(deploys.length, 2, 'a running demo app is left alone');
  assert.equal(setupStatus(db).steps.app, true);
});

test('the demo app is not offered as a template, has no blanks left, and its own tests pass', () => {
  assert.ok(!SCAFFOLD_TEMPLATE_IDS.includes(DEMO_TEMPLATE_ID));
  const dir = join(ROOT, 'tree');
  for (const f of renderScaffoldTemplate(DEMO_TEMPLATE_ID, { slug: DEMO_SLUG, name: 'Equipment requests' })) {
    assert.doesNotMatch(f.content, /__APP_/, f.path);
    mkdirSync(dirname(join(dir, f.path)), { recursive: true });
    writeFileSync(join(dir, f.path), f.content);
  }
  const env = { ...process.env }; delete env.NODE_TEST_CONTEXT;
  const r = spawnSync('npm', ['test'], { cwd: dir, env, encoding: 'utf8' });
  assert.equal(r.status, 0, r.stdout + r.stderr);
});

test('a server that already runs apps never gets the card', () => {
  const sql = readFileSync(new URL('../server/migrations/363-setup.sql', import.meta.url), 'utf8');
  db.prepare("DELETE FROM settings WHERE key = 'setup_card'").run();
  db.exec(sql);
  assert.equal(setupStatus(db).show, false);
});

test('crane signin-link prints a link for the server\'s own address', () => {
  db.prepare('UPDATE users SET password_hash = NULL WHERE id = ?').run(admin);
  const out = execFileSync(process.execPath, ['cli/index.js', 'signin-link'], { cwd: new URL('..', import.meta.url), env: process.env, encoding: 'utf8' });
  assert.match(out, /^https:\/\/203-0-113-7\.sslip\.io\/login#setup=[A-Za-z0-9_-]{43}$/m);
});
