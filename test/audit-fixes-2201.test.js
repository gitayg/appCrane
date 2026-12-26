import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import express from 'express';
import { mkdtempSync, mkdirSync, readFileSync, readdirSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// v2.201.0: adding a second factor, reading a stored production .env file and a
// request's comments each need what the thing behind them needs.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-audit-fixes-'));
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.LOG_LEVEL = 'silent';
const { initDb, getDb } = await import('../server/db.js');
const enc = await import('../server/services/encryption.js');
const { errorHandler } = await import('../server/utils/errors.js');
const { _setLicensedForTests } = await import('../server/pro/index.js');
const { createGrant } = await import('../server/services/stepUp.js');
const lg = await import('../server/services/localGit.js');
const store = await import('../server/services/envFileStore.js');
const { assertNoOutsideLinks } = await import('../server/utils/paths.js');
initDb();
const db = getDb();
_setLicensedForTests(true);
for (const [k, v] of [['oidc_enabled', '1'], ['oidc_discovery_url', 'https://idp.example.test'], ['oidc_client_id', 'x']]) {
  db.prepare('INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)').run(k, v);
}
db.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('sso_required', '0')").run();

const app = express();
app.use(express.json());
app.use('/api/identity/mfa', (await import('../server/routes/mfa.js')).default);
app.use('/api/apps', (await import('../server/routes/envFiles.js')).default);
app.use('/api/enhancements', (await import('../server/routes/enhancements.js')).default);
app.use(errorHandler);
const server = await new Promise((r) => { const s = app.listen(0, '127.0.0.1', () => r(s)); });
after(() => { server.closeAllConnections?.(); server.close(); });

let n = 0;
function mkUser(name, { password = null, sso = null, role = 'user' } = {}) {
  const key = enc.generateApiKey('dhk_user');
  const id = Number(db.prepare("INSERT INTO users (name,email,role,active,kind,api_key_hash,password_hash,sso_sub) VALUES (?,?,?,1,'human',?,?,?)")
    .run(name, `${name}${n++}@t.test`, role, enc.hashApiKey(key), password && enc.hashPassword(password), sso).lastInsertRowid);
  return { id, key };
}
function session(user, ageMin) {
  const token = crypto.randomBytes(32).toString('base64url');
  db.prepare("INSERT INTO identity_sessions (user_id, token_hash, expires_at, created_at) VALUES (?, ?, datetime('now', '+1 day'), datetime('now', ?))")
    .run(user.id, enc.hashApiKey(token), `-${ageMin} minutes`);
  return { Authorization: `Bearer ${token}` };
}
async function call(headers, method, path, body) {
  const r = await fetch(`http://127.0.0.1:${server.address().port}${path}`, { method, headers: { 'content-type': 'application/json', ...headers }, body: body && JSON.stringify(body) });
  return { status: r.status, body: await r.json().catch(() => null) };
}
const key = (u) => ({ 'X-API-Key': u.key });

test('a second factor on an account without a password needs a fresh sign-in, and never a key alone', async () => {
  const u = mkUser('sso', { sso: 'sub-1' });
  const stale = await call(session(u, 60), 'POST', '/api/identity/mfa/setup', {});
  assert.equal(stale.status, 401);
  assert.equal(stale.body.error.code, 'STEP_UP_REQUIRED');
  assert.deepEqual(stale.body.error.step_up.methods, ['oidc']);
  const byKey = await call(key(u), 'POST', '/api/identity/mfa/setup', {});
  assert.equal(byKey.status, 403);
  assert.equal(byKey.body.error.code, 'STEP_UP_REQUIRED');
  assert.equal((await call(session(u, 1), 'POST', '/api/identity/mfa/setup', {})).status, 200);
});

test('a password set on an SSO account does not stand in for its identity provider', async () => {
  const u = mkUser('both', { sso: 'sub-2', password: 'set-by-someone-1' });
  assert.equal((await call(session(u, 60), 'POST', '/api/identity/mfa/setup', { password: 'set-by-someone-1' })).body.error.code, 'STEP_UP_REQUIRED');
});

test('a password-only account still sets it up with its password', async () => {
  const u = mkUser('pw', { password: 'my-own-password-1' });
  assert.equal((await call(session(u, 60), 'POST', '/api/identity/mfa/setup', { password: 'my-own-password-1' })).status, 200);
});

test('a stored production .env file opens like a production secret; sandbox as before', async () => {
  const owner = mkUser('owner', { password: 'my-own-password-1' });
  await lg.createAppRepo('envy');
  const appId = Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type,repo_backend,branch) VALUES ('E','envy',61,'managed','local','main')").run().lastInsertRowid);
  db.prepare("INSERT INTO app_user_roles (app_id, user_id, app_role) VALUES (?, ?, 'owner')").run(appId, owner.id);
  for (const env of ['production', 'sandbox']) store.storeEnvFiles(db, appId, env, store.encryptEnvFiles([{ rel_path: '.env', content: Buffer.from('A=1\n'), mode: 0o600, bytes: 4 }]));
  const url = (env) => `/api/apps/envy/env-files/content?env=${env}&path=.env`;
  assert.equal((await call(key(owner), 'GET', url('sandbox'))).status, 200);
  for (const [who, h, status] of [['key', key(owner), 403], ['old session', session(owner, 60), 401]]) {
    const r = await call(h, 'GET', url('production'));
    assert.equal(r.status, status, who);
    assert.equal(r.body.error.code, 'STEP_UP_REQUIRED', who);
  }
  assert.equal(db.prepare("SELECT COUNT(*) n FROM audit_log WHERE action = 'env_file.reveal' AND detail LIKE '%production%'").get().n, 0);
  assert.equal((await call(session(owner, 1), 'GET', url('production'))).body.content, 'A=1\n');
  createGrant(db, owner.id, 'reveal_production_secret', appId);
  assert.equal((await call(key(owner), 'GET', url('production'))).status, 200);
});

test("a request's comments open only to those who may open the request", async () => {
  const owner = mkUser('o2'); const member = mkUser('m2'); const author = mkUser('a2'); const admin = mkUser('adm', { role: 'platform_admin' });
  const appId = Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type) VALUES ('R','reqs',62,'managed')").run().lastInsertRowid);
  for (const [u, role] of [[owner, 'owner'], [member, 'user']]) {
    db.prepare('INSERT INTO app_user_roles (app_id, user_id, app_role) VALUES (?, ?, ?)').run(appId, u.id, role);
  }
  const id = Number(db.prepare("INSERT INTO enhancement_requests (app_slug, user_id, user_name, message, status) VALUES ('reqs', ?, 'a2', 'please', 'new')").run(author.id).lastInsertRowid);
  const path = `/api/enhancements/${id}/comments`;
  const made = await call(key(author), 'POST', path, { body: 'more detail' });
  assert.equal(made.status, 201, 'the author, not a member of the app');
  for (const u of [owner, author, admin]) assert.equal((await call(key(u), 'GET', path)).body.comments.length, 1);
  assert.equal((await call(key(member), 'GET', `/api/enhancements/${id}`)).status, 404, 'control: the request itself');
  const cid = made.body.comment.id;
  for (const [m, p, b] of [['GET', path], ['POST', path, { body: 'x' }], ['PATCH', `${path}/${cid}`, { status: 'resolved' }], ['DELETE', `${path}/${cid}`]]) {
    assert.equal((await call(key(member), m, p, b)).status, 404, m);
  }
});

test('a link that leads out of a release, or nowhere, is refused before a host-side build', () => {
  const root = mkdtempSync(join(tmpdir(), 'crane-links-'));
  mkdirSync(join(root, 'rel', 'src'), { recursive: true });
  writeFileSync(join(root, 'secret'), 'x');
  writeFileSync(join(root, 'rel', 'main.py'), '');
  symlinkSync('../main.py', join(root, 'rel', 'src', 'ok.py'));
  assert.doesNotThrow(() => assertNoOutsideLinks(join(root, 'rel')));
  for (const [name, target] of [['Procfile', join(root, 'secret')], ['src/up', '../..'], ['gone', '/nonexistent/x']]) {
    const rel = mkdtempSync(join(root, 'r-'));
    mkdirSync(join(rel, 'src'));
    symlinkSync(target, join(rel, name));
    assert.throws(() => assertNoOutsideLinks(rel), new RegExp(`${name} is a link`), name);
  }
  const deployer = readFileSync(new URL('../server/services/deployer.js', import.meta.url), 'utf8');
  const at = deployer.indexOf('assertNoOutsideLinks(releaseDir)');
  assert.ok(at > 0 && at < deployer.indexOf('await nixpacksBuild('), 'checked before nixpacks reads the release');
});

test('no page puts a session token in an address', () => {
  const walk = (d) => readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(d, e.name)) : [join(d, e.name)]));
  const root = new URL('..', import.meta.url).pathname;
  const pages = [...walk(join(root, 'docs')).filter((f) => f.endsWith('.html')), ...walk(join(root, 'public')).filter((f) => f.endsWith('.html')), ...walk(join(root, 'studio-web/src'))];
  assert.ok(pages.length > 100);
  const bad = pages.filter((f) => /location(\.href)?\s*=[^\n]*token=|location\.(assign|replace)\([^\n]*token=/.test(readFileSync(f, 'utf8')));
  assert.deepEqual(bad, []);
  const index = readFileSync(join(root, 'server/index.js'), 'utf8');
  assert.match(index, /app\.get\('\/login-legacy', forwardToLaunch\)/);
  assert.ok(index.indexOf("app.get('/docs/login.html'") < index.indexOf("app.use('/docs', express.static"), 'the redirect comes before the static files');
});
