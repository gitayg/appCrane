import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'child_process';
import { chmodSync, chownSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from 'fs';
import { gzipSync } from 'zlib';
import { createHash } from 'crypto';
import { join } from 'path';
import { tmpdir } from 'os';
import express from 'express';

// One app as a file and back, over HTTP. The databases are a REAL Postgres 16 when
// one is installed, behind the same `docker` shim as test/data-import.test.js. Both
// "servers" are this one: the app comes back beside itself under another address.

const PG = ['/usr/lib/postgresql/16/bin', '/opt/homebrew/opt/postgresql@16/bin'].find((d) => existsSync(join(d, 'initdb')));
const noPg = PG ? false : 'no local PostgreSQL 16 binaries';

const DATA = mkdtempSync(join(tmpdir(), 'crane-move-'));
process.env.DATA_DIR = DATA;
process.env.ENCRYPTION_KEY = 'd'.repeat(64);
process.env.LOG_LEVEL = 'error';
process.env.CRANE_DOMAIN = 'old.example.com';
const SOCK = mkdtempSync('/tmp/move-');
const SHIM = join(DATA, 'bin');
mkdirSync(SHIM);
writeFileSync(join(SHIM, 'docker'), `#!/usr/bin/env node
const { spawnSync } = require('child_process');
const a = process.argv.slice(2);
if (a[0] === 'inspect') { process.stdout.write('false\\n'); process.exit(0); }
const tool = a.findIndex((x) => ['psql', 'pg_dump', 'pg_restore'].includes(x));
if (tool < 0) process.exit(0);
const env = { ...process.env, PGHOST: ${JSON.stringify(SOCK)}, PGPORT: '5496' };
a.slice(0, tool).forEach((x, i) => { if (x === '-e' && a[i + 1].includes('=')) { const [k, ...v] = a[i + 1].split('='); env[k] = v.join('='); } });
const r = spawnSync(${JSON.stringify(PG || '')} + '/' + a[tool], a.slice(tool + 1), { stdio: 'inherit', env });
process.exit(r.status ?? 1);
`, { mode: 0o755 });
process.env.PATH = `${SHIM}:${process.env.PATH}`;

const { initDb, getDb } = await import('../server/db.js');
const mdb = await import('../server/services/managedDb.js');
const { encrypt, decrypt, hashApiKey, generateApiKey } = await import('../server/services/encryption.js');
const { errorHandler } = await import('../server/utils/errors.js');
const { exportRoutes, importRoutes } = await import('../server/routes/appMoves.js');
const store = await import('../server/services/moveApp/store.js');
const fmt = await import('../server/services/moveApp/format.js');
const { parseSettings } = await import('../server/services/moveApp/import.js');
const { callTool } = await import('../server/services/mcpTools.js');
const { putStoredEnvFile, readStoredEnvFile } = await import('../server/services/envFileStore.js');
const { definerless } = await import('../server/services/managedDbBackup.js');
const { restoreArgs } = await import('../server/services/managedDbDumpCmd.js');
const { _setAppLimitForTests } = await import('../server/services/appLimit.js');
const { stopHealthChecker } = await import('../server/services/healthChecker.js');
const git = await import('../server/services/localGit.js');

initDb(DATA);
const db = getDb();
_setAppLimitForTests({ source: 'licence', limit: null });
const isRoot = process.getuid?.() === 0;
const asPg = (cmd, args, o = {}) => {
  const ids = isRoot ? { uid: Number(execFileSync('id', ['-u', 'postgres'])), gid: Number(execFileSync('id', ['-g', 'postgres'])) } : {};
  const r = spawnSync('/usr/bin/env', [`${PG}/${cmd}`, ...args], { encoding: 'utf8', cwd: '/tmp', ...ids, ...o });
  if (r.status !== 0) throw new Error(`${cmd}: ${r.stderr}`);
  return r.stdout;
};
const psql = (database, sql, user = 'postgres') => asPg('psql', ['-h', SOCK, '-p', '5496', '-U', user, '-d', database, '-X', '-q', '-At', '-v', 'ON_ERROR_STOP=1', '-f', '-'], { input: sql }).trim();

function person(name, role = 'user') {
  const key = generateApiKey('dhk_user');
  const id = Number(db.prepare('INSERT INTO users (name,email,role,active,api_key_hash) VALUES (?,?,?,1,?)').run(name, `${name}@example.com`, role, hashApiKey(key)).lastInsertRowid);
  db.prepare("INSERT INTO identity_sessions (user_id, token_hash, scope, expires_at) VALUES (?,?,'platform',datetime('now','+1 day'))").run(id, hashApiKey(`tok-${name}`));
  return { id, key, name, row: db.prepare('SELECT * FROM users WHERE id = ?').get(id) };
}
const ada = person('ada', 'platform_admin');
const olga = person('olga');
const mia = person('mia');
const neo = person('neo', 'platform_admin');

const provision = async (scope, engine) => {
  const { database, username } = mdb.namesForScope(scope);
  if (db.prepare('SELECT 1 FROM managed_databases WHERE db_name = ?').get(database)) return;
  db.prepare('INSERT INTO managed_databases (app_id, tenant, engine, db_name, db_user, password_enc) VALUES (?, ?, ?, ?, ?, ?)').run(scope.appId, scope.tenant || '', engine, database, username, encrypt('AppPw_' + 'z'.repeat(30)));
  psql('postgres', `CREATE ROLE "${username}" LOGIN NOSUPERUSER; CREATE DATABASE "${database}" OWNER "${username}";`);
};
const ops = { ...mdb.backupAccess, ensureServer: async () => {}, containerFor: () => 'crane-postgres', runAdminSql: async (_e, sql, { database } = {}) => psql(database || 'postgres', sql) };
const extract = async ({ archive, to }) => { execFileSync('tar', ['-xzf', archive, '-C', to, '--no-same-owner']); };
const seam = { ops, provision, extract };
store.__setMoveAppSeamForTests(seam);

const app = express();
app.use(express.json());
app.use('/api/apps', exportRoutes);
app.use('/api/app-moves', importRoutes);
app.use(errorHandler);
let base; let server;
before(async () => {
  server = app.listen(0, '127.0.0.1'); await new Promise((r) => server.once('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
  if (noPg) return;
  if (isRoot) chownSync(SOCK, Number(execFileSync('id', ['-u', 'postgres'])), 0);
  chmodSync(SOCK, 0o777);
  asPg('initdb', ['-D', join(SOCK, 'data'), '-A', 'trust', '-U', 'postgres', '-E', 'UTF8', '--locale=C.UTF-8', '-N']);
  asPg('pg_ctl', ['-D', join(SOCK, 'data'), '-w', '-l', join(SOCK, 'log'), '-o', `-k ${SOCK} -h "" -p 5496 -F`, 'start'], { stdio: 'ignore' });
});
after(() => {
  stopHealthChecker();
  server.close();
  if (!noPg) try { asPg('pg_ctl', ['-D', join(SOCK, 'data'), '-m', 'immediate', 'stop']); } catch (_) {}
  rmSync(SOCK, { recursive: true, force: true });
  rmSync(DATA, { recursive: true, force: true });
});

async function call(who, method, path, body, { key = false, raw = false } = {}) {
  const auth = key ? { 'x-api-key': who.key } : { authorization: `Bearer tok-${who.name}` };
  const isBuf = Buffer.isBuffer(body);
  const r = await fetch(base + path, { method, headers: { ...auth, ...(body && { 'content-type': isBuf ? 'application/octet-stream' : 'application/json' }) }, body: isBuf ? body : body && JSON.stringify(body) });
  if (raw) return { status: r.status, body: Buffer.from(await r.arrayBuffer()), headers: r.headers };
  return { status: r.status, body: await r.json().catch(() => null) };
}
async function settle(who, path) {
  for (let i = 0; i < 600; i++) {
    const m = (await call(who, 'GET', path)).body;
    const r = m.exports ? m.exports[0] : m;
    if (!['exporting', 'reading', 'importing'].includes(r.status)) return r;
    await new Promise((ok) => setTimeout(ok, 50));
  }
  throw new Error('did not settle');
}
async function exportIt(slug, who = olga) {
  const s = await call(who, 'POST', `/api/apps/${slug}/move-exports`);
  assert.equal(s.status, 202, JSON.stringify(s.body));
  const done = await settle(who, `/api/apps/${slug}/move-exports`);
  assert.equal(done.status, 'done', done.error);
  const f = await call(who, 'GET', `/api/apps/${slug}/move-exports/${done.id}/download`, undefined, { raw: true });
  assert.equal(f.status, 200);
  assert.equal(f.body.length, done.size_bytes);
  return { code: s.body.code, file: f.body, row: done, headers: f.headers };
}
async function upload(file, who = ada, piece = 40_000) {
  const b = await call(who, 'POST', '/api/app-moves', { filename: 'x.appcrane', size_bytes: file.length });
  assert.equal(b.status, 201, JSON.stringify(b.body));
  for (let o = 0; o < file.length; o += piece) assert.equal((await call(who, 'PUT', `/api/app-moves/${b.body.id}/data?offset=${o}`, file.subarray(o, o + piece))).status, 200);
  return b.body.id;
}
async function openIt(file, code, who = ada) {
  const id = await upload(file, who);
  const c = await call(who, 'POST', `/api/app-moves/${id}/check`, { code });
  assert.equal(c.status, 202, JSON.stringify(c.body));
  return settle(who, `/api/app-moves/${id}`);
}

const shared = (slug, env, ...p) => join(DATA, 'apps', slug, env, 'shared', ...p);
const PNG = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), Buffer.alloc(40, 7)]);
let src;
async function makeSource() {
  await callTool(ada.row, 'appcrane_create_managed_app', { name: 'Orders', slug: 'orders', description: 'Order desk', intake: { data_classification: 'confidential', purpose: 'Orders' } });
  src = db.prepare("SELECT * FROM apps WHERE slug = 'orders'").get();
  db.prepare('UPDATE app_user_roles SET user_id = ? WHERE app_id = ?').run(olga.id, src.id);
  const { pushFilesToManagedRepo } = await import('../server/services/managedRepo.js');
  await pushFilesToManagedRepo(src, [{ path: 'index.js', content: 'console.log(1)\n' }], { message: 'first' });
  await pushFilesToManagedRepo(src, [{ path: 'index.js', content: 'console.log(2)\n' }], { message: 'second' });
  const put = db.prepare('INSERT INTO env_vars (app_id, env, key, value_encrypted) VALUES (?, ?, ?, ?)');
  put.run(src.id, 'production', 'STRIPE_KEY', encrypt('sk_very_secret_value')); put.run(src.id, 'production', 'BASE_URL', encrypt('https://old.example.com/orders')); put.run(src.id, 'sandbox', 'STRIPE_KEY', encrypt('sk_test'));
  putStoredEnvFile(db, src.id, 'production', 'web/.env', 'A=1\n');
  mkdirSync(shared('orders', 'production', 'data', 'up'), { recursive: true });
  writeFileSync(shared('orders', 'production', 'data', 'up', 'a.txt'), 'invoice');
  symlinkSync('/etc/passwd', shared('orders', 'production', 'data', 'link'));
  mkdirSync(shared('orders', 'production', 'volumes', 'config'), { recursive: true });
  writeFileSync(shared('orders', 'production', 'volumes', 'config', 'c.ini'), 'x=1');
  writeFileSync(join(DATA, 'apps', 'orders', 'icon.png'), PNG);
  for (const [u, r] of [[mia, 'user'], [neo, 'owner']]) db.prepare('INSERT INTO app_user_roles (app_id, user_id, app_role) VALUES (?, ?, ?)').run(src.id, u.id, r);
  const role = db.prepare("INSERT INTO app_defined_roles (app_id, key, label, created_by) VALUES (?, 'approver', 'Approver', ?)").run(src.id, olga.id).lastInsertRowid;
  db.prepare('INSERT INTO app_role_grants (role_id, user_id, app_id, granted_by) VALUES (?, ?, ?, ?)').run(role, mia.id, src.id, olga.id);
  db.prepare("INSERT INTO app_tags (app_id, tag) VALUES (?, 'Sales')").run(src.id);
  db.prepare("UPDATE apps SET domain = 'orders.example.org', visibility = 'public', auth_bypass_paths = '[\"/hook\"]', category = 'Sales', resource_limits = ? WHERE id = ?").run(JSON.stringify({ max_ram_mb: 1024, max_cpu_percent: 80 }), src.id);
  db.prepare('INSERT INTO app_production_approval (app_id, enabled) VALUES (?, 1)').run(src.id);
  db.prepare("UPDATE health_configs SET endpoint = '/up', interval_sec = 60 WHERE app_id = ? AND env = 'production'").run(src.id);
  if (noPg) return;
  await provision({ appId: src.id, tenant: null }, 'postgres');
  const { setSeparateSandboxDb, SANDBOX_TENANT } = await import('../server/services/sandboxDb.js');
  setSeparateSandboxDb(db, src.id, true);
  await provision({ appId: src.id, tenant: SANDBOX_TENANT }, 'postgres');
  const p = mdb.namesForScope({ appId: src.id, tenant: null });
  psql('postgres', 'CREATE ROLE crane_a9999_u LOGIN;');
  psql(p.database, "CREATE TABLE orders (id serial PRIMARY KEY, note text); INSERT INTO orders (note) VALUES ('one'), ('two'); GRANT SELECT ON orders TO crane_a9999_u;", p.username);
  const sb = mdb.namesForScope({ appId: src.id, tenant: SANDBOX_TENANT });
  psql(sb.database, "CREATE TABLE orders (id int); INSERT INTO orders VALUES (7);", sb.username);
}

test('an app goes out as one encrypted file and comes back whole', async () => {
  await makeSource();
  const { code, file, row, headers } = await exportIt('orders');
  assert.match(code, /^([0-9A-Z]{5}-){4}[0-9A-Z]{5}$/);
  assert.match(headers.get('content-disposition'), /orders-.*\.appcrane/);
  assert.ok(!JSON.stringify(db.prepare('SELECT * FROM app_moves').all()).includes(code.slice(0, 11)), 'the code is not stored');
  for (const s of ['sk_very_secret_value', 'invoice', 'orders', 'settings.json']) assert.equal(file.includes(s), false, `${s} is readable in the file`);
  assert.deepEqual(readdirSync(store.dirOf(row.id)), ['app.file'], 'no plain copy stays');
  assert.equal(statSync(store.fileOf(row.id)).mode & 0o777, 0o600);

  const id = await upload(file);
  assert.equal((await call(ada, 'POST', `/api/app-moves/${id}/check`, { code: 'nope' })).body.error.code, 'BAD_CODE');
  assert.equal((await call(ada, 'POST', `/api/app-moves/${id}/check`, { code: fmt.newCode() })).body.error.code, 'WRONG_CODE');
  assert.equal((await call(ada, 'POST', `/api/app-moves/${id}/check`, { code: ` ${code.toLowerCase().replace(/-/g, ' ')} ` })).status, 202);
  const m = await settle(ada, `/api/app-moves/${id}`);
  assert.equal(m.status, 'ready', m.error);
  assert.deepEqual([m.report.name, m.report.slug, m.report.slug_taken, m.report.server, m.report.code, m.report.variables, m.report.people.known_here], ['Orders', 'orders', true, 'old.example.com', 'repository', 3, 3]);
  const kept = readdirSync(store.dirOf(id), { recursive: true }).filter((f) => statSync(join(store.dirOf(id), f)).isFile() && !/tgz|dump|bundle/.test(f));
  for (const f of kept) assert.equal(readFileSync(join(store.dirOf(id), f)).includes('sk_very'), false, `${f} holds a secret in the clear`);

  assert.equal((await call(ada, 'POST', `/api/app-moves/${id}/run`, {})).body.error.code, 'SLUG_TAKEN');
  assert.equal((await call(mia, 'GET', `/api/app-moves/${id}`)).status, 403);
  assert.equal((await call(neo, 'GET', `/api/app-moves/${id}`)).status, 404, 'only the uploader sees it');
  assert.equal((await call(ada, 'POST', `/api/app-moves/${id}/run`, { slug: 'orders-new', name: 'Orders new', people: true })).status, 202);
  const done = await settle(ada, `/api/app-moves/${id}`);
  assert.equal(done.status, 'done', done.error);

  const got = db.prepare("SELECT * FROM apps WHERE slug = 'orders-new'").get();
  assert.deepEqual([got.name, got.description, got.category, got.source_type], ['Orders new', 'Order desk', 'Sales', 'managed']);
  assert.deepEqual([got.domain, got.visibility === 'public', got.auth_bypass_paths, got.auth_mode], [null, false, null, 'authenticated'], 'nothing that opens the app comes along');
  assert.deepEqual(JSON.parse(got.resource_limits), { max_ram_mb: 1024, max_cpu_percent: 80 });
  assert.equal(await git.getBranchHeadSha('orders-new', 'main'), await git.getBranchHeadSha('orders', 'main'));
  assert.equal(got.last_managed_push_sha, done.result.commit);
  const env = Object.fromEntries(db.prepare('SELECT env, key, value_encrypted AS v FROM env_vars WHERE app_id = ?').all(got.id).map((r) => [`${r.env}.${r.key}`, decrypt(r.v)]));
  assert.deepEqual(env, { 'production.STRIPE_KEY': 'sk_very_secret_value', 'production.BASE_URL': 'https://old.example.com/orders', 'sandbox.STRIPE_KEY': 'sk_test' });
  assert.equal(readStoredEnvFile(db, got.id, 'production', 'web/.env').content.toString(), 'A=1\n');
  assert.equal(readFileSync(shared('orders-new', 'production', 'data', 'up', 'a.txt'), 'utf8'), 'invoice');
  assert.equal(readFileSync(shared('orders-new', 'production', 'volumes', 'config', 'c.ini'), 'utf8'), 'x=1');
  assert.ok(existsSync(join(DATA, 'apps', 'orders-new', 'icon.png')));
  assert.equal(db.prepare('SELECT data_classification AS d FROM app_intake WHERE app_id = ?').get(got.id).d, 'confidential');
  assert.equal(db.prepare('SELECT enabled FROM app_production_approval WHERE app_id = ?').get(got.id).enabled, 1);
  assert.deepEqual({ ...db.prepare("SELECT endpoint, interval_sec FROM health_configs WHERE app_id = ? AND env = 'production'").get(got.id) }, { endpoint: '/up', interval_sec: 60 });
  const roles = Object.fromEntries(db.prepare('SELECT u.name, r.app_role FROM app_user_roles r JOIN users u ON u.id = r.user_id WHERE r.app_id = ?').all(got.id).map((r) => [r.name, r.app_role]));
  assert.deepEqual(roles, { ada: 'owner', olga: 'admin', neo: 'admin', mia: 'user' }, 'only the importer owns it');
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM app_role_grants WHERE app_id = ? AND user_id = ?').get(got.id, mia.id).n, 1);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM deployments WHERE app_id = ?').get(got.id).n, 0, 'nothing is deployed');
  const todo = done.result.todo.join('\n');
  for (const s of ['BASE_URL', 'orders.example.org', 'sign-in', 'private']) assert.ok(todo.includes(s), `${s} in the list`);
  assert.equal(existsSync(store.dirOf(id)), false, 'the unpacked file is gone');
  const audit = db.prepare("SELECT action, detail FROM audit_log WHERE action LIKE 'app-move-%'").all();
  assert.deepEqual([...new Set(audit.map((a) => a.action))].sort(), ['app-move-download', 'app-move-export', 'app-move-import']);
  assert.ok(!JSON.stringify(audit).includes('sk_') && !JSON.stringify(audit).includes(code));

  if (noPg) return;
  const p = mdb.namesForScope({ appId: got.id, tenant: null });
  assert.equal(psql(p.database, 'SELECT count(*) FROM orders', p.username), '2');
  assert.equal(psql(p.database, "INSERT INTO orders (note) VALUES ('three') RETURNING id", p.username), '3', 'the counter came along');
  assert.equal(psql(p.database, "SELECT has_table_privilege('crane_a9999_u', 'orders', 'SELECT')"), 'f', 'a login of the same name here is somebody else');
  const { SANDBOX_TENANT } = await import('../server/services/sandboxDb.js');
  assert.equal(psql(mdb.namesForScope({ appId: got.id, tenant: SANDBOX_TENANT }).database, 'SELECT id FROM orders'), '7');
});

test('who may, and from where', async () => {
  assert.equal((await call(mia, 'POST', '/api/apps/orders/move-exports')).status, 403);
  assert.equal((await call(olga, 'POST', '/api/apps/orders/move-exports', undefined, { key: true })).body.error.code, 'SESSION_REQUIRED');
  assert.equal((await call(ada, 'POST', '/api/app-moves', { filename: 'x', size_bytes: 10 }, { key: true })).body.error.code, 'SESSION_REQUIRED');
  assert.equal((await call(mia, 'POST', '/api/app-moves', { filename: 'x', size_bytes: 10 })).status, 403, 'needs the right to create apps');
  db.prepare("UPDATE identity_sessions SET created_at = datetime('now', '-60 minutes') WHERE token_hash = ?").run(hashApiKey('tok-olga'));
  assert.equal((await call(olga, 'POST', '/api/apps/orders/move-exports')).body.error.code, 'STEP_UP_REQUIRED');
  const id = db.prepare("SELECT id FROM app_moves WHERE direction = 'export'").get().id;
  assert.equal((await call(olga, 'GET', `/api/apps/orders/move-exports/${id}/download`)).body.error.code, 'STEP_UP_REQUIRED');
  db.prepare("UPDATE identity_sessions SET created_at = datetime('now') WHERE token_hash = ?").run(hashApiKey('tok-olga'));
  assert.equal((await call(olga, 'GET', `/api/apps/orders-new/move-exports/${id}/download`)).status, 403);
});

test('a step that fails leaves no app, and the file can be tried again', async () => {
  const { code, file } = await exportIt('orders');
  const m = await openIt(file, code);
  store.__setMoveAppSeamForTests({ ...seam, extract: async () => { throw new Error('boom /var/secret/path'); } });
  await call(ada, 'POST', `/api/app-moves/${m.id}/run`, { slug: 'orders-two' });
  const bad = await settle(ada, `/api/app-moves/${m.id}`);
  assert.equal(bad.status, 'ready');
  assert.match(bad.error, /files could not be copied/);
  assert.ok(!bad.error.includes('/var/'));
  assert.equal(db.prepare("SELECT 1 FROM apps WHERE slug = 'orders-two'").get(), undefined);
  store.__setMoveAppSeamForTests(seam);
  await call(ada, 'POST', `/api/app-moves/${m.id}/run`, { slug: 'orders-two' });
  const ok = await settle(ada, `/api/app-moves/${m.id}`);
  assert.equal(ok.status, 'done', ok.error);
  assert.equal(ok.result.people, null);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM app_user_roles r JOIN apps a ON a.id = r.app_id WHERE a.slug = 'orders-two'").get().n, 1, 'nobody is added unless asked');
});

test('image, GitHub and upload apps; somebody who is not a platform admin brings them in', async () => {
  db.prepare("INSERT INTO role_permissions (permission, role, granted) VALUES ('platform.create_app', 'user', 1) ON CONFLICT DO UPDATE SET granted = 1").run();
  const make = (slug, set) => {
    const id = Number(db.prepare(`INSERT INTO apps (name, slug, slot, source_type, resource_limits) VALUES (?, ?, ?, 'image', '{"max_ram_mb":2048,"max_cpu_percent":50}')`).run(slug, slug, 500 + slug.charCodeAt(0)).lastInsertRowid);
    for (const [k, v] of Object.entries(set)) db.prepare(`UPDATE apps SET ${k} = ? WHERE id = ?`).run(v, id);
    db.prepare("INSERT INTO app_user_roles (app_id, user_id, app_role) VALUES (?, ?, 'owner')").run(id, olga.id);
  };
  make('wiki', { image_ref: 'ghcr.io/acme/wiki:1.2', container_port: 8080, volume_paths: '["/config"]', container_command: '["serve"]' });
  make('from-hub', { source_type: 'github', github_url: 'https://github.com/acme/tool', branch: 'dev' });
  make('uploaded', { source_type: 'upload' });
  for (const [slug, want] of [['wiki', { source_type: 'image', image_ref: 'ghcr.io/acme/wiki:1.2', container_port: 8080, volume_paths: '["/config"]', container_command: '["serve"]' }], ['from-hub', { source_type: 'github', github_url: 'https://github.com/acme/tool', branch: 'dev' }], ['uploaded', { source_type: 'upload' }]]) {
    const { code, file } = await exportIt(slug);
    const m = await openIt(file, code, olga);
    assert.equal(m.status, 'ready', m.error);
    assert.equal(m.report.people.known_here, 0, 'the importer is not counted');
    assert.equal((await call(olga, 'POST', `/api/app-moves/${m.id}/run`, { slug: `${slug}-b` })).status, 202);
    const done = await settle(olga, `/api/app-moves/${m.id}`);
    assert.equal(done.status, 'done', done.error);
    const got = db.prepare('SELECT * FROM apps WHERE slug = ?').get(`${slug}-b`);
    for (const [k, v] of Object.entries(want)) assert.equal(got[k], v, `${slug} ${k}`);
    assert.notEqual(JSON.parse(got.resource_limits || '{}').max_ram_mb, 2048);
    assert.match(done.result.todo.join('\n'), /platform admin for 2048 MB/);
    assert.equal(db.prepare('SELECT COUNT(*) AS n FROM deployments WHERE app_id = ?').get(got.id).n, 0);
  }
});

test('a file from outside is trusted with nothing', async () => {
  const code = fmt.newCode();
  const work = mkdtempSync(join(DATA, 'evil-'));
  const good = { kind: 'appcrane-app', format: 1, app: { name: 'E', slug: 'evil', code: 'upload' } };
  // Packed by hand: packFile refuses to write such names.
  const pack = async (files, link) => {
    const d = mkdtempSync(join(work, 'd-')); const out = join(work, `${createHash('sha1').update(d).digest('hex')}.f`);
    for (const [n, b] of Object.entries(files)) writeFileSync(join(d, n), b);
    if (link) symlinkSync('/etc/passwd', join(d, link));
    await fmt.packFile(d, [...Object.keys(files), ...(link ? [link] : [])], out, code);
    return readFileSync(out);
  };
  const refuse = async (buf, want) => {
    const m = await openIt(buf, code);
    assert.equal(m.status, 'failed', String(want)); assert.match(m.error, want);
    assert.equal(existsSync(store.dirOf(m.id)), false);
  };
  await assert.rejects(pack({ 'settings.json': '{}', 'evil.sh': 'x' }), /refusing member/);
  await refuse(await pack({ 'settings.json': JSON.stringify(good) }, 'icon.img'), /not an app file/);
  await refuse(await pack({ 'icon.img': PNG }), /not an app file/);
  await refuse(await pack({ 'settings.json': JSON.stringify({ ...good, format: 2 }) }), /newer AppCrane/);
  await refuse(await pack({ 'settings.json': JSON.stringify(good), 'data-production.tgz': 'not gzip' }), /damaged/);
  const cut = await pack({ 'settings.json': JSON.stringify(good) });
  cut[cut.length - 20] ^= 1;
  await refuse(cut, /damaged/);
  const id = await upload(Buffer.from('PK plain zip file, not one of ours, long enough to hold a header'));
  assert.equal((await call(ada, 'POST', `/api/app-moves/${id}/check`, { code })).body.error.code, 'NOT_AN_APP_FILE');
  const bomb = join(work, 'b.tgz'); writeFileSync(bomb, gzipSync(Buffer.alloc(5_000_000)));
  await assert.rejects(fmt.gunzippedBytes(bomb, 1_000_000), (e) => e.code === 'DISK_FULL');

  const bad = (patch, names = ['settings.json']) => assert.throws(() => parseSettings(JSON.stringify({ ...good, ...patch }), names), (e) => e.code === 'BAD_APP_FILE');
  bad({ env: { production: { 'A B': 'x' } } });
  bad({ app: { ...good.app, volume_paths: ['/data/../etc'] } });
  bad({ app: { ...good.app, code: 'repository', head: 'refs/heads/--upload-pack=x' } }, ['settings.json', 'repo.bundle']);
  bad({ databases: [{ engine: 'postgres', env: 'production', db_name: 'x"; DROP' }] }, ['settings.json', 'db-postgres-production.dump']);
  bad({}, ['settings.json', 'db-postgres-production.dump']);
  assert.equal(parseSettings(JSON.stringify({ ...good, people: [{ email: 'A@b.c', app_role: 'owner' }] }), ['settings.json']).people[0].app_role, 'admin');
});

test('uploads arrive in order and only up to their size', async () => {
  const b = (await call(ada, 'POST', '/api/app-moves', { filename: 'x', size_bytes: 100 })).body;
  assert.equal((await call(ada, 'POST', `/api/app-moves/${b.id}/check`, { code: fmt.newCode() })).body.error.code, 'UPLOAD_INCOMPLETE');
  assert.equal((await call(ada, 'PUT', `/api/app-moves/${b.id}/data?offset=5`, Buffer.alloc(5))).body.received_bytes, 0);
  assert.equal((await call(ada, 'PUT', `/api/app-moves/${b.id}/data?offset=0`, Buffer.alloc(60))).status, 200);
  assert.equal((await call(ada, 'PUT', `/api/app-moves/${b.id}/data?offset=60`, Buffer.alloc(60))).status, 413);
  assert.equal((await call(ada, 'PUT', `/api/app-moves/${b.id}/data?offset=60`, Buffer.alloc(40))).body.received_bytes, 100);
});

test('databases from another server: no foreign logins, renamed, definers dropped', async () => {
  const pg = restoreArgs('postgres', { container: 'c', database: 'crane_a5', username: 'crane_a5_u', from: 'crane_a42' });
  assert.ok(pg.includes('--no-privileges'));
  assert.ok(!restoreArgs('postgres', { container: 'c', database: 'crane_a5', username: 'crane_a5_u' }).includes('--no-privileges'), 'a restore on the same server is unchanged');
  const mongo = restoreArgs('mongo', { container: 'c', database: 'crane_a5', username: 'crane_a5_u', port: 27017, scratch: '/tmp/appcrane-restore-' + 'a'.repeat(24), from: 'crane_a42' });
  assert.match(mongo.join(' '), /--nsFrom "\$5\.\*" --nsTo "\$3\.\*"/);
  assert.equal(mongo.at(-1), 'crane_a42');
  const sql = [
    '/*!50001 CREATE ALGORITHM=UNDEFINED */', '/*!50013 DEFINER=`crane_a42_u`@`%` SQL SECURITY DEFINER */', '/*!50001 VIEW `v` AS select 1 */;',
    '/*!50003 CREATE*/ /*!50017 DEFINER=`crane_a42_u`@`%`*/ /*!50003 TRIGGER t BEFORE INSERT ON x FOR EACH ROW SET NEW.a = 1 */;;',
    'CREATE DEFINER=`crane_a42_u`@`%` PROCEDURE `p`()', "INSERT INTO `x` VALUES ('CREATE DEFINER=`crane_a42_u`@`%` PROCEDURE','" + 'y'.repeat(5000) + "é');", '',
  ].join('\n');
  for (const size of [1, 7, 1023, 1024, 1025, 100000]) {
    const buf = Buffer.from(sql); const out = [];
    for await (const c of definerless(async function* () { for (let i = 0; i < buf.length; i += size) yield buf.subarray(i, i + size); }())) out.push(c);
    const got = Buffer.concat(out).toString();
    assert.equal(got, sql.split('\n').map((l) => (l.startsWith('INSERT') ? l : l.replace(/DEFINER=`crane_a42_u`@`%`/, 'DEFINER=CURRENT_USER'))).join('\n'), `pieces of ${size}`);
  }
});

test('files go after a day, and a restart ends what was running', () => {
  const r = store.create({ direction: 'import', userId: ada.id, filename: 'x', status: 'importing' });
  store.failInterruptedMoves();
  assert.equal(store.row(r.id).status, 'failed');
  db.prepare("UPDATE app_moves SET expires_at = datetime('now', '-1 minute')").run();
  mkdirSync(store.dirOf('f'.repeat(24)));
  store.sweepAppMoves();
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM app_moves').get().n, 0);
  assert.deepEqual(readdirSync(join(DATA, 'app-moves')), []);
});
