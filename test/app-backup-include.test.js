import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'fs';
import { execFileSync } from 'child_process';
import { tmpdir } from 'os';
import { join } from 'path';
import { fileURLToPath } from 'url';
import express from 'express';

// "Include in backups" per app (v2.187.0, migration 350): on by default for
// every app, owners and platform admins switch it. Off leaves the app out of
// the nightly local archive and the off-site set (see s3-offsite-backup.test.js
// for the off-site half) and refuses its "Back up now" with 409; the platform
// database is always backed up, and restoring existing backups is unchanged.

const ROOT = realpathSync(mkdtempSync(join(tmpdir(), 'crane-app-backup-include-')));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'c'.repeat(64);
process.env.LOG_LEVEL = 'error';

const { initDb, getDb } = await import('../server/db.js');
initDb();
const pro = await import('../server/pro/index.js');
pro._setLicensedForTests(true);
const db = getDb();
const { generateApiKey, hashApiKey, encrypt } = await import('../server/services/encryption.js');
const { errorHandler } = await import('../server/utils/errors.js');
const prefs = await import('../server/services/appBackupPrefs.js');
const local = await import('../server/services/localBackup.js');
const { exportDataArchive } = await import('../server/services/configBackup.js');
const mdb = await import('../server/services/managedDb.js');

const api = express();
api.use(express.json());
api.use('/api/apps', (await import('../server/routes/backups.js')).default);
api.use(errorHandler);
const server = await new Promise((r) => { const s = api.listen(0, '127.0.0.1', () => r(s)); });
const BASE = `http://127.0.0.1:${server.address().port}`;
after(() => {
  pro._setLicensedForTests(null);
  server.closeAllConnections?.(); server.close();
  rmSync(ROOT, { recursive: true, force: true });
});

const mkUser = (name, role) => {
  const key = generateApiKey('dhk_user');
  const id = Number(db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES (?,?,?,?,1,'human')")
    .run(name, `${name}@example.com`, role, hashApiKey(key)).lastInsertRowid);
  return { id, key };
};
const owner = mkUser('ib-owner', 'user');
const member = mkUser('ib-member', 'user');
let slot = 3950;
function mkApp(slug) {
  const id = Number(db.prepare("INSERT INTO apps (name, slug, slot, source_type, branch) VALUES (?, ?, ?, 'github', 'main')").run(slug, slug, ++slot).lastInsertRowid);
  db.prepare("INSERT INTO app_user_roles (app_id, user_id, app_role) VALUES (?, ?, 'owner')").run(id, owner.id);
  db.prepare("INSERT INTO app_user_roles (app_id, user_id, app_role) VALUES (?, ?, 'user')").run(id, member.id);
  const data = join(ROOT, 'apps', slug, 'production', 'shared', 'data');
  mkdirSync(data, { recursive: true });
  writeFileSync(join(data, 'notes.txt'), `data of ${slug}`);
  return { id, slug, data };
}
const inApp = mkApp('ib-in');
const outApp = mkApp('ib-out');
for (const a of [inApp, outApp]) {
  const { database, username } = mdb.namesForScope({ appId: a.id });
  db.prepare('INSERT INTO managed_databases (app_id, tenant, engine, db_name, db_user, password_enc) VALUES (?, ?, ?, ?, ?, ?)')
    .run(a.id, '', 'postgres', database, username, encrypt('pw-' + 'z'.repeat(30)));
}
const EXTRACT_SHIM = fileURLToPath(new URL('./fixtures/extractShim.cjs', import.meta.url));
// Dumps without a database server: the engine command goes through a docker shim.
const ops = { ...mdb.backupAccess, ensureServer: async () => {}, runAdminSql: async () => '', containerFor: (e) => `x-${e}` };
const SHIM = join(ROOT, 'bin');
mkdirSync(SHIM, { recursive: true });
writeFileSync(join(SHIM, 'docker'), `#!/usr/bin/env node
const st = require(${JSON.stringify(EXTRACT_SHIM)})(process.argv.slice(2));
if (st !== null) process.exit(st);
console.log('FAKE-DUMP');
`, { mode: 0o755 });
process.env.PATH = `${SHIM}:${process.env.PATH}`;

async function call(user, method, path, body) {
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers: { 'Content-Type': 'application/json', 'X-API-Key': user.key },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  const text = await res.text();
  let json; try { json = JSON.parse(text); } catch { json = text; }
  return { status: res.status, body: json };
}
const tarMembers = (file) => execFileSync('tar', ['-tzf', file]).toString().split('\n').filter(Boolean);

let keptBackup;
test('on by default, for every app; the list and GET say so', async () => {
  assert.equal(prefs.appBackupEnabled(inApp.id), true);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM app_backup_prefs').get().n, 0, 'no row means included');
  assert.equal((await call(member, 'GET', `/api/apps/${outApp.slug}/backup-settings`)).status, 403);
  assert.equal((await call(member, 'GET', `/api/apps/${outApp.slug}/backups`)).status, 403);
  const g = await call(owner, 'GET', `/api/apps/${outApp.slug}/backup-settings`);
  assert.equal(g.status, 200);
  assert.equal(g.body.include_in_backups, true);
  assert.equal((await call(owner, 'GET', `/api/apps/${outApp.slug}/backups`)).body.include_in_backups, true);
  assert.deepEqual(prefs.excludedApps(), []);
});

test('only an owner or a platform admin can switch it; the value must be a boolean', async () => {
  assert.equal((await call(member, 'PUT', `/api/apps/${outApp.slug}/backup-settings`, { include_in_backups: false })).status, 403);
  assert.equal((await call(owner, 'PUT', `/api/apps/${outApp.slug}/backup-settings`, { include_in_backups: 'no' })).status, 400);
  assert.equal(prefs.appBackupEnabled(outApp.id), true);
});

test('Back up now works while included and is refused with 409 while excluded; the existing backup still restores', async () => {
  db.prepare('DELETE FROM managed_databases WHERE app_id = ?').run(outApp.id);
  const b = await call(owner, 'POST', `/api/apps/${outApp.slug}/backup/production`);
  assert.equal(b.status, 200, JSON.stringify(b.body));
  keptBackup = b.body.backup.id;

  const off = await call(owner, 'PUT', `/api/apps/${outApp.slug}/backup-settings`, { include_in_backups: false });
  assert.equal(off.status, 200);
  assert.equal(off.body.include_in_backups, false);
  const audit = db.prepare("SELECT detail FROM audit_log WHERE action = 'backup-include-change' AND app_id = ?").get(outApp.id);
  assert.deepEqual(JSON.parse(audit.detail), { from: true, to: false });
  assert.equal((await call(owner, 'GET', `/api/apps/${outApp.slug}/backups`)).body.include_in_backups, false);

  const refused = await call(owner, 'POST', `/api/apps/${outApp.slug}/backup/production`);
  assert.equal(refused.status, 409);
  assert.equal(refused.body.error.code, 'APP_EXCLUDED_FROM_BACKUPS');
  assert.match(refused.body.error.message, /switched out of backups/);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM backups WHERE app_id = ?').get(outApp.id).n, 1);

  writeFileSync(join(outApp.data, 'notes.txt'), 'overwritten');
  const admin = mkUser('ib-admin', 'platform_admin');
  // A platform admin switches it without an app assignment ...
  const viaAdmin = await call(admin, 'PUT', `/api/apps/${outApp.slug}/backup-settings`, { include_in_backups: false });
  assert.equal(viaAdmin.status, 200, JSON.stringify(viaAdmin.body));
  // ... and restores (keep_running is platform-admin only; restoring data needs an assignment).
  db.prepare("INSERT INTO app_user_roles (app_id, user_id, app_role) VALUES (?, ?, 'owner')").run(outApp.id, admin.id);
  const r = await call(admin, 'POST', `/api/apps/${outApp.slug}/restore/${keptBackup}`, { include_database: false, keep_running: true });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(readFileSync(join(outApp.data, 'notes.txt'), 'utf8'), `data of ${outApp.slug}`);
});

test('the data archive leaves out an excluded app\'s icons, /data and database dumps, and keeps the platform database', async () => {
  const icon = join(ROOT, 'apps', outApp.slug, 'icon.png');
  writeFileSync(icon, 'png');
  const { database, username } = mdb.namesForScope({ appId: outApp.id });
  db.prepare('INSERT INTO managed_databases (app_id, tenant, engine, db_name, db_user, password_enc) VALUES (?, ?, ?, ?, ?, ?)')
    .run(outApp.id, '', 'postgres', database, username, encrypt('pw-' + 'z'.repeat(30)));
  const out = await exportDataArchive({ dest: join(ROOT, 'excl.tar.gz'), managedDbOps: ops, excludeApps: prefs.excludedApps() });
  const members = tarMembers(out.path);
  assert.ok(members.includes('deployhub.db'));
  assert.ok(members.some((m) => m.startsWith(`apps/${inApp.slug}/production/shared/data`)));
  assert.ok(!members.some((m) => m.startsWith(`apps/${outApp.slug}/`)), members.join(' '));
  assert.deepEqual(out.manifest.excluded_apps, [outApp.slug]);
  assert.deepEqual(out.manifest.managed_db.databases.map((d) => d.app_id), [inApp.id], 'only the included app\'s database is dumped');
});

test('the nightly local archive records the exclusion; switched back on, the app is in again', async () => {
  db.prepare('DELETE FROM managed_databases').run();
  const r = await local.runLocalBackup();
  const manifest = JSON.parse(execFileSync('tar', ['-xzOf', r.path, 'appcrane-backup.json']).toString());
  assert.deepEqual(manifest.excluded_apps, [outApp.slug]);
  assert.ok(tarMembers(r.path).includes('deployhub.db'));

  const on = await call(owner, 'PUT', `/api/apps/${outApp.slug}/backup-settings`, { include_in_backups: true });
  assert.equal(on.body.include_in_backups, true);
  assert.deepEqual(prefs.excludedApps(), []);
  const again = await local.runLocalBackup();
  const m2 = JSON.parse(execFileSync('tar', ['-xzOf', again.path, 'appcrane-backup.json']).toString());
  assert.deepEqual(m2.excluded_apps, []);
  const full = await exportDataArchive({ dest: join(ROOT, 'incl.tar.gz'), excludeApps: prefs.excludedApps() });
  assert.ok(tarMembers(full.path).some((m) => m.startsWith(`apps/${outApp.slug}/production/shared/data`)));
  assert.equal((await call(owner, 'POST', `/api/apps/${outApp.slug}/backup/production`)).status, 200);
});
