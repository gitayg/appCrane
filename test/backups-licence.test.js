import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';
import express from 'express';

// Backups are a licensed feature (v2.187.0, the owner's decision of 2026-12-19).
// Without a valid licence: no scheduled or on-demand backup is taken, every
// refusal is 402 PRO_REQUIRED, and every surface says so instead of reporting
// a failure. Restoring, listing and downloading existing backups stay free,
// and internal safety copies (pre-update snapshots, the data export, auto-patch
// dumps) never ask for a licence. Real routers on 127.0.0.1, a temp DATA_DIR,
// real files and a real `tar` backup.

const ROOT = realpathSync(mkdtempSync(join(tmpdir(), 'crane-backups-licence-')));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'b'.repeat(64);
process.env.LOG_LEVEL = 'error';

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const pro = await import('../server/pro/index.js');
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
const { errorHandler } = await import('../server/utils/errors.js');
const { callTool } = await import('../server/services/mcpTools.js');
const { BACKUPS_LICENCE_NOTICE } = await import('../server/services/backupLicence.js');
const local = await import('../server/services/localBackup.js');
const sched = await import('../server/services/backupScheduler.js');
const health = await import('../server/services/platformBackupHealth.js');
const jobs = await import('../server/services/jobHealth.js');

const api = express();
api.use(express.json());
api.use('/api/apps', (await import('../server/routes/backups.js')).default);
api.use('/api/settings', (await import('../server/routes/jobHealth.js')).default);
api.use('/api/settings', (await import('../server/routes/settings.js')).default);
api.use(errorHandler);
const server = await new Promise((r) => { const s = api.listen(0, '127.0.0.1', () => r(s)); });
const BASE = `http://127.0.0.1:${server.address().port}`;

after(() => {
  pro._setLicensedForTests(null);
  local.stopLocalBackupScheduler();
  server.closeAllConnections?.(); server.close();
  rmSync(ROOT, { recursive: true, force: true });
});

const key = generateApiKey('dhk_user');
const adminId = Number(db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES ('bl-admin','bl-admin@example.com','platform_admin',?,1,'human')")
  .run(hashApiKey(key)).lastInsertRowid);
const admin = db.prepare('SELECT * FROM users WHERE id = ?').get(adminId);
const appId = Number(db.prepare("INSERT INTO apps (name, slug, slot, source_type, branch) VALUES ('BL', 'bl-app', 3901, 'github', 'main')").run().lastInsertRowid);
db.prepare("INSERT INTO app_user_roles (app_id, user_id, app_role) VALUES (?, ?, 'owner')").run(appId, adminId);
const DATA = join(ROOT, 'apps', 'bl-app', 'production', 'shared', 'data');
mkdirSync(DATA, { recursive: true });
writeFileSync(join(DATA, 'notes.txt'), 'the original');

async function call(method, path, body) {
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers: { 'Content-Type': 'application/json', 'X-API-Key': key },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  const text = await res.text();
  let json; try { json = JSON.parse(text); } catch { json = text; }
  return { status: res.status, body: json };
}
const unwrap = (r) => (typeof r === 'string' ? JSON.parse(r) : (r?.content ? JSON.parse(r.content[0].text) : r));
const setting = (k) => db.prepare('SELECT value FROM settings WHERE key = ?').get(k)?.value ?? null;
const backupRows = () => db.prepare('SELECT COUNT(*) AS n FROM backups WHERE app_id = ?').get(appId).n;
const assertProRequired = (r) => {
  assert.equal(r.status, 402, JSON.stringify(r.body));
  assert.equal(r.body.error.code, 'PRO_REQUIRED');
  assert.ok(r.body.error.message.startsWith(BACKUPS_LICENCE_NOTICE), r.body.error.message);
  assert.equal(r.body.error.feature, 'backups');
  assert.match(r.body.error.contact_url, /^https:\/\/appcrane\.dev\/contact\.html#pro-licence$/);
};

let backupId;
test('licensed: per-app "Back up now" and "Back up locally now" work as before', async () => {
  pro._setLicensedForTests(true);
  const b = await call('POST', '/api/apps/bl-app/backup/production');
  assert.equal(b.status, 200, JSON.stringify(b.body));
  backupId = b.body.backup.id;
  const l = await call('GET', '/api/apps/bl-app/backups');
  assert.equal(l.body.backups_licence.licensed, true);
  assert.equal(l.body.backups_licence.notice, null);
  const run = await call('POST', '/api/settings/backup/local/run');
  assert.equal(run.status, 200, JSON.stringify(run.body));
  assert.equal(run.body.ok, true, JSON.stringify(run.body));
  assert.equal((await local.listLocalBackups()).length, 1);
});

test('unlicensed: per-app backup is refused with 402 PRO_REQUIRED and writes nothing', async () => {
  pro._setLicensedForTests(false);
  const before = backupRows();
  const filesBefore = readdirSync(join(ROOT, 'backups', 'bl-app')).sort();
  for (const env of ['production', 'sandbox']) assertProRequired(await call('POST', `/api/apps/bl-app/backup/${env}`));
  assert.equal(backupRows(), before);
  assert.deepEqual(readdirSync(join(ROOT, 'backups', 'bl-app')).sort(), filesBefore);
});

test('unlicensed: listing and restoring an existing backup stay free, and the list says why no new one can be taken', async () => {
  pro._setLicensedForTests(false);
  const l = await call('GET', '/api/apps/bl-app/backups');
  assert.equal(l.status, 200);
  assert.equal(l.body.backups.length, 1);
  assert.deepEqual(l.body.backups_licence, {
    licensed: false, notice: BACKUPS_LICENCE_NOTICE, contact_url: 'https://appcrane.dev/contact.html#pro-licence', licence_page: '/settings#security',
  });
  writeFileSync(join(DATA, 'notes.txt'), 'overwritten');
  const r = await call('POST', `/api/apps/bl-app/restore/${backupId}`, { include_database: false, keep_running: true });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(readFileSync(join(DATA, 'notes.txt'), 'utf8'), 'the original');
});

test('unlicensed: platform "back up now" (local, off-site, Job Health run-now) is refused before anything is recorded', async () => {
  pro._setLicensedForTests(false);
  const archives = (await local.listLocalBackups()).length;
  const lastErrLocal = setting('backup_local_last_error');
  assertProRequired(await call('POST', '/api/settings/backup/local/run'));
  assertProRequired(await call('POST', '/api/settings/backup/s3/run'));
  assertProRequired(await call('POST', '/api/settings/job-health/local-backup/run'));
  assert.equal((await local.listLocalBackups()).length, archives, 'no archive written');
  assert.equal(setting('backup_local_last_error'), lastErrLocal, 'a refusal is not recorded as a failed backup');
  assert.equal(setting('backup_s3_last_error'), null, 'nor for the off-site upload');
  await assert.rejects(() => local.runLocalBackup(), (e) => e.code === 'PRO_REQUIRED' && e.status === 402);
  await assert.rejects(() => sched.runS3Backup(), (e) => e.code === 'PRO_REQUIRED' && e.status === 402);
  const runs = db.prepare("SELECT COUNT(*) AS n FROM job_runs WHERE job IN ('local-backup', 'offsite-backup') AND ok = 0").get().n;
  assert.equal(runs, 0, 'no failing run in Job Health');
});

test('unlicensed: the settings payloads and the MCP tools carry the notice; saving the configuration still works', async () => {
  pro._setLicensedForTests(false);
  const s3 = await call('GET', '/api/settings/backup/s3');
  assert.equal(s3.body.backups_licence.licensed, false);
  assert.equal(s3.body.backups_licence.notice, BACKUPS_LICENCE_NOTICE);
  assert.equal(s3.body.off_site.health.reason, 'needs-licence');
  assert.equal(s3.body.off_site.health.severity, 'needs_licence');
  const loc = await call('GET', '/api/settings/backup/local');
  assert.equal(loc.body.backups_licence.licensed, false);
  assert.equal(loc.body.enabled, true, 'the stored schedule choice is kept, so it resumes with a licence');
  const put = await call('PUT', '/api/settings/backup/local', { keep: 3 });
  assert.equal(put.status, 200);
  assert.equal(put.body.keep, 3);

  const st = unwrap(await callTool(admin, 'appcrane_get_backup_status', {}));
  assert.ok(st.summary.startsWith(BACKUPS_LICENCE_NOTICE), st.summary);
  assert.equal(st.healthy, false);
  const run = unwrap(await callTool(admin, 'appcrane_run_backup_now', {}));
  assert.equal(run.ok, false);
  assert.equal(run.code, 'PRO_REQUIRED');
  assert.equal(run.error, BACKUPS_LICENCE_NOTICE);
  const cfg = unwrap(await callTool(admin, 'appcrane_set_backup_config', { hour: 2 }));
  assert.equal(cfg.hour, 2);
  assert.match(cfg.next, /NOTHING will be uploaded/);
});

test('unlicensed: the nightly scheduler skips, Job Health shows the row disabled with the notice, and nothing fails', async () => {
  pro._setLicensedForTests(false);
  jobs._resetJobHealthForTests();
  const archives = (await local.listLocalBackups()).length;
  local.startLocalBackupScheduler();
  try {
    for (let i = 0; i < 50 && !jobs.getJobDetail('local-backup'); i++) await new Promise((r) => setTimeout(r, 20));
    const row = jobs.getJobHealth().find((j) => j.id === 'local-backup');
    assert.equal(row.status, 'disabled');
    assert.deepEqual(row.detail, { reason: 'needs-licence', message: BACKUPS_LICENCE_NOTICE });
    assert.equal((await local.listLocalBackups()).length, archives);
  } finally {
    local.stopLocalBackupScheduler();
  }
  const { noteLicence } = await import('../server/services/backupLicence.js');
  pro._setLicensedForTests(true);
  assert.equal(noteLicence('local-backup'), true);
  assert.equal(jobs.getJobDetail('local-backup'), null, 'the note is dropped once a licence exists');
});

test('unlicensed: the off-site health check records no failing run and mails nobody', async () => {
  pro._setLicensedForTests(false);
  db.prepare('DELETE FROM email_queue').run();
  const h = health.checkPlatformBackupOffsite();
  assert.equal(h.reason, 'needs-licence');
  assert.equal(h.message, BACKUPS_LICENCE_NOTICE);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM email_queue').get().n, 0);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM job_runs WHERE job = 'platform-backup-offsite' AND ok = 0").get().n, 0);
  assert.equal(jobs.getJobDetail('platform-backup-offsite').reason, 'needs-licence');

  pro._setLicensedForTests(true);
  const lic = health.checkPlatformBackupOffsite();
  assert.equal(lic.reason, 'not-configured', 'with a licence the usual verdict returns');
});

test('unlicensed: a restore drill with no local archive is skipped, not failed', async () => {
  pro._setLicensedForTests(false);
  const drills = await import('../server/services/restoreDrills.js');
  drills._setDrillDepsForTests({ offSite: async () => ({ configured: false }) });
  rmSync(local.localBackupsDir(), { recursive: true, force: true });
  db.prepare('DELETE FROM email_queue').run();
  try {
    await drills.runRestoreDrill({ trigger: 'manual' });
    const rows = drills.listDrills({ limit: 5 });
    const loc = rows.find((r) => r.source === 'local');
    assert.equal(loc.status, 'skipped');
    assert.equal(loc.error, BACKUPS_LICENCE_NOTICE);
    assert.equal(db.prepare('SELECT COUNT(*) AS n FROM email_queue').get().n, 0, 'no drill failure mail');
  } finally {
    drills._setDrillDepsForTests(null);
  }
});

test('internal safety copies never ask for a licence: pre-update snapshot and the full data export', async () => {
  pro._setLicensedForTests(false);
  const { createPreUpdateSnapshot } = await import('../server/services/updateSnapshot.js');
  writeFileSync(join(ROOT, '.env'), `ENCRYPTION_KEY=${'b'.repeat(64)}\n`);
  const snap = createPreUpdateSnapshot(ROOT, { from: 'x' });
  assert.equal(snap.ok, true, JSON.stringify(snap));
  const { exportDataArchive } = await import('../server/services/configBackup.js');
  const out = await exportDataArchive({ dest: join(ROOT, 'export-test.tar.gz') });
  assert.ok(existsSync(out.path));
});

test('the gate sits only in the backup products: safety-copy and restore code never imports it', () => {
  const root = join(dirname(fileURLToPath(import.meta.url)), '..', 'server');
  const gated = new Set([
    'services/backupLicence.js', 'services/localBackup.js', 'services/backupScheduler.js', 'services/platformBackupHealth.js',
    'services/restoreDrills.js', 'services/mcpTools.js', 'routes/backups.js', 'routes/settings.js', 'routes/jobHealth.js',
  ]);
  const walk = (d) => readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(d, e.name)) : e.name.endsWith('.js') ? [join(d, e.name)] : []));
  const importers = walk(root).filter((f) => /backupLicence\.js|requirePro\('backups'\)|(?<![.\w])has\('backups'\)/.test(readFileSync(f, 'utf8')))
    .map((f) => f.slice(root.length + 1)).filter((f) => !f.startsWith('pro/'));
  assert.deepEqual(importers.filter((f) => !gated.has(f)), [], 'a new caller of the backups gate: check it is not an internal safety copy, then list it here');
  for (const safe of ['services/managedDbBackup.js', 'services/updateSnapshot.js', 'services/configBackup.js', 'services/managedDbRestoreGuard.js', 'services/autoPatch/imageWorker.js', 'services/appRename.js']) {
    assert.ok(!importers.includes(safe), `${safe} must never be gated`);
  }
});
