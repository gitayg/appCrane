import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'fs';
import { join } from 'path';
import { fileURLToPath } from 'url';
import Database from 'better-sqlite3';

// Migration 326 rebuilds auto_patch_runs and runtime_patch_runs to admit the
// status 'awaiting_approval'. A rebuild that drops a column or a row loses the
// auto-patch history, so it is run here over tables in their 325 shape with
// rows in them.

const MIG = join(fileURLToPath(new URL('..', import.meta.url)), 'server', 'migrations');
const sql = (f) => readFileSync(join(MIG, f), 'utf8');

test('326 keeps every auto-patch and runtime-patch run, adds the new status and column, and adds the per-app switch, off', () => {
  const db = new Database(':memory:');
  db.pragma('foreign_keys = ON');
  db.exec(`CREATE TABLE users (id INTEGER PRIMARY KEY); CREATE TABLE apps (id INTEGER PRIMARY KEY, slug TEXT); CREATE TABLE deployments (id INTEGER PRIMARY KEY);
    INSERT INTO apps (id, slug) VALUES (7, 'a');`);
  db.exec(sql('149-auto-patch.sql'));
  db.exec(sql('151-runtime-patch.sql').split('-- Platform admins are e-mailed')[0].replace(/ALTER TABLE deployments[^;]*;/g, ''));
  db.exec(sql('325-auto-patch-lockfiles.sql'));
  db.prepare(`INSERT INTO auto_patch_runs (id, app_id, request_id, advisory_id, ecosystem, package, status, reason, lockfiles_json, production_deployment_id)
    VALUES (3, 7, 11, 'GHSA-1', 'npm', 'minimist', 'applied', 'ok', '["client/package-lock.json"]', 99)`).run();
  db.prepare(`INSERT INTO runtime_patch_runs (id, app_id, advisory_key, runtime, prod_image_id, status, to_digest)
    VALUES (5, 7, 'CVE-1', 'php', 'img', 'fallback', 'sha256:x')`).run();

  db.exec(sql('326-production-dual-approval.sql'));

  const ap = db.prepare('SELECT * FROM auto_patch_runs').all();
  assert.equal(ap.length, 1);
  assert.deepEqual({ ...ap[0] }, {
    id: 3, app_id: 7, request_id: 11, advisory_id: 'GHSA-1', ecosystem: 'npm', package: 'minimist', from_version: null, to_version: null,
    status: 'applied', reason: 'ok', classification_json: null, commit_sha: null, sandbox_deployment_id: null, production_deployment_id: 99,
    release_check_id: null, started_at: ap[0].started_at, finished_at: null, retry_after: null, lockfiles_json: '["client/package-lock.json"]',
    promotion_request_id: null,
  });
  const rp = db.prepare('SELECT * FROM runtime_patch_runs').all();
  assert.equal(rp.length, 1);
  assert.equal(rp[0].to_digest, 'sha256:x');
  assert.equal(rp[0].status, 'fallback');

  db.prepare("UPDATE auto_patch_runs SET status = 'awaiting_approval', promotion_request_id = 1 WHERE id = 3").run();
  db.prepare("UPDATE runtime_patch_runs SET status = 'awaiting_approval' WHERE id = 5").run();
  assert.throws(() => db.prepare("UPDATE auto_patch_runs SET status = 'bogus' WHERE id = 3").run(), /CHECK/);
  assert.throws(() => db.prepare("INSERT INTO auto_patch_runs (app_id, advisory_id, ecosystem, package, status) VALUES (7, 'x', 'npm', 'y', 'running'), (7, 'x2', 'npm', 'y', 'running')").run(), /UNIQUE/, 'one running run per app still holds');

  assert.equal(db.prepare('SELECT COUNT(*) n FROM app_production_approval').get().n, 0, 'no app has the switch on after the upgrade');
  assert.deepEqual(db.prepare('PRAGMA table_info(apps)').all().map((c) => c.name), ['id', 'slug'], 'apps itself is not altered');
  db.prepare('INSERT INTO app_production_approval (app_id, enabled) VALUES (7, 1)').run();
  assert.throws(() => db.prepare('INSERT INTO app_production_approval (app_id, enabled) VALUES (7, 2)').run(), /UNIQUE|CHECK/);
  db.prepare("INSERT INTO promotion_requests (app_id, sandbox_deployment_id, expires_at) VALUES (7, 1, datetime('now', '+7 days'))").run();
  assert.throws(() => db.prepare("INSERT INTO promotion_requests (app_id, sandbox_deployment_id, expires_at) VALUES (7, 2, datetime('now', '+7 days'))").run(), /UNIQUE/, 'one open request per app');
  assert.deepEqual(db.prepare('PRAGMA foreign_key_check').all(), []);
  assert.equal(db.pragma('foreign_keys', { simple: true }), 1);
});
