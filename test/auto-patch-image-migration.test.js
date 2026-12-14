import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'fs';
import { join } from 'path';
import { fileURLToPath } from 'url';
import Database from 'better-sqlite3';

// Migration 338 adds image_patch_runs and rebuilds promotion_requests so its
// source CHECK admits 'image-patch'. Every row and column of promotion_requests
// survives, its indexes are recreated, and the old sources still insert.

const MIG = join(fileURLToPath(new URL('..', import.meta.url)), 'server', 'migrations');
const sql = (f) => readFileSync(join(MIG, f), 'utf8');
const FILE = readdirSync(MIG).find((f) => f.startsWith('338-'));

function before338() {
  const db = new Database(':memory:');
  db.exec(`CREATE TABLE users (id INTEGER PRIMARY KEY); CREATE TABLE apps (id INTEGER PRIMARY KEY, slug TEXT); CREATE TABLE deployments (id INTEGER PRIMARY KEY);
    INSERT INTO apps (id, slug) VALUES (7, 'a'); INSERT INTO users (id) VALUES (1);`);
  db.exec(sql('149-auto-patch.sql'));
  db.exec(sql('151-runtime-patch.sql').split('-- Platform admins are e-mailed')[0].replace(/ALTER TABLE deployments[^;]*;/g, ''));
  for (const f of ['325-auto-patch-lockfiles.sql', '326-production-dual-approval.sql']) db.exec(sql(f));
  return db;
}

test('338 keeps every promotion request and column, admits image-patch, keeps the indexes', () => {
  const db = before338();
  const cols = () => db.prepare("SELECT name FROM pragma_table_info('promotion_requests') ORDER BY name").all().map((c) => c.name);
  const idx = () => db.prepare("SELECT name, sql FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL AND tbl_name = 'promotion_requests' ORDER BY name").all();
  const colsBefore = cols();
  const idxBefore = idx();
  db.prepare(`INSERT INTO promotion_requests (id, app_id, status, sandbox_deployment_id, sandbox_version, requested_by, source, source_run_id, promote_opts_json,
    owner_approved_by, owner_approved_at, decision_note, result_deployment_id, created_at, expires_at)
    VALUES (5, 7, 'promoted', 40, '1.2', 1, 'runtime-patch', 9, '{"x":1}', 1, '2026-12-01 00:00:00', 'ok', 41, '2026-12-01 00:00:00', '2026-12-08 00:00:00')`).run();
  assert.throws(() => db.prepare("INSERT INTO promotion_requests (app_id, sandbox_deployment_id, source, expires_at) VALUES (7, 1, 'image-patch', 'x')").run(), /CHECK/);
  const rowBefore = db.prepare('SELECT * FROM promotion_requests WHERE id = 5').get();

  db.exec(sql(FILE));

  assert.deepEqual(cols(), colsBefore);
  assert.deepEqual(idx(), idxBefore);
  assert.deepEqual(db.prepare('SELECT * FROM promotion_requests WHERE id = 5').get(), rowBefore);
  for (const s of ['user', 'auto-patch', 'runtime-patch', 'image-patch']) {
    db.prepare("INSERT INTO promotion_requests (app_id, sandbox_deployment_id, source, status, expires_at) VALUES (7, 1, ?, 'cancelled', 'x')").run(s);
  }
  assert.throws(() => db.prepare("INSERT INTO promotion_requests (app_id, sandbox_deployment_id, source, expires_at) VALUES (7, 1, 'other', 'x')").run(), /CHECK/);
  assert.equal(db.pragma('foreign_keys', { simple: true }), 1);
});

test('338 image_patch_runs: one running run per app, one run per app, advisory set and image', () => {
  const db = before338();
  db.exec(sql(FILE));
  const add = db.prepare("INSERT INTO image_patch_runs (app_id, advisory_key, env, from_image, status) VALUES (7, ?, 'production', ?, ?)");
  add.run('k1', 'img@sha256:1', 'running');
  assert.throws(() => add.run('k2', 'img@sha256:1', 'running'), /UNIQUE/);
  assert.throws(() => add.run('k1', 'img@sha256:1', 'fallback'), /UNIQUE/);
  add.run('k1', 'img@sha256:2', 'fallback');
  assert.throws(() => add.run('k3', 'x', 'done'), /CHECK/);
});
