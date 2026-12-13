import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, readdirSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { fileURLToPath } from 'url';
import Database from 'better-sqlite3';

// Migration 335 rebuilds both run tables for the status 'applied_sandbox' and
// puts the runs that ended only because production had no release with a
// recorded commit back in the queue, once.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-mig-335-'));
process.env.ENCRYPTION_KEY = 'f'.repeat(64);
process.env.LOG_LEVEL = 'error';
const MIG = join(fileURLToPath(new URL('..', import.meta.url)), 'server', 'migrations');
const sql = (f) => readFileSync(join(MIG, f), 'utf8');
const FILE = readdirSync(MIG).find((f) => f.startsWith('335-'));
const OLD_REASON = 'production has no live release with a recorded commit, so there is nothing auto-patch may build on; a person must deploy production first.';

function before335() {
  const db = new Database(':memory:');
  db.exec(`CREATE TABLE users (id INTEGER PRIMARY KEY); CREATE TABLE apps (id INTEGER PRIMARY KEY, slug TEXT); CREATE TABLE deployments (id INTEGER PRIMARY KEY);
    INSERT INTO apps (id, slug) VALUES (7, 'a');`);
  db.exec(sql('149-auto-patch.sql'));
  db.exec(sql('151-runtime-patch.sql').split('-- Platform admins are e-mailed')[0].replace(/ALTER TABLE deployments[^;]*;/g, ''));
  for (const f of ['325-auto-patch-lockfiles.sql', '326-production-dual-approval.sql', '333-auto-patch-high-severity.sql']) db.exec(sql(f));
  return db;
}

test('335 re-queues only the runs that ended for the old reason', () => {
  const db = before335();
  const add = db.prepare(`INSERT INTO auto_patch_runs (id, app_id, request_id, advisory_id, ecosystem, package, status, reason) VALUES (?, 7, ?, 'GHSA-1', 'npm', 'p', ?, ?)`);
  const others = [
    [2, 'fallback', 'OSV publishes no fixed version for this advisory.'],
    [3, 'fallback', 'the branch has changes that are not in production (main is at a, production deployment #1 runs b); a person must promote them first.'],
    [4, 'applied', null], [5, 'rolled_back', 'x'], [6, 'ineligible', 'medium'], [8, 'awaiting_approval', 'y'],
    [9, 'fallback', `${OLD_REASON} And more.`],
  ];
  add.run(1, 101, 'fallback', OLD_REASON);
  for (const [id, status, reason] of others) add.run(id, 100 + id, status, reason);
  db.prepare("UPDATE auto_patch_runs SET retry_after = '2099-01-01 00:00:00'").run();

  db.exec(sql(FILE));

  const got = Object.fromEntries(db.prepare('SELECT id, status, retry_after FROM auto_patch_runs').all().map((r) => [r.id, [r.status, r.retry_after]]));
  assert.deepEqual(got[1], ['deferred', null]);
  for (const [id, status] of others) assert.deepEqual(got[id], [status, '2099-01-01 00:00:00'], `run ${id}`);
});

test('335 keeps every column of both tables, admits the new status, and keeps the indexes', () => {
  const db = before335();
  const shape = (t) => db.prepare(`SELECT name FROM pragma_table_info('${t}') ORDER BY name`).all().map((c) => c.name);
  const idx = () => db.prepare("SELECT name, sql FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL AND tbl_name LIKE '%patch_runs' ORDER BY name").all();
  const fill = (t, fixed) => {
    const cols = shape(t);
    const v = (c) => fixed[c] ?? `v-${c}`;
    db.prepare(`INSERT INTO ${t} (${cols.join(', ')}) VALUES (${cols.map(() => '?').join(', ')})`).run(...cols.map(v));
  };
  const nums = { id: 3, app_id: 7, request_id: 11, sandbox_deployment_id: 12, production_deployment_id: 13, release_check_id: 14, promotion_request_id: 15, status: 'fallback' };
  fill('auto_patch_runs', nums);
  fill('runtime_patch_runs', nums);
  const snap = () => ['auto_patch_runs', 'runtime_patch_runs'].map((t) => ({ ...db.prepare(`SELECT * FROM ${t}`).get() }));
  const was = { a: shape('auto_patch_runs'), r: shape('runtime_patch_runs'), rows: snap(), idx: idx() };

  db.exec(sql(FILE));

  assert.deepEqual({ a: shape('auto_patch_runs'), r: shape('runtime_patch_runs'), rows: snap(), idx: idx() }, was);
  for (const t of ['auto_patch_runs', 'runtime_patch_runs']) {
    db.prepare(`UPDATE ${t} SET status = 'applied_sandbox'`).run();
    assert.throws(() => db.prepare(`UPDATE ${t} SET status = 'bogus'`).run(), /CHECK/);
  }
  assert.equal(db.pragma('foreign_keys', { simple: true }), 1);
});

test('a re-queued run is a candidate on the next sweep; one that ends again is not', async () => {
  const { initDb, getDb } = await import('../server/db.js');
  initDb();
  const db = getDb();
  const { candidateRequests } = await import('../server/services/autoPatch/worker.js');
  const app = Number(db.prepare("INSERT INTO apps (name,slug,slot) VALUES ('a','a',950)").run().lastInsertRowid);
  const req = Number(db.prepare("INSERT INTO enhancement_requests (app_slug, user_name, message, status, vuln_key) VALUES ('a', 'x', 'm', 'new', '[1,\"npm\",\"p\",\"G\"]')").run().lastInsertRowid);
  db.prepare("INSERT INTO auto_patch_runs (app_id, request_id, advisory_id, ecosystem, package, status, reason) VALUES (?, ?, 'G', 'npm', 'p', 'fallback', ?)").run(app, req, OLD_REASON);
  assert.equal(candidateRequests(db).length, 0);
  db.exec(sql(FILE).match(/UPDATE auto_patch_runs[^;]*production has no live release[^']*';/)[0]);
  assert.equal(candidateRequests(db).length, 1);
  db.prepare("UPDATE auto_patch_runs SET status = 'fallback', reason = 'other'").run();
  assert.equal(candidateRequests(db).length, 0);
});
