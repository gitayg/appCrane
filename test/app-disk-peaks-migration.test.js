import { test } from 'node:test';
import assert from 'node:assert/strict';
import { cpSync, mkdtempSync, mkdirSync, readdirSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { fileURLToPath } from 'url';

// Migration 340 (app_disk_peaks) applies on a fresh database and on one at
// 339 with apps in it, and its rows go with their app.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-mig-340-'));
process.env.DATA_DIR = join(ROOT, 'data');
process.env.ENCRYPTION_KEY = 'f'.repeat(64);
process.env.LOG_LEVEL = 'error';
const MIG = join(fileURLToPath(new URL('..', import.meta.url)), 'server', 'migrations');
const D = await import('../server/db.js');
const { recordMeasurement, readPeaks } = await import('../server/services/appDisk/peaks.js');
const FILE = readdirSync(MIG).find((f) => f.startsWith('340-'));

const cols = (h) => h.prepare('PRAGMA table_info(app_disk_peaks)').all().map((c) => c.name);
const COLS = ['app_id', 'env', 'measured_at', 'peak_used_bytes', 'peak_used_at', 'peak_layer_bytes', 'peak_layer_at'];

test('340 applies on a database at 339 with apps in it; the rows cascade with the app', () => {
  assert.ok(FILE, 'the migration exists');
  const old = join(ROOT, 'migrations-before');
  mkdirSync(old);
  for (const f of readdirSync(MIG)) if (f.endsWith('.sql') && f < '340') cpSync(join(MIG, f), join(old, f));
  D._setMigrationsDirForTests(old);
  let h = D.initDb(join(ROOT, 'was'));
  assert.deepEqual(cols(h), [], 'the table existed before 340');
  const app = Number(h.prepare("INSERT INTO apps (name, slug, slot) VALUES ('a', 'a', 950)").run().lastInsertRowid);
  D._setMigrationsDirForTests(MIG);
  h = D.initDb(join(ROOT, 'was'));
  assert.deepEqual(cols(h), COLS);
  assert.ok(h.prepare('SELECT 1 FROM _migrations WHERE name = ?').get(FILE));
  recordMeasurement(h, app, 'production', { used_bytes: 5, layer_bytes: null });
  assert.equal(readPeaks(h, app, 'production').peak_used_bytes, 5);
  h.prepare('DELETE FROM apps WHERE id = ?').run(app);
  assert.equal(h.prepare('SELECT COUNT(*) n FROM app_disk_peaks').get().n, 0, 'a deleted app kept its peak rows');
});

test('340 applies on a fresh database', () => {
  D._setMigrationsDirForTests(MIG);
  const h = D.initDb(join(ROOT, 'fresh'));
  assert.deepEqual(cols(h), COLS);
});

test('recordMeasurement: a higher reading raises the peak, a lower one keeps it, a null keeps it, a 24 h old peak gives way', () => {
  const h = D.getDb();
  const app = Number(h.prepare("INSERT INTO apps (name, slug, slot) VALUES ('b', 'b', 951)").run().lastInsertRowid);
  const H = 3600_000;
  const t = 1_800_000_000_000;
  const r = (used, layer, at) => recordMeasurement(h, app, 'sandbox', { used_bytes: used, layer_bytes: layer }, at);
  assert.deepEqual(r(100, null, t), { measured_at: new Date(t).toISOString(), peak_used_bytes: 100, peak_used_at: new Date(t).toISOString(), peak_layer_bytes: null, peak_layer_at: null });
  assert.equal(r(300, 7, t + H).peak_used_bytes, 300);
  const low = r(50, 3, t + 2 * H);
  assert.deepEqual([low.peak_used_bytes, low.peak_used_at, low.peak_layer_bytes], [300, new Date(t + H).toISOString(), 7]);
  assert.equal(r(null, null, t + 3 * H).peak_used_bytes, 300, 'a reading that failed cleared the peak');
  const aged = r(20, 2, t + 25 * H);
  assert.deepEqual([aged.peak_used_bytes, aged.peak_used_at, aged.peak_layer_bytes, aged.peak_layer_at], [20, new Date(t + 25 * H).toISOString(), 2, new Date(t + 25 * H).toISOString()]);
  assert.equal(readPeaks(h, app, 'sandbox', t + 50 * H).peak_used_bytes, null, 'a peak older than 24 h was shown');
  assert.equal(readPeaks(h, app, 'sandbox', t + 50 * H).measured_at, new Date(t + 25 * H).toISOString());
});
