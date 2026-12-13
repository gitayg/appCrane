import { test, beforeEach, mock } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// app_vuln_scans retention (services/vulnScanPrune.js): rows older than
// RETAIN_DAYS go, except the ones a reader still needs.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-vuln-prune-'));
process.env.ENCRYPTION_KEY = 'f'.repeat(64);
process.env.LOG_LEVEL = 'error';

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { pruneVulnScans, RETAIN_DAYS } = await import('../server/services/vulnScanPrune.js');
const { MAX_PERIOD_DAYS } = await import('../server/services/evidencePack/index.js');

const DAY = 86_400_000;
const NOW = Date.parse('2026-12-13T12:00:00Z');
const at = (daysAgo) => new Date(NOW - daysAgo * DAY).toISOString().replace('T', ' ').slice(0, 19);

let slot = 1;
const app = (slug) => Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type) VALUES (?,?,?,'managed')").run(slug, slug, slot++).lastInsertRowid);
const scan = (appId, env, daysAgo, status = 'ok') => Number(db.prepare(
  "INSERT INTO app_vuln_scans (app_id, env, scanned_at, source, status) VALUES (?, ?, ?, 'scheduled', ?)",
).run(appId, env, at(daysAgo), status).lastInsertRowid);
const exists = (id) => !!db.prepare('SELECT 1 FROM app_vuln_scans WHERE id = ?').get(id);

beforeEach(() => {
  db.exec('DELETE FROM app_vuln_scans; DELETE FROM vuln_alerts; DELETE FROM events; DELETE FROM apps');
});

test('the retention window covers the longest evidence-pack period', () => {
  assert.ok(RETAIN_DAYS >= MAX_PERIOD_DAYS, `RETAIN_DAYS ${RETAIN_DAYS} < evidence pack MAX_PERIOD_DAYS ${MAX_PERIOD_DAYS}`);
});

test('old rows go, rows inside the window stay', async () => {
  const a = app('a');
  const old1 = scan(a, 'production', RETAIN_DAYS + 50);
  const old2 = scan(a, 'production', RETAIN_DAYS + 10);
  const recent = scan(a, 'production', RETAIN_DAYS - 1);
  const newest = scan(a, 'production', 1);
  assert.equal(await pruneVulnScans({ now: NOW, db }), 2);
  assert.deepEqual([old1, old2, recent, newest].map(exists), [false, false, true, true]);
});

test('the newest row per app and env is kept however old', async () => {
  const a = app('a');
  const b = app('b');
  const aProdOld = scan(a, 'production', RETAIN_DAYS + 30, 'error');
  const aProdNewest = scan(a, 'production', RETAIN_DAYS + 20, 'error');
  const aSandNewest = scan(a, 'sandbox', RETAIN_DAYS + 40, 'error');
  const bProdNewest = scan(b, 'production', RETAIN_DAYS + 30);
  await pruneVulnScans({ now: NOW, db });
  assert.deepEqual([aProdOld, aProdNewest, aSandNewest, bProdNewest].map(exists), [false, true, true, true]);
});

test('the newest ok/findings row and the newest non-error row are kept behind a newer error', async () => {
  const a = app('a');
  const olderOk = scan(a, 'production', RETAIN_DAYS + 50, 'ok');
  const newestFindings = scan(a, 'production', RETAIN_DAYS + 40, 'findings');
  const newestSkipped = scan(a, 'production', RETAIN_DAYS + 30, 'skipped');
  const olderError = scan(a, 'production', RETAIN_DAYS + 25, 'error');
  const newestError = scan(a, 'production', RETAIN_DAYS + 20, 'error');
  await pruneVulnScans({ now: NOW, db });
  assert.deepEqual([olderOk, newestFindings, newestSkipped, olderError, newestError].map(exists), [false, true, true, false, true]);
});

test('rows named by vuln_alerts or events are kept', async () => {
  const a = app('a');
  const alerted = scan(a, 'production', RETAIN_DAYS + 50);
  const evented = scan(a, 'production', RETAIN_DAYS + 40);
  const plain = scan(a, 'production', RETAIN_DAYS + 30);
  scan(a, 'production', 1);
  db.prepare("INSERT INTO vuln_alerts (app_id, ecosystem, package, advisory_id, scan_id) VALUES (?, 'npm', 'x', 'GHSA-1', ?)").run(a, alerted);
  db.prepare("INSERT INTO events (kind, severity, app_id, summary, ref_table, ref_id) VALUES ('scan.finding', 'warning', ?, 's', 'app_vuln_scans', ?)").run(a, evented);
  await pruneVulnScans({ now: NOW, db });
  assert.deepEqual([alerted, evented, plain].map(exists), [true, true, false]);
});

test('a backlog larger than one batch is deleted across batches', async () => {
  const a = app('a');
  for (let i = 0; i < 25; i++) scan(a, 'production', RETAIN_DAYS + 100 + i);
  const newest = scan(a, 'production', 1);
  assert.equal(await pruneVulnScans({ now: NOW, db, batch: 4 }), 25);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM app_vuln_scans').get().n, 1);
  assert.ok(exists(newest));
});

test('the daily event-retention job prunes scan rows', async () => {
  const a = app('a');
  const old = scan(a, 'production', 10_000);
  scan(a, 'production', 1);
  const { startEventRetention, stopEventRetention } = await import('../server/services/eventRetention.js');
  mock.timers.enable({ apis: ['setTimeout', 'setInterval'] });
  try {
    startEventRetention();
    mock.timers.tick(10 * 60_000);
  } finally {
    mock.timers.reset();
  }
  for (let i = 0; i < 200 && exists(old); i++) await new Promise((r) => setImmediate(r));
  stopEventRetention();
  assert.equal(exists(old), false);
});
