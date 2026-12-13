import { test } from 'node:test';
import assert from 'node:assert/strict';
import { cpSync, mkdtempSync, mkdirSync, readdirSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { fileURLToPath } from 'url';

// Migration 337 puts two kinds of ended run back in the queue, once: the fixed
// version had advisories of its own, and the label said medium or low while
// the CVSS v3 score was 7.0 or more. Nothing else in the database may change.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-mig-337-'));
process.env.DATA_DIR = join(ROOT, 'data');
process.env.ENCRYPTION_KEY = 'f'.repeat(64);
process.env.LOG_LEVEL = 'error';
const MIG = join(fileURLToPath(new URL('..', import.meta.url)), 'server', 'migrations');
const D = await import('../server/db.js');
const { candidateRequests } = await import('../server/services/autoPatch/worker.js');

const INELIGIBLE = (sev) => `not a code-execution advisory (CWE CWE-119, CWE-131) and ${sev}: only remote code execution or high and critical severity are patched without a person`;
const cls = (severity, extra = {}) => JSON.stringify({ rce: false, high: false, eligible: false, kind: null, severity, withdrawn: false, why: null, ...extra });
const MEDIUM_98 = cls({ level: 'medium', score: 9.8, source: 'label' });

// [request id, requeued, status, package, to_version, reason, classification]
const RUNS = [
  [1, true, 'fallback', 'fastify', '5.12.5', 'fastify@5.12.5 has advisories of its own (GHSA-389g-gv7q-r4x8).', null],
  [2, true, 'fallback', '@scope/under_score', '6.4.4', '@scope/under_score@6.4.4 has advisories of its own (GHSA-1, GHSA-2).', null],
  [3, true, 'ineligible', 'cryptography', '46.0.7', INELIGIBLE('medium severity (CVSS 9.8)'), MEDIUM_98],
  [4, true, 'ineligible', 'p', '1.0.1', INELIGIBLE('low severity (CVSS 7.0)'), cls({ level: 'low', score: 7, source: 'label' })],
  [10, false, 'ineligible', 'p', '1.0.1', INELIGIBLE('medium severity (CVSS 6.9)'), cls({ level: 'medium', score: 6.9, source: 'label' })],
  [11, false, 'ineligible', 'p', '1.0.1', INELIGIBLE('medium severity'), cls({ level: 'medium', score: null, source: 'label' })],
  [12, false, 'ineligible', 'p', '1.0.1', 'advisory withdrawn 2026-12-01T00:00:00Z', cls({ level: 'medium', score: 9.8, source: 'label' }, { withdrawn: true })],
  [13, false, 'ineligible', 'p', '1.0.1', "no environment's latest scan still reports this advisory", MEDIUM_98],
  [14, false, 'ineligible', 'p', '1.0.1', INELIGIBLE('medium severity (CVSS 9.8)'), 'not json'],
  [15, false, 'ineligible', 'p', '1.0.1', INELIGIBLE('no severity stated'), null],
  [16, false, 'fallback', 'p', '1.0.1', 'p@1.0.1 is deprecated on npm ("bad") and every later 1.x release is deprecated or has advisories of its own (1.0.2 (advisories GHSA-3)); a person must choose the version.', null],
  [17, false, 'fallback', 'p', '1.0.1', 'p@1.0.1 has advisories of its own (GHSA-3) and every later 1.x release is deprecated or has advisories of its own (1.0.2 (advisories GHSA-3)); a person must choose the version.', null],
  [18, false, 'fallback', 'p', '1.0.1', 'OSV publishes no fixed version for this advisory.', null],
  [19, false, 'fallback', 'p', '1.0.1', null, MEDIUM_98],
  [20, false, 'fallback', 'p', '1.0.1', 'other@1.0.1 has advisories of its own (GHSA-3).', null],
  [21, false, 'applied', 'p', '1.0.1', 'p@1.0.1 has advisories of its own (GHSA-3).', null],
  [22, false, 'rolled_back', 'p', '1.0.1', 'x', MEDIUM_98],
  [23, false, 'awaiting_approval', 'p', '1.0.1', 'y', MEDIUM_98],
  [24, false, 'applied_sandbox', 'p', '1.0.1', 'z', MEDIUM_98],
  [25, false, 'deferred', 'p', '1.0.1', 'OSV could not be asked about p@1.0.1; will retry', null],
  [26, false, 'running', 'p', '1.0.1', 'p@1.0.1 has advisories of its own (GHSA-3).', MEDIUM_98],
  [27, false, 'fallback', 'p', '1.0.1', INELIGIBLE('medium severity (CVSS 9.8)'), MEDIUM_98],
];

const dump = (h) => {
  const out = {};
  const tables = h.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name").all().map((t) => t.name);
  for (const t of tables) out[t] = h.prepare(`SELECT * FROM "${t}"`).all().map((r) => JSON.stringify(r));
  return out;
};

test('on a copy of a database, 337 re-queues exactly those runs and changes no other row', () => {
  const FILE = readdirSync(MIG).find((f) => f.startsWith('337-'));
  assert.ok(FILE, 'the migration exists');
  const old = join(ROOT, 'migrations-before');
  mkdirSync(old);
  for (const f of readdirSync(MIG)) if (f.endsWith('.sql') && f < '337') cpSync(join(MIG, f), join(old, f));
  D._setMigrationsDirForTests(old);
  const was = join(ROOT, 'was');
  let h = D.initDb(was);
  const app = Number(h.prepare("INSERT INTO apps (name, slug, slot) VALUES ('a', 'a', 950)").run().lastInsertRowid);
  for (const [id, , status, pkg, to, reason, json] of RUNS) {
    h.prepare("INSERT INTO enhancement_requests (id, app_slug, user_name, message, status, vuln_key) VALUES (?, 'a', 'x', 'm', 'new', ?)").run(id, JSON.stringify([app, 'npm', pkg, `G-${id}`]));
    h.prepare(`INSERT INTO auto_patch_runs (id, app_id, request_id, advisory_id, ecosystem, package, from_version, to_version, status, reason, classification_json, finished_at, retry_after)
      VALUES (?, ?, ?, ?, 'npm', ?, '1.0.0', ?, ?, ?, ?, '2026-12-13 01:00:00', '2099-01-01 00:00:00')`).run(id, app, id, `G-${id}`, pkg, to, status, reason, json);
  }
  h.prepare(`INSERT INTO runtime_patch_runs (app_id, advisory_key, runtime, prod_image_id, status, reason) VALUES (?, 'CVE-1', 'node', 'sha256:1', 'fallback', 'p@1.0.1 has advisories of its own (GHSA-3).')`).run(app);
  assert.equal(candidateRequests(h).length, 0);
  const before = dump(h);
  h.pragma('wal_checkpoint(TRUNCATE)');

  const copy = join(ROOT, 'copy');
  cpSync(was, copy, { recursive: true });
  mkdirSync(join(ROOT, 'with-337'));
  for (const f of readdirSync(old)) cpSync(join(old, f), join(ROOT, 'with-337', f));
  cpSync(join(MIG, FILE), join(ROOT, 'with-337', FILE));
  D._setMigrationsDirForTests(join(ROOT, 'with-337'));
  h = D.initDb(copy);
  const after = dump(h);

  const changed = [];
  for (const t of new Set([...Object.keys(before), ...Object.keys(after)])) {
    const a = before[t] || [];
    const b = after[t] || [];
    if (t === '_migrations') { assert.equal(b.length, a.length + 1); continue; }
    if (t === 'sqlite_sequence') continue;
    assert.equal(b.length, a.length, t);
    a.forEach((row, i) => { if (row !== b[i]) changed.push([t, JSON.parse(row), JSON.parse(b[i])]); });
  }
  assert.deepEqual(changed.map(([t, r]) => `${t}:${r.id}`), RUNS.filter((r) => r[1]).map((r) => `auto_patch_runs:${r[0]}`));
  for (const [, a, b] of changed) assert.deepEqual(b, { ...a, status: 'deferred', retry_after: null }, 'only status and retry_after change');
  assert.deepEqual(candidateRequests(h).map((r) => r.id), [1, 2, 3, 4], 'the next sweep looks at them');
});
