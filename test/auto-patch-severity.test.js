import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, chmodSync, readdirSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// Which severity an OSV advisory carries, and which advisories the auto-patch
// policy acts on because of it. The fixture holds the severity fields of the
// records api.osv.dev returned on 2026-12-13 (see its `source`).

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-auto-patch-severity-'));
process.env.ENCRYPTION_KEY = 'f'.repeat(64);
process.env.LOG_LEVEL = 'error';

const { cvss3BaseScore, ratingOf } = await import('../server/services/autoPatch/cvss.js');
const { classifyAdvisory, severityOf } = await import('../server/services/autoPatch/classify.js');
const R = await import('../server/services/autoPatch/runtimeAdvisories.js');
const FIXTURE = JSON.parse(readFileSync(new URL('./fixtures/osv-severity-2026-12-13.json', import.meta.url), 'utf8'));
const rec = (id) => FIXTURE.records.find((r) => r.id === id);
const BITNAMI = FIXTURE.records.filter((r) => r.id.startsWith('BIT-'));

test('CVSS v3 base scores match the published examples', () => {
  for (const [vector, score] of [
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 9.8],
    ['CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H', 9.9],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 10.0],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H', 9.1],
    ['CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H', 7.8],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H', 7.5],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', 6.1],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N', 5.3],
    ['CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N', 7.4],
    ['CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N', 0],
  ]) assert.equal(cvss3BaseScore(vector), score, vector);
});

test('an incomplete, invalid or v4 vector has no v3 score', () => {
  for (const v of ['CVSS:3.1/AV:N/AC:L', 'CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N', '', null]) {
    assert.equal(cvss3BaseScore(v), null, String(v));
  }
});

test('every measured Bitnami v3 vector scores into the rating its record states', () => {
  let scored = 0;
  for (const r of BITNAMI) {
    const s = cvss3BaseScore(r.affected[0].severity[0].score);
    if (s === null) continue;
    scored++;
    assert.equal(ratingOf(s), r.database_specific.severity.toLowerCase(), `${r.id} ${r.affected[0].severity[0].score} -> ${s}`);
  }
  assert.ok(scored >= 50, `${scored} vectors scored`);
});

test('severity is read from where each database puts it', () => {
  assert.deepEqual(severityOf(rec('GHSA-jf85-cpcp-j695')), { level: 'critical', score: 9.1, source: 'label', label: 'critical' }, 'GitHub: label and top-level vector');
  assert.deepEqual(severityOf(rec('BIT-node-2026-105482')), { level: 'high', score: 7.4, source: 'label', label: 'high' }, 'Bitnami: label and affected[].severity');
  assert.deepEqual(severityOf(rec('BIT-php-2026-109618')), { level: 'critical', score: null, source: 'label', label: 'critical' }, 'Bitnami v4 vector: the label decides');
  assert.deepEqual(severityOf({ affected: rec('BIT-node-2026-105482').affected }), { level: 'high', score: 7.4, source: 'cvss', label: null }, 'no label: the v3 vector decides');
  assert.deepEqual(severityOf({ affected: rec('BIT-php-2026-109618').affected }), { level: null, score: null, source: null, label: null }, 'v4 only, no label: unknown');
  assert.equal(severityOf({ database_specific: { severity: 'MODERATE' } }).level, 'medium');
});

test('high and critical advisories are acted on, medium and low are not, and the reason says which', () => {
  const lodash = classifyAdvisory(rec('GHSA-jf85-cpcp-j695'));
  assert.equal(lodash.rce, false);
  assert.equal(lodash.eligible, true);
  assert.equal(lodash.kind, 'high-severity');
  assert.equal(lodash.why, 'critical severity (CVSS 9.1)');
  for (const r of BITNAMI) {
    const c = classifyAdvisory(r);
    const high = /^(high|critical)$/i.test(r.database_specific.severity);
    assert.equal(c.eligible, high, `${r.id} ${r.database_specific.severity}`);
    assert.equal(c.kind, high ? 'high-severity' : null);
  }
  const medium = classifyAdvisory(rec('BIT-node-2026-105481'));
  assert.match(medium.reason, /medium severity \(CVSS 6\.5\)/);
  assert.equal(classifyAdvisory({ ...rec('GHSA-jf85-cpcp-j695'), withdrawn: '2026-12-01T00:00:00Z' }).eligible, false, 'withdrawn never acts');
});

// GHSA-p423-j2cm-9vmq (PyPI cryptography) as api.osv.dev returned it on 2026-12-13.
const V3 = { high: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', medium: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N', low: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N' };
const V4 = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N';
const CRYPTOGRAPHY = {
  id: 'GHSA-p423-j2cm-9vmq',
  database_specific: { cwe_ids: ['CWE-119', 'CWE-131'], severity: 'MODERATE' },
  severity: [{ type: 'CVSS_V3', score: V3.high }, { type: 'CVSS_V4', score: V4 }],
};
const rated = (label, ...scores) => classifyAdvisory({ id: 'X', database_specific: label ? { severity: label } : {}, severity: scores.map((score) => ({ score })) });

test('either the label or the v3 score makes an advisory eligible, and the reason states both when they differ', () => {
  const c = classifyAdvisory(CRYPTOGRAPHY);
  assert.equal(c.eligible, true);
  assert.equal(c.rce, false);
  assert.equal(c.kind, 'high-severity');
  assert.deepEqual(c.severity, { level: 'critical', score: 9.8, source: 'cvss', label: 'medium' });
  assert.equal(c.why, 'medium severity by its label, critical by CVSS 9.8');

  const label = rated('HIGH', V3.medium);
  assert.equal(label.eligible, true, 'a high label is enough when the score is medium');
  assert.equal(label.severity.level, 'high');
  assert.equal(label.why, 'high severity by its label, medium by CVSS 5.3');

  const neither = rated('LOW', V3.medium);
  assert.equal(neither.eligible, false);
  assert.match(neither.reason, /low severity by its label, medium by CVSS 5\.3: only/);
  assert.equal(rated('MODERATE', V3.low).eligible, false);
});

test('a v4 vector never lifts a medium label, and a withdrawn advisory stays out whatever its score', () => {
  const v4 = rated('MODERATE', 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N');
  assert.equal(v4.eligible, false);
  assert.match(v4.reason, /and medium severity: only/);
  assert.equal(classifyAdvisory({ ...CRYPTOGRAPHY, withdrawn: '2026-12-01T00:00:00Z' }).eligible, false);
});

const vuln = (id, severity, summary, fixed) => ({
  id, summary, database_specific: { severity },
  affected: [{ package: { ecosystem: 'Bitnami', name: 'node' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '22.0.0' }, { fixed }] }] }],
});
const survey = (records) => R.runtimeAdvisories('node', '22.22.0', { osvRecords: records, bundled: { advisories: [] }, releaseFn: async () => null });

test('runtime: a high or critical advisory counts with kind high-severity, medium does not, RCE wins the kind', async () => {
  const high = await survey([vuln('BIT-1', 'High', 'HTTP/2 denial of service', '22.23.0')]);
  assert.equal(high.affected, true);
  assert.equal(high.kind, 'high-severity');
  assert.equal(high.fixedVersion, '22.23.0');
  assert.equal(high.advisories[0].rce, false);
  assert.equal(high.advisories[0].why, 'high severity');
  const medium = await survey([vuln('BIT-2', 'Medium', 'Information disclosure', '22.23.0')]);
  assert.equal(medium.affected, false);
  const both = await survey([vuln('BIT-1', 'High', 'HTTP/2 denial of service', '22.23.0'), vuln('BIT-3', 'Low', 'Remote code execution in the loader', '22.24.0')]);
  assert.equal(both.kind, 'rce');
  assert.equal(both.fixedVersion, '22.24.0');
});

test('runtime: a medium label with a critical v3 score counts, and says both', async () => {
  const r = await survey([{ ...vuln('BIT-1', 'Medium', 'Information disclosure', '22.23.0'), severity: [{ score: V3.high }] }]);
  assert.equal(r.kind, 'high-severity');
  assert.equal(r.advisories[0].why, 'medium severity by its label, critical by CVSS 9.8');
});

test('runtime: a high-severity advisory with no fix on the branch does not hold back another fix, an RCE one does', async () => {
  const rce = vuln('BIT-3', 'Critical', 'Remote code execution in the loader', '22.24.0');
  const stuck = vuln('BIT-1', 'High', 'HTTP/2 denial of service', '24.1.0');
  const r = await survey([rce, stuck]);
  assert.equal(r.unsupportedBranch, false);
  assert.equal(r.fixedVersion, '22.24.0');
  assert.deepEqual(r.advisories.map((a) => a.id), ['BIT-3'], 'the run claims only what the rebuild fixes');
  assert.deepEqual(r.noFixYet.map((a) => a.id), ['BIT-1']);
  const alone = await survey([stuck]);
  assert.equal(alone.unsupportedBranch, true, 'left alone, it goes to a person');
  const stuckRce = await survey([vuln('BIT-3', 'Critical', 'Remote code execution in the loader', '24.1.0'), vuln('BIT-1', 'High', 'DoS', '22.24.0')]);
  assert.equal(stuckRce.unsupportedBranch, true);
});

test('the admin mail subject names three advisories and counts the rest', async () => {
  const { initDb, getDb } = await import('../server/db.js');
  initDb();
  const db = getDb();
  db.prepare("INSERT INTO users (name,email,role,active,api_key_hash) VALUES ('Ada','ada@acme.test','platform_admin',1,'h1')").run();
  const { notifyAdminsOfAdvisories } = await import('../server/services/autoPatch/runtimeMail.js');
  const ids = ['CVE-2026-1', 'CVE-2026-2', 'CVE-2026-3', 'CVE-2026-4', 'CVE-2026-5'];
  notifyAdminsOfAdvisories(db, [{ slug: 'svc', env: 'production', runtime: 'node', version: '22.22.0', fixed_version: '22.24.0', handling: 'auto', advisories: ids, advisory_details: ids.map((id) => ({ id, rce: false, why: 'high severity' })) }]);
  const m = db.prepare("SELECT subject, body_text FROM email_queue WHERE source = 'runtime-advisory'").get();
  assert.match(m.subject, /rated high or critical severity \(CVE-2026-1, CVE-2026-2, CVE-2026-3 and 2 more\)/);
  assert.match(m.body_text, /CVE-2026-5 \(high severity\)/);
});

test('runtime runs: the recorded kind wins, older rows are read from their ids', () => {
  assert.equal(R.runKind({ advisory_kind: 'high-severity', advisory_key: 'CVE-2026-1' }), 'high-severity');
  assert.equal(R.runKind({ advisory_kind: null, advisory_key: 'CVE-2026-1' }), 'rce');
  assert.equal(R.runKind({ advisory_kind: null, advisory_key: 'node-security-release-24.2.0' }), 'security-release');
});

test('runtime mail for a high-severity run says so, and never says code execution', async () => {
  const { runtimePatchMail } = await import('../server/services/autoPatch/runtimeMail.js');
  const run = { id: 1, status: 'applied', runtime: 'node', advisory_key: 'CVE-2026-123865', advisory_kind: 'high-severity', from_version: '22.22.0', to_version: '22.23.4', fixed_version: '22.23.4', base_image: 'node:22-alpine' };
  const m = runtimePatchMail({ slug: 'svc' }, run);
  assert.match(m.text, /runtime your app ran had a flaw rated high or critical severity/);
  assert.doesNotMatch(m.text + m.html + m.subject, /remote.code.execution|\bRCE\b/i);
  assert.match(runtimePatchMail({ slug: 'svc' }, { ...run, advisory_kind: 'rce' }).text, /had a remote-code-execution flaw/);
});

test('the policy v2 migration re-arms dependency runs v1 set aside', async () => {
  const sql = readFileSync(new URL('../server/migrations/333-auto-patch-high-severity.sql', import.meta.url), 'utf8');
  const { default: Database } = await import('better-sqlite3');
  const db = new Database(':memory:');
  db.exec(`CREATE TABLE runtime_patch_runs (id INTEGER PRIMARY KEY);
    CREATE TABLE auto_patch_runs (id INTEGER PRIMARY KEY, status TEXT, retry_after TEXT, finished_at TEXT);
    INSERT INTO auto_patch_runs (id, status) VALUES (1, 'ineligible'), (2, 'applied'), (3, 'fallback');`);
  db.exec(sql);
  assert.deepEqual(db.prepare('SELECT status FROM auto_patch_runs ORDER BY id').all().map((r) => r.status), ['deferred', 'applied', 'fallback']);
  assert.ok(db.prepare("SELECT 1 FROM pragma_table_info('runtime_patch_runs') WHERE name = 'advisory_kind'").get());
});

test('the scanner database is refreshed once it is six hours old, though Trivy would wait a day', async () => {
  const { freshenTrivyDb } = await import('../server/services/trivyDbFreshness.js');
  const H = 3600_000;
  const dir = mkdtempSync(join(tmpdir(), 'crane-trivy-db-'));
  assert.equal(freshenTrivyDb(dir), 'none', 'no database yet');
  mkdirSync(join(dir, 'db'));
  const path = join(dir, 'db', 'metadata.json');
  const now = Date.parse('2026-12-13T12:00:00Z');
  const write = (downloadedAgoH) => writeFileSync(path, JSON.stringify({
    Version: 2, UpdatedAt: new Date(now - downloadedAgoH * H).toISOString(),
    DownloadedAt: new Date(now - downloadedAgoH * H).toISOString(), NextUpdate: new Date(now - downloadedAgoH * H + 24 * H).toISOString(),
  }));
  write(5);
  assert.equal(freshenTrivyDb(dir, { now }), 'fresh');
  write(6);
  assert.equal(freshenTrivyDb(dir, { now }), 'refresh');
  const meta = JSON.parse(readFileSync(path, 'utf8'));
  assert.ok(Date.parse(meta.NextUpdate) <= now, 'Trivy now sees the database as out of date');
  assert.equal(meta.Version, 2);
  assert.equal(freshenTrivyDb(dir, { now }), 'due', 'left alone once Trivy will refresh anyway');
  write(25);
  assert.equal(freshenTrivyDb(dir, { now }), 'due');
  if (process.getuid?.() !== 0) {
    write(6);
    chmodSync(path, 0o444);
    assert.equal(freshenTrivyDb(dir, { now }), 'unwritable');
  }
  assert.deepEqual(readdirSync(join(dir, 'db')), ['metadata.json']);
});
