import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { randomBytes } from 'crypto';
import express from 'express';

// The ownership report (GET /api/admin/ownership-report[.csv]) is for platform
// admins only; the CSV escapes cells and defuses spreadsheet formulas; the
// dormant window is a protected setting written only through its route.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-owner-report-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'f'.repeat(64);
process.env.LOG_LEVEL = 'error';

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
const { csvCell, ownershipReportCsv } = await import('../server/services/ownership/csv.js');

const user = (name, role, extra = {}) => {
  const key = generateApiKey('dhk_t');
  const id = db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES (?,?,?,?,1,'human')")
    .run(name, extra.email ?? `${name.replace(/\W/g, '')}@t.test`, role, hashApiKey(key)).lastInsertRowid;
  return { id, key };
};
const session = (userId, ageMinutes) => {
  const tok = randomBytes(24).toString('base64url');
  db.prepare(`INSERT INTO identity_sessions (user_id, token_hash, expires_at, created_at)
    VALUES (?, ?, datetime('now','+1 day'), datetime('now', ?))`).run(userId, hashApiKey(tok), `-${ageMinutes} minutes`);
  return tok;
};
const ADMIN = user('pa', 'platform_admin');
const PLAIN = user('pu', 'user');
const FRESH = session(ADMIN.id, 0);
const STALE = session(ADMIN.id, 60);
const PLAIN_FRESH = session(PLAIN.id, 0);

// An app whose owner has a name and e-mail an attacker chose.
const EVIL = user('=HYPERLINK("http://x.test","click")', 'user', { email: '-evil@t.test' });
const appId = db.prepare("INSERT INTO apps (name, slug, slot, source_type) VALUES (?, 'csv-app', 7, 'github')").run('@SUM(1,2) "quoted", app\nline').lastInsertRowid;
db.prepare("INSERT INTO app_user_roles (app_id, user_id, app_role) VALUES (?, ?, 'owner')").run(appId, EVIL.id);
db.prepare("UPDATE app_access_changes SET created_at = datetime('now','-10 days') WHERE app_id = ?").run(appId);
db.prepare("INSERT INTO deployments (app_id, env, version, status, deployed_by, started_at, finished_at) VALUES (?, 'production', '1.2.3', 'live', ?, datetime('now','-2 days'), datetime('now','-2 days'))").run(appId, EVIL.id);

const api = express();
api.use(express.json());
api.use('/api/settings/protected', (await import('../server/routes/protectedSettings.js')).default);
api.use('/api/settings', (await import('../server/routes/settings.js')).default);
api.use('/api', (await import('../server/routes/ownershipReport.js')).default);
api.use((await import('../server/utils/errors.js')).errorHandler);
const server = await new Promise((res) => { const s = api.listen(0, '127.0.0.1', () => res(s)); });
after(() => { server.closeAllConnections?.(); server.close(); rmSync(ROOT, { recursive: true, force: true }); });
const BASE = `http://127.0.0.1:${server.address().port}`;

const bearer = (t) => ({ Authorization: `Bearer ${t}` });
const call = async (method, path, headers, body) => {
  const r = await fetch(`${BASE}${path}`, { method, headers: { ...headers, 'Content-Type': 'application/json' }, ...(body !== undefined && { body: JSON.stringify(body) }) });
  const text = await r.text();
  let json = null;
  try { json = JSON.parse(text); } catch (_) {}
  return { status: r.status, body: json, text, type: r.headers.get('content-type'), disposition: r.headers.get('content-disposition') };
};
const stored = () => db.prepare("SELECT value FROM settings WHERE key = 'owner_dormant_after_days'").get()?.value ?? null;

test('the report and its CSV are for platform admins only', async () => {
  for (const path of ['/api/admin/ownership-report', '/api/admin/ownership-report.csv']) {
    assert.equal((await call('GET', path, bearer(PLAIN_FRESH))).status, 403, path);
    assert.equal((await call('GET', path, { 'X-API-Key': PLAIN.key })).status, 403, path);
    assert.equal((await call('GET', path, {})).status, 401, path);
    assert.equal((await call('GET', path, bearer(FRESH))).status, 200, path);
  }
});

test('the report lists every app with owners, last activity, last production deploy, state and summary', async () => {
  const r = await call('GET', '/api/admin/ownership-report', { 'X-API-Key': ADMIN.key });
  assert.equal(r.status, 200);
  assert.equal(r.body.dormant_after_days, 90);
  const a = r.body.apps.find((x) => x.slug === 'csv-app');
  assert.equal(a.state, 'owned');
  assert.equal(a.single_owner, true);
  assert.equal(a.active_owner_count, 1);
  assert.equal(a.last_production_deploy.version, '1.2.3');
  assert.deepEqual(Object.keys(a.owners[0]).sort(),
    ['active', 'email', 'id', 'kind', 'last_activity_at', 'last_activity_source', 'last_sign_in_at', 'name']);
  assert.equal(a.owners[0].last_activity_source, 'deploy');
  assert.deepEqual(r.body.summary, { apps: 1, owned: 1, dormant: 0, orphaned: 0, single_owner: 1 });
});

test('CSV cells: quotes, commas and newlines are quoted; formula starts are defused', () => {
  assert.equal(csvCell('plain'), 'plain');
  assert.equal(csvCell(null), '');
  assert.equal(csvCell(3), '3');
  assert.equal(csvCell('a,b'), '"a,b"');
  assert.equal(csvCell('say "hi"'), '"say ""hi"""');
  assert.equal(csvCell('two\nlines'), '"two\nlines"');
  for (const lead of ['=', '+', '-', '@', '\t', '\r']) {
    const out = csvCell(`${lead}1+1`);
    assert.ok(out.startsWith("'") || out.startsWith('"\''), JSON.stringify([lead, out]));
  }
  assert.equal(csvCell('=1+1'), "'=1+1");
  assert.equal(csvCell('\r=1'), '"\'\r=1"');
});

test('the CSV download carries the report with every user-controlled cell defused', async () => {
  const r = await call('GET', '/api/admin/ownership-report.csv', bearer(FRESH));
  assert.equal(r.status, 200);
  assert.match(r.type, /^text\/csv/);
  assert.match(r.disposition, /^attachment; filename="ownership-report-\d{4}-\d{2}-\d{2}\.csv"$/);
  const report = (await call('GET', '/api/admin/ownership-report', bearer(FRESH))).body;
  // generated_at differs between the two calls; the rows do not.
  assert.equal(r.text, ownershipReportCsv(report));
  const [header, row] = r.text.split('\r\n');
  assert.ok(header.startsWith('slug,name,state,'));
  assert.ok(row.startsWith(`csv-app,"'@SUM(1,2) ""quoted"", app\nline",owned,1,yes,"'=HYPERLINK(""http://x.test"",""click"") - last activity `), row);
  assert.ok(row.includes(",'-evil@t.test,"), row);
});

test('owner_dormant_after_days: only through its protected route, validated, step-up to lengthen, audited', async () => {
  const generic = await call('PUT', '/api/settings/owner_dormant_after_days', bearer(FRESH), { value: '30' });
  assert.equal(generic.status, 409);
  assert.equal(generic.body.error.route, 'PUT /api/settings/protected/owner_dormant_after_days');
  for (const bad of [13, 731, 'x', 30.5]) {
    assert.equal((await call('PUT', '/api/settings/protected/owner_dormant_after_days', bearer(FRESH), { value: bad })).status, 400, String(bad));
  }
  assert.equal((await call('PUT', '/api/settings/protected/owner_dormant_after_days', bearer(PLAIN_FRESH), { value: 30 })).status, 403);
  assert.equal((await call('PUT', '/api/settings/protected/owner_dormant_after_days', { 'X-API-Key': ADMIN.key }, { value: 30 })).status, 403);
  assert.equal(stored(), null);

  const shorter = await call('PUT', '/api/settings/protected/owner_dormant_after_days', bearer(STALE), { value: 30 });
  assert.equal(shorter.status, 200, 'a shorter window tightens: no step-up');
  assert.equal(shorter.body.effective, 30);
  const longer = await call('PUT', '/api/settings/protected/owner_dormant_after_days', bearer(STALE), { value: 400 });
  assert.equal(longer.status, 401);
  assert.equal(longer.body.error.code, 'STEP_UP_REQUIRED');
  assert.equal(stored(), '30');
  assert.equal((await call('PUT', '/api/settings/protected/owner_dormant_after_days', bearer(FRESH), { value: 400 })).status, 200);
  assert.equal(stored(), '400');
  const rows = db.prepare("SELECT detail FROM audit_log WHERE action = 'protected-setting-change'").all().map((x) => JSON.parse(x.detail));
  assert.deepEqual(rows.map((d) => [d.key, d.to, d.weakens]), [['owner_dormant_after_days', '30', false], ['owner_dormant_after_days', '400', true]]);
  const report = await call('GET', '/api/admin/ownership-report', bearer(FRESH));
  assert.equal(report.body.dormant_after_days, 400);
});
