import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import express from 'express';

// Audit streams without AppCrane Pro (server/pro/stubs/audit_streams.js, the
// rule in the appcrane-pro DESIGN.md): every streams route answers 402
// PRO_REQUIRED behind its usual guards, delivery stops, each enabled
// destination fails in Job Health with the notice, and sink and stream rows
// and their cursors are left untouched. Public code reaches it through the
// registry; here the registry is told the overlay is absent, so this runs the
// same with or without the Pro package installed.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-pro-streams-stub-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.LOG_LEVEL = 'error';

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { hashApiKey } = await import('../server/services/encryption.js');
const { errorHandler } = await import('../server/utils/errors.js');
const pro = await import('../server/pro/index.js');
const stub = await import('../server/pro/stubs/audit_streams.js');
const jobHealth = await import('../server/services/jobHealth.js');
const changes = await import('../server/services/itSetup/changes.js');
const { loadOptional } = await import('../server/services/evidencePack/optional.js');

function mkUser(role) {
  const tag = crypto.randomBytes(4).toString('hex');
  return Number(db.prepare("INSERT INTO users (name, email, username, role, api_key_hash, active, kind) VALUES (?, ?, ?, ?, ?, 1, 'human')")
    .run(`u${tag}`, `u${tag}@t.test`, `u${tag}`, role, hashApiKey(crypto.randomBytes(16).toString('hex'))).lastInsertRowid);
}
function session(userId) {
  const token = crypto.randomBytes(24).toString('base64url');
  db.prepare("INSERT INTO identity_sessions (user_id, token_hash, expires_at) VALUES (?, ?, datetime('now', '+1 day'))").run(userId, hashApiKey(token));
  return token;
}
const ADMIN = session(mkUser('platform_admin'));
const MEMBER = session(mkUser('user'));
const appId = Number(db.prepare("INSERT INTO apps (name, slug, slot, source_type) VALUES ('S', 'stub-app', 9301, 'managed')").run().lastInsertRowid);

const api = express();
api.use(express.json());
api.use('/api', (await import('../server/routes/appAudit.js')).default);
api.use('/api/settings', pro.proRouter('audit_streams', 'siemRouter'));
api.use('/api', pro.proRouter('audit_streams', 'appAuditStreamsRouter'));
api.use(errorHandler);
const listener = await new Promise((r) => { const s = api.listen(0, '127.0.0.1', () => r(s)); });
const BASE = `http://127.0.0.1:${listener.address().port}`;

after(() => { stub.stopDelivery(); listener.close(); pro._setProForTests(null); rmSync(ROOT, { recursive: true, force: true }); });
beforeEach(() => { pro._setProForTests({ modules: { audit_streams: null } }); });

async function call(token, method, path, body) {
  const r = await fetch(`${BASE}${path}`, { method, headers: { 'Content-Type': 'application/json', ...(token && { Authorization: `Bearer ${token}` }) }, ...(body !== undefined && { body: JSON.stringify(body) }) });
  let json = null;
  try { json = await r.json(); } catch (_) { /* not json */ }
  return { status: r.status, body: json };
}

test('the registry hands out the stub when the overlay is absent', () => {
  assert.equal(pro.has('audit_streams'), false);
  assert.equal(pro.getSync('audit_streams'), stub);
  assert.equal(stub.available, false);
  for (const k of stub.PRO_INTERFACE) assert.ok(k in stub, k);
});

test('SIEM settings routes: 401 and 403 as before, then 402 PRO_REQUIRED for a platform admin', async () => {
  const paths = [['GET', '/siem'], ['POST', '/siem', {}], ['PUT', '/siem/1', {}], ['DELETE', '/siem/1'], ['POST', '/siem/1/test'], ['PUT', '/siem/network', {}], ['POST', '/siem/1/cursor', {}], ['POST', '/siem/1/flush']];
  for (const [m, p, b] of paths) {
    assert.equal((await call(null, m, `/api/settings${p}`, b)).status, 401, `${m} ${p}`);
    assert.equal((await call(MEMBER, m, `/api/settings${p}`, b)).status, 403, `${m} ${p}`);
    const r = await call(ADMIN, m, `/api/settings${p}`, b);
    assert.equal(r.status, 402, `${m} ${p}`);
    assert.equal(r.body.error.code, 'PRO_REQUIRED');
    assert.match(r.body.error.message, /appcrane\.dev\/contact\.html/);
  }
});

test('owner stream routes: 401 without a session, 404 for an unknown app, then 402', async () => {
  const base = '/api/apps/stub-app/audit-streams';
  for (const [m, p, b] of [['GET', ''], ['POST', '', {}], ['PUT', '/1', {}], ['DELETE', '/1'], ['POST', '/1/test'], ['POST', '/1/flush']]) {
    assert.equal((await call(null, m, base + p, b)).status, 401, `${m} ${p}`);
    const r = await call(ADMIN, m, base + p, b);
    assert.equal(r.status, 402, `${m} ${p}`);
    assert.equal(r.body.error.code, 'PRO_REQUIRED');
  }
  assert.equal((await call(ADMIN, 'GET', '/api/apps/no-such-app/audit-streams')).status, 404);
});

test('app audit settings: streams reported off and unavailable; changing them is 402 with nothing written; retention still saves', async () => {
  db.prepare("INSERT INTO settings (key, value) VALUES ('app_audit_owner_streams_enabled', 'true') ON CONFLICT(key) DO UPDATE SET value = 'true'").run();
  const g = await call(ADMIN, 'GET', '/api/app-audit/settings');
  assert.equal(g.status, 200);
  assert.equal(g.body.owner_streams_enabled, false);
  assert.equal(g.body.owner_streams_available, false);
  const before = g.body.retention_days;
  const r = await call(ADMIN, 'PUT', '/api/app-audit/settings', { retention_days: before + 1, owner_streams_private: true });
  assert.equal(r.status, 402);
  assert.equal(r.body.error.code, 'PRO_REQUIRED');
  assert.equal((await call(ADMIN, 'GET', '/api/app-audit/settings')).body.retention_days, before, 'refused before retention was written');
  assert.equal(db.prepare("SELECT value FROM settings WHERE key = 'app_audit_owner_streams_private'").get(), undefined);
  const ok = await call(ADMIN, 'PUT', '/api/app-audit/settings', { retention_days: before + 1 });
  assert.equal(ok.status, 200);
  assert.equal(ok.body.retention_days, before + 1);
});

test('delivery stops: enabled destinations fail in Job Health with the notice; rows and cursors are kept', async () => {
  const on = Number(db.prepare("INSERT INTO siem_sinks (name, type, config, cursor_event_id) VALUES ('kept', 'https', '{}', 41)").run().lastInsertRowid);
  const off = Number(db.prepare("INSERT INTO siem_sinks (name, type, config, enabled) VALUES ('paused', 'https', '{}', 0)").run().lastInsertRowid);
  db.prepare("INSERT INTO app_audit_streams (app_id, name, type, config, cursor_event_id) VALUES (?, 'owner', 'https', '{}', 9)").run(appId);
  const snapshot = () => JSON.stringify([db.prepare('SELECT * FROM siem_sinks ORDER BY id').all(), db.prepare('SELECT * FROM app_audit_streams ORDER BY id').all()]);
  const was = snapshot();

  const n = await stub.markStopped();
  assert.deepEqual(n, { sinks: 1, streams: 1 });
  const jobs = jobHealth.getJobHealth();
  const sink = jobs.find((j) => j.id === `siem:${on}`);
  assert.equal(sink?.status, 'failing');
  assert.match(JSON.stringify(sink), /audit streams need AppCrane Pro/);
  assert.equal(jobs.find((j) => j.id === `siem:${off}`), undefined, 'a disabled sink is not reported');
  const streams = jobs.find((j) => j.id === stub.APP_STREAMS_JOB);
  assert.equal(streams?.status, 'failing');
  assert.match(JSON.stringify(streams), /audit streams need AppCrane Pro/);
  assert.equal(snapshot(), was, 'no sink or stream row changed');

  stub.startDelivery({ intervalMs: 60_000 });
  stub.startDelivery({ intervalMs: 60_000 });
  stub.stopDelivery();
});

test('IT setup links: a SIEM change is refused with 402; reading a section shows no destination', () => {
  assert.throws(() => changes.validateInput('siem', { name: 'x', type: 'https', config: { url: 'https://siem.example.test' } }), (e) => e.status === 402 && e.code === 'PRO_REQUIRED');
  assert.throws(() => stub.itSetupSinks.insertSink({}), (e) => e.status === 402);
  assert.throws(() => stub.itSetupSinks.deleteSink(1), (e) => e.status === 402);
  assert.equal(stub.itSetupSinks.getSinkRow(1), null);
  assert.deepEqual(changes.currentSection('siem', 1), { sinks: [] });
});

test('evidence pack: SIEM delivery health is a stated gap, not a failure', async () => {
  const m = await loadOptional('siem');
  assert.equal(m.fn, undefined);
  assert.match(m.reason, /AppCrane Pro audit_streams is not available/);
});
