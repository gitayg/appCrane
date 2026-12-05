import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import express from 'express';

// Backlog, lag and stuck alerting of owner audit streams
// (services/appAudit/streamHealth.js, streamAlerts.js, delivery.js
// tickAllStreams). The sender is stubbed so a destination can fail on demand;
// time is injected through evaluateStreams / tickAllStreams { now }.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-app-audit-stream-health-'));
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.LOG_LEVEL = 'error';

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
const { errorHandler } = await import('../server/utils/errors.js');
const net = await import('../server/services/siem/netGuard.js');
const delivery = await import('../server/services/appAudit/delivery.js');
const streams = await import('../server/services/appAudit/streams.js');
const { evaluateStreams, RECOVER_LAG_RATIO } = await import('../server/services/appAudit/streamAlerts.js');
const jobHealth = await import('../server/services/jobHealth.js');

function mkUser(name, role = 'user') {
  const key = generateApiKey('dhk_user');
  const id = Number(db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES (?,?,?,?,1,'human')")
    .run(name, `${name}@t.test`, role, hashApiKey(key)).lastInsertRowid);
  return { id, key, email: `${name}@t.test` };
}
let slot = 7400;
const mkApp = (slug) => Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type) VALUES (?,?,?,'managed')").run(slug, slug, ++slot).lastInsertRowid);
const assign = (appId, u, role) => db.prepare('INSERT OR REPLACE INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,?)').run(appId, u.id, role);

const admin = mkUser('shadmin', 'platform_admin');
const owner = mkUser('showner');
const appAdmin = mkUser('shappadmin');
const member = mkUser('shmember');
const outsider = mkUser('shoutsider');
const ALPHA = mkApp('sh-alpha');
const BETA = mkApp('sh-beta');
assign(ALPHA, owner, 'owner');
assign(ALPHA, appAdmin, 'admin');
assign(ALPHA, member, 'user');
assign(BETA, outsider, 'owner');

const api = express();
api.use(express.json());
api.use('/api', (await import('../server/routes/appAudit.js')).default);
api.use(errorHandler);
const server = await new Promise((r) => { const s = api.listen(0, '127.0.0.1', () => r(s)); });
const BASE = `http://127.0.0.1:${server.address().port}`;
after(() => {
  delivery._resetAppAuditDeliveryForTests();
  jobHealth._resetJobHealthForTests();
  server.closeAllConnections?.(); server.close();
  rmSync(process.env.DATA_DIR, { recursive: true, force: true });
});

async function call(method, path, user, body) {
  const r = await fetch(`${BASE}${path}`, {
    method, headers: { 'content-type': 'application/json', ...(user ? { 'x-api-key': user.key } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  return { status: r.status, body: await r.json().catch(() => null) };
}

let sent = [];
let failWith = null;
const stubSender = async (docs) => { if (failWith) throw new Error(failWith); sent.push(...docs); };

const sqlAgo = (sec) => new Date(Date.now() - sec * 1000).toISOString().replace('T', ' ').slice(0, 19);
let seq = 0;
function seed(appId, action, agoSec = 0) {
  const slug = appId === ALPHA ? 'sh-alpha' : 'sh-beta';
  return Number(db.prepare(`INSERT INTO app_audit_events (app_id, app_slug, action, occurred_at, actor_type, actor_id, payload_hash, created_at)
    VALUES (?, ?, ?, ?, 'app', ?, ?, ?)`).run(appId, slug, action, new Date().toISOString(), slug, `h${++seq}`, sqlAgo(agoSec)).lastInsertRowid);
}

async function mkStream(extra = {}) {
  const r = await call('POST', '/api/apps/sh-alpha/audit-streams', owner, {
    name: 'siem', type: 'https', preset: 'generic', config: { url: 'https://127.0.0.1:9/ingest', ...(extra.config || {}) },
    ...(extra.filters ? { filters: extra.filters } : {}),
  });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  return r.body.stream.id;
}

const mails = (kind) => db.prepare(`SELECT to_email, subject, body_text FROM email_queue WHERE source = 'app-audit-stream'
  AND idempotency_key LIKE ? ORDER BY id`).all(`%:${kind}:%`);
const audits = (action) => db.prepare('SELECT * FROM audit_log WHERE app_id = ? AND action = ? ORDER BY id').all(ALPHA, action);
const health = async (id) => (await call('GET', '/api/apps/sh-alpha/audit-streams', owner)).body.streams.find(s => s.id === id).health;

beforeEach(() => {
  delivery._resetAppAuditDeliveryForTests();
  delivery._setStreamSendersForTests({ https: stubSender });
  jobHealth._resetJobHealthForTests();
  for (const t of ['app_audit_streams', 'app_audit_events', 'email_queue']) db.prepare(`DELETE FROM ${t}`).run();
  db.prepare("DELETE FROM audit_log WHERE action LIKE 'app-audit-stream-%'").run();
  sent = [];
  failWith = null;
  net.setAllowlist(['127.0.0.1/32'], admin.id);
  streams.setPlatformPolicy({ owner_streams_enabled: true, owner_streams_private: true }, admin.id);
});

test('GET reports the backlog (action filter applied), the lag of the oldest waiting event and the last success', async () => {
  const id = await mkStream({ filters: { actions: ['invoice'] } });
  const first = seed(ALPHA, 'invoice.paid', 120);
  for (let i = 0; i < 4; i++) seed(ALPHA, 'invoice.paid', 60);
  for (let i = 0; i < 3; i++) seed(ALPHA, 'user.signed_in', 30);
  seed(ALPHA, 'invoices.other', 30);
  seed(BETA, 'invoice.paid', 500);
  const h = await health(id);
  assert.equal(h.events_behind, 5, 'five invoice.* events of this app; other actions and other apps are not counted');
  assert.equal(h.events_behind_capped, false);
  assert.equal(h.oldest_undelivered_at, db.prepare('SELECT created_at FROM app_audit_events WHERE id = ?').get(first).created_at);
  assert.ok(h.lag_seconds >= 119 && h.lag_seconds <= 125, `lag ${h.lag_seconds}`);
  assert.equal(h.last_success_at, null);
  assert.equal(h.stuck, false);
  assert.equal(h.problem, null);
  assert.equal(h.alert_after_sec, 300);
  assert.equal(h.max_lag_sec, 900);

  const f = await call('POST', `/api/apps/sh-alpha/audit-streams/${id}/flush`, owner);
  assert.equal(f.body.ok, true, JSON.stringify(f.body));
  assert.equal(sent.length, 5);
  assert.equal(f.body.stream.health.events_behind, 0);
  assert.equal(f.body.stream.health.lag_seconds, 0);
  assert.equal(f.body.stream.health.oldest_undelivered_at, null);
  assert.ok(f.body.stream.health.last_success_at);
});

test('a failing stream is stuck only after alert_after_sec; one mail per episode to owners and admins, then a recovery mail', async () => {
  const id = await mkStream();
  seed(ALPHA, 'invoice.paid');
  failWith = 'connect ECONNREFUSED 127.0.0.1:9';
  await assert.rejects(delivery.deliverStream(id, { force: true }));
  const t0 = Date.now();

  assert.deepEqual(evaluateStreams(db, { now: t0 + 290_000 }), [], 'not stuck before alert_after_sec');
  assert.equal(mails('stuck').length, 0);
  assert.equal(audits('app-audit-stream-stuck').length, 0);

  const stuck = evaluateStreams(db, { now: t0 + 310_000 });
  assert.equal(stuck.length, 1);
  assert.match(stuck[0].health.problem, /delivery failing for \d+s: connect ECONNREFUSED/);
  for (const n of [320_000, 400_000, 900_000]) evaluateStreams(db, { now: t0 + n });
  const stuckMails = mails('stuck');
  assert.deepEqual(stuckMails.map(m => m.to_email).sort(), [admin.email, owner.email].sort(), 'the owner and the platform admin, once each');
  assert.match(stuckMails[0].subject, /audit stream "siem" is stuck/);
  assert.match(stuckMails[0].body_text, /ECONNREFUSED/);
  const a = audits('app-audit-stream-stuck');
  assert.equal(a.length, 1, 'audited once per episode');
  assert.equal(JSON.parse(a[0].detail).stream_id, id);
  const h = await health(id);
  assert.equal(h.stuck, true);
  assert.ok(h.stuck_since);
  assert.match(h.last_error, /ECONNREFUSED/);

  failWith = null;
  await delivery.deliverStream(id, { force: true });
  evaluateStreams(db);
  evaluateStreams(db);
  assert.deepEqual(mails('recovered').map(m => m.to_email).sort(), [admin.email, owner.email].sort());
  assert.equal(audits('app-audit-stream-recovered').length, 1);
  assert.equal(JSON.parse(audits('app-audit-stream-recovered')[0].detail).resolution, 'recovered');
  assert.equal((await health(id)).stuck, false);

  // A second failure later is a new episode: mailed again.
  failWith = 'HTTP 503';
  seed(ALPHA, 'invoice.paid');
  await assert.rejects(delivery.deliverStream(id, { force: true }));
  evaluateStreams(db, { now: Date.now() + 1_000_000 });
  assert.equal(mails('stuck').length, 4);
  assert.equal(audits('app-audit-stream-stuck').length, 2);
});

test('alert_after_sec and max_lag_sec are per stream and editable by the owner', async () => {
  const id = await mkStream({ config: { alert_after_sec: 60 } });
  seed(ALPHA, 'invoice.paid');
  failWith = 'boom';
  await assert.rejects(delivery.deliverStream(id, { force: true }));
  assert.equal(evaluateStreams(db, { now: Date.now() + 70_000 }).length, 1, 'stuck after its own 60 s');

  const current = (await call('GET', '/api/apps/sh-alpha/audit-streams', owner)).body.streams[0];
  const put = await call('PUT', `/api/apps/sh-alpha/audit-streams/${id}`, owner, { config: { ...current.config, alert_after_sec: 3600 } });
  assert.equal(put.status, 200, JSON.stringify(put.body));
  assert.equal(put.body.stream.health.alert_after_sec, 3600);
  assert.equal((await call('PUT', `/api/apps/sh-alpha/audit-streams/${id}`, member, { config: { ...current.config, alert_after_sec: 1 } })).status, 403);
  assert.equal((await call('PUT', `/api/apps/sh-alpha/audit-streams/${id}`, owner, { config: { ...current.config, max_lag_sec: 5 } })).status, 400, 'bounded like a platform sink (60 s minimum)');
});

test('a stream whose oldest waiting event is older than max_lag_sec is stuck, even with no delivery error', async () => {
  const id = await mkStream();
  seed(ALPHA, 'invoice.paid', 1000);
  const stuck = evaluateStreams(db);
  assert.equal(stuck.length, 1);
  assert.match(stuck[0].health.problem, /oldest undelivered event is \d+s old \(max 900s\)/);
  assert.equal(mails('stuck').length, 2);
  const cur = (await call('GET', '/api/apps/sh-alpha/audit-streams', owner)).body.streams[0];
  await call('PUT', `/api/apps/sh-alpha/audit-streams/${id}`, owner, { config: { ...cur.config, max_lag_sec: 3600 } });
  assert.equal(evaluateStreams(db).length, 1, 'clearly healthy once: still stuck (recovery needs two judgements in a row)');
  assert.equal(evaluateStreams(db).length, 0, 'within the raised max_lag_sec');
  assert.equal(audits('app-audit-stream-recovered').length, 1);
});

test('turning a stuck stream off closes its episode without a recovery mail', async () => {
  const id = await mkStream();
  seed(ALPHA, 'invoice.paid', 1000);
  evaluateStreams(db);
  const cur = (await call('GET', '/api/apps/sh-alpha/audit-streams', owner)).body.streams[0];
  await call('PUT', `/api/apps/sh-alpha/audit-streams/${id}`, owner, { config: cur.config, enabled: false });
  assert.equal(evaluateStreams(db).length, 0);
  assert.equal(mails('recovered').length, 0);
  assert.equal(JSON.parse(audits('app-audit-stream-recovered')[0].detail).resolution, 'disabled');
});

test("the shared Job Health job fails while a stream is stuck, names it, and recovers", async () => {
  delivery.startAppAuditDelivery({ intervalMs: 3_600_000 });
  const job = () => jobHealth.getJobHealth().find(j => j.id === delivery.JOB_ID);
  const id = await mkStream();
  seed(ALPHA, 'invoice.paid', 1000);
  failWith = 'HTTP 401 unauthorized';
  await assert.rejects(delivery.runAppAuditStreamsJob(), /1 app audit stream\(s\) stuck: sh-alpha\/siem/);
  assert.equal(job().status, 'failing');
  assert.match(job().last_error, /sh-alpha\/siem/);
  assert.equal(job().detail.stuck.length, 1);
  assert.equal(job().detail.stuck[0].stream_id, id);
  assert.equal(job().detail.errors.length, 1, 'the delivery error is recorded, not swallowed');
  assert.match(job().detail.errors[0].error, /HTTP 401/);

  failWith = null;
  await delivery.deliverStream(id, { force: true });
  await assert.rejects(delivery.runAppAuditStreamsJob(), /recovering/, 'the first healthy judgement keeps the job red');
  const ok = await delivery.runAppAuditStreamsJob();
  assert.equal(ok.stuck.length, 0);
  assert.equal(job().status, 'ok');
});

test('stream health is shown only to who manages the stream', async () => {
  const id = await mkStream();
  seed(ALPHA, 'invoice.paid', 1000);
  evaluateStreams(db);
  assert.equal((await call('GET', '/api/apps/sh-alpha/audit-streams', member)).status, 403);
  assert.equal((await call('GET', '/api/apps/sh-alpha/audit-streams', appAdmin)).status, 403);
  const out = await call('GET', '/api/apps/sh-alpha/audit-streams', outsider);
  assert.ok([403, 404].includes(out.status), `outsider got ${out.status}`);
  assert.equal((await call('POST', `/api/apps/sh-beta/audit-streams/${id}/flush`, outsider)).status, 404, "another app's stream is not reachable");
  assert.equal((await call('GET', '/api/apps/sh-alpha/audit-streams', admin)).body.streams[0].health.stuck, true);
});

test('lag hovering at max_lag_sec gives one stuck mail and no recovery until it is clearly below the limit', async () => {
  await mkStream();
  seed(ALPHA, 'invoice.paid', 0);
  const t0 = Date.now();
  const at = (sec) => evaluateStreams(db, { now: t0 + sec * 1000 }).length;
  assert.equal(at(910), 1, 'over 900 s: stuck');
  for (const sec of [890, 905, 880, 910, 895, 760, 930, 740]) assert.equal(at(sec), 1, `${sec}s: still stuck`);
  assert.equal(mails('stuck').length, 2, 'one stuck mail per recipient, however often it crosses the limit');
  assert.equal(mails('recovered').length, 0, 'no recovery inside the margin');
  assert.equal(RECOVER_LAG_RATIO * 900, 720);
  assert.equal(at(700), 1, 'first clearly healthy judgement: still stuck');
  assert.equal(at(905), 1, 'over the limit again: the healthy streak restarts, no new mail');
  assert.equal(at(700), 1);
  assert.equal(at(760), 1, 'back inside the margin: the healthy streak restarts');
  assert.equal(at(700), 1);
  assert.equal(mails('recovered').length, 0);
  assert.equal(at(650), 0, 'two clearly healthy judgements in a row: recovered');
  assert.equal(mails('recovered').length, 2);
  assert.equal(mails('stuck').length, 2);
  assert.equal(audits('app-audit-stream-stuck').length, 1);
  assert.equal(audits('app-audit-stream-recovered').length, 1);
});

test('a stuck stream mails once by name: no generic Job Health failing mail for app-audit-streams, other jobs still mail', async () => {
  const jhMails = (job) => db.prepare("SELECT * FROM email_queue WHERE source = 'job-health' AND idempotency_key LIKE ?").all(`job-health:${job}:failing:%`);
  db.prepare("DELETE FROM email_queue WHERE source = 'job-health'").run();
  delivery.startAppAuditDelivery({ intervalMs: 3_600_000 });
  jobHealth.enableJobHealthAlerts();
  await mkStream();
  seed(ALPHA, 'invoice.paid', 1000);
  failWith = 'HTTP 500';
  await assert.rejects(delivery.runAppAuditStreamsJob());
  jobHealth.JOBS['test-other-job'] = { label: 'Another job', cadenceMs: 60_000 };
  jobHealth.jobStarted('test-other-job');
  await assert.rejects(jobHealth.trackJob('test-other-job', async () => { throw new Error('other job broke'); }));
  await new Promise(r => setTimeout(r, 100));
  try {
    assert.equal(jobHealth.getJobHealth().find(j => j.id === delivery.JOB_ID).status, 'failing', 'still red in Job Health');
    assert.equal(mails('stuck').length, 2, 'the stream mail went to the owner and the admin');
    assert.equal(jhMails(delivery.JOB_ID).length, 0, 'no generic failing mail for app-audit-streams');
    assert.equal(jhMails('test-other-job').length, 1, 'another failing job still mails the admin');
  } finally { delete jobHealth.JOBS['test-other-job']; }
});

test('a stuck stream does not recover while delivery is still failing, even under alert_after_sec and with low lag', async () => {
  const id = await mkStream();
  seed(ALPHA, 'invoice.paid', 1000);
  assert.equal(evaluateStreams(db).length, 1);
  const cur = (await call('GET', '/api/apps/sh-alpha/audit-streams', owner)).body.streams[0];
  await call('PUT', `/api/apps/sh-alpha/audit-streams/${id}`, owner, { config: { ...cur.config, max_lag_sec: 7200 } });
  failWith = 'HTTP 502';
  await assert.rejects(delivery.deliverStream(id, { force: true }));
  for (let i = 0; i < 3; i++) assert.equal(evaluateStreams(db).length, 1, 'failing (for less than alert_after_sec) is not healthy');
  assert.equal(mails('recovered').length, 0);
  failWith = null;
  await delivery.deliverStream(id, { force: true });
  evaluateStreams(db);
  assert.equal(evaluateStreams(db).length, 0);
  assert.equal(mails('recovered').length, 2);
});
