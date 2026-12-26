import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import express from 'express';

// v2.203.0. AppCrane's own alerts in Teams (services/platformChat.js,
// routes/platformChat.js) and the events that post them.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-teams-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.CRANE_DOMAIN = 'crane.test.local';
process.env.LOG_LEVEL = 'silent';

const { initDb, getDb } = await import('../server/db.js');
const { generateApiKey, hashApiKey, decrypt } = await import('../server/services/encryption.js');
initDb();
const db = getDb();
const pc = await import('../server/services/platformChat.js');
const mail = await import('../server/services/emailService.js');
const routes = (await import('../server/routes/platformChat.js')).default;
const { errorHandler } = await import('../server/utils/errors.js');

function addUser(name, role) {
  const key = generateApiKey('dhk_user');
  const id = Number(db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES (?,?,?,?,1,'human')").run(name, `${name}@t.test`, role, hashApiKey(key)).lastInsertRowid);
  return { key, id };
}
const admin = addUser('root', 'platform_admin');
const user = addUser('usr', 'user');
const appId = Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type,github_url,branch) VALUES ('Expenses','expenses',201,'github','https://github.com/x/y','main')").run().lastInsertRowid);
db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(appId, user.id);
const app = db.prepare('SELECT * FROM apps WHERE id = ?').get(appId);

const TEAMS = 'https://prod-01.westus.logic.azure.com/workflows/abc/triggers/manual/paths/invoke?sig=topsecret';
let calls = [];
let answers = [];
const realFetch = globalThis.fetch;
globalThis.fetch = async (url, opts) => {
  if (!String(url).includes('logic.azure.com')) return realFetch(url, opts);
  calls.push({ url: String(url), body: JSON.parse(opts.body), redirect: opts.redirect });
  const a = answers.length ? answers.shift() : 202;
  if (a instanceof Error) throw a;
  return { status: a };
};

const api = express();
api.use(express.json());
api.use('/api/settings', routes);
api.use(errorHandler);
const server = await new Promise((r) => { const s = api.listen(0, '127.0.0.1', () => r(s)); });
const BASE = `http://127.0.0.1:${server.address().port}/api/settings/teams-alerts`;
after(() => { globalThis.fetch = realFetch; server.closeAllConnections?.(); server.close(); rmSync(ROOT, { recursive: true, force: true }); });
const req = async (key, method, path = '', body) => {
  const res = await realFetch(BASE + path, { method, headers: { 'Content-Type': 'application/json', 'X-API-Key': key }, ...(body && { body: JSON.stringify(body) }) });
  return { status: res.status, body: await res.json() };
};
const words = (c) => JSON.stringify(c.body);
const titles = () => calls.map((c) => c.body.attachments[0].content.body[0].text);
const add = (events, name = 'ops') => pc.createChannel({ name, url: TEAMS, events });

beforeEach(() => { db.prepare('DELETE FROM platform_chat_channels').run(); calls = []; answers = []; pc._resetForTests({ retryDelays: [1, 1] }); });

test('only a platform admin reads or changes channels', async () => {
  for (const k of [user.key]) {
    assert.equal((await req(k, 'GET')).status, 403);
    assert.equal((await req(k, 'POST', '', { name: 'ops', url: TEAMS })).status, 403);
    assert.equal((await req(k, 'PUT', '/1', { events: ['app_down'] })).status, 403);
    assert.equal((await req(k, 'POST', '/1/test')).status, 403);
    assert.equal((await req(k, 'DELETE', '/1')).status, 403);
  }
  assert.equal((await req('nope', 'GET')).status, 401);
});

test('a channel is added, tested, changed and removed; its address is encrypted and never returned', async () => {
  const c = await req(admin.key, 'POST', '', { name: 'Ops', url: TEAMS });
  assert.equal(c.status, 201);
  assert.equal(c.body.channel.host, 'prod-01.westus.logic.azure.com');
  assert.ok(!c.body.channel.events.includes('deploy_failed_sandbox'), 'sandbox failures are off by default');
  const row = db.prepare('SELECT * FROM platform_chat_channels').get();
  assert.ok(!row.url_enc.includes('topsecret'));
  assert.equal(decrypt(row.url_enc), TEAMS);
  assert.ok(!JSON.stringify((await req(admin.key, 'GET')).body).includes('topsecret'));
  assert.ok(!JSON.stringify(db.prepare("SELECT * FROM audit_log WHERE action LIKE 'teams-%'").all()).includes('topsecret'));
  assert.equal((await req(admin.key, 'POST', '', { name: 'ops', url: TEAMS })).status, 409);
  const t = await req(admin.key, 'POST', `/${row.id}/test`);
  assert.equal(t.status, 200);
  assert.equal(t.body.channel.sent_count, 1);
  assert.equal(calls[0].redirect, 'error');
  answers = [404];
  const bad = await req(admin.key, 'POST', `/${row.id}/test`);
  assert.equal(bad.status, 502);
  assert.match(bad.body.error.message, /HTTP 404/);
  assert.deepEqual((await req(admin.key, 'PUT', `/${row.id}`, { events: ['app_down'] })).body.channel.events, ['app_down']);
  assert.equal((await req(admin.key, 'PUT', `/${row.id}`, { events: [] })).status, 400);
  assert.equal((await req(admin.key, 'PUT', `/${row.id}`, { events: ['nope'] })).status, 400);
  assert.equal((await req(admin.key, 'PUT', `/${row.id}`, {})).status, 400);
  assert.equal((await req(admin.key, 'DELETE', `/${row.id}`)).status, 200);
  assert.equal((await req(admin.key, 'DELETE', `/${row.id}`)).status, 404);
});

test('only Microsoft webhook addresses are accepted, Slack included in the refusals', async () => {
  for (const url of ['https://hooks.slack.com/services/T000/B000/abcdefghijklmnop', 'http://prod-01.westus.logic.azure.com/x', 'https://127.0.0.1/x', 'https://logic.azure.com.evil.example/x', '']) {
    assert.equal((await req(admin.key, 'POST', '', { name: 'ops', url })).status, 400, url);
  }
});

test('a failed deploy posts to Teams without the reason, by environment', async () => {
  add(['deploy_failed_production']);
  await mail.notifyDeploy(app, 'sandbox', 'unknown', 'failed', 'DB_PASSWORD=hunter2 refused');
  await mail.notifyDeploy(app, 'production', '1.0.0', 'success');
  await mail.notifyDeploy(app, 'production', 'unknown', 'failed', 'DB_PASSWORD=hunter2 refused');
  await pc._settled();
  assert.deepEqual(titles(), ['Expenses (expenses): production deploy failed']);
  assert.ok(!words(calls[0]).includes('hunter2'));
  assert.equal(calls[0].body.attachments[0].content.actions[0].url, 'https://crane.test.local/app?slug=expenses');
  assert.match(words(calls[0]), /AppCrane at crane\.test\.local/);
});

test('a preview app never posts', async () => {
  add(['deploy_failed_sandbox']);
  const pid = Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type,branch) VALUES ('P','expenses-p1',202,'github','x')").run().lastInsertRowid);
  db.prepare("INSERT INTO app_previews (app_id, parent_id, branch, source, wanted_sha) VALUES (?, ?, 'x', 'branch', 'abc')").run(pid, appId);
  await mail.notifyDeploy({ id: pid, name: 'P', slug: 'expenses-p1' }, 'sandbox', 'unknown', 'failed', 'x');
  await pc._settled();
  assert.equal(calls.length, 0);
});

test('down, back up and down again all post', async () => {
  add(['app_down']);
  await mail.notifyHealthChange(appId, 'production', 'down');
  await mail.notifyHealthChange(appId, 'production', 'recovered');
  await mail.notifyHealthChange(appId, 'production', 'down');
  await pc._settled();
  assert.deepEqual(titles(), ['Expenses (expenses) (production) is down', 'Expenses (expenses) (production) is back up', 'Expenses (expenses) (production) is down']);
});

test('an access request and a waiting release post; an ordinary request does not', async () => {
  add(['access_request', 'approval_waiting']);
  const { notifyAppAdminsOfNewRequest } = await import('../server/services/requestNotify.js');
  const ask = (kind, message) => Number(db.prepare("INSERT INTO enhancement_requests (app_slug, user_name, message, kind) VALUES ('expenses','Dana [x](https://evil.example)',?,?)").run(message, kind).lastInsertRowid);
  notifyAppAdminsOfNewRequest(ask('access', 'Access request for app expenses'));
  notifyAppAdminsOfNewRequest(ask('request', 'the salary column is wrong'));
  const { notifyApprovers } = await import('../server/services/productionApproval.js');
  notifyApprovers(db, app, { id: 7, sandbox_deployment_id: 3, requested_by: user.id, owner_approved_at: '2026-12-26 10:00:00', admin_approved_at: null, expires_at: '2027-01-02 10:00:00' });
  await pc._settled();
  assert.equal(calls.length, 2);
  assert.match(titles()[0], /asked for access to Expenses \(expenses\)$/);
  assert.ok(titles()[0].includes('Dana \\[x\\](https://evil.example)'), 'a name cannot become a link');
  assert.match(titles()[1], /production release waiting for approval/);
  assert.match(words(calls[1]), /Still needed: a platform admin\./);
});

test('a send that fails for a moment is tried again; a refused one is not; neither throws', async () => {
  const c = add(['app_down']);
  answers = [503, new Error('reset'), 202];
  assert.equal(pc.sendPlatformAlert('app_down', { key: 'a', title: 'x' }), 1);
  await pc._settled();
  assert.equal(calls.length, 3);
  assert.equal(pc.getChannel(c.id).last_error, null);
  answers = [410];
  pc.sendPlatformAlert('app_down', { key: 'b', title: 'x' });
  await pc._settled();
  assert.equal(calls.length, 4);
  assert.match(pc.getChannel(c.id).last_error, /HTTP 410/);
  assert.equal(pc.sendPlatformAlert('nope', { title: 'x' }), 0);
});

test('the same alert posts once in ten minutes, and a burst is cut off and counted', async () => {
  add(['app_down']);
  const now = Date.now();
  const send = (key, at) => pc.sendPlatformAlert('app_down', { key, title: 'x' }, { now: at });
  assert.equal(send('same', now), 1);
  assert.equal(send('same', now + 60_000), 0);
  assert.equal(send('same', now + pc.DEDUPE_MS), 1);
  pc._resetForTests();
  for (let i = 0; i < pc.RATE_PER_MINUTE + 3; i++) send(`k${i}`, now);
  await pc._settled();
  calls = [];
  send('later', now + 61_000);
  await pc._settled();
  assert.match(words(calls[0]), /3 more alerts were not posted here/);
});
