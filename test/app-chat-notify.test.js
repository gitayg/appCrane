import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import express from 'express';

// v2.183.0. Slack and Teams messages from hosted apps (services/chatNotify.js,
// routes/appChatDestinations.js, POST /api/service/chat). The owner registers a
// named webhook; the app posts by name with its service token; AppCrane sends.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-chat-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.CRANE_DOMAIN = 'crane.test.local';
process.env.LOG_LEVEL = 'error';

const { initDb, getDb } = await import('../server/db.js');
const { generateApiKey, hashApiKey, decrypt } = await import('../server/services/encryption.js');
initDb();
const db = getDb();
const chat = await import('../server/services/chatNotify.js');
const routes = (await import('../server/routes/appChatDestinations.js')).default;
const { errorHandler } = await import('../server/utils/errors.js');

function addUser(name, role) {
  const key = generateApiKey('dhk_user');
  const id = db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES (?,?,?,?,1,'human')")
    .run(name, `${name}@t.test`, role, hashApiKey(key)).lastInsertRowid;
  return { key, id };
}
const owner = addUser('owner', 'user');
const viewer = addUser('viewer', 'user');
const appId = db.prepare("INSERT INTO apps (name,slug,slot,source_type,github_url,branch) VALUES ('Expenses','expenses',201,'github','https://github.com/x/y','main')").run().lastInsertRowid;
db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(appId, owner.id);
db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'user')").run(appId, viewer.id);
const app = db.prepare('SELECT * FROM apps WHERE id = ?').get(appId);

const api = express();
api.use(express.json());
api.use('/api/apps', routes);
api.use(errorHandler);
const server = await new Promise((r) => { const s = api.listen(0, '127.0.0.1', () => r(s)); });
const BASE = `http://127.0.0.1:${server.address().port}`;
after(() => { server.closeAllConnections?.(); server.close(); rmSync(ROOT, { recursive: true, force: true }); });

async function req(key, method, path, body) {
  const res = await fetch(`${BASE}${path}`, { method, headers: { 'Content-Type': 'application/json', 'X-API-Key': key }, ...(body ? { body: JSON.stringify(body) } : {}) });
  return { status: res.status, body: await res.json() };
}
const SLACK = 'https://hooks.slack.com/services/T000/B000/abcdefghijklmnop';
const TEAMS = 'https://prod-01.westus.logic.azure.com/workflows/abc/triggers/manual/paths/invoke?sig=x';

beforeEach(() => { db.prepare('DELETE FROM app_chat_destinations').run(); chat._resetRateForTests(); });

test('only Slack and Microsoft webhook URLs over https are accepted', () => {
  assert.equal(chat.checkWebhookUrl('slack', SLACK).host, 'hooks.slack.com');
  assert.equal(chat.checkWebhookUrl('teams', TEAMS).host, 'prod-01.westus.logic.azure.com');
  assert.ok(chat.checkWebhookUrl('teams', 'https://contoso.webhook.office.com/webhookb2/x'));
  for (const [kind, url] of [
    ['slack', 'http://hooks.slack.com/services/T000/B000/abcdefghijklmnop'],
    ['slack', 'https://hooks.slack.com.evil.test/services/T000/B000/abcdefghijk'],
    ['slack', 'https://evil.test/services/T000/B000/abcdefghijklmnop'],
    ['slack', 'https://user:pw@hooks.slack.com/services/T000/B000/abcdefghijklmnop'],
    ['teams', 'https://logic.azure.com/x'],
    ['teams', 'https://169.254.169.254/latest/meta-data'],
    ['teams', 'https://evil.test/?.logic.azure.com'],
    ['teams', 'https://prod-01.westus.logic.azure.com:8443/x'],
    ['slack', TEAMS],
  ]) assert.throws(() => chat.checkWebhookUrl(kind, url), chat.ChatError, `${kind} ${url}`);
});

test('the owner adds a destination; the URL is stored encrypted and never returned', async () => {
  const r = await req(owner.key, 'POST', '/api/apps/expenses/chat-destinations', { name: 'Ops', kind: 'slack', url: SLACK });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  assert.equal(r.body.destination.name, 'ops');
  assert.equal(r.body.destination.host, 'hooks.slack.com');
  assert.ok(!JSON.stringify(r.body).includes('abcdefghijklmnop'));
  const row = db.prepare('SELECT * FROM app_chat_destinations').get();
  assert.ok(!row.url_enc.includes('hooks.slack.com'));
  assert.equal(decrypt(row.url_enc), SLACK);
  assert.equal((await req(viewer.key, 'GET', '/api/apps/expenses/chat-destinations')).status, 403);
  const list = await req(owner.key, 'GET', '/api/apps/expenses/chat-destinations');
  assert.equal(list.body.destinations.length, 1);
  assert.ok(!JSON.stringify(list.body).includes('abcdefghijklmnop'));
  const audit = db.prepare("SELECT detail FROM audit_log WHERE action = 'chat-destination-create'").get();
  assert.ok(audit && !audit.detail.includes('abcdefghijklmnop'));
});

test('a user who is not the owner cannot add or remove one', async () => {
  const r = await req(viewer.key, 'POST', '/api/apps/expenses/chat-destinations', { name: 'ops', kind: 'slack', url: SLACK });
  assert.equal(r.status, 403);
  const row = chat.createDestination({ appId, name: 'ops', kind: 'slack', url: SLACK, userId: owner.id });
  assert.equal((await req(viewer.key, 'DELETE', `/api/apps/expenses/chat-destinations/${row.id}`)).status, 403);
  assert.equal((await req(owner.key, 'DELETE', `/api/apps/expenses/chat-destinations/${row.id}`)).status, 200);
});

test('sending posts the right body to Slack and Teams, with a line naming the app', async () => {
  chat.createDestination({ appId, name: 'ops', kind: 'slack', url: SLACK, userId: owner.id });
  chat.createDestination({ appId, name: 'finance', kind: 'teams', url: TEAMS, userId: owner.id });
  const calls = [];
  const fetchFn = async (url, init) => { calls.push({ url, init, body: JSON.parse(init.body) }); return { status: 200 }; };
  await chat.sendChat(app, { destination: 'ops', text: 'Report ready', title: 'Q4' }, { fetchFn });
  await chat.sendChat(app, { destination: 'finance', text: 'Approved' }, { fetchFn });
  assert.equal(calls[0].url, SLACK);
  assert.equal(calls[0].init.redirect, 'error');
  assert.match(calls[0].body.text, /\*Q4\*\nReport ready\n_Sent by the app Expenses \(expenses\) through AppCrane_/);
  assert.equal(calls[1].body.type, 'message');
  const card = calls[1].body.attachments[0].content;
  assert.equal(card.type, 'AdaptiveCard');
  assert.equal(card.body.at(-1).text, 'Sent by the app Expenses (expenses) through AppCrane');
  assert.equal(db.prepare("SELECT sent_count FROM app_chat_destinations WHERE name = 'ops'").get().sent_count, 1);
});

test('unknown destination, empty text, a refused webhook and the rate limit are reported', async () => {
  chat.createDestination({ appId, name: 'ops', kind: 'slack', url: SLACK, userId: owner.id });
  const ok = async () => ({ status: 200 });
  await assert.rejects(chat.sendChat(app, { destination: 'nope', text: 'x' }, { fetchFn: ok }), (e) => e.status === 404);
  await assert.rejects(chat.sendChat(app, { destination: 'ops', text: '  ' }, { fetchFn: ok }), (e) => e.status === 400);
  await assert.rejects(chat.sendChat(app, { destination: 'ops', text: 'x' }, { fetchFn: async () => ({ status: 404 }) }), (e) => e.status === 502 && /HTTP 404/.test(e.message));
  chat._resetRateForTests();
  for (let i = 0; i < chat.RATE_PER_MINUTE; i++) await chat.sendChat(app, { destination: 'ops', text: `m${i}` }, { fetchFn: ok });
  await assert.rejects(chat.sendChat(app, { destination: 'ops', text: 'one more' }, { fetchFn: ok }), (e) => e.status === 429);
});

test('another app cannot send through this app\'s destination', async () => {
  chat.createDestination({ appId, name: 'ops', kind: 'slack', url: SLACK, userId: owner.id });
  const other = { id: appId + 1000, name: 'Other', slug: 'other' };
  await assert.rejects(chat.sendChat(other, { destination: 'ops', text: 'x' }, { fetchFn: async () => ({ status: 200 }) }), (e) => e.status === 404);
});
