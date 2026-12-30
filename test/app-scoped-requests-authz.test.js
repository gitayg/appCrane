import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// Four authorization gaps from the 2026-11 audit, each reproduced first:
// 1. MCP appcrane_set_request_status takes a request id, so the per-key app
//    ceiling (MCP scope, personal key = owned apps only) never saw the app.
// 2. Anyone signed in could file a request on any app over REST.
// 3. The presence ping showed who was on any app, and listed the caller there.
// 4. appcrane_list_access_requests on a personal key listed apps the holder
//    administers but does not own.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-req-authz-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.LOG_LEVEL = 'error';
const SHIM = join(ROOT, 'bin'); mkdirSync(SHIM, { recursive: true });
writeFileSync(join(SHIM, 'docker'), '#!/bin/sh\nexit 1\n', { mode: 0o755 });
process.env.PATH = `${SHIM}:${process.env.PATH}`;

const { initDb, getDb } = await import('../server/db.js');
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
initDb();
const db = getDb();
const { callTool } = await import('../server/services/mcpTools.js');

let n = 0;
function user(name, role = 'user') {
  const key = generateApiKey('dhk_admin');
  const id = Number(db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES (?,?,?,?,1,'human')").run(name, `${name}@t.test`, role, hashApiKey(key)).lastInsertRowid);
  const tok = `sess_${name}_${n++}`;
  db.prepare("INSERT INTO identity_sessions (user_id, token_hash, expires_at) VALUES (?, ?, datetime('now','+1 day'))").run(id, hashApiKey(tok));
  return { id, key, tok, row: db.prepare('SELECT * FROM users WHERE id = ?').get(id) };
}
let slot = 18000;
function app(slug, visibility = 'private') {
  const id = Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type,branch,visibility) VALUES (?,?,?,'github','main',?)").run(slug, slug, slot++, visibility).lastInsertRowid);
  return id;
}
const role = (appId, u, r) => db.prepare('INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,?)').run(appId, u.id, r);

const owner = user('owner'), admin = user('appadmin'), member = user('member'), outsider = user('outsider'), padmin = user('padmin', 'platform_admin');
const A = app('alpha'), B = app('bravo'), PUB = app('open-app', 'public');
for (const id of [A, B]) { role(id, owner, 'owner'); role(id, admin, 'admin'); }
role(B, member, 'user');

const api = express(); api.use(express.json());
api.use('/api/enhancements', (await import('../server/routes/enhancements.js')).default);
api.use('/api/presence', (await import('../server/routes/presence.js')).default);
api.use((await import('../server/utils/errors.js')).errorHandler);
const server = await new Promise((r) => { const s = api.listen(0, '127.0.0.1', () => r(s)); });
after(async () => {
  server.closeAllConnections?.(); server.close();
  const { stopHealthChecker } = await import('../server/services/healthChecker.js');
  stopHealthChecker?.();
});
const BASE = `http://127.0.0.1:${server.address().port}`;
const post = async (path, u, body) => {
  const r = await fetch(BASE + path, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${u.tok}` }, body: JSON.stringify(body) });
  return { status: r.status, json: await r.json() };
};
const newRequest = (slug) => Number(db.prepare("INSERT INTO enhancement_requests (app_slug,user_id,user_name,message,status) VALUES (?,?,'owner','fix it','new')").run(slug, owner.id).lastInsertRowid);
const statusOf = (id) => db.prepare('SELECT status FROM enhancement_requests WHERE id = ?').get(id).status;
const personal = { id: 1, label: 'personal', read_only: false };

test('1: set_request_status keeps to the key\'s apps', async () => {
  let id = newRequest('bravo');
  await assert.rejects(callTool(admin.row, 'appcrane_set_request_status', { id, bucket: 'in_progress' }, personal), /only covers apps you own/);
  assert.equal(statusOf(id), 'new');
  await assert.rejects(callTool({ ...admin.row, mcp_app_scope: '["alpha"]' }, 'appcrane_set_request_status', { id, bucket: 'in_progress' }), /outside this key's MCP scope/);
  await assert.rejects(callTool({ ...padmin.row, mcp_app_scope: '["alpha"]' }, 'appcrane_set_request_status', { id, bucket: 'in_progress' }, personal), /outside this key's MCP scope/);
  assert.equal(statusOf(id), 'new');
  await callTool(owner.row, 'appcrane_set_request_status', { id, bucket: 'in_progress' }, personal);
  assert.equal(statusOf(id), 'in_progress', 'the owner on a personal key still moves it');
  id = newRequest('bravo');
  await callTool(admin.row, 'appcrane_set_request_status', { id, bucket: 'in_progress' });
  assert.equal(statusOf(id), 'in_progress', 'an app admin on an unscoped key still moves it');
});

test('2: a request about an app needs access to it; asking for access and AppCrane requests do not', async () => {
  const refused = await post('/api/enhancements', outsider, { message: 'please add X', app_slug: 'bravo' });
  assert.equal(refused.status, 403);
  assert.equal(db.prepare("SELECT COUNT(*) n FROM enhancement_requests WHERE app_slug = 'bravo' AND user_id = ?").get(outsider.id).n, 0);
  assert.equal((await post('/api/enhancements', outsider, { message: 'Access request for app “bravo”', app_slug: 'bravo' })).status, 200);
  assert.equal((await post('/api/enhancements', outsider, { message: 'idea for AppCrane', app_slug: '_platform' })).status, 200);
  assert.equal((await post('/api/enhancements', outsider, { message: 'feedback on a public app', app_slug: 'open-app' })).status, 200);
  assert.equal((await post('/api/enhancements', member, { message: 'member idea', app_slug: 'bravo' })).status, 200);
  assert.equal((await post('/api/enhancements', padmin, { message: 'admin idea', app_slug: 'bravo' })).status, 200);
  assert.equal((await post('/api/enhancements', member, { message: 'x', app_slug: 'no-such-app' })).status, 404);
});

test('3: presence is shared only among people who can open the app', async () => {
  await post('/api/presence/ping', owner, { slug: 'bravo' });
  assert.deepEqual((await post('/api/presence/ping', outsider, { slug: 'bravo' })).json, { viewers: [] }, 'an outsider learns nothing');
  assert.deepEqual((await post('/api/presence/ping', member, { slug: 'bravo' })).json.viewers.map((v) => v.name), ['owner'], 'a member sees the owner');
  const names = (await post('/api/presence/ping', owner, { slug: 'bravo' })).json.viewers.map((v) => v.name);
  assert.deepEqual(names, ['member'], 'the outsider was never listed');
});

test('4: list_access_requests on a personal key lists only the apps its person may answer for', async () => {
  db.prepare("INSERT INTO enhancement_requests (app_slug,user_id,user_name,message,status) VALUES ('bravo',?,'outsider','Access request for app bravo','new')").run(outsider.id);
  const viaPersonal = JSON.parse((await callTool(admin.row, 'appcrane_list_access_requests', {}, personal)).content[0].text);
  assert.deepEqual([...new Set(viaPersonal.requests.map((r) => r.app_slug))], ['bravo'], 'an app admin sees their own app');
  const viaOwner = JSON.parse((await callTool(owner.row, 'appcrane_list_access_requests', {}, personal)).content[0].text);
  assert.ok(viaOwner.requests.some((r) => r.app_slug === 'bravo'));
  const viaMember = JSON.parse((await callTool(member.row, 'appcrane_list_access_requests', { slug: 'bravo' })).content[0].text);
  assert.equal(viaMember.count, 0, 'a member sees none');
});
