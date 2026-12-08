import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import http from 'http';
import express from 'express';

// LLM gateway usage per AppCrane user (migration 330, services/passedIdentity.js):
//   - an app that passes on the signed X-AppCrane-* identity headers gets the call recorded for that user;
//   - no identity headers: the call goes through, user_id NULL;
//   - forged, other-env, other-app, unsigned or stale identity: 403 in the provider's shape, a 'refused' row, nothing upstream;
//   - the X-AppCrane-* headers never reach the provider;
//   - the app and admin usage routes add a per-user breakdown with an unattributed bucket.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-llm-user-'));
process.env.ENCRYPTION_KEY = 'c'.repeat(64);
process.env.LOG_LEVEL = 'error';

const { initDb, getDb } = await import('../server/db.js');
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
initDb();
const db = getDb();

function mkUser(name, role = 'user') {
  const key = generateApiKey('dhk_user');
  const id = db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES (?,?,?,?,1,'human')")
    .run(name, `${name.toLowerCase()}@example.com`, role, hashApiKey(key)).lastInsertRowid;
  return { id: Number(id), key, name, email: `${name.toLowerCase()}@example.com` };
}
let slot = 1;
function mkApp(slug) {
  const id = Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type,branch) VALUES (?,?,?,'managed','main')").run(slug, slug, slot++).lastInsertRowid);
  return db.prepare('SELECT * FROM apps WHERE id = ?').get(id);
}

const seen = [];
const fake = http.createServer((req, res) => {
  let raw = '';
  req.on('data', (c) => { raw += c; });
  req.on('end', () => {
    seen.push({ path: req.url, headers: req.headers });
    res.writeHead(200, { 'content-type': 'application/json' });
    if (req.url === '/v1/messages') return res.end(JSON.stringify({ id: 'm1', content: [], usage: { input_tokens: 10, output_tokens: 4 } }));
    return res.end(JSON.stringify({ choices: [], usage: { prompt_tokens: 6, completion_tokens: 2 } }));
  });
});
await new Promise((r) => fake.listen(0, '127.0.0.1', r));
const FAKE = `http://127.0.0.1:${fake.address().port}`;

const routes = await import('../server/routes/llmGateway.js');
const { errorHandler } = await import('../server/utils/errors.js');
const { updateConfig, setAppEnabled } = await import('../server/services/llmGateway/config.js');
const { llmGatewayEnv } = await import('../server/services/llmGateway/env.js');
const { identitySecretFor, signIdentity, signIdentityV2, signIdentityV3 } = await import('../server/services/identitySignature.js');

const api = express();
api.use('/api/service/llm', routes.default);
api.use(express.json());
api.use('/api/llm-gateway', routes.adminRouter);
api.use('/api/apps', routes.appRouter);
api.use(errorHandler);
const server = await new Promise((resolve) => { const s = api.listen(0, '127.0.0.1', () => resolve(s)); });
const BASE = `http://127.0.0.1:${server.address().port}`;
after(() => { server.closeAllConnections?.(); server.close(); fake.closeAllConnections?.(); fake.close(); });

const admin = mkUser('Admin', 'platform_admin');
const owner = mkUser('Owner');
const alice = mkUser('Alice');

updateConfig({
  providers: {
    anthropic: { enabled: true, api_key: 'sk-ant-REALKEY-0123456789', base_url: FAKE },
    openai: { enabled: true, api_key: 'sk-proj-REALKEY-0123456789', base_url: FAKE },
  },
  private_hosts: ['127.0.0.1'],
  prices: { 'claude-x': { input: 3, output: 15 } },
}, admin.id);

const crm = mkApp('crm');
const other = mkApp('other');
db.prepare('INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,?)').run(crm.id, owner.id, 'owner');
db.prepare('INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,?)').run(crm.id, alice.id, 'user');
for (const a of [crm, other]) setAppEnabled(a.id, true, admin.id);
const crmTok = llmGatewayEnv(crm, 'production').ANTHROPIC_API_KEY;

/** The headers /api/identity/verify would hand the app for `user`, signed with `secret`. */
function identity(user, secret, { ts = Math.floor(Date.now() / 1000), sigs = ['v1', 'v2', 'v3'] } = {}) {
  const h = {
    'X-AppCrane-User-Id': String(user.id), 'X-AppCrane-User-Email': user.email, 'X-AppCrane-User': user.email,
    'X-AppCrane-Auth-Via': 'session', 'X-AppCrane-Identity-Ts': String(ts),
  };
  const get = (n) => h[n];
  const signed = {};
  if (sigs.includes('v1')) signed['X-AppCrane-Identity-Sig'] = signIdentity(secret, ts, get);
  if (sigs.includes('v2')) signed['X-AppCrane-Identity-Sig-V2'] = signIdentityV2(secret, ts, get);
  if (sigs.includes('v3')) signed['X-AppCrane-Identity-Sig-V3'] = signIdentityV3(secret, ts, get);
  return { ...h, ...signed };
}
const prodSecret = identitySecretFor(db, crm.id, 'production');

const msg = { model: 'claude-x', max_tokens: 50, messages: [{ role: 'user', content: 'hi' }] };
async function anthropic(extra = {}) {
  const res = await fetch(`${BASE}/api/service/llm/anthropic/v1/messages`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-api-key': crmTok, 'anthropic-version': '2023-06-01', ...extra },
    body: JSON.stringify(msg),
  });
  const text = await res.text();
  return { status: res.status, json: JSON.parse(text) };
}
const lastUsage = () => db.prepare('SELECT * FROM llm_gateway_usage WHERE app_id = ? ORDER BY id DESC LIMIT 1').get(crm.id);

test('signed identity headers: the call is recorded for that user', async () => {
  const r = await anthropic(identity(alice, prodSecret));
  assert.equal(r.status, 200, JSON.stringify(r.json));
  const u = lastUsage();
  assert.equal(u.outcome, 'ok');
  assert.equal(u.user_id, alice.id);
  assert.equal(u.input_tokens, 10);
  const v3only = await anthropic(identity(owner, prodSecret, { sigs: ['v3'] }));
  assert.equal(v3only.status, 200, 'the v3 signature alone is enough');
  assert.equal(lastUsage().user_id, owner.id);
});

test('no identity headers: the call goes through unattributed', async () => {
  const r = await anthropic();
  assert.equal(r.status, 200);
  const u = lastUsage();
  assert.equal(u.outcome, 'ok');
  assert.equal(u.user_id, null);
});

test('forged, other-env, other-app, unsigned or stale identity: 403 refused, nothing upstream', async () => {
  const cases = {
    forged: identity(alice, 'not-the-secret'),
    'sandbox secret on a production token': identity(alice, identitySecretFor(db, crm.id, 'sandbox')),
    "another app's secret": identity(alice, identitySecretFor(db, other.id, 'production')),
    'stale (10 minutes old)': identity(alice, prodSecret, { ts: Math.floor(Date.now() / 1000) - 600 }),
    'unsigned user id': { 'X-AppCrane-User-Id': String(alice.id), 'X-AppCrane-User-Email': alice.email },
    'user id changed after signing': { ...identity(owner, prodSecret), 'X-AppCrane-User-Id': String(alice.id) },
  };
  for (const [name, headers] of Object.entries(cases)) {
    seen.length = 0;
    const r = await anthropic(headers);
    assert.equal(r.status, 403, name);
    assert.equal(r.json.type, 'error', `${name}: Anthropic error shape`);
    assert.equal(r.json.error.type, 'LLM_IDENTITY_INVALID', name);
    assert.equal(seen.length, 0, `${name}: nothing reached the provider`);
    const u = lastUsage();
    assert.equal(u.outcome, 'refused', name);
    assert.equal(u.status, 403, name);
    assert.equal(u.user_id, null, `${name}: no user recorded`);
  }
});

test('the X-AppCrane-* headers are never forwarded to the provider', async () => {
  seen.length = 0;
  const id = identity(alice, prodSecret);
  assert.equal((await anthropic(id)).status, 200);
  const oa = await fetch(`${BASE}/api/service/llm/openai/v1/chat/completions`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${crmTok}`, ...id },
    body: JSON.stringify({ model: 'gpt-x', messages: [] }),
  });
  assert.equal(oa.status, 200);
  assert.equal(seen.length, 2);
  for (const s of seen) {
    const leaked = Object.keys(s.headers).filter((h) => h.startsWith('x-appcrane-'));
    assert.deepEqual(leaked, [], `${s.path} received ${leaked.join(', ')}`);
  }
  assert.equal(lastUsage().user_id, alice.id, 'the OpenAI path records the user too');
});

test('usage routes: per-user breakdown with an unattributed bucket; existing fields unchanged', async () => {
  const otherTok = llmGatewayEnv(other, 'production').ANTHROPIC_API_KEY;
  const elsewhere = await fetch(`${BASE}/api/service/llm/anthropic/v1/messages`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-api-key': otherTok, ...identity(alice, identitySecretFor(db, other.id, 'production')) },
    body: JSON.stringify(msg),
  });
  assert.equal(elsewhere.status, 200, "Alice's call through another app");
  const appUsage = await (await fetch(`${BASE}/api/apps/crm/llm-gateway/usage?days=7`, { headers: { 'X-API-Key': owner.key } })).json();
  assert.equal(appUsage.days, 7);
  assert.ok(Array.isArray(appUsage.rows) && appUsage.rows.length > 0, 'rows still there');
  const counted = (userId) => db.prepare(`SELECT COUNT(*) n, SUM(input_tokens) i, SUM(output_tokens) o, SUM(cost_usd) c
    FROM llm_gateway_usage WHERE app_id = ? AND user_id IS ?`).get(crm.id, userId);
  const a = appUsage.users.find((x) => x.user_id === alice.id);
  const want = counted(alice.id);
  assert.deepEqual([a.user_name, a.user_email, a.unattributed], ['Alice', alice.email, false]);
  assert.deepEqual([a.requests, a.input_tokens, a.output_tokens], [want.n, want.i, want.o]);
  assert.equal(a.requests, 3, "two Anthropic calls and one OpenAI call through crm; not her call through another app");
  assert.ok(Math.abs(a.cost_usd - want.c) < 1e-12 && a.cost_usd > 0);
  const o = appUsage.users.find((x) => x.user_id === owner.id);
  assert.equal(o.requests, 1);
  const none = appUsage.users.find((x) => x.unattributed);
  assert.equal(none.user_id, null);
  assert.equal(none.requests, counted(null).n);
  assert.equal(none.refused, 6, 'the refused calls are in the unattributed bucket');
  assert.equal(appUsage.users.reduce((t, x) => t + x.requests, 0), appUsage.rows.reduce((t, x) => t + x.requests, 0));

  // The app signs any user id it likes: a non-member's name and e-mail never reach the app's own usage view.
  const mallory = mkUser('Mallory');
  const forgedVictim = await anthropic(identity(mallory, prodSecret));
  assert.equal(forgedVictim.status, 200);
  const again = await (await fetch(`${BASE}/api/apps/crm/llm-gateway/usage?days=7`, { headers: { 'X-API-Key': owner.key } })).json();
  const m = again.users.find((x) => x.user_id === mallory.id);
  assert.deepEqual([m.user_name, m.user_email, m.requests], [null, null, 1], 'non-member is shown by id only');
  assert.equal(again.users.find((x) => x.user_id === alice.id).user_email, alice.email, 'members keep their name');

  const adminUsage = await (await fetch(`${BASE}/api/llm-gateway/usage`, { headers: { 'X-API-Key': admin.key } })).json();
  assert.equal(adminUsage.users.find((x) => x.user_id === mallory.id).user_email, mallory.email, 'platform admins see every user');
  assert.equal(adminUsage.users.find((x) => x.user_id === alice.id).requests, 4, 'the admin view spans every app');
  assert.ok(adminUsage.rows.some((x) => x.app_slug === 'crm'));
});
