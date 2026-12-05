import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative } from 'node:path';
import express from 'express';
import { ROOT as REPO, overlayPaths } from './pro-overlay.js';

// The coder without AppCrane Pro (server/pro/stubs/coder.js, the rule for a
// missing package in the appcrane-pro DESIGN.md), through the real public
// mounts: the registry (as server/index.js mounts /api/coder, /api/ask and
// /api/appstudio), routes/me.js, routes/apps.js, routes/mcp.js and Crew. The
// registry is told the coder is absent, so this runs the same with or
// without the Pro overlay installed.
//
// Fail closed: every coder route answers 402 behind its sign-in; every coder
// MCP key is refused and, at boot, revoked; the boot removes the containers
// AppCrane labels as coder containers and touches no other; a task to an app
// coder is refused; nothing stored is deleted.

const DATA = mkdtempSync(join(tmpdir(), 'crane-pro-coder-stub-'));
process.env.DATA_DIR = DATA;
process.env.ENCRYPTION_KEY = 'c'.repeat(64);
process.env.LOG_LEVEL = 'error';

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { generateApiKey, hashApiKey, encrypt } = await import('../server/services/encryption.js');
const { errorHandler } = await import('../server/utils/errors.js');
const pro = await import('../server/pro/index.js');
const stub = await import('../server/pro/stubs/coder.js');
const { issueCoderMcpKey } = await import('../server/services/coderMcpKey.js');
const crew = await import('../server/services/crew.js');
const { callTool } = await import('../server/services/mcpTools.js');

const absent = () => pro._setProForTests({ modules: { coder: null } });
absent();

function mkUser(name, role = 'user') {
  const key = generateApiKey('dhk_user');
  const id = db.prepare("INSERT INTO users (name, email, role, api_key_hash, active, kind) VALUES (?, ?, ?, ?, 1, 'human')")
    .run(name, `${name.toLowerCase()}@example.test`, role, hashApiKey(key)).lastInsertRowid;
  return { ...db.prepare('SELECT * FROM users WHERE id = ?').get(id), key };
}
const owner = mkUser('Olga');
const sven = mkUser('Sven');
const outsider = mkUser('Otto');
const admin = mkUser('Ada', 'platform_admin');
const appId = db.prepare(`INSERT INTO apps (name, slot, slug, source_type, repo_backend, branch, created_by, claude_credentials_encrypted)
                          VALUES ('shop', 1, 'shop', 'managed', 'local', 'main', ?, ?)`).run(owner.id, encrypt('{"claudeAiOauth":{}}')).lastInsertRowid;
db.prepare("INSERT INTO app_user_roles (app_id, user_id, app_role) VALUES (?, ?, 'owner')").run(appId, owner.id);

// Stored coder data, which must survive everything below.
db.prepare("INSERT INTO settings (key, value) VALUES ('platform_anthropic_key_encrypted', ?)").run(encrypt('sk-ant-test-key-kept'));
db.prepare('INSERT INTO user_claude_tokens (user_id, token_encrypted) VALUES (?, ?)').run(owner.id, encrypt('sk-ant-oat01-kept'));
const kept = () => ({
  platform: db.prepare("SELECT value FROM settings WHERE key = 'platform_anthropic_key_encrypted'").get()?.value,
  token: db.prepare('SELECT token_encrypted FROM user_claude_tokens WHERE user_id = ?').get(owner.id)?.token_encrypted,
  creds: db.prepare('SELECT claude_credentials_encrypted FROM apps WHERE id = ?').get(appId)?.claude_credentials_encrypted,
});
const before = kept();

const http = express();
http.use(express.json());
http.use('/api/apps', (await import('../server/routes/apps.js')).default);
http.use('/api/appstudio', pro.proRouter('coder', 'appstudioRouter'));
http.use('/api/ask', pro.proRouter('coder', 'askRouter'));
http.use('/api/coder', pro.proRouter('coder', 'coderRouter'));
http.use('/api/mcp', (await import('../server/routes/mcp.js')).default);
http.use('/api', (await import('../server/routes/me.js')).default);
http.use(errorHandler);
const server = await new Promise((r) => { const s = http.listen(0, '127.0.0.1', () => r(s)); });
const BASE = `http://127.0.0.1:${server.address().port}`;

after(() => { server.closeAllConnections?.(); server.close(); pro._setProForTests(null); stub._setDockerForTests(null); rmSync(DATA, { recursive: true, force: true }); });
beforeEach(absent);

async function call(method, path, { key, body } = {}) {
  const r = await fetch(`${BASE}${path}`, {
    method,
    headers: { 'Content-Type': 'application/json', ...(key && { 'X-API-Key': key }) },
    ...(body !== undefined && { body: JSON.stringify(body) }),
  });
  const text = await r.text();
  let json = null;
  try { json = JSON.parse(text); } catch (_) { /* not json */ }
  return { status: r.status, code: json?.error?.code ?? null, body: json, text };
}

const ROUTES = [
  ['GET', '/api/coder/models'],
  ['POST', '/api/coder/shop/session', {}],
  ['GET', '/api/coder/shop/session/s1/events'],
  ['POST', '/api/ask/shop', { question: 'q' }],
  ['GET', '/api/ask/jobs'],
  ['GET', '/api/appstudio/usage/summary'],
  ['GET', '/api/appstudio/anthropic-key'],
  ['PUT', '/api/appstudio/anthropic-key', { key: 'sk-ant-new-key-12345' }],
  ['DELETE', '/api/appstudio/anthropic-key'],
  ['GET', '/api/me/claude-token'],
  ['PUT', '/api/me/claude-token', { token: 'sk-ant-oat01-replace' }],
  ['DELETE', '/api/me/claude-token'],
  ['GET', '/api/apps/shop/claude-credentials'],
  ['PUT', '/api/apps/shop/claude-credentials', { credentials: { claudeAiOauth: {} } }],
  ['DELETE', '/api/apps/shop/claude-credentials'],
];

test('the registry hands out the stub: has() is false and the module is the stub', () => {
  assert.equal(pro.has('coder'), false);
  assert.equal(pro.getSync('coder'), stub);
  assert.equal(stub.available, false);
  assert.ok(stub.PRO_INTERFACE.every((k) => k in stub), 'the stub exports its whole interface');
});

test('every coder route answers 402 PRO_REQUIRED to a signed-in caller, and 401 before any sign-in', async () => {
  for (const [m, p, body] of ROUTES) {
    const r = await call(m, p, { key: admin.key, body });
    assert.equal(r.status, 402, `${m} ${p}: ${r.status} ${r.text.slice(0, 200)}`);
    assert.equal(r.code, 'PRO_REQUIRED', `${m} ${p}`);
    assert.match(r.body.error.message, /coder needs AppCrane Pro/);
    const anon = await call(m, p, { body });
    assert.equal(anon.status, 401, `${m} ${p} without a sign-in: ${anon.status}`);
  }
});

test('the per-app credentials route keeps its app guard ahead of the 402', async () => {
  assert.equal((await call('GET', '/api/apps/shop/claude-credentials', { key: owner.key })).status, 402);
  const r = await call('GET', '/api/apps/shop/claude-credentials', { key: outsider.key });
  assert.ok([403, 404].includes(r.status), `an outsider: ${r.status}`);
});

const tokens = () => db.prepare('SELECT id, revoked_at, coder_session_id FROM user_mcp_keys ORDER BY id').all();
function personalMcpKey(userId) {
  const key = generateApiKey('dhk_mcp');
  db.prepare("INSERT INTO user_mcp_keys (user_id, key_hash, label, read_only) VALUES (?, ?, 'laptop', 0)").run(userId, hashApiKey(key));
  return key;
}
const mcpCall = (key) => fetch(`${BASE}/api/mcp`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream', 'X-API-Key': key },
  body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
}).then(async (r) => ({ status: r.status, text: await r.text() }));

test('a coder MCP key is refused with 402 on POST /api/mcp; a personal MCP key still works', async () => {
  const { apiKey } = issueCoderMcpKey({ userId: owner.id, appId, sessionId: 'sess-1' });
  const r = await mcpCall(apiKey);
  assert.equal(r.status, 402, r.text.slice(0, 200));
  assert.match(r.text, /PRO_REQUIRED/);
  assert.match(r.text, /Coder session keys are refused/);
  const personal = await mcpCall(personalMcpKey(owner.id));
  assert.equal(personal.status, 200, personal.text.slice(0, 200));
  // The gate is the registry's answer, nothing else: with the coder, the same key is let through.
  pro._setProForTests({ has: { coder: true } });
  const allowed = await mcpCall(apiKey);
  assert.equal(allowed.status, 200, allowed.text.slice(0, 200));
});

test('boot: every open coder key is revoked, coder containers (and only those) removed, stored data kept', async () => {
  const personalKey = personalMcpKey(sven.id);
  const open = issueCoderMcpKey({ userId: owner.id, appId, sessionId: 'sess-2' });
  const calls = [];
  const running = { app: ['appcrane-coder-shop'], 'crew-coder': ['crew-coder-t1'], 'workspace-helper': ['ws-helper-1'] };
  stub._setDockerForTests(async (args) => {
    calls.push(args);
    if (args[0] === 'ps') {
      const type = args[args.length - 1].replace('label=appcrane.container.type=', '');
      return (running[type] || []).join('\n');
    }
    return '';
  });
  const r = await stub.recoverOrphans();
  assert.ok(r.revoked >= 1);
  assert.deepEqual(r.removed.sort(), ['appcrane-coder-shop', 'crew-coder-t1', 'ws-helper-1']);
  const coderKeys = tokens().filter((t) => t.coder_session_id != null);
  assert.ok(coderKeys.length >= 2 && coderKeys.every((t) => t.revoked_at), 'every coder key revoked');
  assert.equal(db.prepare('SELECT revoked_at FROM user_mcp_keys WHERE key_hash = ?').get(hashApiKey(personalKey)).revoked_at, null, 'a personal key is left alone');
  assert.equal((await mcpCall(open.apiKey)).status, 401, 'a revoked coder key is unknown');
  // Only `ps` filtered to the coder labels, then `rm -f` of exactly the names it returned.
  const ps = calls.filter((a) => a[0] === 'ps');
  assert.deepEqual(ps.map((a) => a[a.length - 1]), stub.CODER_CONTAINER_TYPES.map((t) => `label=appcrane.container.type=${t}`));
  for (const a of ps) assert.deepEqual(a.slice(0, 4), ['ps', '-a', '--format', '{{.Names}}']);
  assert.deepEqual(calls.filter((a) => a[0] !== 'ps').map((a) => a.join(' ')).sort(), ['rm -f appcrane-coder-shop', 'rm -f crew-coder-t1', 'rm -f ws-helper-1']);
  assert.ok(!stub.CODER_CONTAINER_TYPES.includes('auto-patch') && !stub.CODER_CONTAINER_TYPES.includes('auto-patch-proxy'), 'auto-patch helpers are not coder containers');
  assert.deepEqual(kept(), before, 'the platform key, per-user tokens and per-app credentials are kept');
});

test('a task to an app coder is refused (nothing would answer it); its name stays reserved', async () => {
  const mcp = async (user, tool, args) => JSON.parse((await callTool(user, tool, args)).content[0].text);
  await mcp(sven, 'appcrane_crew_register', { name: 'sven-laptop' });
  const { agents } = await mcp(sven, 'appcrane_crew_roster', {});
  assert.ok(agents.find((a) => a.name === 'shop-coder'), 'the identity is still on the roster');
  const n = db.prepare('SELECT COUNT(*) AS n FROM crew_tasks').get().n;
  await assert.rejects(mcp(sven, 'appcrane_crew_send', { as_agent: 'sven-laptop', to_agent: 'shop-coder', title: 'Fix it', message: 'please' }),
    (e) => /coder needs AppCrane Pro/.test(e.message) && /app coder/.test(e.message));
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM crew_tasks').get().n, n, 'no task row');
  await assert.rejects(mcp(sven, 'appcrane_crew_register', { name: 'shop-coder' }), /reserved for the coder of the app "shop"/);
  assert.ok(crew.sendTask, 'crew.sendTask is the path the tool takes');
});

test('the seams other public code uses do nothing without Pro', async () => {
  assert.deepEqual(await stub.coderState('shop'), { live: false });
  assert.equal(await stub.isCoderBusy('shop'), false);
  await stub.evict('shop', 'test');
  await stub.refreshCodebaseContext('shop', DATA);
  assert.equal(await stub.removeCrewTaskHome('t1'), false);
  await stub.startAppStudioWorker();
  await stub.startCrewAppCoder();
  await stub.sweepLegacyAskSessions();
});

test('the platform Anthropic key has no public reader but the boot step that moves it out of .env', () => {
  const overlay = new Set(overlayPaths());
  const walk = (d) => readdirSync(d).flatMap((e) => {
    const p = join(d, e);
    return statSync(p).isDirectory() ? (e === 'node_modules' || e === 'migrations' ? [] : walk(p)) : (/\.m?js$/.test(e) ? [p] : []);
  });
  const readers = [...walk(join(REPO, 'server')), ...walk(join(REPO, 'cli'))]
    .map((f) => relative(REPO, f))
    .filter((f) => !overlay.has(f) && /from\s+['"][./]*(?:services\/)?platformAnthropicKey\.js['"]|import\(\s*['"][./]*(?:services\/)?platformAnthropicKey\.js['"]\s*\)/.test(readFileSync(join(REPO, f), 'utf8')));
  assert.deepEqual(readers, ['server/services/platformAnthropicKeyBoot.js']);
});
