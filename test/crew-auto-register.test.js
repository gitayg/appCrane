import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import express from 'express';

// Crew automatic registration (v2.185.0, services/crewAutoRegister.js): an MCP
// `initialize` from a person's credential puts "<handle>-<client>" on the Crew
// roster. Driven through the real requireAuth + MCP router with the
// credentials an agent would hold.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-crew-auto-'));
process.env.ENCRYPTION_KEY = 'c'.repeat(64);
process.env.CRANE_DOMAIN = 'crane.example.com';
process.env.LOG_LEVEL = 'error';

const { initDb, getDb } = await import('../server/db.js');
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
initDb();
const db = getDb();

const auto = await import('../server/services/crewAutoRegister.js');
const { callTool } = await import('../server/services/mcpTools.js');
const { issueCoderMcpKey } = await import('../server/services/coderMcpKey.js');
const oauthStore = await import('../server/services/oauthStore.js');
const mcpRouter = (await import('../server/routes/mcp.js')).default;
const crewRoutes = (await import('../server/routes/crew.js')).default;
const { errorHandler } = await import('../server/utils/errors.js');

const mkApp = (slug, name, slot) => db
  .prepare("INSERT INTO apps (name,slug,slot,source_type,repo_backend,branch) VALUES (?,?,?,'managed','local','main')")
  .run(name, slug, slot).lastInsertRowid;
const SHOP = mkApp('shop', 'Shop Front', 911);
const LEDGER = mkApp('ledger', 'Ledger', 912);
const SECRET_APP = mkApp('hr-private', 'HR Private', 913);

function mkUser({ name, username = null, email, role = 'user', kind = 'human', apps = [] }) {
  const key = generateApiKey('dhk_user');
  const id = db.prepare('INSERT INTO users (name,email,username,role,api_key_hash,active,kind) VALUES (?,?,?,?,?,1,?)')
    .run(name, email, username, role, hashApiKey(key), kind).lastInsertRowid;
  for (const [appId, r] of apps) db.prepare('INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,?)').run(appId, id, r);
  const mcpKey = generateApiKey('dhk_mcp');
  db.prepare('INSERT INTO user_mcp_keys (user_id,key_hash,label) VALUES (?,?,?)').run(id, hashApiKey(mcpKey), 'k');
  return { ...db.prepare('SELECT * FROM users WHERE id = ?').get(id), key, mcpKey };
}

const dana = mkUser({ name: 'Dana Levi', username: 'dana', email: 'dana@example.com', apps: [[SHOP, 'owner'], [LEDGER, 'user']] });
const lior = mkUser({ name: 'Lior', email: 'Lior.Cohen@example.com' });
const sam = mkUser({ name: 'Sam', email: 'sam@example.com', apps: [[SHOP, 'owner']] });
const admin = mkUser({ name: 'Admin', email: 'admin@example.com', role: 'platform_admin' });
const bot = mkUser({ name: 'Bot', email: 'bot@example.com', kind: 'agent' });

const api = express();
api.use(express.json());
api.use('/api/mcp', mcpRouter);
api.use('/api/crew', crewRoutes);
api.use(errorHandler);
const server = await new Promise((resolve) => { const s = api.listen(0, '127.0.0.1', () => resolve(s)); });
const BASE = `http://127.0.0.1:${server.address().port}`;
after(() => { server.closeAllConnections?.(); server.unref(); server.close(); });

async function initialize(headers, clientName = 'claude-code') {
  const res = await fetch(`${BASE}/api/mcp`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify({
      jsonrpc: '2.0', id: 1, method: 'initialize',
      params: { protocolVersion: '2025-06-18', capabilities: {}, ...(clientName ? { clientInfo: { name: clientName, version: '1.0' } } : {}) },
    }),
  });
  const body = await res.json();
  assert.equal(res.status, 200, JSON.stringify(body));
  assert.equal(body.result?.serverInfo?.name, 'appcrane', 'initialize answers as usual');
  return body;
}
const asKey = (k) => ({ 'X-API-Key': k });
async function rest(user, method, path, body) {
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers: { 'Content-Type': 'application/json', 'X-API-Key': user.key },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  return { status: res.status, body: await res.json() };
}

const agent = (name) => db.prepare('SELECT * FROM crew_agents WHERE name = ?').get(name);
const card = (name) => JSON.parse(agent(name).card_json);
const agentsOf = (u) => db.prepare('SELECT * FROM crew_agents WHERE owner_user_id = ? AND app_id IS NULL ORDER BY id').all(u.id);
const setMode = (m) => auto.setAutoRegisterMode(db, m);

beforeEach(() => {
  auto._resetAutoRegisterThrottleForTests();
  setMode('name_and_apps');
});

test('naming rule', () => {
  assert.equal(auto.clientKeyOf({ name: 'Claude Desktop' }), 'claude-desktop');
  assert.equal(auto.clientKeyOf({ name: '  --Cursor__VSCode!! ' }), 'cursor-vscode');
  assert.equal(auto.clientKeyOf(null), 'agent');
  assert.equal(auto.clientKeyOf({ name: '***' }), 'agent');
  assert.equal(auto.handleOf(lior), 'lior-cohen', 'e-mail local part when there is no username');
  assert.equal(auto.baseNameFor(dana, 'claude-code'), 'dana-claude-code');
  const long = auto.baseNameFor({ id: 9, username: 'a'.repeat(60) }, auto.clientKeyOf({ name: 'b'.repeat(60) }));
  assert.ok(long.length <= 36 && /^[a-z0-9][a-z0-9-]+$/.test(long), long);
  assert.ok(!auto.baseNameFor({ id: 9, username: 'x' }, 'coder').endsWith('-coder'), 'never the shape of an app coder name');
});

test('initialize registers <handle>-<client> owned by the person, with their apps', async () => {
  await initialize(asKey(dana.mcpKey));
  const a = agent('dana-claude-code');
  assert.ok(a, 'registered');
  assert.equal(a.owner_user_id, dana.id);
  assert.equal(a.kind, 'mcp');
  assert.equal(a.auto_client, 'claude-code');
  assert.equal(a.auto_card, 1);
  const c = card('dana-claude-code');
  assert.match(c.description, /^Dana Levi's claude-code agent\. Apps: Ledger, Shop Front$/);
  assert.deepEqual(c.skills, []);
  assert.equal(a.knows_about, 'ledger, shop');
  assert.ok(!c.description.includes('HR Private') && !a.knows_about.includes('hr-private'), 'only apps the person belongs to');
  // Nothing else happened: no mail, no connection, no rule.
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM email_queue').get().n, 0);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM crew_connections').get().n, 0);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM audit_log WHERE action = 'crew.agent.auto_register'").get().n, 1);
  // The roster tells the owner it was automatic; nobody else.
  const mine = (await rest(dana, 'GET', '/api/crew/roster')).body.agents.find((x) => x.name === 'dana-claude-code');
  assert.equal(mine.auto_registered, 'claude-code');
  const theirs = (await rest(lior, 'GET', '/api/crew/roster')).body.agents.find((x) => x.name === 'dana-claude-code');
  assert.equal(theirs.auto_registered, undefined);
});

test('a second initialize refreshes, never duplicates; within the throttle window it writes nothing', async () => {
  db.prepare("UPDATE crew_agents SET last_seen_at = '2000-01-01 00:00:00' WHERE name = 'dana-claude-code'").run();
  await initialize(asKey(dana.mcpKey));
  assert.equal(agentsOf(dana).length, 1);
  assert.notEqual(agent('dana-claude-code').last_seen_at, '2000-01-01 00:00:00', 'refreshed');
  // Throttled: the next initialize inside the window does not touch the row.
  db.prepare("UPDATE crew_agents SET last_seen_at = '2000-01-01 00:00:00' WHERE name = 'dana-claude-code'").run();
  await initialize(asKey(dana.mcpKey));
  assert.equal(agent('dana-claude-code').last_seen_at, '2000-01-01 00:00:00');
  // A different client is a different agent.
  await initialize(asKey(dana.mcpKey), 'Cursor');
  assert.ok(agent('dana-cursor'));
  assert.equal(agentsOf(dana).length, 2);
  // No clientInfo at all: "<handle>-agent".
  await initialize(asKey(dana.mcpKey), null);
  assert.ok(agent('dana-agent'));
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM audit_log WHERE action = 'crew.agent.auto_register'").get().n, 3);
});

test('a description set by hand is kept on later connects', async () => {
  await callTool(dana, 'appcrane_crew_register', { name: 'dana-claude-code', description: 'Dana fixes the shop', skills: [{ id: 'fix-bug' }] });
  assert.equal(agent('dana-claude-code').auto_card, 0);
  await initialize(asKey(dana.mcpKey));
  const c = card('dana-claude-code');
  assert.equal(c.description, 'Dana fixes the shop');
  assert.deepEqual(c.skills.map((s) => s.id), ['fix-bug']);
  assert.equal(agentsOf(dana).filter((a) => a.auto_client === 'claude-code').length, 1);
});

test('a name another person holds gets a suffix; their agent is untouched', async () => {
  // Lior registered "sam-claude-code" by hand before Sam ever connected.
  await callTool(lior, 'appcrane_crew_register', { name: 'sam-claude-code', description: 'Lior squatting' });
  const before = agent('sam-claude-code');
  await initialize(asKey(sam.mcpKey));
  const after_ = agent('sam-claude-code');
  assert.deepEqual(after_, before, "the other person's agent is not touched");
  const mine = agent('sam-claude-code-2');
  assert.ok(mine, 'suffixed');
  assert.equal(mine.owner_user_id, sam.id);
  // And the next connect finds the suffixed one, not another.
  auto._resetAutoRegisterThrottleForTests();
  await initialize(asKey(sam.mcpKey));
  assert.equal(agentsOf(sam).length, 1);
});

test("setting 'off' registers nothing; 'name' lists no apps", async () => {
  setMode('off');
  await initialize(asKey(sam.mcpKey), 'Zed');
  assert.equal(agent('sam-zed'), undefined);
  auto._resetAutoRegisterThrottleForTests();
  setMode('name');
  await initialize(asKey(sam.mcpKey), 'Zed');
  const a = agent('sam-zed');
  assert.ok(a);
  assert.equal(card('sam-zed').description, "Sam's Zed agent");
  assert.equal(a.knows_about, null);
  // Turning apps back on fills them in on the next connect (AppCrane's own card).
  auto._resetAutoRegisterThrottleForTests();
  setMode('name_and_apps');
  await initialize(asKey(sam.mcpKey), 'Zed');
  assert.equal(card('sam-zed').description, "Sam's Zed agent. Apps: Shop Front");
  assert.equal(agent('sam-zed').knows_about, 'shop');
});

test('removed by its owner: not recreated on the next connect', async () => {
  await initialize(asKey(sam.mcpKey), 'Windsurf');
  assert.ok(agent('sam-windsurf'));
  const r = await rest(sam, 'DELETE', '/api/crew/agents/sam-windsurf');
  assert.equal(r.status, 200, JSON.stringify(r.body));
  auto._resetAutoRegisterThrottleForTests();
  await initialize(asKey(sam.mcpKey), 'Windsurf');
  assert.equal(agent('sam-windsurf'), undefined);
  assert.equal(agentsOf(sam).filter((a) => a.auto_client === 'windsurf').length, 0);
  // Registering by hand still works.
  await callTool(sam, 'appcrane_crew_register', { name: 'sam-windsurf' });
  assert.ok(agent('sam-windsurf'));
});

test('OAuth tokens and user API keys register too', async () => {
  const { client } = oauthStore.registerClient({ client_name: 'Claude', redirect_uris: ['http://localhost/callback'], grant_types: ['authorization_code'], token_endpoint_auth_method: 'none' });
  const tok = oauthStore.issueAssertionGrant({ userId: lior.id, clientId: client.client_id, scope: 'mcp', resource: 'https://crane.example.com/api/mcp', via: 'test' });
  await initialize({ Authorization: `Bearer ${tok.access_token}` }, 'Claude Desktop');
  assert.equal(agent('lior-cohen-claude-desktop')?.owner_user_id, lior.id);
  await initialize(asKey(admin.key), 'cli');
  assert.equal(agent('admin-cli')?.owner_user_id, admin.id);
});

test('app coder keys, agent identities, read-only and scoped-without-crew credentials do not register', async () => {
  const count = () => db.prepare('SELECT COUNT(*) AS n FROM crew_agents WHERE app_id IS NULL').get().n;
  const before = count();
  const coder = issueCoderMcpKey({ userId: dana.id, appId: SHOP, sessionId: 'sess-1' });
  await initialize(asKey(coder.apiKey), 'coder-box');
  await initialize(asKey(bot.mcpKey), 'bot-client');
  const ro = generateApiKey('dhk_mcp');
  db.prepare('INSERT INTO user_mcp_keys (user_id,key_hash,label,read_only) VALUES (?,?,?,1)').run(lior.id, hashApiKey(ro), 'ro');
  await initialize(asKey(ro), 'ro-client');
  const { client } = oauthStore.registerClient({ client_name: 'Reader', redirect_uris: ['http://localhost/callback'], grant_types: ['authorization_code'], token_endpoint_auth_method: 'none' });
  const tok = oauthStore.issueAssertionGrant({ userId: lior.id, clientId: client.client_id, scope: 'mcp:read mcp:feedback', resource: 'https://crane.example.com/api/mcp', via: 'test' });
  await initialize({ Authorization: `Bearer ${tok.access_token}` }, 'reader-client');
  assert.equal(count(), before, JSON.stringify(db.prepare('SELECT name FROM crew_agents').all()));
});

test('initialize still answers when registration throws', async () => {
  db.exec('ALTER TABLE crew_auto_register_optouts RENAME TO crew_auto_register_optouts_gone');
  try {
    await initialize(asKey(lior.mcpKey), 'broken-client');
    assert.equal(agent('lior-cohen-broken-client'), undefined);
  } finally {
    db.exec('ALTER TABLE crew_auto_register_optouts_gone RENAME TO crew_auto_register_optouts');
  }
});

test('the setting: readable by everyone, changed only by a platform admin, refused by the generic writer', async () => {
  setMode('name_and_apps');
  assert.equal((await rest(sam, 'GET', '/api/crew/settings')).body.auto_register, 'name_and_apps');
  assert.equal((await rest(sam, 'PUT', '/api/crew/settings', { auto_register: 'off' })).status, 403);
  assert.equal((await rest(admin, 'PUT', '/api/crew/settings', { auto_register: 'bogus' })).status, 400);
  const ok = await rest(admin, 'PUT', '/api/crew/settings', { auto_register: 'name' });
  assert.equal(ok.status, 200);
  assert.equal(auto.autoRegisterMode(db), 'name');
  const { ownedSettingRoute } = await import('../server/services/settingsOwnedKeys.js');
  assert.equal(ownedSettingRoute('crew_auto_register'), 'PUT /api/crew/settings');
  // Default on a fresh install.
  db.prepare("DELETE FROM settings WHERE key = 'crew_auto_register'").run();
  assert.equal(auto.autoRegisterMode(db), 'name_and_apps');
});
