import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { createHash, randomBytes } from 'crypto';
import express from 'express';

// What a person picks on the MCP consent screen (services/grantAccess.js): which
// apps, how much, for how long. Over real HTTP through the real routers, mostly
// as a platform admin, whose unlimited connection reaches everything.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-grant-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.LOG_LEVEL = 'error';
delete process.env.CRANE_DOMAIN;
process.env.OAUTH_REGISTER_PER_HOUR = '1000';
const SHIM = join(ROOT, 'bin');
mkdirSync(SHIM, { recursive: true });
writeFileSync(join(SHIM, 'docker'), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
process.env.PATH = `${SHIM}:${process.env.PATH}`;

const { initDb, getDb } = await import('../server/db.js');
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
const { errorHandler } = await import('../server/utils/errors.js');
const oauth = await import('../server/routes/oauth.js');
const { getToolCatalog } = await import('../server/services/mcpTools.js');
const { TOOL_SCOPES, SCOPE } = await import('../server/services/mcpScopes.js');

initDb();
const db = getDb();
for (const [slug, slot] of [['alpha', 931], ['beta', 932]]) {
  db.prepare("INSERT INTO apps (name,slug,slot,source_type,repo_backend,branch) VALUES (?,?,?,'managed','local','main')").run(slug, slug, slot);
}
const appId = (slug) => db.prepare('SELECT id FROM apps WHERE slug = ?').get(slug).id;

function mkUser(role = 'user') {
  const id = db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES (?,?,?,?,1,'human')")
    .run(`s${randomBytes(3).toString('hex')}`, `s${randomBytes(3).toString('hex')}@t.test`, role, hashApiKey(generateApiKey('dhk_user'))).lastInsertRowid;
  for (const slug of ['alpha', 'beta']) db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(appId(slug), id);
  const session = generateApiKey('sess');
  db.prepare("INSERT INTO identity_sessions (user_id, token_hash, expires_at) VALUES (?, ?, datetime('now','+1 day'))").run(id, hashApiKey(session));
  return { id, session };
}
const alice = mkUser();
const admin = mkUser('platform_admin');

const httpApp = express();
httpApp.use(express.json());
httpApp.use(express.urlencoded({ extended: true }));
httpApp.use('/.well-known', oauth.wellKnownRouter);
httpApp.use('/oauth', oauth.default);
httpApp.use('/api/oauth', (await import('../server/routes/oauthConsent.js')).default);
httpApp.use('/api/mcp', (await import('../server/routes/mcp.js')).default);
httpApp.use('/api', (await import('../server/routes/userMcpKeys.js')).default);
httpApp.use(errorHandler);
const server = await new Promise((r) => { const s = httpApp.listen(0, '127.0.0.1', () => r(s)); });
const BASE = `http://127.0.0.1:${server.address().port}`;
after(() => { server.closeAllConnections?.(); server.unref(); server.close(); });

const REDIRECT = 'http://127.0.0.1:53682/callback';
const json = async (res) => { try { return await res.json(); } catch (_) { return null; } };

async function api(user, method, path, body) {
  const res = await fetch(`${BASE}${path}`, {
    method, headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${user.session}` },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  return { status: res.status, body: await json(res) };
}

async function rpc(cred, method, params = {}) {
  const auth = cred.startsWith('dhk_mcp_') ? { 'X-API-Key': cred } : { Authorization: `Bearer ${cred}` };
  const res = await fetch(`${BASE}/api/mcp`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', ...auth },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  return { status: res.status, body: await json(res), headers: res.headers };
}
const toolNames = async (cred) => (await rpc(cred, 'tools/list')).body.result.tools.map((t) => t.name);
const call = (cred, name, args = {}) => rpc(cred, 'tools/call', { name, arguments: args });

function pkce() {
  const verifier = randomBytes(32).toString('base64url');
  return { verifier, challenge: createHash('sha256').update(verifier).digest('base64url') };
}

async function connect(access, { user = admin, scope = null, extra = {}, status = 200, client = null } = {}) {
  const decision = { decision: 'approve', ...(access ? { access } : {}), ...extra };
  const reg = client || await json(await fetch(`${BASE}/oauth/register`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ client_name: 'Scoped', redirect_uris: [REDIRECT], token_endpoint_auth_method: 'none' }),
  }));
  const p = pkce();
  const q = new URLSearchParams({
    response_type: 'code', client_id: reg.client_id, redirect_uri: REDIRECT, code_challenge: p.challenge,
    code_challenge_method: 'S256', state: 's', resource: `${BASE}/api/mcp`, ...(scope ? { scope } : {}),
  });
  const a = await fetch(`${BASE}/oauth/authorize?${q}`, { redirect: 'manual', headers: { Cookie: `cc_token=${user.session}` } });
  const id = new URL(a.headers.get('location'), BASE).searchParams.get('request');
  const view = await api(user, 'GET', `/api/oauth/authorize-requests/${id}`);
  const ok = await api(user, 'POST', `/api/oauth/authorize-requests/${id}`, decision);
  assert.equal(ok.status, status, JSON.stringify(ok.body));
  if (status !== 200) return { view: view.body, refused: ok.body };
  const code = new URL(ok.body.redirect_to).searchParams.get('code');
  const t = await fetch(`${BASE}/oauth/token`, {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: REDIRECT, code_verifier: p.verifier, client_id: reg.client_id, resource: `${BASE}/api/mcp` }),
  });
  const body = await json(t);
  assert.equal(t.status, 200, JSON.stringify(body));
  return { ...body, view: view.body, client: reg, at: body.access_token };
}

const only = (...slugs) => slugs.map(appId);
const text = (r) => JSON.stringify(r.body);
const said = (r) => r.body?.error?.message || r.body?.result?.content?.map((c) => c.text).join('\n') || '';

test('a platform admin limited to one app: nothing it can call shows or reaches another app', async () => {
  db.prepare("INSERT INTO enhancement_requests (user_id, app_slug, message) VALUES (?, 'beta', 'about beta')").run(admin.id);
  const { at } = await connect({ apps: only('alpha'), level: 'full', days: 30 });
  const names = await toolNames(at);
  const catalog = getToolCatalog().filter((t) => names.includes(t.name));
  const needsSlug = (t) => (t.inputSchema.required || []).includes('slug');
  // Every tool that runs without arguments, run without them.
  const bare = catalog.filter((t) => t.readOnly && !(t.inputSchema.required || []).length);
  assert.ok(bare.length >= 5, 'this test stopped covering anything');
  for (const t of bare) {
    const r = await call(at, t.name);
    assert.doesNotMatch(text(r).replaceAll('\\"', '"'), /"beta"|about beta/, `${t.name} named the other app`);
  }
  // Every tool that takes an app, pointed at the other one.
  for (const t of catalog.filter(needsSlug)) {
    const args = Object.fromEntries(t.inputSchema.required.map((k) => [k, t.inputSchema.properties[k].enum?.[0] ?? ({ integer: 1, number: 1, boolean: true, array: [], object: {} }[t.inputSchema.properties[k].type] ?? 'x')]));
    const r = await call(at, t.name, { ...args, slug: 'beta' });
    assert.match(said(r), /not one of the apps this connection was limited to \(alpha\)/, `${t.name}: ${text(r)}`);
  }
  for (const n of ['appcrane_create_app', 'appcrane_adopt_app', 'appcrane_platform_policy', 'appcrane_memory_budget', 'appcrane_top_users', 'appcrane_crew_send', 'appcrane_run_backup_now']) {
    assert.ok(!names.includes(n), `${n} is about the server, not one app`);
    assert.match(text(await call(at, n)), /Forbidden|needs scope|required/, n);
  }
  const ok = await call(at, 'appcrane_get_app', { slug: 'alpha' });
  assert.ok(!ok.body.error && !ok.body.result.isError, text(ok));
});

test('sandbox level: production is refused whichever way it is asked for, secrets and members too', async () => {
  const { at } = await connect({ apps: only('alpha'), level: 'sandbox', days: 7 });
  const names = await toolNames(at);
  for (const n of ['appcrane_promote', 'appcrane_reveal_secret', 'appcrane_cat', 'appcrane_grant_app_access', 'appcrane_delete_app', 'appcrane_rename_app']) {
    assert.ok(!names.includes(n), n);
    assert.match(text(await call(at, n, { slug: 'alpha' })), /Forbidden/, n);
  }
  for (const n of ['appcrane_deploy', 'appcrane_set_secret', 'appcrane_managed_patch', 'appcrane_list_apps']) assert.ok(names.includes(n), n);
  for (const args of [{ stage: 'production' }, { env: 'production' }, { stage: 'sandbox', env: 'production' }]) {
    assert.match(text(await call(at, 'appcrane_set_secret', { slug: 'alpha', key: 'A', value: 'b', ...args })), /sandbox only/);
  }
  const dep = db.prepare("INSERT INTO deployments (app_id, env, status) VALUES (?, 'production', 'live')").run(appId('alpha')).lastInsertRowid;
  assert.match(text(await call(at, 'appcrane_get_deploy_log', { deployment_id: Number(dep) })), /sandbox deployments only/);
});

test('levels are nested, and read never changes anything', async () => {
  const lists = {};
  for (const level of ['read', 'sandbox', 'manage', 'full']) lists[level] = await toolNames((await connect({ apps: 'all', level, days: 1 })).at);
  const ro = new Set(getToolCatalog().filter((t) => t.readOnly || t.name === 'appcrane_submit_feedback').map((t) => t.name));
  assert.deepEqual(lists.read.filter((n) => !ro.has(n)), []);
  assert.deepEqual(lists.manage.filter((n) => !lists.full.includes(n)), []);
  assert.deepEqual(lists.sandbox.filter((n) => !lists.manage.includes(n)), []);
  assert.ok(lists.manage.includes('appcrane_promote') && lists.manage.includes('appcrane_create_app'));
  assert.ok(!lists.manage.includes('appcrane_reveal_secret') && lists.full.includes('appcrane_platform_policy'));
});

test('a deleted app leaves the connection with nothing, and a new app under its name is not inherited', async () => {
  db.prepare("INSERT INTO apps (name,slug,slot,source_type,repo_backend,branch) VALUES ('gone','gone',933,'managed','local','main')").run();
  const { at } = await connect({ apps: only('gone'), level: 'manage', days: 30 });
  db.prepare("UPDATE apps SET slug = 'renamed' WHERE slug = 'gone'").run();
  assert.ok(!(await call(at, 'appcrane_get_app', { slug: 'renamed' })).body.result?.isError, 'a rename keeps the connection');
  db.prepare("DELETE FROM apps WHERE slug = 'renamed'").run();
  db.prepare("INSERT INTO apps (name,slug,slot,source_type,repo_backend,branch) VALUES ('gone','renamed',934,'managed','local','main')").run();
  const row = db.prepare("SELECT seq FROM sqlite_sequence WHERE name = 'apps'").get();
  assert.ok(row, 'apps.id must never be reused, or a grant could reach a new app');
  assert.deepEqual(await toolNames(at), []);
  assert.match(text(await call(at, 'appcrane_get_app', { slug: 'renamed' })), /Forbidden/);
  db.prepare("DELETE FROM apps WHERE slug = 'renamed'").run();
});

test('the choice can only narrow: a pinned blueprint, the client\'s own scopes and the person\'s app scope still hold', async () => {
  const pinned = await connect({ apps: only('alpha'), level: 'full', days: 30 }, { extra: { blueprint_id: db.prepare("SELECT id FROM mcp_scope_blueprints WHERE name = 'read-only'").get().id } });
  assert.ok(!(await toolNames(pinned.at)).includes('appcrane_deploy'));
  const asked = await connect({ apps: 'all', level: 'full', days: 30 }, { scope: 'mcp:read' });
  assert.ok(!(await toolNames(asked.at)).includes('appcrane_deploy'));
  db.prepare("UPDATE users SET mcp_app_scope = '[\"beta\"]' WHERE id = ?").run(admin.id);
  try {
    const r = await connect({ apps: only('alpha'), level: 'read', days: 30 }, { status: 400 });
    assert.match(JSON.stringify(r.refused), /cannot give access to/);
    assert.deepEqual(r.view.choices.apps.map((a) => a.slug), ['beta']);
  } finally { db.prepare('UPDATE users SET mcp_app_scope = NULL WHERE id = ?').run(admin.id); }
});

test('bad choices are refused before the request is spent', async () => {
  for (const bad of [{ apps: [], level: 'read', days: 1 }, { apps: [999999], level: 'read', days: 1 }, { apps: 'some', level: 'read', days: 1 }, { level: 'read', days: 1 },
    { apps: 'all', level: 'root', days: 1 }, { apps: 'all', level: '__proto__', days: 1 }, { apps: 'all', level: 'read', days: 0 }, { apps: 'all', level: 'read', days: 9999 }, { apps: 'all', level: 'read' }]) {
    await connect(bad, { status: 400 });
  }
});

test('the connection ends after the days picked, and the screen offers the last choice again', async () => {
  const c = await connect({ apps: only('alpha'), level: 'manage', days: 7 });
  const grant = db.prepare('SELECT id FROM oauth_grants ORDER BY id DESC').get().id;
  const mine = (await api(admin, 'GET', '/api/oauth/connections')).body.connections[0];
  assert.deepEqual([mine.access.level, mine.access.apps], ['Work in sandbox and production', ['alpha']]);
  assert.equal(Date.parse(mine.expires_at) - Date.parse(mine.created_at), 7 * 86_400_000);
  const again = await connect({ apps: only('beta'), level: 'read', days: 1 }, { client: c.client });
  assert.deepEqual(again.view.choices.start, { apps: only('alpha'), level: 'manage', days: 7 });
  db.prepare("UPDATE oauth_grants SET created_at = datetime('now', '-8 days') WHERE id = ?").run(grant);
  assert.equal((await rpc(c.at, 'tools/list')).status, 401);
});

test('the screen never starts on everything, and a connection approved without a choice works as before', async () => {
  const c = await connect(null);
  assert.deepEqual(c.view.choices.start, { apps: [], level: 'sandbox', days: 30 });
  assert.equal(c.view.choices.every_app, true);
  const names = await toolNames(c.at);
  assert.ok(names.includes('appcrane_platform_policy') && names.includes('appcrane_reveal_secret'));
  const full = await connect({ apps: 'all', level: 'full', days: 1 }, { client: c.client });
  const next = await connect(null, { client: full.client });
  assert.equal(next.view.choices.start.level, 'sandbox', '"everything" has to be picked each time');
});
