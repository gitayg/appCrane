import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, symlinkSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import crypto from 'crypto';
import http from 'http';
import express from 'express';

// GET /api/launcher (routes/launcher.js): the apps a person may open, for a
// launcher inside another web app. Its backend gets an OAuth access token for
// the person through the real ID-JAG jwt-bearer grant (a test IdP publishes
// discovery and a JWKS) with a client pinned to a launcher-only blueprint. That
// token opens GET /api/launcher and nothing else: no MCP tool, no other REST
// path. The list is forward_auth's verdict (resolveAppRole), narrowed for
// platform admins to the apps they are a member of or that are public.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-launcher-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.LOG_LEVEL = 'error';
process.env.CRANE_DOMAIN = 'crane.example.test';
const ISSUER = 'https://crane.example.test';
process.env.OAUTH_REGISTER_PER_HOUR = '1000';
const SHIM = join(ROOT, 'bin');
mkdirSync(SHIM, { recursive: true });
writeFileSync(join(SHIM, 'docker'), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
process.env.PATH = `${SHIM}:${process.env.PATH}`;

const { initDb, getDb } = await import('../server/db.js');
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
const { errorHandler } = await import('../server/utils/errors.js');
const oauth = await import('../server/routes/oauth.js');
const { setClientApproval, issueAssertionGrant, registerClient } = await import('../server/services/oauthStore.js');
const { createBlueprint } = await import('../server/services/mcpBlueprints.js');
const { SCOPE, TOOL_SCOPES, scopeGroups } = await import('../server/services/mcpScopes.js');
const { parseAccessRules, setRules } = await import('../server/services/accessRules.js');
const { ICON_MAX_BYTES } = await import('../server/routes/launcher.js');
// An app's own frame_ancestors and the Launcher API need a licence since
// v2.190.0 (services/embeddingLicence.js): run this file as a licensed server.
// test/embedding-licence.test.js covers the unlicensed side.
const { _setLicensedForTests } = await import('../server/pro/index.js');
_setLicensedForTests(true);

initDb();
const db = getDb();

function mkApp(slug, name, { visibility = 'private', live = true, description = null } = {}) {
  const slot = 960 + db.prepare('SELECT COUNT(*) n FROM apps').get().n;
  const id = db.prepare("INSERT INTO apps (name,slug,slot,source_type,repo_backend,branch,visibility,description) VALUES (?,?,?,'managed','local','main',?,?)")
    .run(name, slug, slot, visibility, description).lastInsertRowid;
  if (live) db.prepare("INSERT INTO deployments (app_id, env, status) VALUES (?, 'production', 'live')").run(id);
  else db.prepare("INSERT INTO deployments (app_id, env, status) VALUES (?, 'sandbox', 'live')").run(id);
  return id;
}
const alpha = mkApp('alpha', 'Alpha Books', { description: 'Ledger' });
const beta = mkApp('beta', 'Beta CRM');
mkApp('gamma', 'Gamma Wiki', { visibility: 'public' });
const hidden = mkApp('hush', 'Hush', { visibility: 'hidden' });
const sandboxOnly = mkApp('draft', 'Draft', { live: false });
const gated = mkApp('gated', 'Gated');
setRules(db, gated, 'production', 'manifest', parseAccessRules({ rules: [{ path: '/', roles: ['admin'] }] }));

const SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"><rect width="1" height="1"/></svg>';
mkdirSync(join(ROOT, 'apps', 'alpha'), { recursive: true });
writeFileSync(join(ROOT, 'apps', 'alpha', 'icon.svg'), SVG);
mkdirSync(join(ROOT, 'apps', 'beta'), { recursive: true });
writeFileSync(join(ROOT, 'apps', 'beta', 'icon.png'), Buffer.alloc(ICON_MAX_BYTES + 1, 1));
mkdirSync(join(ROOT, 'apps', 'gamma'), { recursive: true });
writeFileSync(join(ROOT, 'secret.txt'), 'not an icon');
symlinkSync(join(ROOT, 'secret.txt'), join(ROOT, 'apps', 'gamma', 'icon.png'));

const SUB = 'idp-subject-launcher';
function mkUser(name, { role = 'user', sub = null } = {}) {
  const key = generateApiKey(role === 'platform_admin' ? 'dhk_admin' : 'dhk_user');
  const id = db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind,sso_sub) VALUES (?,?,?,?,1,'human',?)")
    .run(name, `${name}@t.test`, role, hashApiKey(key), sub).lastInsertRowid;
  const session = generateApiKey('sess');
  db.prepare("INSERT INTO identity_sessions (user_id, token_hash, expires_at) VALUES (?, ?, datetime('now','+1 day'))").run(id, hashApiKey(session));
  return { id, key, session };
}
const seat = (appId, user, role) => db.prepare('INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,?)').run(appId, user.id, role);
const alice = mkUser('alice', { sub: SUB });
seat(alpha, alice, 'user'); seat(hidden, alice, 'user'); seat(sandboxOnly, alice, 'owner'); seat(gated, alice, 'user');
const bob = mkUser('bob');
seat(beta, bob, 'owner');
const root = mkUser('root', { role: 'platform_admin' });
seat(beta, root, 'admin');

// The IdP.
const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const idp = http.createServer((req, res) => {
  const issuer = `http://127.0.0.1:${idp.address().port}`;
  res.setHeader('Content-Type', 'application/json');
  if (req.url === '/.well-known/openid-configuration') return res.end(JSON.stringify({ issuer, jwks_uri: `${issuer}/jwks` }));
  if (req.url === '/jwks') return res.end(JSON.stringify({ keys: [{ ...rsa.publicKey.export({ format: 'jwk' }), kid: 'k1', alg: 'RS256', use: 'sig' }] }));
  res.statusCode = 404; res.end('{}');
});
await new Promise((r) => idp.listen(0, '127.0.0.1', r));
const IDP = `http://127.0.0.1:${idp.address().port}`;
for (const [k, v] of [['oidc_enabled', '1'], ['oidc_discovery_url', IDP], ['oidc_client_id', 'appcrane-at-idp'], ['oauth_id_jag_enabled', '1']]) {
  db.prepare('INSERT INTO settings (key, value) VALUES (?, ?)').run(k, v);
}

const httpApp = express();
httpApp.use(express.json());
httpApp.use(express.urlencoded({ extended: true }));
httpApp.use('/oauth', oauth.default);
httpApp.use('/api/launcher', (await import('../server/routes/launcher.js')).default);
httpApp.use('/api/mcp', (await import('../server/routes/mcp.js')).default);
httpApp.use('/api/apps', (await import('../server/routes/apps.js')).default);
httpApp.use('/api', (await import('../server/routes/userMcpKeys.js')).default);
httpApp.use(errorHandler);
const server = await new Promise((r) => { const s = httpApp.listen(0, '127.0.0.1', () => r(s)); });
const BASE = `http://127.0.0.1:${server.address().port}`;
after(async () => {
  const { stopHealthChecker } = await import('../server/services/healthChecker.js');
  stopHealthChecker();
  for (const s of [server, idp]) { s.closeAllConnections?.(); s.unref(); s.close(); }
});

const json = async (res) => { try { return await res.json(); } catch (_) { return null; } };

// A confidential client, approved, pinned to a blueprint holding only mcp:launcher.
const LAUNCHER_BP = createBlueprint({ name: 'launcher', description: 'Hosting app launcher', scopes: [SCOPE.LAUNCHER] }, root.id).id;
const reg = await json(await fetch(`${BASE}/oauth/register`, {
  method: 'POST', headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ client_name: 'Intranet', redirect_uris: ['http://127.0.0.1:53682/cb'], token_endpoint_auth_method: 'client_secret_basic' }),
}));
setClientApproval(reg.client_id, root.id, true);
db.prepare('UPDATE oauth_clients SET blueprint_id = ? WHERE client_id = ?').run(LAUNCHER_BP, reg.client_id);

function sign(claims = {}) {
  const now = Math.floor(Date.now() / 1000);
  const enc = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const input = `${enc({ alg: 'RS256', typ: 'oauth-id-jag+jwt', kid: 'k1' })}.${enc({
    iss: IDP, sub: SUB, aud: ISSUER, client_id: reg.client_id, jti: crypto.randomBytes(12).toString('base64url'),
    iat: now, exp: now + 300, resource: `${ISSUER}/api/mcp`, ...claims,
  })}`;
  return `${input}.${crypto.sign('sha256', Buffer.from(input), rsa.privateKey).toString('base64url')}`;
}

async function launcherToken() {
  const r = await fetch(`${BASE}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', Authorization: `Basic ${Buffer.from(`${reg.client_id}:${reg.client_secret}`).toString('base64')}` },
    body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: sign() }),
  });
  const body = await json(r);
  assert.equal(r.status, 200, JSON.stringify(body));
  assert.equal(body.scope, SCOPE.LAUNCHER);
  return body.access_token;
}

// A token minted directly on a grant, for the variants the IdP flow does not make.
const plainClient = registerClient({ client_name: 'Other', redirect_uris: ['https://x.example.test/cb'], grant_types: ['authorization_code'], token_endpoint_auth_method: 'client_secret_post' }).client;
const mint = (user, scope, { resource = `${ISSUER}/api/mcp`, blueprintId = null } = {}) =>
  issueAssertionGrant({ userId: user.id, clientId: plainClient.client_id, scope, resource, blueprintId, via: 'id-jag' }).access_token;

async function get(path, headers) {
  const r = await fetch(`${BASE}${path}`, { headers });
  return { status: r.status, body: await json(r), headers: r.headers };
}
const bearer = (t) => ({ Authorization: `Bearer ${t}` });
async function rpc(token, method, params = {}) {
  const res = await fetch(`${BASE}/api/mcp`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', ...bearer(token) },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  return { status: res.status, body: await json(res) };
}

test('a launcher-only token from the ID-JAG grant lists the apps the person may open, with icons and links', async () => {
  const token = await launcherToken();
  const r = await get('/api/launcher', bearer(token));
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.headers.get('cache-control'), 'no-store');
  assert.deepEqual(r.body.user, { name: 'alice', email: 'alice@t.test' });
  // alpha (member), gamma (public). Not hush (hidden: opened by link only, as on /portal,
  // although she is a member), not beta (not a member), not draft (no live production),
  // not gated (/ needs admin).
  assert.deepEqual(r.body.apps.map((a) => a.slug), ['alpha', 'gamma']);
  const a = r.body.apps[0];
  assert.deepEqual(Object.keys(a).sort(), ['description', 'icon', 'name', 'slug', 'url']);
  assert.equal(a.name, 'Alpha Books');
  assert.equal(a.description, 'Ledger');
  assert.equal(a.url, `${ISSUER}/alpha`);
  assert.equal(a.icon, `data:image/svg+xml;base64,${Buffer.from(SVG).toString('base64')}`);
  assert.equal(r.body.apps[1].icon, null, 'an icon that is a symlink is never read');
});

test('the launcher-only token is useless anywhere else', async () => {
  const token = await launcherToken();
  for (const m of ['tools/list', 'tools/call', 'initialize']) {
    const r = await rpc(token, m, m === 'tools/call' ? { name: 'appcrane_list_apps', arguments: {} } : {});
    assert.equal(r.status, 403, `${m}: ${JSON.stringify(r.body)}`);
  }
  assert.equal((await get('/api/apps', bearer(token))).status, 403);
  assert.equal((await get('/api/apps/alpha', bearer(token))).status, 403);
  assert.equal((await get('/api/me/mcp-keys', bearer(token))).status, 403);
  const post = await fetch(`${BASE}/api/launcher`, { method: 'POST', headers: bearer(token) });
  assert.ok(post.status === 403 || post.status === 404, `POST /api/launcher: ${post.status}`);
});

test('mcp:launcher opens no MCP tool: no tool is given the scope, and a token with it alongside another scope still calls only that scope\'s tools', async () => {
  assert.ok(!Object.values(TOOL_SCOPES).some((g) => g.split('|').includes(SCOPE.LAUNCHER)));
  const g = scopeGroups().find((x) => x.scope === SCOPE.LAUNCHER);
  assert.deepEqual(g.tools, []);
  assert.equal(g.label, 'App launcher');
  const token = mint(alice, `${SCOPE.LAUNCHER} ${SCOPE.FEEDBACK}`);
  const list = await rpc(token, 'tools/list');
  assert.equal(list.status, 200);
  assert.deepEqual(list.body.result.tools.map((t) => t.name), ['appcrane_submit_feedback']);
  const call = await rpc(token, 'tools/call', { name: 'appcrane_list_apps', arguments: {} });
  assert.equal(call.status, 403);
  assert.equal((await get('/api/launcher', bearer(token))).status, 200);
});

test('a token without mcp:launcher named explicitly is refused on the launcher; full mcp does not count', async () => {
  assert.equal((await get('/api/launcher', bearer(mint(alice, 'mcp:read')))).status, 403);
  assert.equal((await get('/api/launcher', bearer(mint(alice, `${SCOPE.READ} ${SCOPE.FEEDBACK}`)))).status, 403);
  // A connector token issued for full MCP access gains nothing: the launcher scope must be named.
  assert.equal((await get('/api/launcher', bearer(mint(alice, 'mcp')))).status, 403);
  assert.equal((await get('/api/launcher', bearer(mint(alice, `mcp ${SCOPE.LAUNCHER}`)))).status, 200);
  // A blueprint without the scope takes it away from a full-mcp request.
  const readOnly = db.prepare("SELECT id FROM mcp_scope_blueprints WHERE name = 'read-only'").get().id;
  assert.equal((await get('/api/launcher', bearer(mint(alice, 'mcp', { blueprintId: readOnly })))).status, 403);
});

test('a token issued for another resource is refused', async () => {
  const r = await get('/api/launcher', bearer(mint(alice, SCOPE.LAUNCHER, { resource: `${ISSUER}/api/mcp/apps/alpha` })));
  assert.equal(r.status, 401);
});

test('a blueprint limited to some apps limits the launcher to them', async () => {
  const only = createBlueprint({ name: 'launcher-gamma', scopes: [SCOPE.LAUNCHER], apps: ['gamma'] }, root.id).id;
  const r = await get('/api/launcher', bearer(mint(alice, 'mcp', { blueprintId: only })));
  assert.equal(r.status, 200);
  assert.deepEqual(r.body.apps.map((a) => a.slug), ['gamma']);
});

test('a deactivated person is refused, token and session alike', async () => {
  const carol = mkUser('carol');
  seat(alpha, carol, 'user');
  const token = mint(carol, SCOPE.LAUNCHER);
  assert.equal((await get('/api/launcher', bearer(token))).status, 200);
  db.prepare('UPDATE users SET active = 0 WHERE id = ?').run(carol.id);
  assert.equal((await get('/api/launcher', bearer(token))).status, 403);
  assert.equal((await get('/api/launcher', bearer(carol.session))).status, 401);
  assert.equal((await get('/api/launcher', { 'X-API-Key': carol.key })).status, 403);
});

test('dashboard sessions and user keys may call it; a personal MCP key may not', async () => {
  const s = await get('/api/launcher', bearer(bob.session));
  assert.equal(s.status, 200);
  assert.deepEqual(s.body.apps.map((a) => a.slug), ['beta', 'gamma']);
  assert.equal(s.body.apps[0].icon, null, 'an icon over the cap is left out');
  assert.equal((await get('/api/launcher', { 'X-API-Key': bob.key })).status, 200);
  const mk = await fetch(`${BASE}/api/me/mcp-keys`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', ...bearer(bob.session) }, body: '{}',
  });
  const mcpKey = (await json(mk)).api_key;
  assert.match(mcpKey, /^dhk_mcp_/);
  assert.equal((await get('/api/launcher', { 'X-API-Key': mcpKey })).status, 403);
  assert.equal((await get('/api/launcher', {})).status, 401);
});

test('a platform admin sees the apps they are a member of or that are public, not every app', async () => {
  const r = await get('/api/launcher', bearer(root.session));
  assert.equal(r.status, 200);
  assert.deepEqual(r.body.apps.map((a) => a.slug), ['beta', 'gamma']);
});
