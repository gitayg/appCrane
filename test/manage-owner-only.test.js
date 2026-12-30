import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import express from 'express';

// An app's Manage page and everything behind it (settings, secret names, deploy
// logs, the health check) is the app owner's and platform admins' alone. The
// guards refuse every per-app route and tool that services/manageAccess.js does
// not list, so this file asks all of them, as an app admin and as a member.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-manageowner-'));
process.env.ENCRYPTION_KEY = '7'.repeat(64);
process.env.LOG_LEVEL = 'error';
const { initDb, getDb } = await import('../server/db.js');
const { generateApiKey, hashApiKey, encrypt } = await import('../server/services/encryption.js');
initDb();
const db = getDb();
const APP = Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type,branch) VALUES ('V','vaulted',1,'managed','main')").run().lastInsertRowid);
const mk = (name, role, appRole) => {
  const key = generateApiKey('dhk_user');
  const id = Number(db.prepare('INSERT INTO users (name,email,role,active,api_key_hash) VALUES (?,?,?,1,?)').run(name, `${name}@t.test`, role, hashApiKey(key)).lastInsertRowid);
  if (appRole) db.prepare('INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,?)').run(APP, id, appRole);
  return { id, key, name, row: () => db.prepare('SELECT * FROM users WHERE id = ?').get(id) };
};
const OWNER = mk('owner', 'user', 'owner');
const APPADMIN = mk('appadmin', 'user', 'admin');
const MEMBER = mk('member', 'user', 'user');
const PLATFORM = mk('platform', 'platform_admin', 'user');
const SCOPED = mk('scoped', 'user', null);
db.prepare('UPDATE users SET mcp_app_scope = ? WHERE id = ?').run('["vaulted"]', SCOPED.id);
for (const env of ['sandbox', 'production']) {
  db.prepare('INSERT INTO env_vars (app_id,env,key,value_encrypted) VALUES (?,?,?,?)').run(APP, env, 'CANARY_NAME', encrypt('canary-value'));
  db.prepare("INSERT INTO deployments (app_id,env,version,status,log,failure_reason,release_path) VALUES (?,?,'1.0.0','failed',?,?,'/r/CANARY_NAME')")
    .run(APP, env, '[10:00:00] Injecting 1 env var(s) into container: CANARY_NAME', 'boot failed: CANARY_NAME is not set');
}
const { logAudit } = await import('../server/middleware/audit.js');
logAudit(OWNER.id, APP, 'env-set', { slug: 'vaulted', env: 'production', keys: ['CANARY_NAME'] });
logAudit(OWNER.id, APP, 'env-delete', { env: 'production', key: 'CANARY_NAME' });
logAudit(OWNER.id, APP, 'mcp.appcrane_set_secret', { slug: 'vaulted', env: 'sandbox', key: 'CANARY_NAME' });
logAudit(OWNER.id, APP, 'adopt', { source: 'zip', env_keys: ['CANARY_NAME'] });
logAudit(OWNER.id, APP, 'app-update', { name: 'V' });

const { requireAuth, requireAppAccess, requireAppUser } = await import('../server/middleware/auth.js');
const { MEMBER_ROUTES, MEMBER_TOOLS, MANAGE_REFUSAL, memberRouteKey } = await import('../server/services/manageAccess.js');
const { errorHandler } = await import('../server/utils/errors.js');
const { callTool, getToolCatalog } = await import('../server/services/mcpTools.js');

// Every route of every router that sits behind one of the two app guards.
const guarded = [];
const routers = new Set();
for (const f of readdirSync(new URL('../server/routes/', import.meta.url), { recursive: true }).filter((x) => x.endsWith('.js'))) {
  for (const v of Object.values(await import(`../server/routes/${f}`))) if (typeof v === 'function' && Array.isArray(v.stack)) routers.add(v);
}
for (const r of routers) for (const l of r.stack) {
  if (!l.route?.stack.some((h) => h.handle === requireAppAccess || h.handle === requireAppUser)) continue;
  for (const m of Object.keys(l.route.methods)) guarded.push({ method: m.toUpperCase(), path: l.route.path });
}

const a = express();
a.use(express.json());
// The guards alone, on the real patterns: a closed route must be refused before
// its handler, and an open one must get past them.
for (const guard of [requireAppAccess, requireAppUser]) {
  const r = express.Router();
  for (const g of guarded) r[g.method.toLowerCase()](g.path, requireAuth, guard, (_q, s) => s.json({ past: true }));
  a.use(guard === requireAppUser ? '/user' : '/access', r);
}
a.use('/api', (await import('../server/routes/events.js')).default);
for (const f of ['deploy', 'health', 'apps', 'webhooks', 'envVars']) a.use('/api/apps', (await import(`../server/routes/${f}.js`)).default);
a.use('/api', (await import('../server/routes/logs.js')).default);
a.use(errorHandler);
const server = await new Promise((r) => { const s = a.listen(0, '127.0.0.1', () => r(s)); });
const { stopHealthChecker } = await import('../server/services/healthChecker.js');
after(() => { stopHealthChecker(); server.closeAllConnections?.(); server.close(); });
const call = async (who, path, method = 'GET', body) => {
  const r = await fetch(`http://127.0.0.1:${server.address().port}${path}`, { method, headers: { 'x-api-key': who.key, 'content-type': 'application/json' }, ...(body && { body: JSON.stringify(body) }) });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch (_) { /* not JSON */ }
  return { status: r.status, text, json };
};
const fill = (p) => p.replace(/:slug/, 'vaulted').replace(/:env/, 'sandbox').replace(/:\w+/g, '1');

test('every per-app route is closed to app admins and members unless MEMBER_ROUTES names it', async () => {
  assert.ok(guarded.length > 120, `only ${guarded.length} guarded routes found`);
  for (const { method, path } of guarded) {
    const key = memberRouteKey(method, path);
    assert.ok(key, `cannot read the route pattern ${path}`);
    for (const prefix of ['/access', '/user']) {
      for (const who of [APPADMIN, MEMBER]) {
        const r = await call(who, prefix + fill(path), method);
        assert.equal(r.status, MEMBER_ROUTES.has(key) ? 200 : 403, `${who.name} ${method} ${path}`);
      }
      for (const who of [OWNER, PLATFORM]) assert.equal((await call(who, prefix + fill(path), method)).status, 200, `${who.name} ${method} ${path}`);
    }
  }
  const known = new Set(guarded.map((g) => memberRouteKey(g.method, g.path)));
  for (const k of MEMBER_ROUTES) assert.ok(known.has(k), `MEMBER_ROUTES names ${k}, which no guarded route has`);
});

test('the spelling of the URL does not open a closed route', async () => {
  for (const p of ['/webhook/', '/WEBHOOK', '/%77ebhook', '/webhook?x=/favorite', '/health/sandbox/', '/Health/sandbox']) {
    const r = await call(APPADMIN, `/api/apps/vaulted${p}`);
    assert.ok([403, 404].includes(r.status), `${p} answered ${r.status}`);
  }
  assert.equal((await fetch(`http://127.0.0.1:${server.address().port}/api/apps/vaulted/webhook`, { method: 'HEAD', headers: { 'x-api-key': APPADMIN.key } })).status, 403);
});

test('every app tool is closed to app admins, members and scoped keys unless MEMBER_TOOLS names it', async () => {
  const cat = getToolCatalog();
  const dep = Number(db.prepare("SELECT id FROM deployments WHERE env = 'sandbox'").get().id);
  let closed = 0;
  for (const t of cat) {
    const props = t.inputSchema?.properties || {};
    if ((!props.slug && !props.deployment_id) || MEMBER_TOOLS.has(t.name)) continue;
    closed++;
    for (const who of [APPADMIN, MEMBER, SCOPED]) {
      for (const args of [props.slug && { slug: 'vaulted' }, props.deployment_id && { deployment_id: dep }].filter(Boolean)) {
        await assert.rejects(() => callTool(who.row(), t.name, args), /Forbidden/, `${who.name} ${t.name} ${JSON.stringify(args)}`);
      }
    }
  }
  assert.ok(closed > 20, `only ${closed} closed tools`);
  for (const n of MEMBER_TOOLS) assert.ok(cat.some((t) => t.name === n), `MEMBER_TOOLS names ${n}, which does not exist`);
  await assert.rejects(() => callTool(APPADMIN.row(), 'appcrane_get_deploy_log', { deployment_id: dep }), new RegExp(MANAGE_REFUSAL.slice(0, 30)));
});

const unwrap = (r) => JSON.stringify(r);
test('capability requests show an app admin nothing, access requests of their app do', async () => {
  db.prepare("INSERT INTO enhancement_requests (app_slug,user_id,user_name,message,status) VALUES ('vaulted',?,'scoped','Access request for app vaulted','new')").run(SCOPED.id);
  const { createRequest } = await import('../server/services/capabilities/store.js');
  createRequest(db, { app: db.prepare('SELECT * FROM apps WHERE id = ?').get(APP), user: OWNER.row(), capability: 'outbound_email', scope: { recipient_domains: ['*'] }, reason: 'canary-reason' });
  for (const [who, sees] of [[APPADMIN, false], [MEMBER, false], [OWNER, true], [PLATFORM, true]]) {
    assert.equal(/canary-reason/.test(unwrap(await callTool(who.row(), 'appcrane_list_capability_requests', {}))), sees, `${who.name} capability requests`);
    assert.equal(/Access request/.test(unwrap(await callTool(who.row(), 'appcrane_list_access_requests', {}))), sees || who === APPADMIN, `${who.name} access requests`);
  }
});

test('app events are the owner\'s; anyone else sees only their own, without the details', async () => {
  const ofOwner = db.prepare("SELECT id FROM events WHERE app_id = ? AND user_id = ? ORDER BY id LIMIT 1").get(APP, OWNER.id).id;
  logAudit(APPADMIN.id, APP, 'env-set', { env: 'sandbox', keys: ['CANARY_NAME'] });
  const own = db.prepare('SELECT id FROM events WHERE user_id = ? ORDER BY id DESC LIMIT 1').get(APPADMIN.id).id;
  assert.equal((await call(APPADMIN, `/api/events/${ofOwner}`)).status, 404);
  for (const p of [`/api/events/${own}`, `/api/events/${own}/related`, '/api/me/events?limit=200']) {
    const r = await call(APPADMIN, p);
    assert.equal(r.status, 200);
    assert.doesNotMatch(r.text, /CANARY_NAME/, p);
  }
  assert.match((await call(OWNER, `/api/events/${ofOwner}/related`)).text, /CANARY_NAME/);
});

test('no route or tool left open to them names a secret, shows a deploy log or the health check', async () => {
  const dep = Number(db.prepare("SELECT id FROM deployments WHERE env = 'sandbox'").get().id);
  for (const who of [APPADMIN, MEMBER]) {
    for (const p of ['/api/apps/vaulted', '/api/apps/vaulted/deployments/sandbox', '/api/apps/vaulted/deployments/production', '/api/vaulted/audit?limit=200', '/api/audit?limit=200']) {
      assert.doesNotMatch((await call(who, p)).text, /CANARY_NAME|canary-value/, `${who.name} ${p}`);
    }
    const app = (await call(who, '/api/apps/vaulted')).json;
    for (const k of ['health', 'webhook', 'users']) assert.equal(k in app, false, `${who.name} app.${k}`);
    const d = (await call(who, '/api/apps/vaulted/deployments/sandbox')).json.deployments[0];
    assert.deepEqual(['log' in d, 'release_path' in d], [false, false]);
    assert.match(d.failure_reason, /Only the app owner/);
    const waited = unwrap(await callTool(who.row(), 'appcrane_wait_deploy', { deployment_id: dep }));
    assert.match(waited, /failed/);
    assert.doesNotMatch(waited, /CANARY_NAME/);
    const got = unwrap(await callTool(who.row(), 'appcrane_get_app', { slug: 'vaulted' }));
    assert.doesNotMatch(got, /CANARY_NAME|\\?"health\\?":\s*\{\\?"production|token_set/);
  }
  const audit = await call(APPADMIN, '/api/vaulted/audit?limit=200');
  assert.equal(audit.status, 200);
  assert.match(audit.text, /secret name hidden/);
  assert.match(audit.text, /env-set/);
  assert.match(audit.text, /app-update/);
  assert.doesNotMatch(unwrap(await callTool(APPADMIN.row(), 'appcrane_get_audit', { slug: 'vaulted', limit: 200 })), /CANARY_NAME/);
});

test('the owner and platform admins still get all of it', async () => {
  for (const who of [OWNER, PLATFORM]) {
    for (const p of ['/api/apps/vaulted/deployments/sandbox', '/api/vaulted/audit?limit=200', '/api/audit?limit=200', '/api/apps/vaulted/env/sandbox']) {
      assert.match((await call(who, p)).text, /CANARY_NAME/, `${who.name} ${p}`);
    }
    const app = (await call(who, '/api/apps/vaulted')).json;
    for (const k of ['health', 'webhook', 'users']) assert.equal(k in app, true, `${who.name} app.${k}`);
    assert.equal((await call(who, '/api/apps/vaulted/health/sandbox')).status, 200);
    assert.match(unwrap(await callTool(who.row(), 'appcrane_get_deploy_log', { slug: 'vaulted', env: 'sandbox' })), /CANARY_NAME/);
  }
});

test('the role matrix cannot hand a Manage permission to a lower role', async () => {
  const { setMatrix, getMatrix } = await import('../server/services/permissions.js');
  const all = { user: 1, admin: 1, owner: 1, platform_admin: 1 };
  const keys = ['env.write.production', 'code.modify_repo_settings', 'app.delete', 'app.logs.view'];
  setMatrix(Object.fromEntries(keys.map((k) => [k, all])));
  for (const k of keys) assert.deepEqual(getMatrix()[k], { user: 0, admin: 0, owner: 1, platform_admin: 1 }, k);
});
