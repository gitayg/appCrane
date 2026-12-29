import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'child_process';
import { promisify } from 'util';
import { mkdtempSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import express from 'express';

// An AI agent's way in without a connector (services/agentAccess.js, agentKey.js),
// driven over HTTP with what the agent and the person really hold.

const run = promisify(execFile);
const ROOT = mkdtempSync(join(tmpdir(), 'crane-agentaccess-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'a'.repeat(64);
process.env.LOG_LEVEL = 'error';
const SHIM = join(ROOT, 'bin');
mkdirSync(SHIM, { recursive: true });
writeFileSync(join(SHIM, 'docker'), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
process.env.PATH = `${SHIM}:${process.env.PATH}`;

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { generateApiKey, hashApiKey, encrypt } = await import('../server/services/encryption.js');
const { requireAuth } = await import('../server/middleware/auth.js');
const { AGENT_TOOLS } = await import('../server/services/agentKey.js');
const { getToolCatalog } = await import('../server/services/mcpTools.js');
const { toolListed, expandScopes } = await import('../server/services/mcpScopes.js');
const { AGENT_SCOPES } = await import('../server/services/agentKey.js');
const { agentHint, llmsTxt } = await import('../server/services/agentDoor.js');
const lg = await import('../server/services/localGit.js');
const routes = await import('../server/routes/agentAccess.js');
const { createGitHttpRouter } = await import('../server/routes/gitHttp.js');

const mkApp = (slug, slot) => db.prepare("INSERT INTO apps (name,slug,slot,source_type,repo_backend,branch) VALUES (?,?,?,'managed','local','main')").run(`App ${slug}`, slug, slot).lastInsertRowid;
const ALPHA = mkApp('alpha', 901);
const BETA = mkApp('beta', 902);
for (const s of ['alpha', 'beta']) {
  await lg.createAppRepo(s);
  await lg.pushFilesToManagedRepo(s, [{ path: 'a.txt', content: `${s}\n` }], { branch: 'main', message: 'first' });
}
let n = 0;
function mkUser(role, seats) {
  const key = generateApiKey('dhk_user');
  const id = db.prepare('INSERT INTO users (name,email,role,api_key_hash,active) VALUES (?,?,?,?,1)').run(`u${++n}`, `u${n}@t.test`, role, hashApiKey(key)).lastInsertRowid;
  for (const [app, tier] of seats) db.prepare('INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,?)').run(app, id, tier);
  return { id, key };
}
const owner = mkUser('user', [[ALPHA, 'owner'], [BETA, 'owner']]); // owns both: the limit to alpha is the key's
const member = mkUser('user', [[ALPHA, 'user']]);
const admin = mkUser('platform_admin', []);
db.prepare("INSERT INTO env_vars (app_id,env,key,value_encrypted) VALUES (?,'sandbox','API_TOKEN',?)").run(ALPHA, encrypt('sandbox-secret-value-123'));
const dep = (app, env) => db.prepare("INSERT INTO deployments (app_id,env,version,status,log) VALUES (?,?,'1.0.0','live','log of it')").run(app, env).lastInsertRowid;
const alphaSand = dep(ALPHA, 'sandbox');
const alphaProd = dep(ALPHA, 'production');
const betaSand = dep(BETA, 'sandbox');

const web = express();
web.use('/git', createGitHttpRouter());
web.use(express.json());
web.use('/api/agent-access', routes.default);
web.use('/api/apps', routes.appAgentAccess);
web.use('/api/mcp', (await import('../server/routes/mcp.js')).default);
web.all('/api/files/staged', requireAuth, (_q, r) => r.json({ ok: true }));
web.get('/api/apps/:slug', requireAuth, (_q, r) => r.json({ ok: true }));
web.use((err, _q, r, _next) => r.status(err.status || 500).json({ error: { code: err.code, message: err.message } }));
const server = await new Promise((r) => { const s = web.listen(0, '127.0.0.1', () => r(s)); });
const BASE = `http://127.0.0.1:${server.address().port}`;
after(() => server.close());

async function http(method, path, { key, body } = {}) {
  const r = await fetch(BASE + path, { method, headers: { 'content-type': 'application/json', ...(key ? { 'x-api-key': key } : {}) }, ...(body ? { body: JSON.stringify(body) } : {}) });
  return { status: r.status, body: await r.json().catch(() => null) };
}
let lastBrief = '';
const redeem = async (code) => {
  const r = await http('POST', '/api/agent-access/redeem', { body: { code } });
  if (r.status === 200) lastBrief = r.body.instructions;
  return r;
};
async function call(key, name, args = {}) {
  const { body, status } = await http('POST', '/api/mcp', { key, body: { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } } });
  const message = body?.error?.message ?? (body?.result?.isError ? body.result.content[0].text : null);
  return { status, error: message, text: body?.result?.content?.[0]?.text ?? '' };
}
const codeIn = (text) => /"code":"([^"]+)"/.exec(text)[1];
async function pasted(as = owner, slug = 'alpha') {
  const r = await http('POST', `/api/apps/${slug}/agent-access`, { key: as.key });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  return codeIn(r.body.text);
}

test('the pasted line works once and gives a key that can list tools and read the app', async () => {
  const code = await pasted();
  assert.ok(!JSON.stringify(db.prepare('SELECT * FROM agent_access_requests').all()).includes(code), 'only the hash is stored');
  const r = await redeem(code);
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.app, 'alpha');
  assert.match(r.body.instructions, /\/git\/alpha\.git/);
  assert.match(r.body.sandbox_url, /alpha-sandbox/);
  assert.ok(!r.body.instructions.includes(r.body.access_key));
  const hours = (Date.parse(r.body.expires_at) - Date.now()) / 3.6e6;
  assert.ok(hours > 7.9 && hours <= 8.01, `${hours} h`);
  assert.equal((await redeem(code)).status, 410);
  const key = r.body.access_key;
  const list = await http('POST', '/api/mcp', { key, body: { jsonrpc: '2.0', id: 1, method: 'tools/list' } });
  const names = list.body.result.tools.map((t) => t.name);
  assert.ok(names.includes('appcrane_deploy'));
  assert.deepEqual(names.filter((t) => !AGENT_TOOLS.includes(t)), []);
  assert.match((await call(key, 'appcrane_get_app')).text, /alpha/);
  assert.equal(db.prepare("SELECT actor_kind FROM audit_log WHERE action = 'mcp.appcrane_get_app' ORDER BY id DESC LIMIT 1").get().actor_kind, 'agent');
});

test('two swaps at once give one key', async () => {
  const code = await pasted();
  const all = await Promise.all(Array.from({ length: 6 }, () => redeem(code)));
  assert.equal(all.filter((r) => r.status === 200).length, 1);
});

test('the key reaches one app, sandbox only, and only its own tools', async () => {
  for (const as of [owner, admin]) {
    const key = (await redeem(await pasted(as))).body.access_key;
    const refused = async (name, args, why) => {
      const r = await call(key, name, args);
      assert.match(r.error || '', why, `${name} ${JSON.stringify(args)}: ${r.error || r.text.slice(0, 80)}`);
    };
    await refused('appcrane_get_app', { slug: 'beta' }, /outside this key/);
    await refused('appcrane_wait_deploy', { deployment_id: betaSand }, /own app only/);
    await refused('appcrane_get_deploy_log', { deployment_id: alphaProd }, /own app only/);
    await refused('appcrane_rollback', { slug: 'alpha', stage: 'sandbox', deployment_id: alphaProd }, /own app only/);
    assert.match((await call(key, 'appcrane_get_deploy_log', { deployment_id: alphaSand })).text, /log of it/);
    for (const t of ['appcrane_deploy', 'appcrane_get_logs', 'appcrane_get_secret', 'appcrane_deploy_artifact']) {
      const required = getToolCatalog().find((x) => x.name === t).inputSchema.required || [];
      const extra = required.includes('token') ? { token: 'x' } : {};
      await refused(t, { slug: 'alpha', stage: 'production', ...extra }, /sandbox only/);
      await refused(t, { slug: 'alpha', env: 'production', ...extra }, /sandbox only|Unknown|not allowed|argument/i);
    }
    await refused('appcrane_set_secret', { slug: 'alpha', stage: 'production', key: 'A', value: 'b' }, /sandbox only/);
    await refused('appcrane_deploy', { slug: 'alpha', stage: 'sandbox', acknowledge_data_loss: true }, /data loss/);
    for (const t of getToolCatalog().map((x) => x.name).filter((x) => !AGENT_TOOLS.includes(x))) {
      const { required = [], properties = {} } = getToolCatalog().find((x) => x.name === t).inputSchema;
      const args = Object.fromEntries(required.map((k) => [k, k === 'slug' ? 'alpha' : properties[k].enum?.[0] ?? { integer: 1, number: 1, boolean: true, array: [], object: {} }[properties[k].type] ?? 'x']));
      const r = await call(key, t, args);
      assert.ok(r.error && /does not include|argument|must|invalid/i.test(r.error), `${t} is refused: ${r.error || r.text.slice(0, 60)}`);
    }
    const secret = await call(key, 'appcrane_get_secret', { slug: 'alpha' });
    assert.ok(!secret.text.includes('sandbox-secret-value-123'));
    const gh = await fetch(`${BASE}/api/mcp`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-api-key': key, 'x-github-token': 'ghp_x' }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'get_me', arguments: {} } }) });
    assert.equal(gh.status, 403);
  }
});

test('every agent tool exists and has a scope the key holds', () => {
  const names = getToolCatalog().map((t) => t.name);
  const scopes = expandScopes(AGENT_SCOPES);
  for (const t of AGENT_TOOLS) assert.ok(names.includes(t) && toolListed(scopes, t), t);
});

test('the key opens nothing else on the API, and its own repository in git', async () => {
  const key = (await redeem(await pasted())).body.access_key;
  assert.equal((await http('GET', '/api/apps/alpha', { key })).status, 403);
  assert.equal((await http('POST', '/api/files/staged', { key, body: {} })).status, 403);
  assert.equal((await http('POST', '/api/apps/alpha/agent-access', { key })).status, 403, 'an agent cannot give access on');
  const instructions = lastBrief;
  const env = { ...process.env, HOME: ROOT, GIT_TERMINAL_PROMPT: '0', GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null', no_proxy: '127.0.0.1' };
  const remote = (slug) => `${BASE.replace('://', `://agent:${key}@`)}/git/${slug}.git`;
  const dir = join(ROOT, 'clone');
  // The commands of the instructions, as an agent would run them, against this server.
  const sh = (cmd) => run('sh', ['-c', cmd.replaceAll(/https?:\/\/[^/\s]+\/(?=git\/|api\/)/g, `${BASE}/`)], { env });
  await sh(/\(umask 077;[^)]*\)/.exec(instructions)[0].replace('<access_key>', key));
  assert.equal(statSync(join(ROOT, '.appcrane-alpha.key')).mode & 0o777, 0o600);
  assert.match((await sh(/curl -sS \S+\/api\/mcp .*tools\/list"}'/.exec(instructions)[0])).stdout, /appcrane_deploy/);
  await sh(`${/git clone -c .*\.git$/m.exec(instructions)[0]} ${dir}`);
  assert.ok(!readFileSync(join(dir, '.git/config'), 'utf8').includes(key), 'the key stays out of the repository');
  assert.equal(readFileSync(join(dir, 'a.txt'), 'utf8'), 'alpha\n');
  writeFileSync(join(dir, 'b.txt'), 'new\n');
  const g = (...a) => run('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@t.invalid', ...a], { env });
  await g('add', '-A'); await g('commit', '-qm', 'agent change'); await g('push', '-q', 'origin', 'HEAD:main');
  assert.equal((await lg.readManagedRepoFile('alpha', 'b.txt', { branch: 'main' })).content, 'new\n');
  await assert.rejects(run('git', ['clone', '-q', remote('beta'), join(ROOT, 'clone-b')], { env }), 'another app the same person owns');
});

test('a push that would go straight to production is refused', async () => {
  const key = (await redeem(await pasted())).body.access_key;
  db.prepare("INSERT INTO webhook_configs (app_id, token, secret, auto_deploy_prod) VALUES (?, 't', 's', 1)").run(ALPHA);
  const r = await call(key, 'appcrane_push_to_managed_app', { slug: 'alpha', files: [{ path: 'c.txt', content: 'c' }], message: 'm' });
  db.prepare('DELETE FROM webhook_configs WHERE app_id = ?').run(ALPHA);
  assert.match(r.error, /straight to production/);
});

test('an agent asks, a stranger and a member cannot approve, the owner can', async () => {
  const ask = await http('POST', '/api/agent-access/requests', { body: { agent: 'Claude <b>Code</b>', app: 'alpha' } });
  assert.equal(ask.status, 201);
  const code = codeIn(ask.body.instructions);
  const path = `/api/agent-access/requests/${ask.body.user_code}`;
  assert.ok(!ask.body.approve_url.includes(code), 'the link does not carry the secret');
  assert.equal((await http('GET', path)).status, 401);
  const seen = await http('GET', path, { key: owner.key });
  assert.equal(seen.body.suggested, 'alpha');
  assert.ok(!/[<>]/.test(seen.body.agent_name));
  assert.ok(!JSON.stringify(seen.body).includes('secret'));
  assert.deepEqual((await http('GET', path, { key: member.key })).body.apps, []);
  assert.equal((await http('POST', path, { key: member.key, body: { decision: 'approve', app: 'alpha' } })).status, 403);
  const waiting = redeem(code); // the agent is already waiting when the person approves
  assert.equal((await http('POST', path, { key: owner.key, body: { decision: 'approve', app: 'alpha' } })).status, 200);
  assert.equal((await http('POST', path, { key: owner.key, body: { decision: 'approve', app: 'beta' } })).status, 409);
  const got = await waiting;
  assert.equal(got.status, 200, JSON.stringify(got.body));
  assert.match((await call(got.body.access_key, 'appcrane_get_app')).text, /alpha/);
});

test('refused, ended and made-up codes give nothing', async () => {
  const ask = await http('POST', '/api/agent-access/requests', { body: {} });
  await http('POST', `/api/agent-access/requests/${ask.body.user_code}`, { key: owner.key, body: { decision: 'deny' } });
  assert.equal((await redeem(codeIn(ask.body.instructions))).status, 403);
  const old = await pasted();
  db.prepare("UPDATE agent_access_requests SET expires_at = datetime('now', '-1 minute') WHERE status = 'approved'").run();
  assert.equal((await redeem(old)).status, 410);
  assert.equal((await redeem(`acs_${'x'.repeat(43)}`)).status, 410);
  assert.equal((await redeem('nonsense')).status, 400);
});

test('only the owner and platform admins give access, see it and end it', async () => {
  assert.equal((await http('POST', '/api/apps/alpha/agent-access', { key: member.key })).status, 403);
  assert.equal((await http('GET', '/api/apps/alpha/agent-access', { key: member.key })).status, 403);
  const key = (await redeem(await pasted())).body.access_key;
  const [first] = (await http('GET', '/api/apps/alpha/agent-access', { key: owner.key })).body.agents;
  assert.equal((await http('DELETE', `/api/apps/beta/agent-access/${first.id}`, { key: owner.key })).status, 404);
  assert.equal((await http('DELETE', `/api/apps/alpha/agent-access/${first.id}`, { key: owner.key })).status, 200);
  assert.equal((await call(key, 'appcrane_get_app')).status, 401);
});

test('access ends with the role, and a code from a former owner is dead', async () => {
  const temp = mkUser('user', [[ALPHA, 'owner']]);
  const key = (await redeem(await pasted(temp))).body.access_key;
  const code = await pasted(temp);
  db.prepare('DELETE FROM app_user_roles WHERE user_id = ?').run(temp.id);
  assert.ok((await call(key, 'appcrane_get_app')).error);
  assert.equal((await redeem(code)).status, 410);
});

test('the switch ends everything, OAuth-only turns it off by default, and the texts follow', async () => {
  assert.match(agentHint(), /agent-access\/requests/);
  assert.match(llmsTxt(), /agent-access\/requests/);
  const key = (await redeem(await pasted())).body.access_key;
  assert.equal((await http('PUT', '/api/agent-access/setting', { key: owner.key, body: { on: false } })).status, 403);
  assert.equal((await http('PUT', '/api/agent-access/setting', { key: admin.key, body: { on: false } })).status, 200);
  assert.ok([401, 403].includes((await call(key, 'appcrane_get_app')).status));
  assert.equal((await http('POST', '/api/agent-access/requests', { body: {} })).status, 403);
  assert.ok(!/agent-access/.test(agentHint() + llmsTxt()));
  db.prepare("DELETE FROM settings WHERE key = 'agent_access'").run();
  db.prepare("INSERT INTO settings (key, value) VALUES ('mcp_oauth_only', 'true')").run();
  assert.equal((await http('POST', '/api/agent-access/requests', { body: {} })).status, 403);
  await http('PUT', '/api/agent-access/setting', { key: admin.key, body: { on: true } });
  const again = (await redeem(await pasted())).body.access_key;
  assert.match((await call(again, 'appcrane_get_app')).text, /alpha/, 'an admin who turned it on means it');
});
