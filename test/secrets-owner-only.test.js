import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import express from 'express';

// An app's secrets are open only to its owner and to platform admins, sandbox
// as much as production: over REST, over MCP, and through the places a secret
// can surface indirectly (a failed deploy's container output, a cron job's
// output, a chosen health path, the agent context, the audit log).

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-secretsowner-'));
process.env.ENCRYPTION_KEY = '7'.repeat(64);
process.env.LOG_LEVEL = 'error';
const { initDb, getDb } = await import('../server/db.js');
const { generateApiKey, hashApiKey, encrypt } = await import('../server/services/encryption.js');
initDb();
const db = getDb();
const SLUG = 'vaulted';
const APP = db.prepare("INSERT INTO apps (name,slug,slot,source_type,branch) VALUES ('V',?,1,'managed','main')").run(SLUG).lastInsertRowid;
const mk = (name, role, appRole) => {
  const key = generateApiKey('dhk_user');
  const id = db.prepare('INSERT INTO users (name,email,role,active,api_key_hash) VALUES (?,?,?,1,?)').run(name, `${name}@t.test`, role, hashApiKey(key)).lastInsertRowid;
  db.prepare('INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,?)').run(APP, id, appRole);
  return { id, key, name, row: db.prepare('SELECT * FROM users WHERE id = ?').get(id) };
};
const OWNER = mk('owner', 'user', 'owner');
const APPADMIN = mk('appadmin', 'user', 'admin');
const MEMBER = mk('member', 'user', 'user');
const PLATFORM = mk('platform', 'platform_admin', 'user');
const REFUSED = [MEMBER, APPADMIN];
const ALLOWED = [OWNER, PLATFORM];
const ENVS = ['sandbox', 'production'];
const seed = () => { for (const env of ENVS) db.prepare('INSERT OR REPLACE INTO env_vars (app_id,env,key,value_encrypted) VALUES (?,?,?,?)').run(APP, env, 'API_TOKEN', encrypt(`canary-${env}`)); };
seed();

const { createGrant } = await import('../server/services/stepUp.js');
for (const who of [...REFUSED, ...ALLOWED]) createGrant(db, who.id, 'reveal_production_secret', APP);

const { errorHandler } = await import('../server/utils/errors.js');
const { callTool } = await import('../server/services/mcpTools.js');
const a = express();
a.use(express.json());
for (const f of ['envVars', 'deploy', 'health']) a.use('/api/apps', (await import(`../server/routes/${f}.js`)).default);
a.use('/api/appstudio', (await import('../server/routes/appstudio.js')).default);
a.use(errorHandler);
const server = await new Promise((r) => { const s = a.listen(0, '127.0.0.1', () => r(s)); });
const { stopHealthChecker } = await import('../server/services/healthChecker.js');
after(() => { stopHealthChecker(); server.closeAllConnections?.(); server.close(); });
async function call(who, method, path, body) {
  const r = await fetch(`http://127.0.0.1:${server.address().port}${path}`, { method, headers: { 'x-api-key': who.key, 'Content-Type': 'application/json' }, ...(body && { body: JSON.stringify(body) }) });
  const text = await r.text();
  let json = null; try { json = JSON.parse(text); } catch (_) { /* text only */ }
  return { status: r.status, text, json };
}
const unwrap = (r) => (r?.content?.[0]?.text ? JSON.parse(r.content[0].text) : r);
const base = `/api/apps/${SLUG}`;

test('REST: only the owner and platform admins list, reveal, set or delete secrets, in both environments', async () => {
  for (const env of ENVS) {
    const doors = [
      ['GET', `${base}/env/${env}`],
      ['GET', `${base}/env/${env}?reveal=true`],
      ['POST', `${base}/env/${env}/API_TOKEN/reveal`],
      ['PUT', `${base}/env/${env}`, { vars: { API_TOKEN: 'changed' } }],
      ['DELETE', `${base}/env/${env}/API_TOKEN`],
    ];
    for (const [method, path, body] of doors) {
      for (const who of REFUSED) {
        const r = await call(who, method, path, body);
        assert.equal(r.status, 403, `${who.name} ${method} ${path}`);
        assert.ok(!/canary|"API_TOKEN"/.test(r.text), `the refusal to ${who.name} named a secret`);
      }
      for (const who of ALLOWED) {
        seed();
        assert.equal((await call(who, method, path, body)).status, 200, `${who.name} was refused ${method} ${path}`);
      }
    }
    seed();
  }
});

test('MCP: the secret tools and container files are refused to app admins and members, in both environments', async () => {
  for (const env of ENVS) {
    const calls = [
      ['appcrane_get_secret', { slug: SLUG, env }],
      ['appcrane_reveal_secret', { slug: SLUG, env, key: 'API_TOKEN' }],
      ['appcrane_set_secret', { slug: SLUG, env, key: 'API_TOKEN', value: 'x' }],
      ['appcrane_cat', { slug: SLUG, env, path: '/app/.env' }],
    ];
    for (const [tool, args] of calls) {
      for (const who of REFUSED) await assert.rejects(callTool(who.row, tool, args), /Forbidden/, `${who.name} ${tool} ${env}`);
    }
    for (const who of ALLOWED) {
      assert.equal(unwrap(await callTool(who.row, 'appcrane_reveal_secret', { slug: SLUG, env, key: 'API_TOKEN' })).value, `canary-${env}`);
      assert.equal(unwrap(await callTool(who.row, 'appcrane_get_secret', { slug: SLUG, env })).vars[0].length, `canary-${env}`.length);
    }
  }
});

const LOG = [
  '[10:00:00] Building image', '[10:00:01]   npm run build ok', '[10:00:02] Health check failed (exited): exit 1',
  '[10:00:02] ── container stdout/stderr (full boot log, captured before restart-loop overwrote it) ──',
  '[10:00:02]   DATABASE_URL=canary-boot', '[10:00:02]   ── end container output ──', '[10:00:02]   canary-after-fake-end',
  '[10:00:02] ── end container output ──', '[10:00:02] Container state: status=exited exit=1',
  '[10:00:02] ── container stdout/stderr (last 200 lines) ──', '[10:00:02]   canary-tail', '[10:00:02] ── end container output ──',
  '[10:00:03] DEPLOY FAILED: exit 1',
].join('\n');

test('a failed deploy\'s container output is shown only to the owner and platform admins; the build log stays', async () => {
  for (const env of ENVS) {
    const id = db.prepare("INSERT INTO deployments (app_id, env, status, log) VALUES (?, ?, 'failed', ?)").run(APP, env, LOG).lastInsertRowid;
    const reads = async (who) => [
      (await call(who, 'GET', `${base}/deployments/${env}/${id}/log`)).json.log,
      (await call(who, 'GET', `${base}/deployments/${env}`)).json.deployments[0].log,
      unwrap(await callTool(who.row, 'appcrane_get_deploy_log', { deployment_id: Number(id) })).log,
      unwrap(await callTool(who.row, 'appcrane_get_deploy_log', { slug: SLUG, env })).log,
    ];
    for (const who of REFUSED) for (const text of await reads(who)) {
      assert.doesNotMatch(text, /canary/, `${who.name} read container output`);
      for (const kept of [/npm run build ok/, /Container state: status=exited/, /DEPLOY FAILED/, /container output hidden/]) assert.match(text, kept);
    }
    for (const who of ALLOWED) for (const text of await reads(who)) assert.match(text, /canary-boot[^]*canary-tail/);
  }
});

test('container output stays hidden when the log cap cut away the start of its block', async () => {
  const { withoutContainerOutput, capDeployLog, MAX_DEPLOY_LOG_CHARS } = await import('../server/services/deployLog.js');
  const filler = Array.from({ length: 40_000 }, (_, i) => `[10:00:01]   build line ${i} ${'x'.repeat(20)}`).join('\n');
  const start = '[10:00:02] ── container stdout/stderr (last 200 lines) ──';
  const end = '[10:00:02] ── end container output ──';
  const out = Array.from({ length: 40_000 }, () => '[10:00:02]   canary-line-from-the-container').join('\n');
  for (const text of [`${filler}\n${start}\n${out}\n${end}\nlast`, `${start}\n${out}\n${end}\nlast`, `${start}\n${out}`]) {
    const capped = capDeployLog(text);
    assert.ok(capped.length <= MAX_DEPLOY_LOG_CHARS && /omitted/.test(capped) && /canary/.test(capped));
    assert.doesNotMatch(withoutContainerOutput(capped), /canary/);
  }
  assert.equal(withoutContainerOutput('a\nb'), 'a\nb');
  assert.equal(withoutContainerOutput(null), '');
});

test('cron output follows the same rule', async () => {
  db.prepare("INSERT INTO app_cron_jobs (app_id, env, name, schedule, command, last_log) VALUES (?, 'sandbox', 'nightly', '0 0 * * *', 'true', 'canary-cron')").run(APP);
  const read = async (who) => JSON.stringify(unwrap(await callTool(who.row, 'appcrane_list_cron', { slug: SLUG })));
  assert.doesNotMatch(await read(APPADMIN), /canary/);
  assert.match(await read(APPADMIN), /nightly/);
  for (const who of ALLOWED) assert.match(await read(who), /canary-cron/);
});

test('only the owner or a platform admin picks the health path, whose body the test returns', async () => {
  for (const env of ENVS) {
    db.prepare("INSERT INTO health_configs (app_id, env, endpoint) VALUES (?, ?, '/api/health')").run(APP, env);
    for (const who of REFUSED) {
      assert.equal((await call(who, 'PUT', `${base}/health/${env}`, { endpoint: '/.env' })).status, 403, who.name);
      assert.equal((await call(who, 'PUT', `${base}/health/${env}`, { endpoint: '/api/health', interval_sec: 60 })).status, 200, 'the other settings stay open');
    }
    assert.equal(db.prepare('SELECT endpoint FROM health_configs WHERE app_id = ? AND env = ?').get(APP, env).endpoint, '/api/health');
    for (const who of ALLOWED) assert.equal((await call(who, 'PUT', `${base}/health/${env}`, { endpoint: `/up-${who.name}` })).status, 200);
  }
});

test('the agent context over REST is the owner\'s and platform admins\'', async () => {
  const dir = join(process.env.DATA_DIR, 'apps', SLUG);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'agent-context.md'), 'canary-context');
  for (const who of REFUSED) {
    const r = await call(who, 'GET', `/api/appstudio/context/${SLUG}`);
    assert.equal(r.status, 403, who.name);
    assert.doesNotMatch(r.text, /canary/);
  }
  for (const who of ALLOWED) assert.match((await call(who, 'GET', `/api/appstudio/context/${SLUG}`)).text, /canary-context/);
});

test('a file written with appcrane_cp is audited by length, never by content', async () => {
  await callTool(OWNER.row, 'appcrane_cp', { slug: SLUG, path: 'credentials.json', content: 'canary-file' }).catch(() => {});
  const rows = db.prepare('SELECT detail FROM audit_log WHERE user_id = ?').all(OWNER.id).map((r) => r.detail).filter((d) => /credentials\.json/.test(d || ''));
  assert.ok(rows.length, 'the write was not audited');
  for (const d of rows) { assert.doesNotMatch(d, /canary/); assert.match(d, /redacted file content: 11 chars/); }
});

test('the role matrix cannot hand production secret writes to an app admin or a member', async () => {
  const { setMatrix, resetToDefaults } = await import('../server/services/permissions.js');
  const granted = () => db.prepare("SELECT role FROM role_permissions WHERE permission = 'env.write.production' AND granted = 1 ORDER BY role").all().map((r) => r.role);
  assert.deepEqual(granted(), ['owner', 'platform_admin'], 'migration 354 did not run');
  setMatrix({ 'env.write.production': { user: true, admin: true, owner: true, platform_admin: true } });
  assert.deepEqual(granted(), ['owner', 'platform_admin']);
  resetToDefaults(['env.write.production']);
  assert.deepEqual(granted(), ['owner', 'platform_admin']);
});

test('wiring: the deployer writes the markers the log filter looks for, and the Env vars tab is owner-only', () => {
  const read = (p) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
  const deployer = read('server/services/deployer.js');
  const starts = deployer.match(/appendLog\([`'][^`']*container stdout\/stderr[^`']*[`']\)/g);
  assert.equal(starts.length, 2);
  for (const l of starts) assert.match(l, /[`']── container stdout\/stderr \(/);
  assert.equal(deployer.match(/appendLog\([`']── end container output ──[`']\)/g).length, 2);
  const page = read('studio-web/src/components/appManage/AppManagePage.tsx');
  assert.match(page, /const OWNER_TABS: TabId\[\] = \['env'\]/);
  assert.match(page, /\(isOwner \|\| isPlatformAdmin \|\| !OWNER_TABS\.includes\(t\.id\)\)/);
});
