import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'child_process';
import { mkdirSync, mkdtempSync, readdirSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import express from 'express';

// v2.216.0: variables marked "not a secret" (plainSettings.js), approved building
// blocks (buildingBlocks.js), and what an agent without MCP is told (agentDoor.js).
const DATA = process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-blocks-'));
process.env.ENCRYPTION_KEY = 'c'.repeat(64);
process.env.CRANE_DOMAIN = 'crane.test.local';

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { encrypt, hashApiKey } = await import('../server/services/encryption.js');
const { errorHandler, setAgentHint } = await import('../server/utils/errors.js');
const { agentHint, llmsTxt } = await import('../server/services/agentDoor.js');
const { callTool } = await import('../server/services/mcpTools.js');
const { pushFilesToManagedRepo } = await import('../server/services/managedRepo.js');
const plain = await import('../server/services/plainSettings.js');
const blocks = await import('../server/services/buildingBlocks.js');
const { navAttentionCounts } = await import('../server/services/navAttention.js');
const { _setAppLimitForTests } = await import('../server/services/appLimit.js');
_setAppLimitForTests({ source: 'licence', limit: null });
db.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('container_runtime_default', 'runc')").run();

const mkUser = (name, role = 'user') => {
  const id = Number(db.prepare("INSERT INTO users (name,email,role,active,kind) VALUES (?,?,?,1,'human')").run(name, `${name.toLowerCase()}@acme.test`, role).lastInsertRowid);
  db.prepare("INSERT INTO identity_sessions (user_id, token_hash, scope, expires_at) VALUES (?,?,'platform',datetime('now','+1 day'))").run(id, hashApiKey(`tok-${name}`));
  return db.prepare('SELECT * FROM users WHERE id = ?').get(id);
};
const olga = mkUser('Olga'); const mia = mkUser('Mia'); mkUser('Zed'); const root = mkUser('Root', 'platform_admin'); const cleo = mkUser('Cleo');
const tool = async (user, name, args) => { const r = await callTool(user, name, args); return r?.content ? JSON.parse(r.content[0].text) : r; };

const api = express();
api.use(express.json());
api.use('/api/building-blocks', (await import('../server/routes/buildingBlocks.js')).default);
api.use('/api/apps', (await import('../server/routes/buildingBlocks.js')).appRouter);
api.use('/api/mcp', (await import('../server/routes/mcp.js')).default);
api.use('/api/apps', (await import('../server/routes/envVars.js')).default);
setAgentHint(agentHint);
api.use(errorHandler);
const srv = api.listen(0, '127.0.0.1');
await new Promise((r) => { srv.once('listening', r); });
const { stopHealthChecker } = await import('../server/services/healthChecker.js');
after(() => { stopHealthChecker(); srv.close(); srv.closeAllConnections(); });
const call = async (who, method, path, body) => {
  const r = await fetch(`http://127.0.0.1:${srv.address().port}${path}`, { method, headers: { ...(who && { authorization: `Bearer tok-${who}` }), 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
  return { status: r.status, headers: r.headers, body: await r.json().catch(() => null) };
};

await tool(root, 'appcrane_create_managed_app', { name: 'Orders', slug: 'orders' });
const app = () => db.prepare("SELECT * FROM apps WHERE slug = 'orders'").get();
db.prepare('DELETE FROM app_user_roles WHERE app_id = ?').run(app().id);
for (const [u, r] of [[olga, 'owner'], [mia, 'user']]) db.prepare('INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,?)').run(app().id, u.id, r);
const setVar = (env, key, value) => db.prepare("INSERT INTO env_vars (app_id, env, key, value_encrypted) VALUES (?, ?, ?, ?) ON CONFLICT(app_id, env, key) DO UPDATE SET value_encrypted = excluded.value_encrypted").run(app().id, env, key, encrypt(value));

test('what can never be a plain setting', () => {
  for (const [k, v] of [['API_KEY', 'x'], ['DB_PASSWORD', 'x'], ['STRIPE_TOKEN', 'x'], ['APP_SECRET_2', 'x'], ['DSN', 'x'],
    ['DB', 'postgres://u:p@h/db'], ['CALLBACK', 'https://x.test/a?token=abc'], ['A', `sk-${'a1'.repeat(10)}`], ['A', 'secretsmanager:NAME'],
    ['A', 'Zk93jfQ0aaLmP2x8Yb71'], ['A', 'a'.repeat(501)], ['A', '-----BEGIN CERTIFICATE-----'], ['A', 'd41d8cd98f00b204e9800998ecf8427e']]) assert.ok(plain.plainRefusal(k, v), `${k}=${v.slice(0, 30)}`);
  for (const [k, v] of [['REGION', 'eu-west-1'], ['FEATURE_NEW_CART', 'true'], ['API_URL', 'https://api.example.com/v2?lang=en'], ['LOG_LEVEL', ''], ['MONKEY', 'x'], ['AUTH_MODE', 'sso'], ['BUILD_TITLE', 'the-quarterly-planning-tool-for-finance']]) assert.equal(plain.plainRefusal(k, v), null, k);
});

test('the owner marks a variable; members and agents then see it, and nothing else', async () => {
  setVar('production', 'REGION', 'eu-west-1'); setVar('production', 'MODE', 'fast'); setVar('production', 'API_KEY', 'hush-hush');
  assert.equal((await call('Mia', 'PUT', '/api/apps/orders/env/production/REGION/not-secret', { not_secret: true })).status, 403);
  assert.deepEqual((await call('Mia', 'GET', '/api/apps/orders/plain-settings')).body.settings.production, {}, 'secret until marked');
  assert.equal((await call('Olga', 'PUT', '/api/apps/orders/env/production/REGION/not-secret', { not_secret: true })).status, 200);
  const no = await call('Olga', 'PUT', '/api/apps/orders/env/production/API_KEY/not-secret', { not_secret: true });
  assert.equal(no.status, 422); assert.match(no.body.error.message, /name says it holds a credential/);

  const seen = await call('Mia', 'GET', '/api/apps/orders/plain-settings');
  assert.deepEqual(seen.body.settings, { sandbox: {}, production: { REGION: 'eu-west-1' } });
  assert.deepEqual((await tool(mia, 'appcrane_list_settings', { slug: 'orders' })).settings.production, { REGION: 'eu-west-1' });
  assert.equal((await call('Zed', 'GET', '/api/apps/orders/plain-settings')).status, 403);
  assert.equal((await call('Mia', 'GET', '/api/apps/orders/env/production')).status, 403, 'the full list stays closed');

  const list = (await call('Olga', 'GET', '/api/apps/orders/env/production')).body.vars;
  assert.deepEqual(list.map((v) => [v.key, v.value, !!v.not_secret]), [['API_KEY', '********', false], ['MODE', '********', false], ['REGION', 'eu-west-1', true]]);
  assert.notEqual(db.prepare("SELECT value_encrypted FROM env_vars WHERE key = 'REGION'").get().value_encrypted, 'eu-west-1', 'still encrypted at rest');

  setVar('production', 'REGION', 'https://u:pw@host/');
  assert.deepEqual((await call('Mia', 'GET', '/api/apps/orders/plain-settings')).body.settings.production, {}, 'a credential saved under a marked name is a secret again');
  setVar('production', 'REGION', 'eu-west-2');
  await call('Olga', 'PUT', '/api/apps/orders/env/production/REGION/not-secret', { not_secret: false });
  assert.deepEqual((await call('Mia', 'GET', '/api/apps/orders/plain-settings')).body.settings.production, {});
});

test('an agent sets a plain setting only when it says so', async () => {
  await tool(olga, 'appcrane_set_secret', { slug: 'orders', env: 'sandbox', key: 'REGION', value: 'us-east-1' });
  assert.deepEqual((await tool(mia, 'appcrane_list_settings', { slug: 'orders' })).settings.sandbox, {});
  await tool(olga, 'appcrane_set_secret', { slug: 'orders', env: 'sandbox', key: 'REGION', value: 'us-east-2', not_secret: true });
  assert.deepEqual((await tool(mia, 'appcrane_list_settings', { slug: 'orders' })).settings.sandbox, { REGION: 'us-east-2' });
  await assert.rejects(tool(olga, 'appcrane_set_secret', { slug: 'orders', env: 'sandbox', key: 'MAIL_PASSWORD', value: 'x', not_secret: true }), /has to stay a secret/);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM env_vars WHERE key = 'MAIL_PASSWORD'").get().n, 0);
  assert.equal((await tool(olga, 'appcrane_get_secret', { slug: 'orders', env: 'sandbox' })).vars[0].value, 'us-east-2');
  await assert.rejects(tool(mia, 'appcrane_set_secret', { slug: 'orders', env: 'sandbox', key: 'REGION', value: 'x' }), /owner|Forbidden/i);
});

const files = [{ path: 'README.md', content: '# Start here\n' }, { path: 'src/signin.js', content: 'export const v = 1;\n' }];
test('a building block: offered, read, approved, used, and frozen', async () => {
  const offer = (who, body) => call(who, 'POST', '/api/apps/orders/building-blocks', body);
  await pushFilesToManagedRepo(app(), files, { actorId: olga.id, deployOnPush: false, message: 'first' });
  // A .env that got into the repository by another way (a git push) must not travel.
  const { repoPath } = await import('../server/services/localGit.js');
  const wt = mkdtempSync(join(DATA, 'wt-'));
  execFileSync('sh', ['-c', 'git clone -q "$1" "$2" && cd "$2" && echo KEY=1 > .env && git add -f .env && git -c user.name=a -c user.email=a@b.c commit -qm env && git push -q origin HEAD:main', 'sh', repoPath('orders'), wt]);

  assert.equal((await offer('Mia', { name: 'Company start', description: 'Sign-in' })).status, 403);
  assert.equal((await offer('Olga', { name: 'Company start' })).status, 400);
  const made = await offer('Olga', { name: 'Company start', description: 'Our sign-in and layout' });
  assert.equal(made.status, 201, JSON.stringify(made.body));
  const b = made.body.block;
  assert.deepEqual([b.key, b.status, b.file_count], ['company-start', 'pending', 2]);
  assert.equal(b.bundle, undefined);
  assert.equal(navAttentionCounts(db, root)['capability-approvals'], 1);

  await assert.rejects(tool(root, 'appcrane_create_managed_app', { name: 'N', slug: 'too-early', building_block: 'company-start' }), /None is approved yet/);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM apps WHERE slug = 'too-early'").get().n, 0);
  assert.equal((await call('Olga', 'GET', `/api/building-blocks/${b.id}/files`)).status, 403);
  assert.deepEqual((await call('Root', 'GET', `/api/building-blocks/${b.id}/files`)).body.files.map((f) => f.path), ['README.md', 'src/signin.js'], 'no .env');
  assert.equal((await call('Root', 'GET', `/api/building-blocks/${b.id}/files?path=src%2Fsignin.js`)).body.content, files[1].content);
  assert.equal((await call('Root', 'GET', `/api/building-blocks/${b.id}/files?path=..%2F..%2Fx`)).status, 404);

  assert.equal((await call('Olga', 'POST', `/api/building-blocks/${b.id}/decision`, { decision: 'approve', commit: b.commit_sha })).status, 403);
  assert.equal((await call('Root', 'POST', `/api/building-blocks/${b.id}/decision`, { decision: 'approve' })).body.error.code, 'COMMIT_MISMATCH');
  assert.equal((await call('Root', 'POST', `/api/building-blocks/${b.id}/decision`, { decision: 'approve', commit: b.commit_sha })).body.block.status, 'approved');

  // The app moves on; what was approved does not.
  await pushFilesToManagedRepo(app(), [{ path: 'src/signin.js', content: 'export const v = 2;\n' }], { actorId: olga.id, deployOnPush: false, message: 'later' });
  assert.equal((await call('Cleo', 'GET', '/api/building-blocks')).status, 403, 'only for people who may create apps');
  const list = (await call('Root', 'GET', '/api/building-blocks')).body.approved;
  assert.deepEqual(list.map((x) => [x.key, x.source_slug]), [['company-start', undefined]], 'the app it came from is not named');
  assert.equal((await tool(root, 'appcrane_list_building_blocks', {})).building_blocks[0].key, 'company-start');
  await assert.rejects(tool(root, 'appcrane_create_managed_app', { name: 'N', slug: 'both', building_block: 'company-start', template: 'static-site' }), /not both/);

  const made2 = await tool(root, 'appcrane_create_managed_app', { name: 'New one', slug: 'new-one', building_block: 'Company start' });
  assert.deepEqual([made2.template.seeded, made2.template.files], [true, 2], JSON.stringify(made2.template));
  const show = (slug, p) => execFileSync('git', ['--git-dir', repoPath(slug), 'show', `main:${p}`], { encoding: 'utf8' });
  assert.equal(show('new-one', 'src/signin.js'), files[1].content);
  assert.equal(execFileSync('git', ['--git-dir', repoPath('new-one'), 'rev-list', '--count', 'main'], { encoding: 'utf8' }).trim(), '1', 'no history');
  await assert.rejects(tool(root, 'appcrane_create_managed_app', { name: 'New one', slug: 'new-one', building_block: 'company-start' }), /already exists/);

  const again = (await offer('Olga', { name: 'Company start', description: 'Newer' })).body.block;
  await call('Root', 'POST', `/api/building-blocks/${again.id}/decision`, { decision: 'approve', commit: again.commit_sha });
  assert.deepEqual(blocks.blocksOfApp(app()).map((x) => x.status), ['approved', 'retired']);
  db.prepare('DELETE FROM apps WHERE slug = ?').run('orders');
  assert.equal((await tool(root, 'appcrane_create_managed_app', { name: 'Third', slug: 'third', building_block: 'company-start' })).template.seeded, true, 'outlives the app it came from');
  assert.equal(show('third', 'src/signin.js'), 'export const v = 2;\n');
  await call('Root', 'POST', `/api/building-blocks/${again.id}/decision`, { decision: 'retire' });
  await assert.rejects(tool(root, 'appcrane_create_managed_app', { name: 'N', slug: 'late', building_block: 'company-start' }), /no approved building block/);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM building_blocks WHERE bundle IS NOT NULL').get().n, 0);
  mkdirSync(join(DATA, 'tmp'), { recursive: true });
  assert.deepEqual(readdirSync(join(DATA, 'tmp')).filter((f) => f.startsWith('block-')), []);
});

test('an agent that arrives without MCP is shown the right door', async () => {
  const no = await call(null, 'GET', '/api/apps/orders/plain-settings');
  assert.equal(no.status, 401); assert.match(no.body.hint, /https:\/\/crane\.test\.local\/api\/mcp/);
  assert.match(no.body.hint, /agent-access\/requests/);
  // With that way in turned off (test/agent-access.test.js covers it on), the steps are the person's.
  db.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('agent_access', 'off')").run();
  for (const t of [agentHint(), llmsTxt()]) { assert.match(t, /cannot add them/); assert.match(t, /Add custom connector/); assert.match(t, /new session/); }
  assert.equal((await call('Zed', 'GET', '/api/apps/nope/plain-settings')).body.hint, undefined);
  const page = await call(null, 'GET', '/api/mcp');
  assert.equal(page.status, 405); assert.equal(page.headers.get('allow'), 'POST'); assert.match(page.body.hint, /appcrane_\*/);
  assert.match(llmsTxt(), /claude mcp add --transport http/);
});
