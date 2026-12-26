import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import express from 'express';

// v2.203.0. AGENTS.md and CLAUDE.md say the app is hosted on AppCrane
// (services/agentHint.js, routes/agentHint.js), on a real Crane-hosted repository.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-hint-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.CRANE_DOMAIN = 'secret-host.test';
process.env.LOG_LEVEL = 'silent';
const { initDb, getDb } = await import('../server/db.js');
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
initDb();
const db = getDb();
const git = await import('../server/services/localGit.js');
const { agentHintTip } = await import('../server/services/agentHint.js');
const routes = (await import('../server/routes/agentHint.js')).default;
const { errorHandler } = await import('../server/utils/errors.js');

const addUser = (name, role) => { const key = generateApiKey('dhk_user'); const id = Number(db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES (?,?,?,?,1,'human')").run(name, `${name}@t.test`, role, hashApiKey(key)).lastInsertRowid); return { key, id }; };
const owner = addUser('own', 'user');
const appAdmin = addUser('aadm', 'user');
const member = addUser('mem', 'user');
const stranger = addUser('str', 'user');
let slot = 210;
async function addApp(slug, source = 'managed', files = null) {
  const id = Number(db.prepare(`INSERT INTO apps (name,slug,slot,source_type,branch,repo_backend) VALUES (?,?,?,?,'main',?)`).run(slug, slug, slot++, source, source === 'managed' ? 'local' : null).lastInsertRowid);
  for (const [u, r] of [[owner, 'owner'], [appAdmin, 'admin'], [member, 'user']]) db.prepare('INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,?)').run(id, u.id, r);
  if (source === 'managed') {
    await git.createAppRepo(slug);
    if (files) await git.pushFilesToManagedRepo(slug, files, { message: 'seed', branch: 'main' });
  }
  return db.prepare('SELECT * FROM apps WHERE id = ?').get(id);
}
const read = async (slug, p) => (await git.readManagedRepoFile(slug, p)).content;

const api = express();
api.use(express.json());
api.use('/api/apps', routes);
api.use(errorHandler);
const server = await new Promise((r) => { const s = api.listen(0, '127.0.0.1', () => r(s)); });
const BASE = `http://127.0.0.1:${server.address().port}/api/apps`;
after(() => { server.closeAllConnections?.(); server.close(); rmSync(ROOT, { recursive: true, force: true }); });
const req = async (u, method, slug) => { const r = await fetch(`${BASE}/${slug}/agent-hint`, { method, headers: { 'X-API-Key': u.key } }); return { status: r.status, body: await r.json() }; };

test('the owner adds it to a repository with neither file, once, without a deploy', async () => {
  const app = await addApp('plain');
  const before = await req(owner, 'GET', 'plain');
  assert.equal(before.body.present, false);
  assert.equal(before.body.writable, true);
  assert.match((await agentHintTip(app)).agent_file_tip.message, /only if they say yes/);
  const r = await req(owner, 'POST', 'plain');
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.deepEqual(r.body.committed, ['AGENTS.md', 'CLAUDE.md']);
  assert.equal(r.body.present, true);
  assert.match(await read('plain', 'AGENTS.md'), /hosted on AppCrane as `plain`/);
  assert.ok(!(await read('plain', 'AGENTS.md')).includes('secret-host'), 'the server address stays out of the repository');
  assert.equal(await read('plain', 'CLAUDE.md'), '@AGENTS.md\n');
  assert.equal(db.prepare('SELECT COUNT(*) c FROM deployments WHERE app_id = ?').get(app.id).c, 0);
  assert.equal(db.prepare('SELECT last_managed_push_sha s FROM apps WHERE id = ?').get(app.id).s, await git.getBranchHeadSha('plain', 'main'));
  assert.deepEqual(await agentHintTip(app), {});
  assert.deepEqual((await req(owner, 'POST', 'plain')).body.committed, []);
});

test('what is already in the files is kept, and a file that says it is left alone', async () => {
  await addApp('both', 'managed', [{ path: 'AGENTS.md', content: '# Rules\nUse tabs.\n' }, { path: 'CLAUDE.md', content: '# Claude\nBe brief.' }]);
  assert.deepEqual((await req(owner, 'POST', 'both')).body.committed, ['AGENTS.md', 'CLAUDE.md']);
  assert.match(await read('both', 'AGENTS.md'), /^# Rules\nUse tabs\.\n\n## Hosting: AppCrane/);
  assert.match(await read('both', 'CLAUDE.md'), /^# Claude\nBe brief\.\n\n## Hosting: AppCrane/);
  await addApp('scaffold', 'managed', [{ path: 'CLAUDE.md', content: 'This app runs on AppCrane.' }]);
  assert.deepEqual((await req(owner, 'POST', 'scaffold')).body.committed, ['AGENTS.md']);
  assert.equal(await read('scaffold', 'CLAUDE.md'), 'This app runs on AppCrane.');
});

test('only the owner and platform admins, as for the rest of the code', async () => {
  await addApp('guard');
  for (const u of [appAdmin, member, stranger]) for (const m of ['GET', 'POST']) assert.equal((await req(u, m, 'guard')).status, 403, `${m} ${u.id}`);
  await assert.rejects(read('guard', 'AGENTS.md'), /FILE_NOT_FOUND/);
});

test("a connected GitHub repository is never written to; its owner gets the text", async () => {
  const app = await addApp('gh', 'github');
  const g = await req(owner, 'GET', 'gh');
  assert.equal(g.body.writable, false);
  assert.match(g.body.text, /slug="gh"/);
  assert.equal((await req(owner, 'POST', 'gh')).status, 409);
  assert.deepEqual(await agentHintTip(app), {});
});
