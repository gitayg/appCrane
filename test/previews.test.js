import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'crypto';
import { execFileSync } from 'child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import express from 'express';

// App previews (services/previews/): a hidden child app per pull request or
// branch, sandbox only, with its app's people and nobody else's. Real git
// repositories and the real delete; only the container deploy is a stub.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-previews-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.CRANE_DOMAIN = 'crane.example.test';

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { generateApiKey, hashApiKey, encrypt, decrypt } = await import('../server/services/encryption.js');
const pv = await import('../server/services/previews/index.js');
const store = await import('../server/services/previews/store.js');
const lg = await import('../server/services/localGit.js');
const { deleteApp } = await import('../server/services/appDelete.js');
const { deployApp } = await import('../server/services/deployer.js');
const { appLimitStatus, userAppCount } = await import('../server/services/appLimit.js');
const { callTool } = await import('../server/services/mcpTools.js');
const { managedPush } = { managedPush: (await import('../server/services/managedRepo.js')).pushFilesToManagedRepo };

const CLEAN = { PATH: process.env.PATH, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null', GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@t', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@t' };
const git = (cwd, ...args) => execFileSync('git', args, { cwd, env: CLEAN, stdio: 'pipe' }).toString().trim();

// "GitHub": a repository on disk.
const REMOTE = mkdtempSync(join(tmpdir(), 'crane-previews-remote-'));
git(REMOTE, 'init', '-q', '-b', 'main');
git(REMOTE, 'config', 'uploadpack.allowAnySHA1InWant', 'true');
function commit(branch, text) {
  try { git(REMOTE, 'checkout', '-q', branch); } catch { git(REMOTE, 'checkout', '-q', '-b', branch); }
  writeFileSync(join(REMOTE, 'app.txt'), text);
  git(REMOTE, 'add', '-A'); git(REMOTE, 'commit', '-q', '-m', text);
  return git(REMOTE, 'rev-parse', 'HEAD');
}
commit('main', 'main 1');

const seen = [];
let outcome = () => 'live';
let gate = null;
const comments = [];
let commentFails = null;
pv._setPreviewDepsForTests({
  cloneUrl: `file://${REMOTE}`,
  reloadCaddy: () => {},
  githubBranchSha: async (_a, b) => { try { return git(REMOTE, 'rev-parse', `refs/heads/${b}`); } catch { throw Object.assign(new Error('GitHub answered 404'), { status: 404 }); } },
  upsertPrComment: async (_a, c) => { if (commentFails) throw commentFails; comments.push(c); return 77; },
  deployApp: async (id, app, env, _ports, opts) => {
    if (gate) await gate;
    const status = outcome(app);
    seen.push({ slug: app.slug, env, text: readFileSync(join(opts.preExtractedDir, 'app.txt'), 'utf8'), git: existsSync(join(opts.preExtractedDir, '.git')),
      vars: Object.fromEntries(db.prepare('SELECT key, value_encrypted v FROM env_vars WHERE app_id = ?').all(app.id).map((r) => [r.key, decrypt(r.v)])) });
    db.prepare('UPDATE deployments SET status = ?, failure_reason = ? WHERE id = ?').run(status, status === 'failed' ? 'secret-looking failure text' : null, id);
  },
});
const settle = async () => { for (let i = 0; i < 20; i++) { const p = pv.startPump(); if (p) await p; await new Promise((r) => setTimeout(r, 5)); if (!db.prepare("SELECT 1 FROM app_previews WHERE status IN ('queued','building')").get()) return; } };

const user = (name, role = 'user') => {
  const key = generateApiKey('dhk_t');
  const id = Number(db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES (?,?,?,?,1,'human')").run(name, `${name}@t.test`, role, hashApiKey(key)).lastInsertRowid);
  return { id, key, role, name };
};
const ADMIN = user('admin', 'platform_admin');
const OWNER = user('owner');
const MEMBER = user('member');
const OUTSIDER = user('outsider');
let slot = 0;
function makeApp(slug, extra = {}) {
  const c = { source_type: 'github', github_url: `https://github.com/acme/${slug}`, branch: 'main', ...extra };
  const id = Number(db.prepare('INSERT INTO apps (name, slug, slot, source_type, github_url, branch, repo_backend, created_by) VALUES (?,?,?,?,?,?,?,?)')
    .run(slug, slug, ++slot, c.source_type, c.github_url, c.branch, c.repo_backend ?? null, OWNER.id).lastInsertRowid);
  db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner'),(?,?,'user')").run(id, OWNER.id, id, MEMBER.id);
  db.prepare('INSERT INTO webhook_configs (app_id, token, secret) VALUES (?,?,?)').run(id, `tok-${slug}`, 's'.repeat(64));
  return db.prepare('SELECT * FROM apps WHERE id = ?').get(id);
}
const pr = (app, number, branch, sha, extra = {}) => ({
  number, state: 'open', title: `Change ${number}`, html_url: `https://github.com/acme/${app.slug}/pull/${number}`, user: { login: 'dev' },
  head: { ref: branch, sha, repo: { full_name: `acme/${app.slug}` } }, ...extra,
});
const rows = (app) => store.previewsOfParent(app.id);
const roles = (id) => Object.fromEntries(db.prepare('SELECT user_id, app_role FROM app_user_roles WHERE app_id = ?').all(id).map((r) => [r.user_id, r.app_role]));

const api = express();
api.use(express.json());
api.use('/api', (await import('../server/routes/previews.js')).default);
api.use('/api/webhooks', (await import('../server/routes/webhooks.js')).default);
api.use('/api/apps', (await import('../server/routes/apps.js')).default);
api.use((await import('../server/utils/errors.js')).errorHandler);
const server = await new Promise((r) => { const s = api.listen(0, '127.0.0.1', () => r(s)); });
const call = async (who, method, path, body) => {
  const r = await fetch(`http://127.0.0.1:${server.address().port}/api${path}`, { method, headers: { 'x-api-key': who.key, 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
  return { status: r.status, body: await r.json().catch(() => null) };
};
after(() => { server.closeAllConnections?.(); server.close(); rmSync(ROOT, { recursive: true, force: true }); rmSync(REMOTE, { recursive: true, force: true }); });

const shop = makeApp('shop');
const on = (app, extra = {}) => store.savePreviewSettings(app.id, { enabled: true, ...extra }, OWNER.id);

test('nothing is previewed until the owner turns it on', async () => {
  const sha = commit('feat-a', 'a 1');
  assert.deepEqual(await pv.syncPullRequests(shop, [pr(shop, 1, 'feat-a', sha)]), []);
  assert.equal((await call(MEMBER, 'POST', '/apps/shop/previews', { branch: 'feat-a' })).body.error.code, 'PREVIEWS_OFF');
  assert.equal((await call(MEMBER, 'PUT', '/apps/shop/previews/settings', { enabled: true })).status, 403);
  assert.equal((await call(OUTSIDER, 'GET', '/apps/shop/previews')).status, 403);
});

test('an open pull request runs its exact commit at its own URL, and closing it removes everything', async () => {
  on(shop);
  const first = commit('feat-a', 'a 2');
  commit('feat-a', 'a 3, pushed after the event');
  await pv.syncPullRequests(shop, [pr(shop, 1, 'feat-a', first)]);
  await settle();
  const [p] = rows(shop);
  assert.equal(p.slug, 'shop-pr-1');
  assert.equal(p.status, 'live');
  const run = seen.at(-1);
  assert.deepEqual([run.env, run.text, run.git], ['sandbox', 'a 2', false]);
  const view = (await call(MEMBER, 'GET', '/apps/shop/previews')).body.previews[0];
  assert.equal(view.url, 'https://crane.example.test/shop-pr-1-sandbox');
  assert.equal(view.pr.number, 1);

  const dir = join(ROOT, 'apps', 'shop-pr-1');
  assert.ok(existsSync(dir));
  await pv.syncPullRequests(shop, [pr(shop, 1, 'feat-a', first, { state: 'closed', merged_at: '2026-01-01' })]);
  assert.equal(rows(shop).length, 0);
  assert.equal(db.prepare("SELECT COUNT(*) n FROM apps WHERE slug = 'shop-pr-1'").get().n, 0);
  assert.equal(existsSync(dir), false);
  assert.equal(db.prepare("SELECT COUNT(*) n FROM app_trash WHERE slug = 'shop-pr-1'").get().n, 0);
});

test('a pull request from a fork, or from a dependency bot, is never run', async () => {
  const before = seen.length;
  const sha = commit('feat-f', 'f');
  const r = await pv.syncPullRequests(shop, [
    pr(shop, 2, 'feat-f', sha, { head: { ref: 'feat-f', sha, repo: { full_name: 'stranger/shop' } } }),
    pr(shop, 3, 'feat-f', sha, { head: { ref: 'feat-f', sha, repo: null } }),
    pr(shop, 4, 'feat-f', sha, { user: { login: 'dependabot[bot]' } }),
    pr(shop, 5, 'main', sha),
    pr(shop, 6, '--upload-pack=x', sha),
  ]);
  assert.deepEqual(r.map((x) => x.action), ['fork', 'fork', 'dependency_bot', 'skipped', 'skipped']);
  await settle();
  assert.equal(seen.length, before);
  assert.equal(rows(shop).length, 0);
});

test('the people of a preview are its app\'s, at once and whatever changes them', async () => {
  const sha = commit('feat-r', 'r');
  await pv.syncPullRequests(shop, [pr(shop, 7, 'feat-r', sha)]);
  await settle();
  const id = rows(shop)[0].app_id;
  assert.deepEqual(roles(id), { [OWNER.id]: 'owner', [MEMBER.id]: 'user' });
  db.prepare('DELETE FROM app_user_roles WHERE app_id = ? AND user_id = ?').run(shop.id, MEMBER.id);
  assert.equal(roles(id)[MEMBER.id], undefined);
  db.prepare("INSERT OR IGNORE INTO app_user_roles (app_id, user_id, app_role) VALUES (?, ?, 'user')").run(shop.id, MEMBER.id);
  db.prepare("INSERT INTO app_user_roles (app_id, user_id, app_role) VALUES (?, ?, 'admin') ON CONFLICT(app_id, user_id) DO UPDATE SET app_role = excluded.app_role").run(shop.id, MEMBER.id);
  assert.equal(roles(id)[MEMBER.id], 'admin');
  db.prepare("UPDATE app_user_roles SET app_role = 'user' WHERE app_id = ? AND user_id = ?").run(shop.id, MEMBER.id);
  assert.equal(roles(id)[MEMBER.id], 'user');
  const { applyAppRole } = await import('../server/services/appRoleChange.js');
  await assert.rejects(applyAppRole(db, OWNER.id, db.prepare('SELECT * FROM apps WHERE id = ?').get(id), OUTSIDER.id, 'user'), { code: 'PREVIEW_ACCESS' });
  assert.equal((await call(OUTSIDER, 'GET', '/apps/shop-pr-7')).status, 403);
});

test('a preview is not listed or counted as an app, and never reaches production', async () => {
  const child = db.prepare("SELECT * FROM apps WHERE slug = 'shop-pr-7'").get();
  for (const who of [ADMIN, OWNER, OUTSIDER]) assert.ok(!(await call(who, 'GET', '/apps')).body.apps.some((a) => a.slug === child.slug));
  const listed = (await call(OWNER, 'GET', '/apps?previews=1')).body.apps.find((a) => a.slug === child.slug);
  assert.deepEqual(listed.preview_of, { slug: 'shop', name: 'shop', branch: 'feat-r' });
  assert.equal(appLimitStatus(db).count, 1);
  assert.equal(userAppCount(db, OWNER.id), 1);
  const dep = Number(db.prepare("INSERT INTO deployments (app_id, env, status) VALUES (?, 'production', 'pending')").run(child.id).lastInsertRowid);
  await assert.rejects(deployApp(dep, child, 'production', {}, {}), { code: 'PREVIEW_SANDBOX_ONLY' });
  assert.equal(db.prepare('SELECT status FROM deployments WHERE id = ?').get(dep).status, 'failed');
});

test('sandbox variables reach a preview only when the owner shares them, and leave when that ends', async () => {
  const put = db.prepare("INSERT INTO env_vars (app_id, env, key, value_encrypted) VALUES (?, ?, ?, ?)");
  put.run(shop.id, 'sandbox', 'API_KEY', encrypt('sandbox-key'));
  put.run(shop.id, 'sandbox', 'FROM_STORE', encrypt('secretsmanager:appcrane/x/y'));
  put.run(shop.id, 'production', 'API_KEY', encrypt('production-key'));
  const [p] = rows(shop);
  assert.equal((await call(MEMBER, 'POST', `/apps/shop/previews/${p.app_id}/redeploy`)).status, 200);
  await settle();
  assert.deepEqual(seen.at(-1).vars, {});
  assert.equal((await call(OWNER, 'PUT', '/apps/shop/previews/settings', { share_sandbox_env: true })).status, 200);
  await settle();
  assert.deepEqual(seen.at(-1).vars, { API_KEY: 'sandbox-key' });
  await call(OWNER, 'PUT', '/apps/shop/previews/settings', { share_sandbox_env: false });
  await settle();
  assert.deepEqual(seen.at(-1).vars, {});
  assert.equal(db.prepare('SELECT COUNT(*) n FROM env_vars WHERE app_id = ?').get(p.app_id).n, 0);
});

test('a push during a build is built next; the older build does not win', async () => {
  const a = commit('feat-r', 'r 2');
  let open; gate = new Promise((r) => { open = r; });
  await pv.syncPullRequests(shop, [pr(shop, 7, 'feat-r', a)]);
  for (let i = 0; i < 200 && rows(shop)[0].status !== 'building'; i++) await new Promise((r) => setTimeout(r, 10));
  const b = commit('feat-r', 'r 3');
  await pv.syncPullRequests(shop, [pr(shop, 7, 'feat-r', b)]);
  gate = null; open();
  await settle();
  assert.deepEqual(seen.slice(-2).map((s) => s.text), ['r 2', 'r 3']);
  assert.equal(rows(shop)[0].deployed_sha, b);
  assert.equal(rows(shop).length, 1);
});

test('a pull request closed while it builds is removed when the build ends', async () => {
  const a = commit('feat-c', 'c');
  let open; gate = new Promise((r) => { open = r; });
  await pv.syncPullRequests(shop, [pr(shop, 8, 'feat-c', a)]);
  const find = () => rows(shop).find((r) => r.pr_number === 8);
  for (let i = 0; i < 200 && find().status !== 'building'; i++) await new Promise((r) => setTimeout(r, 10));
  await pv.syncPullRequests(shop, [pr(shop, 8, 'feat-c', a, { state: 'closed' })]);
  assert.equal(find().status, 'closing');
  gate = null; open();
  await settle();
  assert.equal(find(), undefined);
});

test('a failed build keeps the last good one open; only the owner reads why', async () => {
  outcome = () => 'failed';
  const good = rows(shop)[0].deployed_sha;
  await pv.syncPullRequests(shop, [pr(shop, 7, 'feat-r', commit('feat-r', 'r broken'))]);
  await settle();
  outcome = () => 'live';
  const mine = (await call(OWNER, 'GET', '/apps/shop/previews')).body.previews[0];
  assert.equal(mine.status, 'failed');
  assert.equal(mine.error, 'secret-looking failure text');
  assert.equal(mine.deployed_commit, good.slice(0, 8));
  assert.ok(mine.url);
  const theirs = await call(MEMBER, 'GET', '/apps/shop/previews');
  assert.ok(!JSON.stringify(theirs.body).includes('secret-looking'));
  assert.equal(theirs.body.sandbox_variables, undefined);
});

test('a branch that cannot be fetched says so without the git command or server paths', async () => {
  await pv.syncPullRequests(shop, [pr(shop, 20, 'never-pushed', 'a'.repeat(40))]);
  await settle();
  const p = rows(shop).find((r) => r.pr_number === 20);
  assert.equal(p.status, 'failed');
  assert.match(p.error, /^The branch could not be read from its repository: .*never-pushed/);
  assert.ok(!p.error.includes(ROOT) && !p.error.includes('git clone'), p.error);
  await pv.closePreview(p, { why: 'test' });
});

test('the link is posted on the pull request only when asked, and edited rather than repeated', async () => {
  const at = (t) => pv.syncPullRequests(shop, [pr(shop, 7, 'feat-r', commit('feat-r', t))]).then(settle);
  await at('q1');
  assert.equal(comments.length, 0);
  await call(OWNER, 'PUT', '/apps/shop/previews/settings', { comment_on_pr: true });
  await at('q2'); await at('q3');
  assert.deepEqual(comments.map((c) => [c.prNumber, c.commentId]), [[7, null], [7, 77]]);
  assert.match(comments[1].body, /https:\/\/crane\.example\.test\/shop-pr-7-sandbox/);
  commentFails = Object.assign(new Error('GitHub answered 403'), { status: 403 });
  await at('q4');
  const v = (await call(OWNER, 'GET', '/apps/shop/previews')).body.previews[0];
  assert.equal(v.status, 'live');
  assert.match(v.comment_error, /not write to pull requests/);
});

test('over the limit a branch waits, and gets the slot that frees', async () => {
  on(shop, { max_active: 1 });
  const sha = commit('feat-w', 'w');
  const list = [pr(shop, 9, 'feat-w', sha)];
  assert.equal((await pv.syncPullRequests(shop, list))[0].action, 'limit');
  assert.deepEqual((await call(MEMBER, 'GET', '/apps/shop/previews')).body.waiting.map((w) => w.branch), ['feat-w']);
  assert.equal((await call(MEMBER, 'POST', '/apps/shop/previews', { branch: 'feat-w' })).body.error.code, 'PREVIEW_LIMIT');
  const [old] = rows(shop);
  assert.equal((await call(MEMBER, 'DELETE', `/apps/shop/previews/${old.app_id}`)).status, 200);
  await pv.syncPullRequests(shop, list);
  await settle();
  assert.deepEqual(rows(shop).map((r) => r.branch), ['feat-w']);
});

test('a deleted preview stays away until the branch gets a new commit', async () => {
  on(shop, { max_active: 3 });
  const [p] = rows(shop);
  await call(OWNER, 'DELETE', `/apps/shop/previews/${p.app_id}`);
  assert.equal((await pv.syncPullRequests(shop, [pr(shop, 9, 'feat-w', p.wanted_sha)]))[0].action, 'skipped');
  assert.equal((await pv.syncPullRequests(shop, [pr(shop, 9, 'feat-w', commit('feat-w', 'w 2'))]))[0].action, 'created');
  await settle();
});

test('a preview nobody pushed to expires', async () => {
  db.prepare("UPDATE app_previews SET last_push_at = datetime('now', '-15 days')").run();
  await pv.sweepPreviews();
  assert.equal(rows(shop).length, 0);
});

test('the signed webhook starts and removes a preview; a bad signature or another repository does not', async () => {
  const sha = commit('feat-h', 'h');
  const send = (payload, secret = 's'.repeat(64)) => {
    const body = JSON.stringify(payload);
    return fetch(`http://127.0.0.1:${server.address().port}/api/webhooks/tok-shop`, { method: 'POST', body, headers: { 'content-type': 'application/json', 'x-github-event': 'pull_request', 'x-hub-signature-256': `sha256=${crypto.createHmac('sha256', secret).update(body).digest('hex')}` } });
  };
  const payload = { action: 'opened', repository: { full_name: 'acme/shop' }, pull_request: pr(shop, 11, 'feat-h', sha) };
  assert.equal((await send(payload, 'x'.repeat(64))).status, 401);
  assert.match((await (await send({ ...payload, repository: { full_name: 'acme/other' } })).json()).message, /skipped_repo_mismatch/);
  assert.equal(rows(shop).length, 0);
  assert.match((await (await send(payload)).json()).message, /preview_created/);
  await settle();
  assert.equal(rows(shop).length, 1);
  await send({ ...payload, action: 'closed', pull_request: { ...payload.pull_request, state: 'closed' } });
  assert.equal(rows(shop).length, 0);
});

test('a branch pushed to a repository AppCrane hosts gets a preview, and loses it once merged', async () => {
  const app = makeApp('garden', { source_type: 'managed', github_url: null, repo_backend: 'local' });
  await lg.createAppRepo('garden');
  await managedPush(app, [{ path: 'app.txt', content: 'main', encoding: 'utf-8' }], { branch: 'main', message: 'm', deployOnPush: false });
  on(app);
  const bare = lg.repoPath('garden');
  const wt = mkdtempSync(join(tmpdir(), 'crane-previews-wt-'));
  git(wt, 'clone', '-q', bare, '.');
  git(wt, 'checkout', '-q', '-b', 'new-look');
  writeFileSync(join(wt, 'app.txt'), 'new look');
  git(wt, 'commit', '-qam', 'look'); git(wt, 'push', '-q', 'origin', 'new-look');
  const sha = git(wt, 'rev-parse', 'HEAD');
  assert.equal(await pv.onLocalBranchPush(app, { branch: 'agent/5/x', sha }), null);
  assert.equal((await pv.onLocalBranchPush(app, { branch: 'new-look', sha, userId: OWNER.id })).action, 'created');
  await settle();
  assert.equal(seen.at(-1).text, 'new look');
  assert.equal(rows(app)[0].slug, 'garden-br-new-look');
  await pv.sweepPreviews();
  assert.equal(rows(app).length, 1);
  git(wt, 'checkout', '-q', 'main'); git(wt, 'merge', '-q', 'new-look'); git(wt, 'push', '-q', 'origin', 'main');
  await pv.sweepPreviews();
  assert.equal(rows(app).length, 0);
  rmSync(wt, { recursive: true, force: true });
});

test('agents list, create and delete previews with the same rules', async () => {
  const u = db.prepare('SELECT * FROM users WHERE id = ?').get(MEMBER.id);
  const out = db.prepare('SELECT * FROM users WHERE id = ?').get(OUTSIDER.id);
  await assert.rejects(callTool(out, 'appcrane_list_previews', { slug: 'shop' }), /Forbidden|access/);
  commit('feat-m', 'm');
  await callTool(u, 'appcrane_create_preview', { slug: 'shop', branch: 'feat-m' });
  await settle();
  const list = JSON.stringify(await callTool(u, 'appcrane_list_previews', { slug: 'shop' }));
  assert.match(list, /feat-m/);
  await callTool(u, 'appcrane_delete_preview', { slug: 'shop', id: rows(shop)[0].app_id });
  assert.equal(rows(shop).length, 0);
  await assert.rejects(callTool(u, 'appcrane_create_preview', { slug: 'shop', branch: 'nope' }), /could not be read/);
});

test('turning previews off removes them, and deleting an app takes its previews with it', async () => {
  await pv.syncPullRequests(shop, [pr(shop, 12, 'feat-h', commit('feat-h', 'h 2'))]);
  await settle();
  assert.equal((await call(OWNER, 'PUT', '/apps/shop/previews/settings', { enabled: false })).body.previews.length, 0);
  on(shop);
  await pv.syncPullRequests(shop, [pr(shop, 12, 'feat-h', commit('feat-h', 'h 3'))]);
  await settle();
  assert.throws(() => db.prepare('DELETE FROM apps WHERE id = ?').run(shop.id), /FOREIGN KEY/);
  await deleteApp(db.prepare('SELECT * FROM apps WHERE id = ?').get(shop.id));
  assert.equal(db.prepare("SELECT COUNT(*) n FROM apps WHERE slug LIKE 'shop%'").get().n, 0);
});

test('an uploaded or image app has no branches to preview', async () => {
  const up = makeApp('bundle', { source_type: 'upload', github_url: null });
  const r = await call(OWNER, 'PUT', '/apps/bundle/previews/settings', { enabled: true });
  assert.equal(r.body.error.code, 'PREVIEWS_UNSUPPORTED');
  assert.equal(pv.listPreviews(up).supported, false);
});

test('apps take turns: many queued branches of one app do not hold up another', async () => {
  const busy = makeApp('busy');
  const calm = makeApp('calm');
  on(busy, { max_active: 5 }); on(calm);
  let open;
  gate = new Promise((r) => { open = r; });
  const start = seen.length;
  try {
    for (const [app, k] of [[busy, 1], [busy, 2], [busy, 3], [calm, 4]]) {
      await pv.syncPullRequests(app, [pr(app, k, `turn-${k}`, commit(`turn-${k}`, `turn ${k}`))]);
    }
  } finally { open(); gate = null; }
  await settle();
  const order = seen.slice(start).map((s) => s.slug.split('-')[0]);
  assert.equal(order.length, 4);
  assert.ok(order.indexOf('calm') <= 1, `calm waited for ${order.join(', ')}`);
});
