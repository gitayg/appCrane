import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'crypto';
import { execFileSync } from 'child_process';
import { mkdtempSync, mkdirSync, writeFileSync, existsSync, readdirSync, rmSync, symlinkSync } from 'fs';
import { tmpdir } from 'os';
import { join, dirname } from 'path';
import express from 'express';

// Moving a GitHub-backed managed app onto this server from its live release
// (services/repoMoveFromRelease.js, POST /api/github-service/repo-migration/:slug/move-from-release).
// Repositories are read back with an independent git, never through the module.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-move-release-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.LOG_LEVEL = 'info';

const logLines = [];
const origLog = console.log;
console.log = (...a) => { logLines.push(a.join(' ')); };

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
const lg = await import('../server/services/localGit.js');
const mv = await import('../server/services/repoMoveFromRelease.js');

const CLEAN = { PATH: process.env.PATH, LC_ALL: 'C', GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null', GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@t', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@t' };
const git = (args, cwd) => execFileSync('git', ['-c', 'protocol.file.allow=always', ...args], { cwd, env: CLEAN, stdio: ['pipe', 'pipe', 'pipe'] }).toString('utf8');
const g = (gitDir, args) => git([`--git-dir=${gitDir}`, ...args]);

const api = express();
api.use(express.json());
api.use('/api/github-service', (await import('../server/routes/githubService.js')).default);
api.use((await import('../server/utils/errors.js')).errorHandler);
const server = await new Promise((r) => { const s = api.listen(0, '127.0.0.1', () => r(s)); });
const BASE = `http://127.0.0.1:${server.address().port}`;
after(() => {
  console.log = origLog;
  server.closeAllConnections?.();
  server.close();
  rmSync(ROOT, { recursive: true, force: true });
});

const user = (name, role) => {
  const key = generateApiKey('dhk_t');
  const id = Number(db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES (?,?,?,?,1,'human')").run(name, `${name}@t.test`, role, hashApiKey(key)).lastInsertRowid);
  return { id, key };
};
const session = (userId, ageMinutes) => {
  const tok = crypto.randomBytes(24).toString('base64url');
  db.prepare(`INSERT INTO identity_sessions (user_id, token_hash, expires_at, created_at)
    VALUES (?, ?, datetime('now','+1 day'), datetime('now', ?))`).run(userId, hashApiKey(tok), `-${ageMinutes} minutes`);
  return tok;
};
const PA = user('pa', 'platform_admin');
const OWNER = user('owner', 'user');

/** A "GitHub" repo: a work tree with one commit per element of `commits`. */
function ghRepo(name, commits) {
  const dir = join(ROOT, 'github', name);
  mkdirSync(dir, { recursive: true });
  git(['init', '-q', '-b', 'main', dir]);
  for (const files of commits) {
    for (const [p, v] of Object.entries(files)) {
      mkdirSync(dirname(join(dir, p)), { recursive: true });
      writeFileSync(join(dir, p), v);
    }
    git(['add', '-A'], dir);
    git(['commit', '-q', '-m', 'c'], dir);
  }
  return dir;
}

/** A live release as the deployer leaves it: a shallow clone plus what the deploy adds. */
function release(slug, env, name, src) {
  const dir = join(ROOT, 'apps', slug, env, 'releases', name);
  mkdirSync(dirname(dir), { recursive: true });
  git(['clone', '-q', '--depth', '1', `file://${src}`, dir]);
  if (!existsSync(join(dir, 'Dockerfile'))) writeFileSync(join(dir, 'Dockerfile'), 'FROM node:24\n# generated\n');
  writeFileSync(join(dir, '.dockerignore'), 'node_modules\n');
  const shared = join(ROOT, 'apps', slug, env, 'shared');
  mkdirSync(join(shared, 'data'), { recursive: true });
  writeFileSync(join(shared, '.env.production'), 'SECRET=VALUEMARK\n');
  symlinkSync(join(shared, '.env.production'), join(dir, '.env'));
  symlinkSync(join(shared, 'data'), join(dir, 'data'));
  return dir;
}

let slot = 800;
function mkApp(slug) {
  const id = Number(db.prepare("INSERT INTO apps (name, slug, slot, source_type, github_url, branch) VALUES (?, ?, ?, 'managed', ?, 'main')")
    .run(slug, slug, ++slot, `https://github.com/acme/AMC_${slug}`).lastInsertRowid);
  db.prepare("INSERT INTO repo_migrations (app_id, slug, status, attempts, error_code, error, method) VALUES (?, ?, 'failed', 3, 'GIT_FAILED', 'could not read Username', 'github_fetch')").run(id, slug);
  return id;
}
const live = (id, env, dir, hash) => Number(db.prepare("INSERT INTO deployments (app_id, env, status, commit_hash, release_path) VALUES (?,?,'live',?,?)").run(id, env, hash, dir).lastInsertRowid);
const appRow = (id) => db.prepare('SELECT * FROM apps WHERE id = ?').get(id);
const move = (slug, body, headers) => fetch(`${BASE}/api/github-service/repo-migration/${slug}/move-from-release`, {
  method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body),
}).then(async (r) => ({ status: r.status, body: await r.json() }));
const tree = (gitDir, rev) => g(gitDir, ['ls-tree', '-r', '--name-only', '-z', rev]).split('\0').filter(Boolean).sort();

const SRC = {
  'package.json': '{"name":"x","scripts":{"start":"node server.js"}}\n',
  'server.js': 'console.log(1)\n',
  '.env.example': 'EXAMPLE=1\n',
  'lib/a.js': 'module.exports = 1\n',
};

test('confirm first: without confirm nothing moves and the answer is the warning and the plan', async () => {
  const src = ghRepo('demo', [SRC]);
  const ghHead = git(['rev-parse', 'HEAD'], src).trim();
  const id = mkApp('demo');
  const prod = release('demo', 'production', '1700000000000-git', src);
  live(id, 'production', prod, ghHead.slice(0, 8));

  const r = await move('demo', {}, { 'X-API-Key': PA.key });
  assert.equal(r.status, 400);
  assert.equal(r.body.error.code, 'CONFIRM_REQUIRED');
  assert.match(r.body.error.warning, /cannot tell whether GitHub has newer code/);
  assert.match(r.body.error.warning, /keeps running what it runs now/);
  assert.equal(r.body.error.plan.envs.production.release, '1700000000000-git');
  assert.equal(r.body.error.plan.envs.production.release_commit, ghHead);
  assert.deepEqual(r.body.error.plan.missing, ['sandbox']);
  assert.equal(appRow(id).repo_backend, null);
  assert.equal(lg.localRepoExists('demo'), false);
});

test('moves from the live releases: tracked files only, both envs, marker flipped, recorded, audited, nothing deployed', async () => {
  const src = ghRepo('two', [SRC, { 'server.js': 'console.log(2)\n' }]);
  const head = git(['rev-parse', 'HEAD'], src).trim();
  const id = mkApp('two');
  const prod = release('two', 'production', '1700000000000-git', src);
  git(['reset', '-q', '--hard', 'HEAD~1'], src);
  const sbSrc = ghRepo('two-sb', [SRC, { 'server.js': 'console.log("sandbox")\n', 'extra.js': 'x\n' }]);
  const sb = release('two', 'sandbox', '1700000001000-git', sbSrc);
  const sbHead = git(['rev-parse', 'HEAD'], sbSrc).trim();
  const prodDep = live(id, 'production', prod, head.slice(0, 8));
  const sbDep = live(id, 'sandbox', sb, sbHead.slice(0, 8));
  const deploysBefore = db.prepare('SELECT COUNT(*) n FROM deployments WHERE app_id = ?').get(id).n;

  const r = await move('two', { confirm: true }, { 'X-API-Key': PA.key });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.status, 'moved_from_release');
  const repo = lg.repoPath('two');
  const tip = g(repo, ['rev-parse', 'refs/heads/main']).trim();
  assert.equal(r.body.import_commit, tip);
  assert.equal(g(repo, ['rev-list', '--count', 'main']).trim(), '2', 'production root + sandbox on top, history dropped');
  assert.deepEqual(tree(repo, 'main~1'), ['lib/a.js', 'package.json', 'server.js']);
  assert.deepEqual(tree(repo, 'main'), ['extra.js', 'lib/a.js', 'package.json', 'server.js']);
  assert.equal(g(repo, ['show', 'main~1:server.js']), 'console.log(2)\n');
  assert.equal(g(repo, ['show', 'main:server.js']), 'console.log("sandbox")\n');
  assert.match(g(repo, ['log', '-1', '--format=%B', 'main~1']), new RegExp(`deployed from GitHub commit ${head}`));
  g(repo, ['fsck', '--strict']);

  const a = appRow(id);
  assert.equal(a.repo_backend, 'local');
  assert.equal(a.github_url, 'https://github.com/acme/AMC_two', 'github_url kept');
  assert.equal(a.last_managed_push_sha, tip);
  assert.equal(db.prepare('SELECT commit_hash FROM deployments WHERE id = ?').get(prodDep).commit_hash, g(repo, ['rev-parse', 'main~1']).trim());
  assert.equal(db.prepare('SELECT commit_hash FROM deployments WHERE id = ?').get(sbDep).commit_hash, tip);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM deployments WHERE app_id = ?').get(id).n, deploysBefore, 'nothing deployed');

  const m = db.prepare('SELECT * FROM repo_migrations WHERE app_id = ?').get(id);
  assert.equal(m.status, 'moved_from_release');
  assert.equal(m.method, 'live_release');
  assert.equal(m.import_commit, tip);
  assert.equal(m.actor_id, PA.id);
  assert.equal(m.error_code, null);
  const source = JSON.parse(m.source_json);
  assert.equal(source.envs.production.release_commit, head);
  assert.equal(source.envs.production.previous_commit_hash, head.slice(0, 8));
  assert.equal(source.envs.sandbox.release, '1700000001000-git');
  const excluded = source.excluded.filter((x) => x.env === 'production').map((x) => `${x.path}:${x.reason}`).sort();
  assert.deepEqual(excluded, ['.dockerignore:not_in_release_commit', '.env.example:env_file', '.env:not_in_release_commit', '.git:git_dir', 'Dockerfile:not_in_release_commit', 'data:not_in_release_commit']);

  const audit = db.prepare("SELECT user_id, detail FROM audit_log WHERE app_id = ? AND action = 'repo-move-from-release'").all(id);
  assert.equal(audit.length, 1);
  assert.equal(audit[0].user_id, PA.id);
  assert.equal(JSON.parse(audit[0].detail).history_dropped, true);
  assert.ok(!logLines.join('\n').includes('VALUEMARK'));
  assert.ok(!readdirSync(lg.reposRoot()).some((n) => n.startsWith('.moving-')), 'no staging left');

  const again = await move('two', { confirm: true }, { 'X-API-Key': PA.key });
  assert.equal(again.status, 409);
  assert.equal(again.body.error.code, 'NOT_ON_GITHUB');
});

test('a tracked Dockerfile is kept, and a release without .git is refused with nothing changed', async () => {
  const src = ghRepo('own', [{ ...SRC, Dockerfile: 'FROM node:24\n# mine\n' }]);
  const id = mkApp('own');
  live(id, 'production', release('own', 'production', '1700000000000-git', src), 'x');
  const r = await mv.moveFromLiveRelease(db, appRow(id), { actorId: PA.id });
  assert.equal(g(lg.repoPath('own'), ['show', 'main:Dockerfile']), 'FROM node:24\n# mine\n');
  assert.equal(r.import_commit.length, 40);

  const id2 = mkApp('nogit');
  const dir = join(ROOT, 'apps', 'nogit', 'production', 'releases', '1700000000000-git');
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'server.js'), 'x\n');
  live(id2, 'production', dir, 'x');
  await assert.rejects(mv.moveFromLiveRelease(db, appRow(id2), { actorId: PA.id }), (e) => e.code === 'RELEASE_NOT_A_GIT_CHECKOUT' && e.status === 409);
  assert.equal(appRow(id2).repo_backend, null);
  assert.equal(lg.localRepoExists('nogit'), false);
  assert.equal(db.prepare('SELECT status FROM repo_migrations WHERE app_id = ?').get(id2).status, 'failed', 'the boot failure stays visible');
  assert.equal(db.prepare("SELECT COUNT(*) n FROM audit_log WHERE app_id = ? AND action = 'repo-move-from-release-failed'").get(id2).n, 1);
});

test('only a live release is a source: another release on disk is never used', async () => {
  const src = ghRepo('nolive', [SRC]);
  const id = mkApp('nolive');
  release('nolive', 'production', '1700000000000-upload', src);
  const r = await move('nolive', { confirm: true }, { 'X-API-Key': PA.key });
  assert.equal(r.status, 409, JSON.stringify(r.body));
  assert.equal(r.body.error.code, 'NO_LIVE_RELEASE');
  assert.equal(appRow(id).repo_backend, null);

  const newer = ghRepo('nolive2', [{ ...SRC, 'server.js': 'console.log("not live")\n' }]);
  live(id, 'production', release('nolive', 'production', '1700000000001-git', src), 'x');
  release('nolive', 'production', '1700000000002-git', newer);
  assert.equal((await move('nolive', { confirm: true }, { 'X-API-Key': PA.key })).status, 200);
  assert.equal(g(lg.repoPath('nolive'), ['show', 'main:server.js']), SRC['server.js']);
});

test('platform admin only; a dashboard session needs a recent sign-in', async () => {
  const src = ghRepo('gate', [SRC]);
  const id = mkApp('gate');
  live(id, 'production', release('gate', 'production', '1700000000000-git', src), 'x');
  db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(id, OWNER.id);

  const owner = await move('gate', { confirm: true }, { 'X-API-Key': OWNER.key });
  assert.equal(owner.status, 403);
  const stale = await move('gate', { confirm: true }, { Authorization: `Bearer ${session(PA.id, 60)}` });
  assert.equal(stale.status, 401);
  assert.equal(stale.body.error.code, 'STEP_UP_REQUIRED');
  assert.equal(stale.body.error.step_up.action, 'move_repo_from_release');
  assert.equal(appRow(id).repo_backend, null);
  const fresh = await move('gate', { confirm: true }, { Authorization: `Bearer ${session(PA.id, 0)}` });
  assert.equal(fresh.status, 200, JSON.stringify(fresh.body));
  assert.equal(appRow(id).repo_backend, 'local');
});

test('the status route lists the method, import commit and source of a move', async () => {
  const r = await fetch(`${BASE}/api/github-service/repo-migration`, { headers: { 'X-API-Key': PA.key } }).then((x) => x.json());
  const row = r.apps.find((a) => a.slug === 'two');
  assert.equal(row.method, 'live_release');
  assert.equal(row.import_commit.length, 40);
  assert.equal(row.source.envs.production.release, '1700000000000-git');
  assert.ok(!r.pending.includes('two'));
});
