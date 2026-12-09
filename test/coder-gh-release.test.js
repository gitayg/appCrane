import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import { execFileSync, spawn } from 'child_process';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync, existsSync, rmSync, unlinkSync, symlinkSync, statSync, chmodSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { fileURLToPath } from 'url';
import express from 'express';
import { WORKSPACE_DOCKER_PRELUDE } from './fixtures/workspaceDockerShim.js';

// The coder on a GitHub-connected app (PAT), end to end against a real git
// smart-HTTP server that answers 401 without the token header, and a stub
// GitHub REST API for /pulls. A release must push a coder/* branch cut from the
// commit the workspace was CLONED at (not the branch tip at release time),
// authored by the person who released and committed by AppCrane, open a pull
// request into apps.branch, and start a sandbox deploy of that branch. The
// token must appear nowhere: not in the workspace's .git/config, git argv, or
// the response.
//
// Releases of one session stack: the second commits on top of the first
// branch's tip and updates its pull request. A branch that was deleted (merged)
// or rewritten starts the next one from the base. File modes and in-repo
// symlinks are released as the workspace has them.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-ghcoder-'));
process.env.DATA_DIR = ROOT;
// The release's scratch clones go here, so a run beside another one cannot
// see the other's and call them left behind.
process.env.TMPDIR = join(ROOT, 'tmp');
mkdirSync(process.env.TMPDIR);
process.env.ENCRYPTION_KEY = '7'.repeat(64);
process.env.LOG_LEVEL = 'error';
process.env.ANTHROPIC_API_KEY = 'sk-ant-test-gh-coder';
process.env.APPCRANE_GITHUB_ALLOW_HTTP_GIT = '1';
process.env.GIT_TERMINAL_PROMPT = '0';
process.env.GIT_ASKPASS = '/usr/bin/true';
delete process.env.APPCRANE_REQUIRE_VERIFY;

const REAL_FETCH = globalThis.fetch.bind(globalThis);
const REAL_GIT = execFileSync('which', ['git']).toString().trim();
const TOKEN = 'ghp_CODERGHRELEASETESTTOKEN0123456789ab';
const B64 = Buffer.from(`x-access-token:${TOKEN}`).toString('base64');
const CLEAN = { PATH: process.env.PATH, LC_ALL: 'C', GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null' };
const IDENT = {
  GIT_AUTHOR_NAME: 'fixture', GIT_AUTHOR_EMAIL: 'fixture@example.invalid',
  GIT_COMMITTER_NAME: 'fixture', GIT_COMMITTER_EMAIL: 'fixture@example.invalid',
};

// --- the "GitHub" repository -------------------------------------------------
const REPOS = join(ROOT, 'srv');
mkdirSync(join(REPOS, 'acme'), { recursive: true });
const BARE = join(REPOS, 'acme', 'widget.git');
execFileSync(REAL_GIT, ['init', '--bare', '-q', '-b', 'main', BARE]);
execFileSync(REAL_GIT, ['-C', BARE, 'config', 'http.receivepack', 'true']);
// GitHub serves any reachable commit by id; git http-backend only does when told to.
const reachableShaWants = (on) => execFileSync(REAL_GIT, ['-C', BARE, 'config', 'uploadpack.allowReachableSHA1InWant', on ? 'true' : 'false']);
reachableShaWants(true);
const bare = (...a) => execFileSync(REAL_GIT, [`--git-dir=${BARE}`, ...a], { env: { ...CLEAN, ...IDENT } }).toString().trim();
{
  const work = mkdtempSync(join(ROOT, 'seed-'));
  const g = (...a) => execFileSync(REAL_GIT, ['-C', work, ...a], { stdio: 'pipe', env: { ...CLEAN, ...IDENT } });
  execFileSync(REAL_GIT, ['init', '-q', '-b', 'main', work]);
  writeFileSync(join(work, 'package.json'), '{"name":"widget","version":"1.0.0"}\n');
  mkdirSync(join(work, 'src'));
  writeFileSync(join(work, 'src', 'a.js'), 'export const a = 1;\n');
  writeFileSync(join(work, 'src', 'old.js'), 'export const old = 1;\n');
  writeFileSync(join(work, 'run.sh'), '#!/bin/sh\necho 1\n');
  chmodSync(join(work, 'run.sh'), 0o755);
  symlinkSync('src/a.js', join(work, 'link'));
  g('add', '.');
  g('commit', '-qm', 'seed');
  g('push', '-q', BARE, 'main');
}
const SEED = bare('rev-parse', 'refs/heads/main');

const AUTH_LOG = join(ROOT, 'git-auth.jsonl');
writeFileSync(AUTH_LOG, '');
const gitServer = spawn(process.execPath, [fileURLToPath(new URL('./fixtures/git-http-auth-server.mjs', import.meta.url)), REPOS, AUTH_LOG], {
  stdio: ['ignore', 'pipe', 'inherit'],
});
const GIT_PORT = await new Promise((resolveP, reject) => {
  gitServer.once('error', reject);
  gitServer.stdout.once('data', (d) => resolveP(parseInt(String(d).trim(), 10)));
});
const REPO_URL = `http://127.0.0.1:${GIT_PORT}/acme/widget.git`;
process.env.APPCRANE_GITHUB_WEB_BASE = `http://127.0.0.1:${GIT_PORT}`;
const authSeen = () => readFileSync(AUTH_LOG, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));

// --- stub GitHub REST ----------------------------------------------------------
const prRequests = [];
let prMode = 'ok';
let prNumber = 41;
// head -> the open pull request, as GitHub keeps one open PR per head.
const openPrs = new Map();
const rest = http.createServer((req, res) => {
  let body = '';
  req.on('data', (c) => { body += c; });
  req.on('end', () => {
    prRequests.push({ method: req.method, url: req.url, auth: req.headers.authorization || null, body: body ? JSON.parse(body) : null });
    res.setHeader('Content-Type', 'application/json');
    if (req.method === 'POST' && req.url === '/repos/acme/widget/pulls') {
      if (prMode === 'fail') { res.statusCode = 500; return res.end(JSON.stringify({ message: 'stub outage' })); }
      const { head } = JSON.parse(body);
      if (openPrs.has(head)) {
        res.statusCode = 422;
        return res.end(JSON.stringify({ message: 'Validation Failed', errors: [{ message: `A pull request already exists for acme:${head}.` }] }));
      }
      prNumber += 1;
      const pr = { number: prNumber, html_url: `https://github.example.invalid/acme/widget/pull/${prNumber}` };
      openPrs.set(head, pr);
      res.statusCode = 201;
      return res.end(JSON.stringify(pr));
    }
    const list = /^\/repos\/acme\/widget\/pulls\?head=acme:([^&]+)&state=open$/.exec(req.url);
    if (req.method === 'GET' && list) {
      const pr = openPrs.get(decodeURIComponent(list[1]));
      return res.end(JSON.stringify(pr ? [pr] : []));
    }
    res.statusCode = 404;
    res.end(JSON.stringify({ message: 'Not Found' }));
  });
});
await new Promise((r) => rest.listen(0, '127.0.0.1', r));
process.env.APPCRANE_GITHUB_API_BASE = `http://127.0.0.1:${rest.address().port}`;

// --- shims: git (argv log), docker (coder container + helpers), claude (never) --
const SHIM = join(ROOT, 'bin');
mkdirSync(SHIM, { recursive: true });
const GIT_LOG = join(ROOT, 'git-argv.log');
writeFileSync(GIT_LOG, '');
writeFileSync(join(SHIM, 'git'), `#!/bin/sh
{ for a in "$@"; do printf '%s\\037' "$a"; done; printf '\\n'; } >> "${GIT_LOG}"
exec "${REAL_GIT}" "$@"
`, { mode: 0o755 });
const STUDIO_VERSION = /STUDIO_IMAGE_VERSION = '(\d+)'/
  .exec(readFileSync(new URL('../server/services/appstudio/generator.js', import.meta.url), 'utf8'))?.[1];
// Present: `docker inspect` says the coder container is gone.
const VANISHED = join(ROOT, 'container-vanished');
writeFileSync(join(SHIM, 'docker'), `#!/bin/sh
${WORKSPACE_DOCKER_PRELUDE}
case "$1" in
  image)   echo ${STUDIO_VERSION}; exit 0 ;;
  inspect) [ -f "${VANISHED}" ] && exit 1; echo true; exit 0 ;;
  run)     echo 0123456789abcdef0123456789abcdef; exit 0 ;;
  rm|stop) exit 0 ;;
  ps)      exit 0 ;;
  network) echo 'false|10.99.0.0/24'; exit 0 ;;
esac
echo "docker shim: refusing '$1'" >&2
exit 1
`, { mode: 0o755 });
writeFileSync(join(SHIM, 'claude'), '#!/bin/sh\necho "claude disabled in this test" >&2\nexit 1\n', { mode: 0o755 });
process.env.PATH = `${SHIM}:${process.env.PATH}`;

const { initDb, getDb } = await import('../server/db.js');
initDb();
// The docker shim answers `docker info` with no runtime list; pin runc so starts do not
// stop at the built-in gVisor default.
getDb().prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('container_runtime_default', 'runc')").run();
const db = getDb();
const { hashApiKey, encrypt } = await import('../server/services/encryption.js');
const { errorHandler } = await import('../server/utils/errors.js');
const appContainer = await import('../server/services/builder/appContainer.js');
const { evaluatePush } = await import('../server/services/deployTrigger.js');
const coderRoutes = (await import('../server/routes/coder.js')).default;

const ADMIN_KEY = 'ghcoder-admin-key';
const adminId = db.prepare(
  "INSERT INTO users (name,email,username,role,api_key_hash,active,kind) VALUES ('Ada Admin','ada@example.invalid','ada','platform_admin',?,1,'human')",
).run(hashApiKey(ADMIN_KEY)).lastInsertRowid;
const NOMAIL_KEY = 'ghcoder-nomail-key';
const nomailId = db.prepare(
  "INSERT INTO users (name,email,username,role,api_key_hash,active,kind) VALUES ('Bob Builder',NULL,'bob','platform_admin',?,1,'human')",
).run(hashApiKey(NOMAIL_KEY)).lastInsertRowid;

let slot = 930;
function insertApp(slug, cols) {
  const all = { name: slug, slug, slot: slot++, source_type: 'github', github_url: REPO_URL, branch: 'main', ...cols };
  const keys = Object.keys(all);
  db.prepare(`INSERT INTO apps (${keys.join(',')}) VALUES (${keys.map(() => '?').join(',')})`).run(...keys.map((k) => all[k]));
  return db.prepare('SELECT * FROM apps WHERE slug = ?').get(slug);
}
const SLUG = 'ghcode';
const app = insertApp(SLUG, { github_token_encrypted: encrypt(TOKEN) });
const noTok = insertApp('ghnotok', {});
const inst = insertApp('ghinst', { github_token_encrypted: encrypt(TOKEN) });
db.prepare("INSERT INTO app_github_installations (app_id, slug, installation_id, repo_full_name) VALUES (?, ?, 4242, 'acme/widget')")
  .run(inst.id, inst.slug);

const api = express();
api.use(express.json());
api.use('/api/coder', coderRoutes);
api.use(errorHandler);
const server = api.listen(0);
await new Promise((r) => server.once('listening', r));
const BASE = `http://127.0.0.1:${server.address().port}`;

after(async () => {
  for (const s of [SLUG]) { try { appContainer.evict(s, 'test'); } catch (_) {} }
  try { (await import('../server/services/healthChecker.js')).stopHealthChecker(); } catch (_) {}
  server.closeAllConnections?.(); server.close(); rest.close();
  gitServer.kill('SIGTERM');
  try { rmSync(ROOT, { recursive: true, force: true }); } catch (_) {}
});

const call = (method, path, body, key = ADMIN_KEY) => REAL_FETCH(`${BASE}${path}`, {
  method,
  headers: { 'X-API-Key': key, 'Content-Type': 'application/json' },
  ...(body ? { body: JSON.stringify(body) } : {}),
});
const json = async (r) => { const text = await r.text(); return { status: r.status, text, body: JSON.parse(text) }; };
const argvText = () => readFileSync(GIT_LOG, 'utf8');
const newestSession = (slug) => db.prepare('SELECT * FROM coder_sessions WHERE app_slug = ? ORDER BY created_at DESC, rowid DESC LIMIT 1').get(slug);
function assertNoToken(where, ...texts) {
  for (const t of [argvText(), ...texts]) {
    assert.ok(!t.includes(TOKEN) && !t.includes(B64), `${where}: the token leaked`);
  }
}
const scratchDirs = () => readdirSync(tmpdir()).filter((n) => n.startsWith('appcrane-coder-release-'));
const showCommit = (ref, fmt) => bare('log', '-1', `--format=${fmt}`, ref);
const modeOf = (ref, path) => bare('ls-tree', ref, '--', path).split(/\s+/)[0];
const savedBundles = () => (existsSync(appContainer.savedWorkDirFor(SLUG))
  ? readdirSync(appContainer.savedWorkDirFor(SLUG)).filter((n) => n.endsWith('.bundle')) : []);
const wsGit = (dir, ...a) => execFileSync(REAL_GIT, ['-C', dir, ...a], { env: CLEAN }).toString().trim();
// Deployments the route's release watch follows (releaseWatch.js).
const watched = [];
const release = async (paths, message, key = ADMIN_KEY) => {
  const r = await json(await call('POST', `/api/coder/${SLUG}/session/${session.id}/release`, { paths, message }, key));
  if (r.body?.deployment_id) watched.push(r.body.deployment_id);
  return r;
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// The deploys these releases start die at "no Docker" in the background, and
// the release watch then hands the failure to the coder (a turn: the session
// is 'active' until the claude shim exits). The next release must meet
// neither a deploy in flight nor a running turn.
async function settle() {
  for (let i = 0; i < 200; i++) {
    const inflight = db.prepare("SELECT COUNT(*) n FROM deployments WHERE status IN ('pending','building','deploying')").get().n;
    const unheard = watched.filter((id) => !db.prepare('SELECT 1 FROM coder_session_messages WHERE content LIKE ?').get(`Deploy #${id} %`));
    const busy = session && !['idle', 'paused'].includes(db.prepare('SELECT status FROM coder_sessions WHERE id = ?').get(session.id)?.status);
    if (!inflight && !unheard.length && !busy) return;
    await sleep(50);
  }
  throw new Error('the background deploys and their release watch did not settle');
}
const freshApp = () => db.prepare('SELECT * FROM apps WHERE id = ?').get(app.id);
const adminUser = () => db.prepare('SELECT * FROM users WHERE id = ?').get(adminId);
const noopDeps = (over = {}) => ({
  deployApp: async () => {},
  getPortsForSlot: () => ({ sandbox: 1, production: 2 }),
  assertNoInflightDeploy: () => {},
  refuseDeployForMemory: async () => {},
  openPullRequest: async () => ({ number: 7, html_url: 'https://github.example.invalid/acme/widget/pull/7', reused: false }),
  ...over,
});

let session;
let ws;
let branchN;
let savedTs;
let savedStart;
let bobSaved;

test('session start clones the GitHub repo with the token in git env only', async () => {
  const { status, body } = await json(await call('POST', `/api/coder/${SLUG}/session`));
  assert.equal(status, 201, JSON.stringify(body));
  session = newestSession(SLUG);
  ws = session.workspace_dir;
  assert.ok(existsSync(join(ws, 'src', 'a.js')), 'workspace was not cloned');

  const config = readFileSync(join(ws, '.git', 'config'), 'utf8');
  assert.match(config, new RegExp(`url = ${REPO_URL.replace(/[.]/g, '\\.')}`), config);
  assertNoToken('workspace clone', config);
  assert.equal(execFileSync(REAL_GIT, ['-C', ws, 'rev-parse', 'refs/remotes/origin/main'], { env: CLEAN }).toString().trim(), SEED);
  assert.equal(appContainer.workspaceBaseCommit(SLUG, ws), SEED);
  assert.ok(authSeen().some((c) => c.auth === `Basic ${B64}` && /git-upload-pack/.test(c.url)), 'clone did not authenticate');
  branchN = (n) => `coder/${SLUG}-${session.id}-${n}`;

  const intro = db.prepare("SELECT content FROM coder_session_messages WHERE session_id = ? AND role = 'assistant' ORDER BY id LIMIT 1").get(session.id).content;
  assert.match(intro, /lives in the app's GitHub repository/);
  assert.match(intro, /opens a pull request/);
  assert.match(intro, /Production changes only when the pull request is merged/);
  assert.doesNotMatch(intro, /Crane-hosted/);
});

test('release: a coder/* branch from the clone base, a pull request, and a sandbox deploy of that branch', async () => {
  // GitHub moves on after the workspace was cloned; the PR branch must still
  // be cut from what the coder actually started from.
  const moved = bare('commit-tree', 'main^{tree}', '-p', 'main', '-m', 'someone else');
  bare('update-ref', 'refs/heads/main', moved);

  const scratchBefore = new Set(scratchDirs());
  writeFileSync(join(ws, 'src', 'a.js'), 'export const a = 2;\n');
  writeFileSync(join(ws, 'NEW.md'), '# new\n');
  unlinkSync(join(ws, 'src', 'old.js'));
  const files = (await json(await call('GET', `/api/coder/${SLUG}/session/${session.id}/changes`))).body.files;
  assert.deepEqual(files.map((f) => `${f.status}:${f.path}`).sort(), ['added:NEW.md', 'deleted:src/old.js', 'modified:src/a.js']);

  const { status, text, body } = await json(await call('POST', `/api/coder/${SLUG}/session/${session.id}/release`, {
    paths: ['src/a.js', 'NEW.md', 'src/old.js'], message: 'tweak a',
  }));
  assert.equal(status, 200, text);
  const branch = `coder/${SLUG}-${session.id}-1`;
  assert.equal(body.kind, 'pull_request');
  assert.equal(body.branch, branch);
  assert.equal(body.base_sha, SEED);
  assert.deepEqual(body.released, ['src/a.js', 'NEW.md']);
  assert.deepEqual(body.deleted, ['src/old.js']);
  assert.equal(body.errors, undefined, JSON.stringify(body.errors));

  // On the remote: the branch, parented on the clone base, with the release's tree.
  assert.equal(bare('rev-parse', `refs/heads/${branch}`), body.commit_sha);
  assert.equal(bare('rev-parse', `${branch}^`), SEED, 'branch not cut from the workspace base commit');
  assert.equal(bare('rev-parse', 'refs/heads/main'), moved, 'apps.branch was touched');
  assert.deepEqual(bare('ls-tree', '-r', '--name-only', branch).split('\n').sort(), ['NEW.md', 'link', 'package.json', 'run.sh', 'src/a.js']);
  assert.equal(body.stacked, false);
  assert.equal(bare('show', `${branch}:src/a.js`), 'export const a = 2;');
  assert.equal(showCommit(branch, '%an <%ae>'), 'Ada Admin <ada@example.invalid>');
  assert.equal(showCommit(branch, '%cn <%ce>'), 'AppCrane <noreply@appcrane.invalid>');
  assert.equal(showCommit(branch, '%s'), 'coder: tweak a');
  assert.ok(authSeen().some((c) => c.auth === `Basic ${B64}` && /git-receive-pack/.test(c.url)), 'push did not authenticate');

  // The pull request the stub received.
  const pr = prRequests.filter((r) => r.method === 'POST').pop();
  assert.equal(pr.url, '/repos/acme/widget/pulls');
  assert.equal(pr.auth, `token ${TOKEN}`);
  assert.equal(pr.body.head, branch);
  assert.equal(pr.body.base, 'main');
  assert.equal(pr.body.title, 'coder: tweak a');
  assert.match(pr.body.body, /Production changes only when this pull request is merged/);
  assert.match(pr.body.body, new RegExp(SEED));
  assert.equal(body.pr_number, prNumber);
  assert.equal(body.pr_url, `https://github.example.invalid/acme/widget/pull/${prNumber}`);

  // The sandbox deployment of that branch, and the release record.
  const dep = db.prepare('SELECT * FROM deployments WHERE id = ?').get(body.deployment_id);
  assert.equal(dep.env, 'sandbox');
  assert.equal(dep.git_ref, branch);
  assert.equal(dep.commit_hash, body.commit_sha);
  assert.equal(dep.app_id, app.id);
  const rec = db.prepare('SELECT * FROM coder_github_releases WHERE commit_sha = ?').get(body.commit_sha);
  assert.equal(rec.branch, branch);
  assert.equal(rec.base_sha, SEED);
  assert.equal(rec.pr_number, prNumber);
  assert.equal(rec.deployment_id, body.deployment_id);
  assert.equal(rec.released_by, adminId);

  // The released paths stop being offered.
  const after = (await json(await call('GET', `/api/coder/${SLUG}/session/${session.id}/changes`))).body.files;
  assert.deepEqual(after, []);

  assertNoToken('release', text, readFileSync(join(ws, '.git', 'config'), 'utf8'));
  assert.deepEqual(scratchDirs().filter((n) => !scratchBefore.has(n)), [], 'the scratch clone was left behind');
});

test('a second release in the same session goes on top of the first branch and updates its pull request', async () => {
  await settle();
  const first = bare('rev-parse', `refs/heads/${branchN(1)}`);
  const pr1 = openPrs.get(branchN(1));
  writeFileSync(join(ws, 'src', 'a.js'), 'export const a = 3;\n');
  const r = await release(['src/a.js'], 'again');
  assert.equal(r.status, 200, r.text);
  assert.equal(r.body.branch, branchN(1));
  assert.equal(r.body.stacked, true);
  assert.equal(r.body.errors, undefined, JSON.stringify(r.body.errors));
  assert.equal(r.body.pr_reused, true);
  assert.equal(r.body.pr_number, pr1.number);
  assert.equal(r.body.base_sha, SEED);

  assert.equal(bare('rev-parse', `refs/heads/${branchN(1)}`), r.body.commit_sha);
  assert.equal(bare('rev-parse', `${branchN(1)}^`), first, 'not committed on top of the first release');
  assert.equal(bare('show', `${branchN(1)}:src/a.js`), 'export const a = 3;');
  assert.equal(bare('show', `${branchN(1)}:NEW.md`), '# new', 'the first release is not in the preview any more');
  assert.equal(bare('for-each-ref', '--format=%(refname)', `refs/heads/${branchN(2)}`), '', 'a second branch was opened');
  assert.ok(prRequests.some((q) => q.method === 'GET' && q.url === `/repos/acme/widget/pulls?head=acme:${branchN(1)}&state=open`));

  const dep = db.prepare('SELECT * FROM deployments WHERE id = ?').get(r.body.deployment_id);
  assert.equal(dep.git_ref, branchN(1));
  assert.equal(dep.commit_hash, r.body.commit_sha);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM coder_github_releases WHERE branch = ?').get(branchN(1)).n, 2);
  assertNoToken('stacked release', r.text);
});

test('modes: executables, symlinks and plain files are released as the workspace has them; a link out of the repo is refused', async () => {
  await settle();
  const tip = bare('rev-parse', `refs/heads/${branchN(1)}`);
  symlinkSync('../../outside', join(ws, 'escape'));
  const listed = (await json(await call('GET', `/api/coder/${SLUG}/session/${session.id}/changes`))).body.files.map((f) => `${f.status}:${f.path}`);
  assert.ok(listed.includes('added:escape'), JSON.stringify(listed));
  const refused = await release(['escape'], 'escape');
  assert.equal(refused.status, 400, refused.text);
  assert.match(refused.body.error.message, /outside the repository/);
  assert.equal(bare('rev-parse', `refs/heads/${branchN(1)}`), tip, 'something was pushed');
  unlinkSync(join(ws, 'escape'));

  // cloneWorkspace's chmod -R 777 made every file executable on disk; the
  // index, not the disk, decides for a tracked file.
  assert.ok(statSync(join(ws, 'package.json')).mode & 0o111, 'fixture: package.json is not 777 on disk');
  writeFileSync(join(ws, 'package.json'), '{"name":"widget","version":"1.0.1"}\n');
  writeFileSync(join(ws, 'run.sh'), '#!/bin/sh\necho 2\n');
  writeFileSync(join(ws, 'tool.sh'), '#!/bin/sh\necho tool\n', { mode: 0o755 });
  writeFileSync(join(ws, 'plain.txt'), 'plain\n', { mode: 0o644 });
  symlinkSync('NEW.md', join(ws, 'docs-link'));
  const r = await release(['package.json', 'run.sh', 'tool.sh', 'plain.txt', 'docs-link'], 'modes');
  assert.equal(r.status, 200, r.text);
  assert.equal(r.body.branch, branchN(1));
  const b = branchN(1);
  assert.equal(modeOf(b, 'run.sh'), '100755');
  assert.equal(modeOf(b, 'tool.sh'), '100755');
  assert.equal(modeOf(b, 'package.json'), '100644');
  assert.equal(modeOf(b, 'plain.txt'), '100644');
  assert.equal(modeOf(b, 'docs-link'), '120000');
  assert.equal(bare('cat-file', 'blob', `${b}:docs-link`), 'NEW.md');
  assert.equal(modeOf(b, 'link'), '120000', 'an untouched symlink changed');
  assert.equal(bare('show', `${b}:run.sh`), '#!/bin/sh\necho 2');
});

test('a branch deleted after a merge starts the next branch from the base; a PR failure after the push still reports it', async () => {
  await settle();
  bare('update-ref', '-d', `refs/heads/${branchN(1)}`);
  openPrs.delete(branchN(1));
  writeFileSync(join(ws, 'src', 'a.js'), 'export const a = 4;\n');
  // And from a server that will not serve the base by id: the branch is deepened instead.
  prMode = 'fail';
  reachableShaWants(false);
  let r;
  try {
    r = await release(['src/a.js'], 'after merge', NOMAIL_KEY);
  } finally {
    prMode = 'ok';
    reachableShaWants(true);
  }
  assert.equal(r.status, 200, r.text);
  assert.equal(r.body.branch, branchN(2));
  assert.equal(r.body.stacked, false);
  assert.equal(r.body.pr_number, null);
  assert.equal(r.body.errors?.[0]?.step, 'pull_request', JSON.stringify(r.body));
  assert.match(r.body.errors[0].message, new RegExp(`${branchN(2).replace(/[.]/g, '\\.')} was pushed`));
  assert.equal(bare('rev-parse', `refs/heads/${branchN(2)}`), r.body.commit_sha);
  assert.equal(bare('rev-parse', `${branchN(2)}^`), SEED);
  assert.ok(!bare('ls-tree', '--name-only', branchN(2)).split('\n').includes('NEW.md'), 'the new branch carries the merged releases');
  assert.equal(showCommit(branchN(2), '%an <%ae>'), 'Bob Builder <bob@users.noreply.invalid>');
  assertNoToken('pr failure', r.text);
});

test('a branch rewritten on GitHub is left alone and the next branch starts from the base', async () => {
  await settle();
  const rewritten = bare('commit-tree', `${SEED}^{tree}`, '-p', SEED, '-m', 'force-pushed by someone');
  bare('update-ref', `refs/heads/${branchN(2)}`, rewritten);
  writeFileSync(join(ws, 'src', 'a.js'), 'export const a = 5;\n');
  const r = await release(['src/a.js'], 'after rewrite');
  assert.equal(r.status, 200, r.text);
  assert.equal(r.body.branch, branchN(3));
  assert.equal(r.body.stacked, false);
  assert.equal(bare('rev-parse', `${branchN(3)}^`), SEED);
  assert.equal(bare('rev-parse', `refs/heads/${branchN(2)}`), rewritten, 'the rewritten branch was touched');
});

test('the release writes git_ref itself and hands deployApp the branch as { ref }', async () => {
  await settle();
  const { releaseToPullRequest } = await import('../server/services/builder/githubRelease.js');
  const calls = [];
  const deps = noopDeps({ deployApp: async (...args) => { calls.push(args); } });
  const out = await releaseToPullRequest({
    app: freshApp(), session, user: adminUser(),
    files: [{ path: 'src/b.js', content: 'export const b = 1;\n' }], deletions: [], message: 'coder: direct', deps,
  });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(out.branch, branchN(3));
  assert.equal(out.stacked, true);
  assert.equal(db.prepare('SELECT git_ref FROM deployments WHERE id = ?').get(out.deployment_id).git_ref, out.branch);
  assert.equal(calls.length, 1);
  assert.equal(calls[0][0], out.deployment_id);
  assert.equal(calls[0][2], 'sandbox');
  assert.deepEqual(calls[0][4], { ref: out.branch });
  db.prepare("UPDATE deployments SET status = 'failed' WHERE id = ?").run(out.deployment_id);
});

test('a release the server has no memory for is pushed, but no deployment is inserted and deployApp is not called', async () => {
  await settle();
  const { releaseToPullRequest } = await import('../server/services/builder/githubRelease.js');
  const { AppError } = await import('../server/utils/errors.js');
  const seen = [];
  const deployed = [];
  const before = db.prepare('SELECT COUNT(*) n FROM deployments').get().n;
  const out = await releaseToPullRequest({
    app: freshApp(), session, user: adminUser(),
    files: [{ path: 'src/c.js', content: 'export const c = 1;\n' }], deletions: [], message: 'coder: no memory',
    deps: noopDeps({
      deployApp: async (...a) => { deployed.push(a); },
      refuseDeployForMemory: async (ctx) => { seen.push(ctx); throw new AppError('no memory for this deploy', 503, 'MEMORY_REFUSED'); },
    }),
  });
  assert.equal(seen.length, 1);
  assert.equal(seen[0].env, 'sandbox');
  assert.equal(seen[0].app.id, app.id);
  assert.equal(seen[0].userId, adminId);
  assert.equal(out.deployment_id, null);
  assert.deepEqual(out.errors.map((e) => `${e.step}:${e.code}`), ['sandbox_deploy:MEMORY_REFUSED']);
  assert.equal(deployed.length, 0);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM deployments').get().n, before);
  assert.equal(bare('rev-parse', `refs/heads/${out.branch}`), out.commit_sha, 'the branch was not pushed');
});

test('two releases of one session at the same moment: the second is refused with 409 and the first lands', async () => {
  await settle();
  const tip = bare('rev-parse', `refs/heads/${branchN(3)}`);
  writeFileSync(join(ws, 'RACE.md'), 'race\n');
  const go = () => call('POST', `/api/coder/${SLUG}/session/${session.id}/release`, { paths: ['RACE.md'], message: 'race' }).then(json);
  const [a, c] = await Promise.all([go(), go()]);
  const ok = [a, c].filter((r) => r.status === 200);
  const busy = [a, c].filter((r) => r.status === 409);
  assert.equal(ok.length, 1, `${a.status} ${a.text} | ${c.status} ${c.text}`);
  assert.equal(busy.length, 1, `${a.status} ${a.text} | ${c.status} ${c.text}`);
  assert.equal(busy[0].body.error.code, 'RELEASE_IN_PROGRESS');
  assert.match(busy[0].body.error.message, /A release of this session is already in progress/);
  watched.push(ok[0].body.deployment_id);
  assert.equal(ok[0].body.branch, branchN(3));
  assert.equal(bare('rev-parse', `${branchN(3)}^`), tip);
  // The lock is released when the first answers: the next release goes through.
  await settle();
  writeFileSync(join(ws, 'RACE.md'), 'race 2\n');
  const again = await release(['RACE.md'], 'race 2');
  assert.equal(again.status, 200, again.text);
  assert.equal(again.body.branch, branchN(3));
});

test('two first releases of one session racing past the route: neither steps over the branch the other created', async () => {
  await settle();
  const { releaseToPullRequest } = await import('../server/services/builder/githubRelease.js');
  const sid = 'race-direct-1';
  const s = { ...session, id: sid };
  const go = (path) => releaseToPullRequest({
    app: freshApp(), session: s, user: adminUser(), files: [{ path, content: `${path}\n` }], deletions: [], message: `coder: ${path}`, deps: noopDeps(),
  });
  const results = await Promise.allSettled([go('race-a.txt'), go('race-b.txt')]);
  const heads = bare('for-each-ref', '--format=%(refname)', `refs/heads/coder/${SLUG}-${sid}-*`);
  assert.equal(heads, `refs/heads/coder/${SLUG}-${sid}-1`, `branches: ${heads}; ${JSON.stringify(results.map((r) => r.value?.branch || r.reason?.code))}`);
  for (const r of results) {
    if (r.status === 'fulfilled') assert.equal(r.value.branch, `coder/${SLUG}-${sid}-1`);
    else { assert.equal(r.reason.status, 409, r.reason.message); assert.equal(r.reason.code, 'RELEASE_IN_PROGRESS'); }
  }
  assert.ok(results.some((r) => r.status === 'fulfilled'));
  const rows = db.prepare('SELECT branch, deployment_id FROM coder_github_releases WHERE session_id = ?').all(sid);
  for (const r of rows) db.prepare("UPDATE deployments SET status = 'failed' WHERE id = ?").run(r.deployment_id);
  assert.deepEqual([...new Set(rows.map((r) => r.branch))], [`coder/${SLUG}-${sid}-1`]);
});

test('a coder branch someone else left on GitHub is stepped over: the release takes the next number', async () => {
  await settle();
  const { releaseToPullRequest } = await import('../server/services/builder/githubRelease.js');
  const sid = 'foreign-1';
  const stale = `coder/${SLUG}-${sid}-1`;
  const foreign = bare('commit-tree', `${SEED}^{tree}`, '-p', SEED, '-m', 'left by someone else');
  bare('update-ref', `refs/heads/${stale}`, foreign);
  const out = await releaseToPullRequest({
    app: freshApp(), session: { ...session, id: sid }, user: adminUser(),
    files: [{ path: 'foreign.txt', content: 'f\n' }], deletions: [], message: 'coder: foreign', deps: noopDeps(),
  });
  db.prepare("UPDATE deployments SET status = 'failed' WHERE id = ?").run(out.deployment_id);
  assert.equal(out.branch, `coder/${SLUG}-${sid}-2`);
  assert.equal(out.stacked, false);
  assert.equal(bare('rev-parse', `refs/heads/${stale}`), foreign, 'the foreign branch was touched');
  assert.equal(bare('rev-parse', `${out.branch}^`), SEED);
});

test('a symlink that chains through another workspace symlink, or points into .git, is refused before anything is pushed', async () => {
  await settle();
  const refsBefore = bare('for-each-ref', '--format=%(refname) %(objectname)');
  symlinkSync('src', join(ws, 'hopdir'));
  symlinkSync('hopdir/a.js', join(ws, 'chain'));
  symlinkSync('.git/config', join(ws, 'gitcfg'));
  try {
    const chained = await release(['chain'], 'chain');
    assert.equal(chained.status, 400, chained.text);
    assert.match(chained.body.error.message, /"hopdir", itself a symlink/);
    const intoGit = await release(['gitcfg'], 'gitcfg');
    assert.equal(intoGit.status, 400, intoGit.text);
    assert.match(intoGit.body.error.message, /points into \.git/);
  } finally {
    for (const n of ['hopdir', 'chain', 'gitcfg']) unlinkSync(join(ws, n));
  }
  const { releaseToPullRequest } = await import('../server/services/builder/githubRelease.js');
  await assert.rejects(releaseToPullRequest({
    app: freshApp(), session, user: adminUser(), deletions: [], message: 'coder: direct link', deps: noopDeps(),
    files: [{ path: 'direct-link', content: Buffer.from('../../etc/passwd').toString('base64'), encoding: 'base64', mode: '120000' }],
  }), (err) => {
    assert.equal(err.code, 'RELEASE_REFUSED');
    assert.match(err.message, /'\.\.'/);
    return true;
  });
  assert.equal(bare('for-each-ref', '--format=%(refname) %(objectname)'), refsBefore, 'a refused link reached GitHub');
});

test('guards: a deploy in flight, a database restore, and a .env file', async () => {
  await settle();
  const { releaseToPullRequest } = await import('../server/services/builder/githubRelease.js');
  const { assertNoInflightDeploy } = await import('../server/services/deployer.js');
  const { runWithAppStopped } = await import('../server/services/managedDbRestoreGuard.js');
  const go = (path, deps) => releaseToPullRequest({
    app: freshApp(), session, user: adminUser(), files: [{ path, content: `${path}\n` }], deletions: [], message: `coder: ${path}`, deps,
  });

  const inflight = db.prepare("INSERT INTO deployments (app_id, env, status, started_at) VALUES (?, 'sandbox', 'building', datetime('now'))").run(app.id).lastInsertRowid;
  const busy = await go('src/d.js', noopDeps({ assertNoInflightDeploy }));
  assert.deepEqual(busy.errors?.map((e) => `${e.step}:${e.code}`), ['sandbox_deploy:DEPLOY_IN_PROGRESS'], JSON.stringify(busy));
  assert.equal(busy.deployment_id, null);
  db.prepare("UPDATE deployments SET status = 'failed' WHERE id = ?").run(inflight);

  const { result: restoring } = await runWithAppStopped({ app: freshApp(), envs: ['sandbox'], keepRunning: true }, () => go('src/e.js', noopDeps()));
  assert.deepEqual(restoring.errors?.map((e) => `${e.step}:${e.code}`), ['sandbox_deploy:RESTORE_IN_PROGRESS'], JSON.stringify(restoring));
  assert.equal(restoring.deployment_id, null);

  const refsBefore = bare('for-each-ref', '--format=%(refname) %(objectname)');
  await assert.rejects(go('web/.env', noopDeps()), (err) => {
    assert.equal(err.code, 'ENV_FILE_IN_PUSH');
    assert.match(err.message, /lives in its GitHub repository/);
    assert.doesNotMatch(err.message, /hosted on AppCrane/);
    return true;
  });
  assert.equal(bare('for-each-ref', '--format=%(refname) %(objectname)'), refsBefore, 'a .env release reached GitHub');
});

test('guards: the token never leaves githubHostGit errors, github_url userinfo is stripped, the base record names its workspace', async () => {
  const gh = await import('../server/services/builder/githubRelease.js');
  // The token is this call's argument on purpose; the argv log is put back so
  // later tests still prove AppCrane never puts it there.
  const argvBefore = argvText();
  await assert.rejects(gh.githubHostGit(BARE, ['cat-file', '-t', TOKEN], { url: REPO_URL, token: TOKEN }), (err) => {
    assert.ok(!err.message.includes(TOKEN) && !String(err.stderr).includes(TOKEN), err.message);
    assert.match(err.message, /\[redacted\]/);
    return true;
  });
  writeFileSync(GIT_LOG, argvBefore);
  const withUser = REPO_URL.replace('http://', `http://x-access-token:${TOKEN}@`);
  const clean = gh.cleanGithubRepo({ slug: SLUG, github_url: `${withUser}?x=1#frag` });
  assert.equal(clean.url, REPO_URL);
  assert.equal(clean.owner, 'acme');
  assert.equal(clean.repo, 'widget');
  assert.equal(appContainer.workspaceBaseCommit(SLUG, ws), SEED);
  assert.equal(appContainer.workspaceBaseCommit(SLUG, join(ROOT, 'some-other-workspace')), null);
});

test('evict saves unreleased work as a bundle (no push) and the next workspace has it as agent/saved-<ts>', async () => {
  await settle();
  writeFileSync(join(ws, 'WIP.txt'), 'not released\n');
  const refsBefore = bare('for-each-ref', '--format=%(refname)');
  appContainer.evict(SLUG, 'idle');
  assert.equal(bare('for-each-ref', '--format=%(refname)'), refsBefore, 'eviction pushed to GitHub');
  const saved = savedBundles();
  assert.equal(saved.length, 1, `saved: ${saved}`);
  assert.ok(!existsSync(ws), 'workspace not wiped');
  assert.equal(appContainer.workspaceBaseCommit(SLUG), null, 'the base record outlived its workspace');

  // The restart sweep must keep the saved work.
  appContainer.recoverOrphans();
  assert.deepEqual(readdirSync(appContainer.savedWorkDirFor(SLUG)).filter((n) => n.endsWith('.bundle')), saved);

  const { status, body } = await json(await call('POST', `/api/coder/${SLUG}/session`));
  assert.equal(status, 201, JSON.stringify(body));
  const ws2 = newestSession(SLUG).workspace_dir;
  const ts = /^(\d+)-/.exec(saved[0])[1];
  const g = (...a) => execFileSync(REAL_GIT, ['-C', ws2, ...a], { env: CLEAN }).toString().trim();
  assert.equal(g('show', `agent/saved-${ts}:WIP.txt`), 'not released');
  // The new workspace starts from GitHub's current tip, not the old base.
  assert.equal(appContainer.workspaceBaseCommit(SLUG, ws2), bare('rev-parse', 'refs/heads/main'));
  assertNoToken('saved work', readFileSync(join(ws2, '.git', 'config'), 'utf8'));
  // The workspace holds it now, so the bundle is gone.
  assert.deepEqual(savedBundles(), [], 'an imported bundle was kept');
  savedTs = ts;
  savedStart = body;
});

test('the next session of the same user has the saved work back as uncommitted changes, and the start says so', async () => {
  const s = newestSession(SLUG);
  assert.equal(savedStart.restored_work?.restored, true, JSON.stringify(savedStart.restored_work));
  assert.equal(savedStart.restored_work.branch, `agent/saved-${savedTs}`);
  assert.ok(savedStart.restored_work.files >= 1, JSON.stringify(savedStart.restored_work));
  const ws2 = s.workspace_dir;
  assert.equal(readFileSync(join(ws2, 'WIP.txt'), 'utf8'), 'not released\n');
  // Not committed: HEAD is GitHub's tip and the index holds nothing.
  assert.equal(wsGit(ws2, 'rev-parse', 'HEAD'), bare('rev-parse', 'refs/heads/main'));
  assert.equal(wsGit(ws2, 'diff', '--cached', '--name-only'), '');
  const { status, body } = await json(await call('GET', `/api/coder/${SLUG}/session/${s.id}/changes`));
  assert.equal(status, 200, JSON.stringify(body));
  assert.deepEqual(body.files.filter((f) => f.path === 'WIP.txt').map((f) => f.status), ['added']);
  assert.equal(body.files.length, savedStart.restored_work.files, JSON.stringify(body.files.map((f) => f.path)));
});

test('a saved bundle of another user\'s session is not imported into this user\'s workspace, either way round', async () => {
  assert.ok(appContainer.getContainer(SLUG)?.ready, 'fixture: no live container');
  // The admin's workspace (WIP.txt restored, agent/saved-<ts> imported) is saved for the admin.
  appContainer.evict(SLUG, 'idle');
  const adminBundles = savedBundles();
  assert.equal(adminBundles.length, 1, `fixture: ${adminBundles}`);

  // Bob starts the coder next: none of the admin's saved work comes into his workspace.
  const bobSession = `sess-bob-${Date.now()}`;
  db.prepare("INSERT INTO coder_sessions (id, app_slug, user_id, branch_name, status) VALUES (?,?,?,?, 'paused')")
    .run(bobSession, SLUG, nomailId, `builder/${SLUG}`);
  let bobRestored;
  const bob = await appContainer.getOrCreate(freshApp(), null, { userId: nomailId, restore: true, onRestore: (r) => { bobRestored = r; } });
  assert.equal(bobRestored, null, JSON.stringify(bobRestored));
  assert.equal(wsGit(bob.workspaceDir, 'for-each-ref', '--format=%(refname)', 'refs/heads/agent/'), '', 'the admin\'s saved work was imported into Bob\'s workspace');
  assert.equal(existsSync(join(bob.workspaceDir, 'WIP.txt')), false);
  assert.deepEqual(savedBundles(), adminBundles, 'Bob\'s start consumed the admin\'s bundle');
  writeFileSync(join(bob.workspaceDir, 'BOB.txt'), 'bob only\n');
  appContainer.preserveThenEvict(SLUG, { id: bobSession, user_id: nomailId }, 'test');
  assert.ok(savedBundles().some((n) => n.endsWith(`-${bobSession}.bundle`)), `fixture: no bundle for Bob: ${savedBundles()}`);

  // The admin starts again: their own work comes back, Bob's does not, not even as a branch.
  const { status, body } = await json(await call('POST', `/api/coder/${SLUG}/session`));
  assert.equal(status, 201, JSON.stringify(body));
  assert.equal(body.restored_work?.restored, true, JSON.stringify(body.restored_work));
  const ws3 = newestSession(SLUG).workspace_dir;
  assert.equal(readFileSync(join(ws3, 'WIP.txt'), 'utf8'), 'not released\n');
  assert.equal(existsSync(join(ws3, 'BOB.txt')), false, 'Bob\'s work is in another user\'s workspace');
  assert.equal(wsGit(ws3, 'log', '--all', '--format=%H', '--', 'BOB.txt'), '', 'Bob\'s saved work was imported into another user\'s workspace');
  assert.deepEqual(savedBundles().filter((n) => !n.endsWith(`-${bobSession}.bundle`)), [], 'the admin\'s imported bundle was kept');
  assert.equal(savedBundles().length, 1, `Bob's bundle was consumed: ${savedBundles()}`);
  bobSaved = bobSession;
});

test('restart sweep saves a GitHub workspace before deleting it, with the saved branch it had imported', async () => {
  const ws3 = newestSession(SLUG).workspace_dir;
  writeFileSync(join(ws3, 'SWEPT.txt'), 'swept\n');
  const before = savedBundles().length;
  appContainer.recoverOrphans();
  assert.ok(!existsSync(ws3), 'workspace kept');
  const bundles = savedBundles();
  assert.equal(bundles.length, before + 1, 'restart lost unreleased work');
  const heads = wsGit(ROOT, 'bundle', 'list-heads', join(appContainer.savedWorkDirFor(SLUG), bundles[bundles.length - 1]));
  assert.match(heads, new RegExp(`refs/heads/agent/saved-${savedTs}$`, 'm'), heads);
  try { appContainer.evict(SLUG, 'test'); } catch (_) {}

  // Its bundle was deleted, yet the earlier work is still there a generation on.
  const { status, body } = await json(await call('POST', `/api/coder/${SLUG}/session`));
  assert.equal(status, 201, JSON.stringify(body));
  const ws4 = newestSession(SLUG).workspace_dir;
  assert.equal(wsGit(ws4, 'show', `agent/saved-${savedTs}:WIP.txt`), 'not released');
  assert.match(wsGit(ws4, 'for-each-ref', '--format=%(refname)', 'refs/heads/agent/'), /saved-\d+\n?.*saved-\d+/s);
  assert.deepEqual(savedBundles().filter((n) => !n.endsWith(`-${bobSaved}.bundle`)), []);
  try { appContainer.evict(SLUG, 'test'); } catch (_) {}
});

test('the user whose session saved a bundle gets it back in their own workspace', async () => {
  const bundles = () => savedBundles().filter((n) => n.endsWith(`-${bobSaved}.bundle`));
  assert.equal(bundles().length, 1, `fixture: ${savedBundles()}`);
  let restored;
  const c = await appContainer.getOrCreate(freshApp(), null, { userId: nomailId, restore: true, onRestore: (r) => { restored = r; } });
  assert.equal(restored?.restored, true, JSON.stringify(restored));
  assert.equal(readFileSync(join(c.workspaceDir, 'BOB.txt'), 'utf8'), 'bob only\n');
  assert.deepEqual(bundles(), [], 'an imported bundle was kept');
  appContainer.preserveThenEvict(SLUG, { id: bobSaved, user_id: nomailId }, 'test');
  for (const n of bundles()) rmSync(join(appContainer.savedWorkDirFor(SLUG), n), { force: true });
  // The admin's coder is running again for the tests that follow.
  assert.equal((await call('POST', `/api/coder/${SLUG}/session`)).status, 201);
});

test('a coder container that vanished: its workspace is saved before the fresh clone, and the session hears about it', async () => {
  const c = appContainer.getContainer(SLUG);
  assert.ok(c?.ready, 'fixture: no live container');
  writeFileSync(join(c.workspaceDir, 'VANISH.txt'), 'kept\n');
  const heard = [];
  appContainer.onEvict((slug, reason, preserved) => { if (slug === SLUG) heard.push({ reason, preserved }); });
  writeFileSync(VANISHED, '');
  let c2;
  try {
    c2 = await appContainer.getOrCreate(freshApp(), null, { userId: adminId });
  } finally {
    rmSync(VANISHED, { force: true });
  }
  const v = heard.find((h) => h.reason === 'container-vanished');
  assert.ok(v, JSON.stringify(heard));
  assert.equal(v.preserved?.preserved, true, JSON.stringify(v));
  const ts = /agent\/saved-(\d+)/.exec(v.preserved.branch)[1];
  assert.equal(wsGit(c2.workspaceDir, 'show', `agent/saved-${ts}:VANISH.txt`), 'kept');
  assert.deepEqual(savedBundles(), []);
  try { appContainer.evict(SLUG, 'test'); } catch (_) {}
});

test('a leftover workspace with no container is saved before cloneWorkspace replaces it', async () => {
  const dir = join(process.env.DATA_DIR, 'app-containers', SLUG, 'workspace');
  assert.ok(!existsSync(dir), 'fixture: workspace still there');
  execFileSync(REAL_GIT, ['clone', '-q', BARE, dir], { env: CLEAN });
  writeFileSync(join(dir, 'LEFT.txt'), 'left over\n');
  const { status, body } = await json(await call('POST', `/api/coder/${SLUG}/session`));
  assert.equal(status, 201, JSON.stringify(body));
  const ws5 = newestSession(SLUG).workspace_dir;
  assert.equal(ws5, dir);
  const refs = wsGit(ws5, 'for-each-ref', '--format=%(refname)', 'refs/heads/agent/').split('\n');
  assert.ok(refs.some((r) => {
    try { return wsGit(ws5, 'show', `${r}:LEFT.txt`) === 'left over'; } catch (_) { return false; }
  }), `LEFT.txt is on none of ${refs}`);
  try { appContainer.evict(SLUG, 'test'); } catch (_) {}
});

test('the read-only GitHub App and a missing token are refused, before anything runs', async () => {
  const pushesBefore = authSeen().filter((c) => /receive-pack/.test(c.url)).length;
  for (const [slug, code] of [[inst.slug, 'GITHUB_APP_READ_ONLY'], [noTok.slug, 'NO_GITHUB_TOKEN']]) {
    const s = await json(await call('POST', `/api/coder/${slug}/session`));
    assert.equal(s.status, 400, s.text);
    assert.equal(s.body.error.code, code);
    const rel = await json(await call('POST', `/api/coder/${slug}/session/whatever/release`, { paths: ['x'] }));
    assert.equal(rel.status, 400, rel.text);
    assert.equal(rel.body.error.code, code);
    const av = await json(await call('GET', `/api/coder/${slug}/availability`));
    assert.deepEqual(av.body.gaps.map((x) => x.code), [code]);
  }
  assert.match((await json(await call('POST', `/api/coder/${inst.slug}/session`))).body.error.message, /read-only/);
  assert.equal(authSeen().filter((c) => /receive-pack/.test(c.url)).length, pushesBefore);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM coder_sessions WHERE app_slug IN (?, ?)').get(inst.slug, noTok.slug).n, 0);
});

test('a push to a coder/* branch never passes the auto-deploy gate', () => {
  const config = { branch_filter: null, app_branch: 'main', auto_deploy_sandbox: 1, auto_deploy_prod: 1 };
  assert.equal(evaluatePush(config, `coder/${SLUG}-abc-1`).action, 'skipped_branch');
  assert.equal(evaluatePush({ ...config, branch_filter: 'main' }, `coder/${SLUG}-abc-1`).action, 'skipped_branch');
  assert.equal(evaluatePush(config, 'main').action, 'deploy');
});

test('a saved bundle that conflicts with GitHub\'s current code leaves a clean clone and is kept on disk', async () => {
  await settle();
  // getOrCreate as builderSession calls it, not the route: a route start also
  // builds the codebase summary in the background, which would outlive the file.
  const startAs = async (userId) => {
    let restored;
    const c = await appContainer.getOrCreate(freshApp(), null, { userId, restore: true, onRestore: (r) => { restored = r; } });
    return { ws: c.workspaceDir, restored };
  };
  const wsA = (await startAs(adminId)).ws;
  writeFileSync(join(wsA, 'package.json'), '{"name":"widget","version":"1.0.1-wip"}\n');
  appContainer.evict(SLUG, 'idle');
  const mine = savedBundles();
  assert.equal(mine.length, 1, `fixture: ${mine}`);
  const ts = /^(\d+)-/.exec(mine[0])[1];

  // Someone changes the same line on GitHub.
  const work = mkdtempSync(join(ROOT, 'clash-'));
  const g = (...a) => execFileSync(REAL_GIT, ['-C', work, ...a], { stdio: 'pipe', env: { ...CLEAN, ...IDENT } });
  execFileSync(REAL_GIT, ['clone', '-q', BARE, work], { env: CLEAN });
  writeFileSync(join(work, 'package.json'), '{"name":"widget","version":"2.0.0"}\n');
  g('commit', '-qam', 'clash');
  g('push', '-q', 'origin', 'HEAD:main');

  const { ws: wsB, restored } = await startAs(adminId);
  assert.equal(restored?.restored, false, JSON.stringify(restored));
  assert.equal(restored.reason, 'conflict');
  assert.equal(restored.branch, `agent/saved-${ts}`);
  assert.equal(readFileSync(join(wsB, 'package.json'), 'utf8'), '{"name":"widget","version":"2.0.0"}\n');
  const dirty = wsGit(wsB, '-c', 'core.fileMode=false', 'status', '--porcelain', '--untracked-files=all').split('\n').filter((l) => l && !l.includes('.appcrane/'));
  assert.deepEqual(dirty, []);
  // The work is nowhere in the workspace's changes, so its bundle must stay.
  assert.deepEqual(savedBundles(), mine, 'the bundle of a save that did not apply was deleted');
  assert.equal(wsGit(wsB, 'show', `agent/saved-${ts}:package.json`), '{"name":"widget","version":"1.0.1-wip"}');
  try { appContainer.evict(SLUG, 'test'); } catch (_) {}
});
