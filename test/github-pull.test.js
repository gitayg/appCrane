import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'http';
import { execFileSync, spawn } from 'child_process';
import { randomBytes } from 'crypto';
import { createDeflate, gunzipSync } from 'zlib';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, readdirSync, existsSync } from 'fs';
import { tmpdir } from 'os';
import { join, dirname } from 'path';
import express from 'express';

// Pulling a Crane-hosted app from GitHub with the owner's own token
// (services/githubPull.js, /api/apps/:slug/github-pull). "GitHub" is a local
// file:// repository, or a stub HTTP server for the refusals; the app's
// repository is read back with an independent git.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-github-pull-'));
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
const gp = await import('../server/services/githubPull.js');

const CLEAN = { PATH: process.env.PATH, LC_ALL: 'C', GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null', GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@t', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@t' };
const git = (args, cwd) => execFileSync('git', ['-c', 'protocol.file.allow=always', ...args], { cwd, env: CLEAN, stdio: ['pipe', 'pipe', 'pipe'] }).toString('utf8');
const g = (gitDir, args) => git([`--git-dir=${gitDir}`, ...args]);

const TOKEN = 'ghp_TOKENVALUEMARK0123456789abcdefABCDEF';
const TOKEN_B64 = Buffer.from(`x-access-token:${TOKEN}`).toString('base64');

// Stub GitHub over HTTP: answers every request with the configured status and body.
const stub = { status: 401, body: 'Unauthorized', auth: [] };
const ghHttp = http.createServer((req, res) => {
  if (stub.handler) return stub.handler(req, res);
  stub.auth.push(req.headers.authorization || null);
  res.writeHead(stub.status, { 'Content-Type': 'text/plain' });
  res.end(stub.body);
});
await new Promise((r) => ghHttp.listen(0, '127.0.0.1', r));
const HTTP_URL = `http://127.0.0.1:${ghHttp.address().port}/acme/widget.git`;

(await import('../server/services/githubSyncStatus.js'))._setGithubSyncDepsForTests({ allowedSchemes: ['https', 'http', 'file'] });
const deploys = [];
const deployed = [];
const remote = { url: null, schemes: ['file'] };
gp._setGithubPullDepsForTests({
  remoteUrl: () => remote.url,
  get allowedSchemes() { return remote.schemes; },
  get triggerAutoDeploys() { return remote.realTrigger ? undefined : stubTrigger; },
  get limits() { return remote.limits; },
  get timeoutMs() { return remote.timeoutMs; },
  get localGit() { return remote.localGit; },
  get assertDiskHeadroom() { return remote.disk || (async () => {}); },
  deployDeps: { deployApp: async (_id, app, env) => { deployed.push(`${app.slug}/${env}`); }, getPortsForSlot: () => ({}) },
});
async function stubTrigger(args) { deploys.push(args); return [{ env: 'sandbox', deployment_id: 4242 }]; }

const api = express();
api.use(express.json());
api.use('/api', (await import('../server/routes/githubPull.js')).default);
api.use((await import('../server/utils/errors.js')).errorHandler);
const server = await new Promise((r) => { const s = api.listen(0, '127.0.0.1', () => r(s)); });
const BASE = `http://127.0.0.1:${server.address().port}`;
after(() => {
  console.log = origLog;
  server.closeAllConnections?.();
  server.close();
  ghHttp.close();
  rmSync(ROOT, { recursive: true, force: true });
});

const user = (name, role) => {
  const key = generateApiKey('dhk_t');
  const id = Number(db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES (?,?,?,?,1,'human')").run(name, `${name}@t.test`, role, hashApiKey(key)).lastInsertRowid);
  return { id, key };
};
const OWNER = user('owner', 'user');
const MEMBER = user('member', 'user');

function ghRepo(name, commits) {
  const dir = join(ROOT, 'github', name);
  mkdirSync(dir, { recursive: true });
  git(['init', '-q', '-b', 'main', dir]);
  for (const files of commits) commit(dir, files);
  return dir;
}
function commit(dir, files) {
  for (const [p, v] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, p)), { recursive: true });
    writeFileSync(join(dir, p), v);
  }
  git(['add', '-A'], dir);
  git(['commit', '-q', '-m', `c ${Object.keys(files).join(',')}`], dir);
  return git(['rev-parse', 'HEAD'], dir).trim();
}

let slot = 900;
/** A managed app moved from its live release (import commit), whose GitHub repo is `src`. */
async function movedApp(slug, src) {
  const id = Number(db.prepare("INSERT INTO apps (name, slug, slot, source_type, github_url, branch) VALUES (?, ?, ?, 'managed', ?, 'main')")
    .run(slug, slug, ++slot, `https://github.com/acme/AMC_${slug}`).lastInsertRowid);
  db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner'),(?,?,'user')").run(id, OWNER.id, id, MEMBER.id);
  const dir = join(ROOT, 'apps', slug, 'production', 'releases', '1700000000000-git');
  mkdirSync(dirname(dir), { recursive: true });
  git(['clone', '-q', '--depth', '1', `file://${src}`, dir]);
  db.prepare("INSERT INTO deployments (app_id, env, status, commit_hash, release_path) VALUES (?,'production','live','x',?)").run(id, dir);
  const r = await mv.moveFromLiveRelease(db, appRow(id), { actorId: OWNER.id });
  return { id, slug, importCommit: r.import_commit };
}
const appRow = (id) => db.prepare('SELECT * FROM apps WHERE id = ?').get(id);
const tip = (slug) => g(lg.repoPath(slug), ['rev-parse', 'refs/heads/main']).trim();
const call = (method, path, body, u = OWNER) => fetch(`${BASE}/api/apps/${path}`, {
  method, headers: { 'Content-Type': 'application/json', 'X-API-Key': u.key }, ...(body ? { body: JSON.stringify(body) } : {}),
}).then(async (r) => ({ status: r.status, text: await r.text() })).then((r) => ({ ...r, body: JSON.parse(r.text) }));
const mails = (id) => db.prepare("SELECT subject, body_text FROM email_queue WHERE app_id = ? AND source = 'github-pull'").all(id);

const SRC = { 'package.json': '{"name":"x"}\n', 'server.js': 'console.log(1)\n' };

test('first pull replaces the import with GitHub\'s branch; later pulls fast-forward; sandbox only', async () => {
  const src = ghRepo('first', [SRC, { 'server.js': 'console.log(2)\n' }]);
  const a = await movedApp('first', src);
  assert.equal(tip('first'), a.importCommit);
  remote.url = `file://${src}`;

  const put = await call('PUT', 'first/github-pull', { repo_url: 'https://github.com/acme/widget', branch: 'main', token: TOKEN });
  assert.equal(put.status, 200, put.text);
  assert.equal(put.body.has_token, true);
  assert.equal(put.body.first_pull_replaces_import, true);

  deploys.length = 0;
  const r = await call('POST', 'first/github-pull/run');
  assert.equal(r.status, 200, r.text);
  assert.equal(r.body.status, 'replaced_import');
  const ghHead = git(['rev-parse', 'HEAD'], src).trim();
  assert.equal(tip('first'), ghHead);
  assert.equal(g(lg.repoPath('first'), ['rev-list', '--count', 'main']).trim(), '2', 'GitHub\'s history came with it');
  assert.equal(appRow(a.id).last_managed_push_sha, ghHead);
  assert.equal(deploys.length, 1);
  assert.deepEqual(deploys[0].envs, ['sandbox']);
  assert.equal(deploys[0].config.auto_deploy_prod, 0);
  assert.equal(deploys[0].config.auto_deploy_sandbox, 1);
  assert.equal(deploys[0].commitSha, ghHead.slice(0, 8));
  assert.equal(r.body.deployment_id, 4242);
  assert.deepEqual(g(lg.repoPath('first'), ['for-each-ref', '--format=%(refname)', 'refs/appcrane-pull']).trim(), '', 'temporary ref removed');

  const same = await call('POST', 'first/github-pull/run');
  assert.equal(same.body.status, 'up_to_date');
  assert.equal(deploys.length, 1, 'nothing deployed when nothing moved');

  const next = commit(src, { 'b.js': 'b\n' });
  const ff = await call('POST', 'first/github-pull/run');
  assert.equal(ff.body.status, 'fast_forwarded', ff.text);
  assert.equal(tip('first'), next);
  assert.equal(deploys.length, 2);
  assert.equal(mails(a.id).length, 0);
});

test('divergence is refused: local commits are never overwritten, the owners are mailed once', async () => {
  const src = ghRepo('div', [SRC]);
  const a = await movedApp('div', src);
  remote.url = `file://${src}`;
  await call('PUT', 'div/github-pull', { repo_url: 'https://github.com/acme/widget', branch: 'main' });
  assert.equal((await call('POST', 'div/github-pull/run')).body.status, 'replaced_import');

  const patch = await lg.pushFilesToManagedRepo('div', [{ path: 'patch.txt', content: 'security patch\n' }], { message: 'auto-patch' });
  const localHead = tip('div');
  assert.equal(localHead, patch.commit.sha);
  const ahead = await call('POST', 'div/github-pull/run');
  assert.equal(ahead.body.status, 'refused');
  assert.equal(ahead.body.code, 'local_ahead');
  assert.match(ahead.body.message, /has 1 commit that acme\/widget 'main' does not/);
  assert.equal(tip('div'), localHead);

  commit(src, { 'gh.js': 'gh\n' });
  deploys.length = 0;
  const div = await call('POST', 'div/github-pull/run');
  assert.equal(div.body.status, 'refused');
  assert.equal(div.body.code, 'diverged');
  assert.equal(tip('div'), localHead, 'local branch untouched');
  assert.equal(deploys.length, 0);
  await call('POST', 'div/github-pull/run');
  const m = mails(a.id);
  assert.equal(m.length, 2, 'one mail per situation (ahead, then diverged), not one per pull');
  assert.match(m[1].subject, /pull from GitHub refused/);
  const view = await call('GET', 'div/github-pull');
  assert.equal(view.body.last.status, 'refused');
  assert.equal(view.body.last.code, 'diverged');
});

test('unrelated history after the import has changed is refused, not replaced', async () => {
  const src = ghRepo('unrel', [SRC]);
  const a = await movedApp('unrel', src);
  await lg.pushFilesToManagedRepo('unrel', [{ path: 'local.txt', content: 'x\n' }], { message: 'local' });
  const before = tip('unrel');
  remote.url = `file://${src}`;
  await call('PUT', 'unrel/github-pull', { repo_url: 'https://github.com/acme/widget', branch: 'main' });
  const r = await call('POST', 'unrel/github-pull/run');
  assert.equal(r.body.status, 'refused');
  assert.equal(r.body.code, 'unrelated_history');
  assert.equal(tip('unrel'), before);
  assert.notEqual(before, a.importCommit);
});

test('the token is write-only: never in a response, the stored row, an audit row or a log line; a refusal says what to do', async () => {
  const src = ghRepo('secret', [SRC]);
  const a = await movedApp('secret', src);
  remote.url = HTTP_URL;
  remote.schemes = ['http'];
  const bodies = [];
  const keep = (r) => { bodies.push(r.text); return r; };
  keep(await call('PUT', 'secret/github-pull', { repo_url: 'https://github.com/acme/widget.git', branch: 'release/v1', token: TOKEN, auto_pull: true, interval_minutes: 30 }));

  stub.status = 401; stub.body = 'Unauthorized'; stub.auth.length = 0;
  const unauth = keep(await call('POST', 'secret/github-pull/run'));
  assert.equal(unauth.body.status, 'failed');
  assert.equal(unauth.body.code, 'auth_failed');
  assert.match(unauth.body.message, /wrong, expired or revoked/);
  assert.ok(stub.auth.includes(`Basic ${TOKEN_B64}`), 'the token was sent, as a header');

  stub.status = 403;
  stub.body = "The 'acme' organization has enabled or enforced SAML SSO. To access this repository, you must re-authorize the Personal Access Token.";
  const saml = keep(await call('POST', 'secret/github-pull/run'));
  assert.equal(saml.body.code, 'saml_required', saml.text);
  assert.match(saml.body.message, /Configure SSO next to this token and authorize it for the organization/);

  keep(await call('GET', 'secret/github-pull'));
  keep(await call('GET', 'secret/github-pull?check=1&refresh=1'));
  const view = JSON.parse(bodies.at(-1));
  assert.equal(view.sync.reason_code, 'saml_required');
  assert.equal(view.repo_url, 'https://github.com/acme/widget');
  assert.equal(view.branch, 'release/v1');
  assert.equal(view.has_token, true);

  for (const b of bodies) {
    assert.ok(!b.includes(TOKEN) && !b.includes(TOKEN_B64), `response carries the token: ${b.slice(0, 200)}`);
    assert.ok(!/"token"/.test(b), 'no token field at all');
  }
  const rowText = JSON.stringify(db.prepare('SELECT * FROM app_github_pull WHERE app_id = ?').get(a.id));
  assert.ok(!rowText.includes(TOKEN), 'stored encrypted');
  const audit = JSON.stringify(db.prepare('SELECT * FROM audit_log').all());
  const settingsAudit = db.prepare("SELECT detail FROM audit_log WHERE app_id = ? AND action = 'github-pull-settings' ORDER BY id").all(a.id);
  assert.equal(JSON.parse(settingsAudit[0].detail).credential_change, 'set');
  assert.ok(!audit.includes(TOKEN) && !audit.includes(TOKEN_B64), 'audit carries the token');
  const logs = logLines.join('\n');
  assert.ok(logs.includes('[github-pull] secret'), 'the pulls were logged');
  assert.ok(!logs.includes(TOKEN) && !logs.includes(TOKEN_B64), 'a log line carries the token');
  const mailText = JSON.stringify(db.prepare('SELECT * FROM email_queue').all());
  assert.ok(!mailText.includes(TOKEN));

  keep(await call('PUT', 'secret/github-pull', { token: null, auto_pull: false }));
  assert.equal(JSON.parse(bodies.at(-1)).has_token, false);
  remote.schemes = ['file'];
});

test('through the real deploy trigger: production is not deployed even when the app auto-deploys it on push', async () => {
  const src = ghRepo('real', [SRC]);
  const a = await movedApp('real', src);
  db.prepare('DELETE FROM webhook_configs WHERE app_id = ?').run(a.id);
  db.prepare("INSERT INTO webhook_configs (app_id, token, secret, auto_deploy_sandbox, auto_deploy_prod, branch_filter) VALUES (?, 't-real', 's', 0, 1, 'main')").run(a.id);
  remote.url = `file://${src}`;
  remote.realTrigger = true;
  try {
    await call('PUT', 'real/github-pull', { repo_url: 'https://github.com/acme/widget', branch: 'main' });
    const r = await call('POST', 'real/github-pull/run');
    assert.equal(r.body.status, 'replaced_import', r.text);
    assert.deepEqual(deployed, ['real/sandbox']);
    const rows = db.prepare("SELECT env, log FROM deployments WHERE app_id = ? AND log LIKE 'Triggered by a pull%'").all(a.id);
    assert.deepEqual(rows.map((x) => x.env), ['sandbox']);
  } finally { remote.realTrigger = false; }
});

test('a failing automatic pull mails once, again after it worked in between, and never for a timeout or network error', async () => {
  const src = ghRepo('mail', [SRC]);
  const a = await movedApp('mail', src);
  const auto = async () => gp.pullFromGithub(appRow(a.id), { trigger: 'auto' });
  await call('PUT', 'mail/github-pull', { repo_url: 'https://github.com/acme/widget', branch: 'main', token: TOKEN });
  const bad = () => { remote.url = HTTP_URL; remote.schemes = ['http']; stub.status = 401; stub.body = 'Unauthorized'; };
  const good = () => { remote.url = `file://${src}`; remote.schemes = ['file']; };
  try {
    good(); await auto();
    bad(); await auto(); await auto();
    assert.equal(mails(a.id).length, 1);
    good(); await auto();
    bad(); await auto();
    assert.equal(mails(a.id).length, 2, 'the same failure after a working pull is news again');
    good(); await auto();
    remote.url = 'http://127.0.0.1:1/acme/widget.git'; remote.schemes = ['http'];
    assert.equal((await auto()).code, 'network');
    assert.equal(mails(a.id).length, 2);
  } finally { good(); }
});

test('an app connected to GitHub (not Crane-hosted) is refused: there is no repository here to pull into', async () => {
  const id = Number(db.prepare("INSERT INTO apps (name, slug, slot, source_type, github_url, branch) VALUES ('conn','conn',?,'github','https://github.com/acme/conn','main')").run(++slot).lastInsertRowid);
  db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(id, OWNER.id);
  for (const [m, p] of [['GET', 'conn/github-pull'], ['PUT', 'conn/github-pull'], ['POST', 'conn/github-pull/run']]) {
    const r = await call(m, p, m === 'PUT' ? { branch: 'main', token: TOKEN } : null);
    assert.equal(r.status, 409, r.text);
    assert.equal(r.body.error.code, 'NOT_CRANE_HOSTED');
  }
});

test('settings are validated, and only an owner or app admin may read or change them', async () => {
  const src = ghRepo('val', [SRC]);
  await movedApp('val', src);
  for (const body of [
    { repo_url: 'https://gitlab.com/acme/widget' },
    { repo_url: 'http://github.com/acme/widget' },
    { repo_url: 'https://github.com/../widget' },
    { branch: 'bad..branch' },
    { branch: '-x' },
    { token: 'has space' },
    { token: 'line\nbreak' },
    { interval_minutes: 1 },
    { auto_pull: true },
  ]) {
    const r = await call('PUT', 'val/github-pull', body);
    assert.equal(r.status, 400, `${JSON.stringify(body)} -> ${r.text}`);
  }
  assert.equal((await call('GET', 'val/github-pull', null, MEMBER)).status, 403);
  assert.equal((await call('PUT', 'val/github-pull', { branch: 'main' }, MEMBER)).status, 403);
  assert.equal((await call('POST', 'val/github-pull/run', null, MEMBER)).status, 403);
  const unconfigured = await call('POST', 'val/github-pull/run');
  assert.equal(unconfigured.status, 409);
  assert.equal(unconfigured.body.error.code, 'PULL_NOT_CONFIGURED');
});

test('automatic pulls run when due and not before', async () => {
  const src = ghRepo('auto', [SRC]);
  const a = await movedApp('auto', src);
  remote.url = `file://${src}`;
  await call('PUT', 'auto/github-pull', { repo_url: 'https://github.com/acme/widget', branch: 'main', auto_pull: true, interval_minutes: 10 });
  const first = (await gp.runDuePulls()).filter((x) => x.slug === 'auto');
  assert.equal(first.length, 1);
  assert.equal(first[0].status, 'replaced_import');
  assert.equal(db.prepare('SELECT last_trigger FROM app_github_pull WHERE app_id = ?').get(a.id).last_trigger, 'auto');
  assert.equal((await gp.runDuePulls()).filter((x) => x.slug === 'auto').length, 0, 'not due yet');
  const later = (await gp.runDuePulls({ now: Date.now() + 11 * 60_000 })).filter((x) => x.slug === 'auto');
  assert.equal(later.length, 1);
  assert.equal(later[0].status, 'up_to_date');
});

const SECOND = user('second', 'user');
const makeAdmin = (id, u) => db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'admin')").run(id, u.id);
const makeOwner = (id, u) => db.prepare("INSERT OR REPLACE INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(id, u.id);
const stored = (id) => db.prepare('SELECT * FROM app_github_pull WHERE app_id = ?').get(id);
const objectFiles = (slug) => readdirSync(join(lg.repoPath(slug), 'objects'), { recursive: true }).map(String).sort();
const refs = (slug) => g(lg.repoPath(slug), ['for-each-ref']).trim();
const staging = () => readdirSync(lg.reposRoot()).filter((n) => n.startsWith('.pulling-'));
const WIDGET = 'https://github.com/acme/widget';

test('a saved token stays with its repository: another repository needs a token again', async () => {
  const a = await movedApp('bind', ghRepo('bind', [SRC]));
  makeAdmin(a.id, SECOND);
  await call('PUT', 'bind/github-pull', { repo_url: WIDGET, branch: 'main', token: TOKEN });
  const blob = stored(a.id).token_encrypted;

  for (const body of [{ branch: 'release/v1' }, { repo_url: WIDGET, token: TOKEN }, { repo_url: WIDGET, token: null }]) {
    assert.equal((await call('PUT', 'bind/github-pull', body, SECOND)).status, 403, `an app admin saved ${Object.keys(body)}`);
  }
  assert.equal((await call('POST', 'bind/github-pull/run', null, SECOND)).status, 403, 'an app admin pulled');
  assert.equal(stored(a.id).token_encrypted, blob);
  makeOwner(a.id, SECOND);

  for (const body of [{ branch: 'release/v1' }, { repo_url: 'https://github.com/ACME/Widget.git/' }, { repo_url: WIDGET, auto_pull: true }]) {
    const r = await call('PUT', 'bind/github-pull', body, SECOND);
    assert.equal(r.body.has_token, true, `${JSON.stringify(body)} keeps the token`);
  }
  assert.equal(stored(a.id).token_encrypted, blob);
  assert.equal(stored(a.id).token_set_by, OWNER.id, 'a save without a token does not take the token over');

  const moved = await call('PUT', 'bind/github-pull', { repo_url: 'https://github.com/acme/other-private' }, SECOND);
  assert.equal(moved.status, 200, moved.text);
  assert.equal(moved.body.has_token, false);
  assert.equal(stored(a.id).token_encrypted, null);
  const audit = db.prepare("SELECT detail FROM audit_log WHERE app_id = ? AND action = 'github-pull-settings' ORDER BY id DESC LIMIT 1").get(a.id);
  assert.equal(JSON.parse(audit.detail).credential_change, 'cleared_repository_changed');
  remote.url = HTTP_URL; remote.schemes = ['http'];
  stub.status = 401; stub.auth.length = 0;
  try {
    await call('POST', 'bind/github-pull/run', null, SECOND);
    assert.ok(stub.auth.length > 0 && stub.auth.every((h) => h === null), 'the other repository is asked without the token');
  } finally { remote.schemes = ['file']; }

  const both = await call('PUT', 'bind/github-pull', { repo_url: WIDGET, token: TOKEN }, SECOND);
  assert.equal(both.body.has_token, true);
  assert.equal(stored(a.id).token_set_by, SECOND.id);
  await call('PUT', 'bind/github-pull', { repo_url: null, auto_pull: false });
  assert.equal(stored(a.id).token_encrypted, null, 'clearing the repository clears the token, so it cannot be re-pointed in two steps');
});

test('the token stops being used when the person who saved it loses their rights or is deactivated', async () => {
  const src = ghRepo('holder', [SRC]);
  const a = await movedApp('holder', src);
  const leaver = user('leaver', 'user');
  makeOwner(a.id, leaver);
  db.prepare('UPDATE app_github_pull SET auto_pull = 0').run();
  const put = (u) => call('PUT', 'holder/github-pull', { repo_url: WIDGET, branch: 'main', token: TOKEN, auto_pull: true }, u);
  remote.url = HTTP_URL; remote.schemes = ['http']; stub.status = 401;
  const lose = [
    ['demoted', () => db.prepare("UPDATE app_user_roles SET app_role = 'user' WHERE app_id = ? AND user_id = ?").run(a.id, leaver.id),
      () => db.prepare("UPDATE app_user_roles SET app_role = 'owner' WHERE app_id = ? AND user_id = ?").run(a.id, leaver.id), /no longer an owner or admin/],
    ['deactivated', () => db.prepare('UPDATE users SET active = 0 WHERE id = ?').run(leaver.id),
      () => db.prepare('UPDATE users SET active = 1 WHERE id = ?').run(leaver.id), /is deactivated/],
  ];
  try {
    for (const [name, take, giveBack, why] of lose) {
      assert.equal((await put(leaver)).status, 200);
      take();
      stub.auth.length = 0;
      const view = await call('GET', 'holder/github-pull?check=1&refresh=1');
      assert.match(view.body.token_problem, why);
      const auto = (await gp.runDuePulls({ now: Date.now() + 99 * 60_000 })).filter((x) => x.slug === 'holder');
      assert.equal(auto.length, 1, name);
      assert.equal(auto[0].code, 'token_holder_lost_access');
      const now = await call('POST', 'holder/github-pull/run');
      assert.equal(now.body.code, 'token_holder_lost_access', 'pull now too');
      assert.equal(stub.auth.length, 0, 'GitHub is not contacted');
      const after = await call('GET', 'holder/github-pull');
      assert.equal(after.body.auto_pull, false, 'automatic pull is off');
      assert.match(after.body.last.message, why);
      assert.equal((await gp.runDuePulls({ now: Date.now() + 999 * 60_000 })).filter((x) => x.slug === 'holder').length, 0);
      giveBack();
    }
    assert.ok(mails(a.id).some((m) => /no longer an owner or admin/.test(m.body_text)));
    assert.equal((await put(OWNER)).body.token_problem, null);
  } finally { remote.schemes = ['file']; }
});

test('a fetch over the size limit is refused and leaves the app\'s repository as it was, however often it repeats', async () => {
  const src = ghRepo('big', [SRC, { 'blob.bin': randomBytes(3 * 1024 * 1024) }]);
  const a = await movedApp('big', src);
  remote.url = `file://${src}`;
  await call('PUT', 'big/github-pull', { repo_url: WIDGET, branch: 'main' });
  const before = [objectFiles('big'), refs('big')];
  remote.limits = { fetchBytes: 1024 * 1024 };
  try {
    for (let i = 0; i < 3; i++) {
      const r = await call('POST', 'big/github-pull/run');
      assert.equal(r.body.status, 'refused', r.text);
      assert.equal(r.body.code, 'too_large');
      assert.match(r.body.message, /at most 1 MiB of new data in one pull/);
      assert.deepEqual([objectFiles('big'), refs('big')], before);
      assert.deepEqual(staging(), []);
    }
    assert.equal(mails(a.id).length, 1);
    for (const limits of [{ treeBytes: 1024 * 1024 }, { treeFiles: 2 }]) {
      remote.limits = limits;
      const r = await call('POST', 'big/github-pull/run');
      assert.equal(r.body.code, 'too_large', r.text);
      assert.match(r.body.message, /its files are 3 \(3 MiB\)/);
      assert.deepEqual([objectFiles('big'), refs('big')], before);
    }
  } finally { remote.limits = undefined; }
  assert.equal((await call('POST', 'big/github-pull/run')).body.status, 'replaced_import', 'under the limit it is pulled');
  assert.deepEqual(staging(), []);
  g(lg.repoPath('big'), ['fsck', '--full', '--strict']);
});

test('a refused divergence, a timeout and a local change meanwhile leave no fetched objects or refs behind', async () => {
  const src = ghRepo('clean', [SRC]);
  await movedApp('clean', src);
  remote.url = `file://${src}`;
  await call('PUT', 'clean/github-pull', { repo_url: WIDGET, branch: 'main' });
  await call('POST', 'clean/github-pull/run');
  await lg.pushFilesToManagedRepo('clean', [{ path: 'l.txt', content: 'l\n' }], { message: 'l' });
  commit(src, { 'r.txt': 'r\n' });
  const before = [objectFiles('clean'), refs('clean')];
  assert.equal((await call('POST', 'clean/github-pull/run')).body.code, 'diverged');
  assert.deepEqual([objectFiles('clean'), refs('clean')], before);

  remote.url = HTTP_URL; remote.schemes = ['http']; remote.timeoutMs = 1500;
  stub.handler = () => {};
  try {
    assert.equal((await call('POST', 'clean/github-pull/run')).body.code, 'timeout');
    assert.deepEqual([objectFiles('clean'), refs('clean')], before);
    assert.deepEqual(staging(), []);
  } finally { stub.handler = null; remote.schemes = ['file']; remote.timeoutMs = undefined; }

  const src2 = ghRepo('clean2', [SRC]);
  const { importCommit } = await movedApp('clean2', src2);
  remote.url = `file://${src2}`;
  await call('PUT', 'clean2/github-pull', { repo_url: WIDGET, branch: 'main' });
  let mine = null;
  remote.localGit = { ...lg, migrationGit: async (dir, args, o) => {
    if (args[0] === 'ls-tree') { await lg.pushFilesToManagedRepo('clean2', [{ path: 'm.txt', content: 'm\n' }], { message: 'm' }); mine = [objectFiles('clean2'), tip('clean2')]; }
    return lg.migrationGit(dir, args, o);
  } };
  try {
    assert.equal((await call('POST', 'clean2/github-pull/run')).body.code, 'local_changed');
    assert.deepEqual([objectFiles('clean2'), tip('clean2')], mine);
    let last = null;
    remote.localGit = { ...lg, migrationGit: async (dir, args, o) => {
      if (args[0] === 'update-ref' && args[1] === '-m') { await lg.pushFilesToManagedRepo('clean2', [{ path: 'n.txt', content: 'n\n' }], { message: 'n' }); last = tip('clean2'); }
      return lg.migrationGit(dir, args, o);
    } };
    g(lg.repoPath('clean2'), ['update-ref', 'refs/heads/main', importCommit]);
    assert.equal((await call('POST', 'clean2/github-pull/run')).body.code, 'local_changed');
    assert.equal(tip('clean2'), last, 'a push in the last moment wins');
  } finally { remote.localGit = undefined; }
});

test('a download that keeps coming is killed at the limit, not at its end', async () => {
  const src = ghRepo('endless', [SRC]);
  await movedApp('endless', src);
  remote.url = HTTP_URL; remote.schemes = ['http'];
  await call('PUT', 'endless/github-pull', { repo_url: WIDGET, branch: 'main' });
  const pkt = (b) => Buffer.concat([Buffer.from((b.length + 4).toString(16).padStart(4, '0')), b]);
  let sent = 0;
  let closed = false;
  stub.handler = (req, res) => {
    if (req.method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'application/x-git-upload-pack-advertisement' });
      return res.end(Buffer.concat([pkt(Buffer.from('# service=git-upload-pack\n')), Buffer.from('0000'),
        pkt(Buffer.from(`${'a'.repeat(40)} refs/heads/main\0side-band-64k ofs-delta\n`)), Buffer.from('0000')]));
    }
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      let body = Buffer.concat(chunks);
      if (req.headers['content-encoding'] === 'gzip') body = gunzipSync(body);
      res.writeHead(200, { 'Content-Type': 'application/x-git-upload-pack-result' });
      res.write(pkt(Buffer.from('NAK\n')));
      if (!body.toString('latin1').endsWith('0009done\n')) return res.end();
      const band = (b) => { const p = pkt(Buffer.concat([Buffer.from([1]), b])); sent += p.length; return res.write(p); };
      // A pack of one 2 GiB blob whose data never ends.
      band(Buffer.from([0x50, 0x41, 0x43, 0x4b, 0, 0, 0, 2, 0, 0, 0, 1, 0xb0, 0x80, 0x80, 0x80, 0x40]));
      const z = createDeflate({ level: 0 });
      const feed = () => { if (!closed) z.write(randomBytes(48 * 1024), () => setTimeout(feed, 1)); };
      z.on('data', (c) => { for (let i = 0; i < c.length; i += 60000) band(c.subarray(i, i + 60000)); });
      res.on('close', () => { closed = true; });
      feed();
    });
  };
  const before = objectFiles('endless');
  remote.limits = { fetchBytes: 2 * 1024 * 1024 }; remote.timeoutMs = 20_000;
  try {
    const t = Date.now();
    const r = await call('POST', 'endless/github-pull/run');
    assert.equal(r.body.code, 'too_large', r.text);
    assert.ok(Date.now() - t < 15_000, 'well before the time limit');
    assert.ok(sent > 2 * 1024 * 1024, `${sent} bytes were sent`);
    assert.deepEqual(objectFiles('endless'), before);
    assert.deepEqual(staging(), []);
  } finally { closed = true; stub.handler = null; remote.limits = undefined; remote.timeoutMs = undefined; remote.schemes = ['file']; }
});

test('over HTTP with the token as a header, a private repository is pulled; the comparison has the same size limit', async () => {
  const src = ghRepo('http', [SRC, { 'blob.bin': randomBytes(3 * 1024 * 1024) }]);
  await movedApp('http', src);
  remote.url = HTTP_URL; remote.schemes = ['http'];
  stub.handler = (req, res) => {
    if (req.headers.authorization !== `Basic ${TOKEN_B64}`) { res.writeHead(401); return res.end('Unauthorized'); }
    const u = new URL(req.url, 'http://x');
    const cgi = spawn('git', ['http-backend'], { env: { ...CLEAN, GIT_PROJECT_ROOT: src, GIT_HTTP_EXPORT_ALL: '1', PATH_INFO: u.pathname.replace('/acme/widget.git', '/.git'),
      QUERY_STRING: u.search.slice(1), REQUEST_METHOD: req.method, CONTENT_TYPE: req.headers['content-type'] || '', HTTP_CONTENT_ENCODING: req.headers['content-encoding'] || '' } });
    req.pipe(cgi.stdin);
    cgi.stdin.on('error', () => {});
    const out = [];
    cgi.stdout.on('data', (c) => out.push(c));
    cgi.on('close', () => {
      const all = Buffer.concat(out);
      const cut = all.indexOf('\r\n\r\n');
      for (const h of all.subarray(0, cut).toString().split('\r\n')) { const [k, v] = h.split(': '); if (k !== 'Status') res.setHeader(k, v); }
      res.end(all.subarray(cut + 4));
    });
  };
  const sync = await import('../server/services/githubSyncStatus.js');
  try {
    await call('PUT', 'http/github-pull', { repo_url: WIDGET, branch: 'main', token: TOKEN });
    sync._setGithubSyncDepsForTests({ allowedSchemes: ['http'], maxFetchBytes: 1024 * 1024 });
    const view = await call('GET', 'http/github-pull?check=1&refresh=1');
    assert.equal(view.body.sync.reason_code, 'too_large', view.text);
    const r = await call('POST', 'http/github-pull/run');
    assert.equal(r.body.status, 'replaced_import', r.text);
    assert.equal(tip('http'), git(['rev-parse', 'HEAD'], src).trim());
  } finally { stub.handler = null; remote.schemes = ['file']; sync._setGithubSyncDepsForTests({ allowedSchemes: ['https', 'http', 'file'] }); }
});

test('low disk stops a pull before it fetches; leftovers of a killed server are removed', async () => {
  const src = ghRepo('disk', [SRC]);
  const a = await movedApp('disk', src);
  remote.url = `file://${src}`;
  await call('PUT', 'disk/github-pull', { repo_url: WIDGET, branch: 'main' });
  let need = null;
  remote.disk = async (_what, o) => { need = o.need; throw Object.assign(new Error('disk is low'), { code: 'DISK_LOW' }); };
  try {
    assert.equal((await call('POST', 'disk/github-pull/run')).body.code, 'disk_low');
    assert.equal(need, 100 * 1024 * 1024);
    assert.equal(tip('disk'), a.importCommit);
  } finally { remote.disk = null; }
  mkdirSync(join(lg.pullStagingPath('disk'), 'objects'), { recursive: true });
  lg.removePullStaging();
  assert.deepEqual(staging(), []);
  assert.ok(existsSync(lg.repoPath('disk')));
});

test('deleting the app removes its pull settings and token', async () => {
  const a = await movedApp('gone', ghRepo('gone', [SRC]));
  await call('PUT', 'gone/github-pull', { repo_url: WIDGET, branch: 'main', token: TOKEN });
  assert.ok(stored(a.id));
  await (await import('../server/services/appDelete.js')).deleteApp(appRow(a.id));
  assert.equal(stored(a.id), undefined);
});

test('a pull that adds or changes a .env is refused, says what to do, and passes once GitHub deletes the file', async () => {
  const src = ghRepo('env', [SRC, { '.env.example': 'KEY=\n' }]);
  const a = await movedApp('env', src);
  remote.url = `file://${src}`;
  await call('PUT', 'env/github-pull', { repo_url: WIDGET, branch: 'main' });
  assert.equal((await call('POST', 'env/github-pull/run')).body.status, 'replaced_import', 'a template is no reason to refuse');
  const before = tip('env');
  const objects = objectFiles('env');
  deploys.length = 0;
  commit(src, { 'web/.env.local': 'KEY=PULLENVMARK\n' });
  const r = await call('POST', 'env/github-pull/run');
  assert.equal(r.body.status, 'refused', r.text);
  assert.equal(r.body.code, 'env_file');
  assert.match(r.body.message, /"web\/\.env\.local"/);
  assert.match(r.body.message, /Manage > Env vars/);
  assert.equal(tip('env'), before);
  assert.deepEqual(objectFiles('env'), objects, 'nothing it fetched was kept');
  assert.equal(deploys.length, 0);
  await call('POST', 'env/github-pull/run');
  assert.equal(mails(a.id).length, 1);
  assert.ok(!JSON.stringify([r.text, mails(a.id), logLines]).includes('PULLENVMARK'));
  rmSync(join(src, 'web', '.env.local'));
  commit(src, { 'c.js': 'c\n' });
  assert.equal((await call('POST', 'env/github-pull/run')).body.status, 'fast_forwarded');
});

test('a .env AppCrane\'s copy already has does not stop a pull while it is unchanged', async () => {
  const src = ghRepo('envold', [SRC, { '.env': 'OLD=1\n' }]);
  await movedApp('envold', src);
  g(lg.repoPath('envold'), ['-c', 'protocol.file.allow=always', 'fetch', '-q', `file://${src}`, '+main:main']);
  remote.url = `file://${src}`;
  await call('PUT', 'envold/github-pull', { repo_url: WIDGET, branch: 'main' });
  commit(src, { 'd.js': 'd\n' });
  assert.equal((await call('POST', 'envold/github-pull/run')).body.status, 'fast_forwarded');
  commit(src, { '.env': 'OLD=2\n' });
  assert.equal((await call('POST', 'envold/github-pull/run')).body.code, 'env_file');
});
