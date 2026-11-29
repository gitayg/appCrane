import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { execFileSync } from 'child_process';

// The coder's pull-request preview, on the deploy side: deployApp(..., { ref })
// clones that branch instead of apps.branch, verifies it against GitHub under
// that name and records it on the row; a sandbox running such a branch cannot
// be promoted (production changes only by a merge on GitHub), and a rollback or
// a container recovery keeps the mark.
//
// Real git: the app's https GitHub URL is rewritten by url.insteadOf (in the
// environment, so it reaches the deployer's own git children) to a local bare
// repo. docker is a shim that fails, so a deploy stops after the clone.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-coder-gh-deploy-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = '7'.repeat(64);
process.env.LOG_LEVEL = 'error';
process.env.GIT_TERMINAL_PROMPT = '0';
delete process.env.APPCRANE_REQUIRE_VERIFY;

const REAL_GIT = execFileSync('sh', ['-c', 'command -v git']).toString().trim();
const TOKEN = 'ghp_CODERGHDEPLOYTESTTOKEN0123456789ab';
const GH_URL = 'https://github.com/acme/widget';
const REF = 'coder/widget-12-1';

const BARE = join(ROOT, 'srv', 'widget.git');
mkdirSync(join(ROOT, 'srv'), { recursive: true });
execFileSync(REAL_GIT, ['init', '--bare', '-q', '-b', 'main', BARE]);
const IDENT = { GIT_AUTHOR_NAME: 'f', GIT_AUTHOR_EMAIL: 'f@example.invalid', GIT_COMMITTER_NAME: 'f', GIT_COMMITTER_EMAIL: 'f@example.invalid' };
let MAIN_SHA;
let REF_SHA;
{
  const work = mkdtempSync(join(ROOT, 'seed-'));
  const g = (...a) => execFileSync(REAL_GIT, ['-C', work, ...a], { stdio: 'pipe', env: { ...process.env, ...IDENT } }).toString().trim();
  execFileSync(REAL_GIT, ['init', '-q', '-b', 'main', work]);
  writeFileSync(join(work, 'package.json'), '{"name":"widget","version":"1.0.0"}\n');
  g('add', '.');
  g('commit', '-qm', 'main');
  MAIN_SHA = g('rev-parse', 'HEAD');
  g('push', '-q', BARE, 'main');
  g('checkout', '-q', '-b', REF);
  writeFileSync(join(work, 'feature.js'), 'module.exports = 1;\n');
  g('add', '.');
  g('commit', '-qm', 'coder change');
  REF_SHA = g('rev-parse', 'HEAD');
  g('push', '-q', BARE, REF);
}
process.env.GIT_CONFIG_COUNT = '1';
process.env.GIT_CONFIG_KEY_0 = `url.file://${BARE}.insteadOf`;
process.env.GIT_CONFIG_VALUE_0 = GH_URL;

const SHIM = join(ROOT, 'bin');
mkdirSync(SHIM, { recursive: true });
const GIT_LOG = join(ROOT, 'git-argv.log');
writeFileSync(join(SHIM, 'git'), `#!/bin/sh
{ for a in "$@"; do printf '%s\\037' "$a"; done; printf '\\n'; } >> "${GIT_LOG}"
exec "${REAL_GIT}" "$@"
`, { mode: 0o755 });
writeFileSync(join(SHIM, 'docker'), '#!/bin/sh\necho "no docker" >&2; exit 1\n', { mode: 0o755 });
process.env.PATH = `${SHIM}:${process.env.PATH}`;

const logger = (await import('../server/utils/logger.js')).default;
for (const lvl of ['warn', 'info', 'debug']) logger[lvl] = () => {};

const fetchCalls = [];
global.fetch = async (url) => {
  fetchCalls.push(String(url));
  const m = String(url).match(/\/branches\/([^/?]+)$/);
  const sha = m ? (decodeURIComponent(m[1]) === REF ? REF_SHA : MAIN_SHA) : null;
  return { ok: Boolean(sha), status: sha ? 200 : 404, headers: new Headers(), json: async () => (sha ? { commit: { sha } } : {}), text: async () => '{}' };
};

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { encrypt } = await import('../server/services/encryption.js');
const { deployApp, promoteApp, rollbackApp } = await import('../server/services/deployer.js');
const { getPortsForSlot } = await import('../server/services/portAllocator.js');
const { callTool } = await import('../server/services/mcpTools.js');
const cr = await import('../server/services/containerRecovery.js');
const { assertNoInflightDeploy } = await import('../server/services/deployer.js');
const { logAudit } = await import('../server/middleware/audit.js');

after(async () => {
  const { stopHealthChecker } = await import('../server/services/healthChecker.js');
  stopHealthChecker();
  try { rmSync(ROOT, { recursive: true, force: true }); } catch (_) {}
});

const uid = Number(db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES ('cgd','cgd@example.invalid','platform_admin','h',1,'human')").run().lastInsertRowid);
const admin = { id: uid, role: 'platform_admin', name: 'cgd' };

let slot = 810;
function mkApp(slug) {
  const id = db.prepare("INSERT INTO apps (name,slug,slot,source_type,github_url,branch,github_token_encrypted) VALUES (?,?,?,'github',?,'main',?)")
    .run(slug, slug, slot++, GH_URL, encrypt(TOKEN)).lastInsertRowid;
  for (const env of ['production', 'sandbox']) {
    db.prepare('INSERT INTO health_configs (app_id, env) VALUES (?, ?)').run(id, env);
    db.prepare('INSERT INTO health_state (app_id, env) VALUES (?, ?)').run(id, env);
  }
  return db.prepare('SELECT * FROM apps WHERE id = ?').get(id);
}
const readArgv = () => (existsSync(GIT_LOG) ? readFileSync(GIT_LOG, 'utf8') : '').split('\n').filter(Boolean).map((l) => l.split('\x1f').filter((x, i, a) => i < a.length - 1));
const pendingRow = (app) => Number(db.prepare("INSERT INTO deployments (app_id, env, status, deployed_by) VALUES (?, 'sandbox', 'pending', ?)").run(app.id, uid).lastInsertRowid);
const row = (id) => db.prepare('SELECT * FROM deployments WHERE id = ?').get(id);

test('deployApp with ref clones that branch, verifies it under that name, and records git_ref', async () => {
  const app = mkApp('widget-ref');
  rmSync(GIT_LOG, { force: true });
  fetchCalls.length = 0;
  const id = pendingRow(app);
  await deployApp(id, app, 'sandbox', getPortsForSlot(app.slot), { ref: REF }).catch(() => {});
  const r = row(id);
  const clone = readArgv().find((a) => a[0] === 'clone');
  assert.ok(clone, r.log);
  assert.deepEqual(clone.slice(0, 7), ['clone', '--depth', '1', '--branch', REF, '--', GH_URL]);
  assert.match(r.log, new RegExp(`\\(branch: ${REF}\\)`));
  assert.match(r.log, new RegExp(`Cloned successfully\\. Commit: ${REF_SHA.slice(0, 7)}`));
  assert.equal(r.git_ref, REF);
  assert.ok(fetchCalls.some((u) => u.endsWith(`/repos/acme/widget/branches/${encodeURIComponent(REF)}`)), JSON.stringify(fetchCalls));
  assert.equal(fetchCalls.some((u) => u.endsWith('/branches/main')), false, 'verified against apps.branch instead of the ref');
});

test('deployApp without ref is unchanged: apps.branch, no git_ref', async () => {
  const app = mkApp('widget-noref');
  rmSync(GIT_LOG, { force: true });
  fetchCalls.length = 0;
  const id = pendingRow(app);
  await deployApp(id, app, 'sandbox', getPortsForSlot(app.slot), {}).catch(() => {});
  const r = row(id);
  const clone = readArgv().find((a) => a[0] === 'clone');
  assert.deepEqual(clone.slice(0, 7), ['clone', '--depth', '1', '--branch', 'main', '--', GH_URL]);
  assert.match(r.log, new RegExp(`Cloned successfully\\. Commit: ${MAIN_SHA.slice(0, 7)}`));
  assert.equal(r.git_ref, null);
  assert.ok(fetchCalls.some((u) => u.endsWith('/repos/acme/widget/branches/main')));
});

test('deployApp refuses a ref it cannot honour and marks the row failed', async () => {
  const app = mkApp('widget-badref');
  const id = pendingRow(app);
  const bad = await deployApp(id, app, 'sandbox', getPortsForSlot(app.slot), { ref: '--upload-pack=x' }).catch((e) => e);
  assert.equal(bad.code, 'REF_NOT_SUPPORTED');
  assert.equal(row(id).status, 'failed');
  assert.equal(row(id).git_ref, null);
  const upload = db.prepare("INSERT INTO apps (name,slug,slot,source_type) VALUES ('u','widget-upload',?,'upload')").run(slot++).lastInsertRowid;
  const uapp = db.prepare('SELECT * FROM apps WHERE id = ?').get(upload);
  const id2 = Number(db.prepare("INSERT INTO deployments (app_id, env, status) VALUES (?, 'sandbox', 'pending')").run(upload).lastInsertRowid);
  const err = await deployApp(id2, uapp, 'sandbox', getPortsForSlot(uapp.slot), { ref: REF }).catch((e) => e);
  assert.equal(err.code, 'REF_NOT_SUPPORTED');
  assert.equal(row(id2).status, 'failed');
});

function liveSandbox(app, gitRef) {
  return Number(db.prepare(`INSERT INTO deployments (app_id, env, version, status, commit_hash, commit_sha, git_ref, deployed_by)
    VALUES (?, 'sandbox', '1.0.0', 'live', ?, ?, ?, ?)`).run(app.id, REF_SHA.slice(0, 7), REF_SHA, gitRef, uid).lastInsertRowid);
}
const prodRows = (app) => db.prepare("SELECT COUNT(*) AS n FROM deployments WHERE app_id = ? AND env = 'production'").get(app.id).n;

test('promoteApp refuses a sandbox running a coder branch, and creates no production row', async () => {
  const app = mkApp('widget-promote');
  liveSandbox(app, REF);
  const err = await promoteApp(app, uid).catch((e) => e);
  assert.equal(err.code, 'PREVIEW_NOT_PROMOTABLE');
  assert.equal(err.status, 409);
  assert.equal(err.message, `Sandbox is running the coder's pull request branch ${REF}. Merge the pull request on GitHub, then promote the deploy of main.`);
  assert.equal(prodRows(app), 0);
});

test('appcrane_promote reaches the same refusal', async () => {
  const app = mkApp('widget-promote-mcp');
  liveSandbox(app, REF);
  const r = await callTool(admin, 'appcrane_promote', { slug: app.slug }).catch((e) => ({ isError: true, content: [{ text: e.message }] }));
  assert.equal(r.isError, true);
  assert.match(r.content[0].text, /coder's pull request branch coder\/widget-12-1/);
  assert.equal(prodRows(app), 0);
});

test('a sandbox deploy without git_ref is not refused by that gate', async () => {
  const app = mkApp('widget-promote-ok');
  liveSandbox(app, null);
  const r = await promoteApp(app, uid).catch((e) => e);
  assert.notEqual(r?.code, 'PREVIEW_NOT_PROMOTABLE', r?.message);
  assert.equal(r.mode, 'rebuild', r?.message);
});

test('a rollback to a coder-branch deploy keeps git_ref, so it stays unpromotable', async () => {
  const app = mkApp('widget-rollback');
  const rel = join(ROOT, 'apps', app.slug, 'sandbox', 'releases', '1000-git');
  mkdirSync(rel, { recursive: true });
  writeFileSync(join(rel, 'package.json'), '{"name":"widget","version":"1.0.0"}');
  const target = Number(db.prepare(`INSERT INTO deployments (app_id, env, version, status, commit_hash, release_path, git_ref, deployed_by)
    VALUES (?, 'sandbox', '1.0.0', 'rolled_back', 'abc1234', ?, ?, ?)`).run(app.id, rel, REF, uid).lastInsertRowid);
  await rollbackApp(app, 'sandbox', target, uid).catch(() => {});
  const newest = db.prepare("SELECT * FROM deployments WHERE app_id = ? AND env = 'sandbox' ORDER BY id DESC LIMIT 1").get(app.id);
  assert.notEqual(newest.id, target);
  assert.equal(newest.git_ref, REF);
});

test('container recovery rebuilds a coder-branch deploy from its ref and copies git_ref', async () => {
  const plan = cr.restorePlan({ live_id: 1, commit_sha: REF_SHA, commit_hash: REF_SHA.slice(0, 7), source_type: 'github', git_ref: REF, release_path: null });
  assert.equal(plan.mode, 'rebuild');
  assert.equal(plan.opts.ref, REF);
  assert.equal(plan.opts.targetCommit, REF_SHA);
  const plain = cr.restorePlan({ live_id: 1, commit_sha: REF_SHA, source_type: 'github', git_ref: null, release_path: null });
  assert.deepEqual(plain.opts, { targetCommit: REF_SHA, releaseCheck: 'skip' });

  const app = mkApp('widget-recover');
  const liveId = Number(db.prepare(`INSERT INTO deployments (app_id, env, version, status, commit_hash, commit_sha, git_ref, started_at, finished_at)
    VALUES (?, 'sandbox', '1.0.0', 'live', ?, ?, ?, datetime('now','-2 hours'), datetime('now','-2 hours'))`).run(app.id, REF_SHA.slice(0, 7), REF_SHA, REF).lastInsertRowid);
  const t = cr.liveTargets(db).find((x) => x.live_id === liveId);
  assert.equal(t.git_ref, REF);
  const calls = [];
  const deps = {
    db, assertNoInflightDeploy, logAudit, notify: () => {}, now: () => Date.now(),
    getPortsForSlot: () => ({}), imageCached: async () => false, fileExists: () => false,
    deployApp: async (id, a, env, ports, opts) => { calls.push({ id, opts }); },
  };
  await cr.recoverOne({ ...t, name: `appcrane-${app.slug}-sandbox`, state: 'absent' }, deps);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].opts.ref, REF);
  assert.equal(row(calls[0].id).git_ref, REF);
});
