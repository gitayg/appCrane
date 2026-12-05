import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync } from 'fs';
import { tmpdir } from 'os';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';
import { execFileSync } from 'child_process';

// Live (AUTO_PATCH_LIVE_DOCKER=1): the worker end to end on a real local git
// repository whose only vulnerable lockfile is client/package-lock.json, with
// the real repo reads, folder listing, npm helper container and push. Only
// what reaches past this host is stubbed: OSV, the registry's publish date,
// and the deployer (sandbox/production are recorded, not built).

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-auto-patch-live-'));
process.env.ENCRYPTION_KEY = 'd'.repeat(64);
process.env.LOG_LEVEL = 'error';
process.env.BASE_URL = 'http://crane.test';

const LIVE = process.env.AUTO_PATCH_LIVE_DOCKER === '1';
const FIX = join(dirname(fileURLToPath(import.meta.url)), 'fixtures', 'auto-patch');
const read = (f) => readFileSync(join(FIX, f), 'utf8');

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const lg = await import('../server/services/localGit.js');
const { pushFilesToManagedRepo, localBranchHeadSha } = await import('../server/services/managedRepo.js');
const { openVulnRequests } = await import('../server/services/vulnRequests.js');
const W = await import('../server/services/autoPatch/worker.js');

// Root files that do not lock the vulnerable version of the test's package.
const ROOT_NO_MINIMIST_125 = { 'package.json': read('base.package.json'), 'package-lock.json': read('transitive.package-lock.json') };
const ROOT_NO_LODASH_41715 = { 'package.json': read('direct.package.json'), 'package-lock.json': read('direct.package-lock.json') };
const gitShow = (slug, rev, path) => execFileSync('git', [`--git-dir=${lg.repoPath(slug)}`, 'show', `${rev}:${path}`]).toString();
const gitChanged = (slug, rev) => execFileSync('git', [`--git-dir=${lg.repoPath(slug)}`, 'diff-tree', '--no-commit-id', '--name-only', '-r', rev]).toString().trim().split('\n');

let slot = 970;
async function setup(slug, root, client, finding) {
  await lg.createAppRepo(slug);
  const id = Number(db.prepare(`INSERT INTO apps (name,slug,slot,source_type,repo_backend,branch) VALUES (?,?,?,'managed','local','main')`).run(slug, slug, slot++).lastInsertRowid);
  const app = db.prepare('SELECT * FROM apps WHERE id = ?').get(id);
  const files = { ...root, ...Object.fromEntries(Object.entries(client).map(([k, v]) => [`client/${k}`, v])) };
  await pushFilesToManagedRepo(app, Object.entries(files).map(([path, content]) => ({ path, content })), { branch: 'main', deployOnPush: false });
  const tip = await localBranchHeadSha(app, 'main');
  db.prepare(`INSERT INTO deployments (app_id, env, status, commit_hash, commit_sha, finished_at) VALUES (?, 'production', 'live', ?, ?, datetime('now', '-1 day'))`).run(id, tip.slice(0, 8), tip);
  db.prepare(`INSERT INTO app_vuln_scans (app_id, env, source, ecosystem, status, package_count, findings_json) VALUES (?, 'production', 'deploy', 'npm', 'findings', 4, ?)`).run(id, JSON.stringify([finding]));
  openVulnRequests(db, app, 'production', 'deploy', [finding]);
  const req = db.prepare('SELECT id, app_slug, vuln_key FROM enhancement_requests WHERE app_slug = ?').get(slug);
  return { app, tip, req };
}

function liveDeps(app) {
  const now = Date.now();
  W._setAutoPatchDepsForTests({
    pollMs: 10, healthSettleMs: 0, deployTimeoutMs: 5000,
    fetchAdvisories: async (ids) => ({ records: new Map(ids.map((i) => [i, { id: i, summary: 'Code injection', database_specific: { cwe_ids: ['CWE-94'] } }])), failures: new Map() }),
    queryOsv: async () => ({ ok: true, findings: [] }),
    versionInfo: async () => ({ published: new Date(now - 48 * 3600_000), deprecated: null }),
    productionBaseline: async () => ({ ok: true, scan_id: 1, findings: [] }),
    deployApp: async (id) => {
      const sha = await localBranchHeadSha(app, 'main');
      db.prepare("UPDATE deployments SET status = 'live', commit_hash = ?, commit_sha = ?, finished_at = datetime('now') WHERE id = ?").run(sha.slice(0, 8), sha, id);
      db.prepare("INSERT OR REPLACE INTO health_state (app_id, env, is_down, last_check_at) VALUES (?, 'sandbox', 0, datetime('now'))").run(app.id);
    },
    runReleaseCheck: async () => ({ id: 1, blocked: false, result: 'pass', checks: [] }),
    promoteApp: async (a) => {
      const sha = await localBranchHeadSha(a, 'main');
      const pid = Number(db.prepare(`INSERT INTO deployments (app_id, env, status, commit_hash, commit_sha, finished_at) VALUES (?, 'production', 'live', ?, ?, datetime('now', '-1 minute'))`).run(a.id, sha.slice(0, 8), sha).lastInsertRowid);
      db.prepare("INSERT OR REPLACE INTO health_state (app_id, env, is_down, last_check_at) VALUES (?, 'production', 0, datetime('now', '+1 minute'))").run(a.id);
      return { deployment_id: pid };
    },
    rollbackApp: async () => { throw new Error('no rollback expected'); },
    admitHelper: async () => ({ allowed: true }),
    refuseDeployForMemory: async () => {},
    assessRisk: async () => ({ at_risk: false }),
    coderState: async () => ({ live: false }),
    restoreInProgress: async () => false,
  });
}

test('live: minimist locked only in client/ (transitive) is bumped by the real npm helper; the root files are byte-identical', { skip: !LIVE, timeout: 900_000 }, async () => {
  const { app, tip, req } = await setup('live-transitive', ROOT_NO_MINIMIST_125, { 'package.json': read('base.package.json'), 'package-lock.json': read('base.package-lock.json') },
    { name: 'minimist', version: '1.2.5', ecosystem: 'npm', ids: ['GHSA-LIVE-MINIMIST'], fixed: '1.2.6' });
  liveDeps(app);
  const r = await W.processRequest(db, req);
  assert.equal(r.action, 'applied', r.reason);
  const commit = await localBranchHeadSha(app, 'main');
  assert.notEqual(commit, tip);
  assert.deepEqual(gitChanged(app.slug, commit), ['client/package-lock.json']);
  const lock = JSON.parse(gitShow(app.slug, commit, 'client/package-lock.json'));
  assert.equal(lock.packages['node_modules/minimist'].version, '1.2.6');
  assert.match(lock.packages['node_modules/minimist'].resolved, /^https:\/\/registry\.npmjs\.org\/minimist\/-\/minimist-1\.2\.6\.tgz$/);
  assert.equal(gitShow(app.slug, commit, 'client/package.json'), read('base.package.json'));
  for (const f of Object.keys(ROOT_NO_MINIMIST_125)) assert.equal(gitShow(app.slug, commit, f), ROOT_NO_MINIMIST_125[f], `${f} changed`);
  const row = db.prepare('SELECT * FROM auto_patch_runs WHERE id = ?').get(r.run_id);
  assert.deepEqual(JSON.parse(row.lockfiles_json), ['client/package-lock.json']);
  console.log(`live transitive: commit ${commit.slice(0, 12)} changed ${gitChanged(app.slug, commit).join(', ')}; client minimist -> ${lock.packages['node_modules/minimist'].version}`);
});

test('live: lodash declared directly in client/ is bumped in client/package.json and client/package-lock.json; the root files are byte-identical', { skip: !LIVE, timeout: 900_000 }, async () => {
  const { app, tip, req } = await setup('live-direct', ROOT_NO_LODASH_41715, { 'package.json': read('base.package.json'), 'package-lock.json': read('base.package-lock.json') },
    { name: 'lodash', version: '4.17.15', ecosystem: 'npm', ids: ['GHSA-LIVE-LODASH'], fixed: '4.17.21' });
  liveDeps(app);
  const r = await W.processRequest(db, req);
  assert.equal(r.action, 'applied', r.reason);
  const commit = await localBranchHeadSha(app, 'main');
  assert.notEqual(commit, tip);
  assert.deepEqual(gitChanged(app.slug, commit).sort(), ['client/package-lock.json', 'client/package.json']);
  const pkg = JSON.parse(gitShow(app.slug, commit, 'client/package.json'));
  assert.equal(pkg.dependencies.lodash, '^4.17.21');
  const lock = JSON.parse(gitShow(app.slug, commit, 'client/package-lock.json'));
  assert.equal(lock.packages['node_modules/lodash'].version, '4.17.21');
  assert.equal(lock.packages[''].dependencies.lodash, '^4.17.21');
  for (const f of Object.keys(ROOT_NO_LODASH_41715)) assert.equal(gitShow(app.slug, commit, f), ROOT_NO_LODASH_41715[f], `${f} changed`);
  console.log(`live direct: commit ${commit.slice(0, 12)} changed ${gitChanged(app.slug, commit).join(', ')}; client lodash ${pkg.dependencies.lodash} -> ${lock.packages['node_modules/lodash'].version}`);
});
