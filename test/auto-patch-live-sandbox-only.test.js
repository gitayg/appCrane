import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync } from 'fs';
import { tmpdir } from 'os';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';
import { execFileSync } from 'child_process';
import { randomBytes } from 'crypto';

// Live, opt-in (AUTO_PATCH_LIVE_DEPLOY=1; needs Docker, the npm registry and
// api.osv.dev): the sandbox-only path with its real defaults, on a throwaway
// AppCrane whose app was never promoted. First a run whose after-fix scan is
// made to fail, so the real revert and the real redeploy of the reverted commit
// happen; then a run that succeeds on top of that. Stubs: the OSV record handed
// to the classifier (as in auto-patch-live-deploy.test.js) and that one scan.

const LIVE = process.env.AUTO_PATCH_LIVE_DEPLOY === '1';
const FIX = join(dirname(fileURLToPath(import.meta.url)), 'fixtures', 'auto-patch');
const SLUG = `apsbx${randomBytes(3).toString('hex')}`;
const SLOT = 1410;
const docker = (...a) => execFileSync('docker', a, { encoding: 'utf8' }).trim();

function cleanup() {
  const names = docker('ps', '-a', '--filter', `label=slug=${SLUG}`, '--format', '{{.Names}}').split('\n').filter(Boolean);
  if (names.length) docker('rm', '-f', ...names);
  const images = docker('images', '--filter', `label=slug=${SLUG}`, '--format', '{{.ID}}').split('\n').filter(Boolean);
  if (images.length) docker('rmi', '-f', ...new Set(images));
}

function repoFiles() {
  const base = JSON.parse(readFileSync(join(FIX, 'base.package-lock.json'), 'utf8'));
  const pkg = { name: 'server', version: '1.0.0', private: true, scripts: { start: 'node server.js' }, dependencies: { mkdirp: '0.5.5' } };
  const lock = {
    name: 'server', version: '1.0.0', lockfileVersion: 3, requires: true,
    packages: { '': { name: 'server', version: '1.0.0', dependencies: { mkdirp: '0.5.5' } }, 'node_modules/minimist': base.packages['node_modules/minimist'], 'node_modules/mkdirp': base.packages['node_modules/mkdirp'] },
  };
  return {
    'package.json': JSON.stringify(pkg, null, 2) + '\n',
    'package-lock.json': JSON.stringify(lock, null, 2) + '\n',
    'server.js': "require('http').createServer((q, s) => { s.setHeader('content-type', 'application/json'); s.end(JSON.stringify({ status: 'ok', version: '1.0.0' })); }).listen(3000, '0.0.0.0');\n",
    Dockerfile: 'FROM node:24-bookworm-slim\nWORKDIR /app\nCOPY package.json package-lock.json ./\nRUN npm ci --ignore-scripts --no-audit --no-fund\nCOPY server.js ./\nEXPOSE 3000\nCMD ["node", "server.js"]\n',
  };
}

test('live: an app never promoted is fixed in sandbox; a failed fix is undone for real first', { skip: !LIVE && 'set AUTO_PATCH_LIVE_DEPLOY=1', timeout: 1_800_000 }, async () => {
  process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-ap-live-sandbox-'));
  process.env.ENCRYPTION_KEY = 'c'.repeat(64);
  process.env.LOG_LEVEL = process.env.LOG_LEVEL || 'error';
  process.env.BASE_URL = 'http://crane.test';
  const { initDb, getDb } = await import('../server/db.js');
  initDb();
  const db = getDb();
  const lg = await import('../server/services/localGit.js');
  const { pushFilesToManagedRepo, localBranchHeadSha } = await import('../server/services/managedRepo.js');
  const { deployApp } = await import('../server/services/deployer.js');
  const { getPortsForSlot } = await import('../server/services/portAllocator.js');
  const { sandboxBaseline } = await import('../server/services/releaseCheck.js');
  const W = await import('../server/services/autoPatch/worker.js');
  const appRow = () => db.prepare('SELECT * FROM apps WHERE slug = ?').get(SLUG);
  const liveSandbox = () => db.prepare("SELECT id, commit_sha FROM deployments WHERE app_id = ? AND env = 'sandbox' AND status = 'live' ORDER BY id DESC LIMIT 1").get(appRow().id);
  const minimist = () => JSON.parse(docker('exec', `appcrane-${SLUG}-sandbox`, 'cat', 'node_modules/minimist/package.json')).version;

  try {
    await lg.createAppRepo(SLUG);
    db.prepare("INSERT INTO apps (name,slug,slot,source_type,repo_backend,branch) VALUES (?,?,?,'managed','local','main')").run(SLUG, SLUG, SLOT);
    await pushFilesToManagedRepo(appRow(), Object.entries(repoFiles()).map(([path, content]) => ({ path, content })), { branch: 'main', deployOnPush: false, message: 'initial' });
    const id = Number(db.prepare("INSERT INTO deployments (app_id, env, status) VALUES (?, 'sandbox', 'pending')").run(appRow().id).lastInsertRowid);
    await deployApp(id, appRow(), 'sandbox', getPortsForSlot(SLOT));
    assert.equal(minimist(), '1.2.5');
    const req = db.prepare('SELECT id, app_slug, vuln_key FROM enhancement_requests WHERE app_slug = ? AND vuln_key LIKE ?').get(SLUG, '%"minimist"%');
    assert.ok(req, 'the deploy-time scan of sandbox opened no request for minimist');

    const deps = {
      pollMs: 1000, healthSettleMs: 0,
      fetchAdvisories: async (ids) => ({ records: new Map(ids.map((i) => [i, { id: i, summary: 'Code injection (test stub)', database_specific: { cwe_ids: ['CWE-94'] } }])), failures: new Map() }),
    };
    let scans = 0;
    W._setAutoPatchDepsForTests({ ...deps, sandboxBaseline: async (...a) => (++scans === 2 ? { ok: false, error: 'made to fail' } : sandboxBaseline(...a)) });
    const bad = await W.processRequest(db, req);
    console.log(`made to fail: ${bad.action} (${bad.reason})`);
    assert.equal(bad.action, 'fallback');
    assert.match(bad.reason, /the bump commit was reverted and sandbox was redeployed without it/);
    assert.equal(minimist(), '1.2.5', 'sandbox runs the old code again');
    const tip = await localBranchHeadSha(appRow(), 'main');
    assert.equal(liveSandbox().commit_sha, tip, 'the branch and sandbox are on the same commit again');

    db.prepare("UPDATE auto_patch_runs SET status = 'deferred', retry_after = NULL").run();
    db.prepare("UPDATE enhancement_requests SET status = 'new' WHERE id = ?").run(req.id);
    W._setAutoPatchDepsForTests(deps);
    const ok = await W.processRequest(db, req);
    console.log(`fixed: ${ok.action} (${ok.reason})`);
    assert.equal(ok.action, 'applied_sandbox', ok.reason);
    assert.equal(minimist(), '1.2.6');
    assert.equal(db.prepare("SELECT COUNT(*) n FROM deployments WHERE env = 'production'").get().n, 0);
    assert.equal(db.prepare('SELECT COUNT(*) n FROM release_checks').get().n, 0);
    const r = db.prepare('SELECT status, done_note FROM enhancement_requests WHERE id = ?').get(req.id);
    console.log(`request: ${r.status} (${r.done_note})`);
    assert.equal(r.status, 'done', 'closed by the deploy-time scan');
    console.log(`containers: ${docker('ps', '-a', '--filter', `label=slug=${SLUG}`, '--format', '{{.Names}}')}`);
  } finally {
    W._setAutoPatchDepsForTests(null);
    cleanup();
    console.log(`left over: [${docker('ps', '-a', '--filter', `label=slug=${SLUG}`, '--format', '{{.Names}}')}]`);
  }
});
