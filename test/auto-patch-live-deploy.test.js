import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync } from 'fs';
import { tmpdir } from 'os';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';
import { execFileSync } from 'child_process';
import { randomBytes } from 'crypto';

// Live, opt-in (AUTO_PATCH_LIVE_DEPLOY=1; needs Docker, the npm registry and
// api.osv.dev): a throwaway AppCrane (temp DATA_DIR) hosts a local-git managed
// app made of a root server and a client/ folder whose Docker build runs
// `npm ci` on client/package-lock.json. minimist 1.2.5 is locked only there.
// The app is deployed to sandbox and promoted for real, scanned for real, and
// then auto-patch runs with its real defaults: repo reads, npm helper, push,
// sandbox build and deploy, release check, promote. One stub: the OSV advisory
// record handed to the classifier (fetchAdvisories), because minimist's real
// advisory is prototype pollution, which is not RCE and would never be
// auto-patched. The production container is then asked which minimist it has.
// Every container and image this test creates is removed at the end.

const LIVE = process.env.AUTO_PATCH_LIVE_DEPLOY === '1';
const FIX = join(dirname(fileURLToPath(import.meta.url)), 'fixtures', 'auto-patch');
const read = (f) => readFileSync(join(FIX, f), 'utf8');
const SLUG = `aplive${randomBytes(3).toString('hex')}`;
const SLOT = 1400;

const CLIENT_PKG = JSON.stringify({ name: 'client', version: '1.0.0', private: true, dependencies: { mkdirp: '0.5.5' } }, null, 2) + '\n';
function clientLock() {
  const base = JSON.parse(read('base.package-lock.json'));
  const keep = ['node_modules/minimist', 'node_modules/mkdirp'];
  const packages = { '': { name: 'client', version: '1.0.0', dependencies: { mkdirp: '0.5.5' } } };
  for (const k of keep) packages[k] = base.packages[k];
  return JSON.stringify({ name: 'client', version: '1.0.0', lockfileVersion: 3, requires: true, packages }, null, 2) + '\n';
}
const ROOT_PKG = JSON.stringify({ name: 'server', version: '1.0.0', private: true, scripts: { start: 'node server.js' } }, null, 2) + '\n';
const ROOT_LOCK = JSON.stringify({ name: 'server', version: '1.0.0', lockfileVersion: 3, requires: true, packages: { '': { name: 'server', version: '1.0.0' } } }, null, 2) + '\n';
const SERVER = `const http = require('http');
const minimist = () => require('./client/node_modules/minimist/package.json').version;
http.createServer((req, res) => {
  res.setHeader('content-type', 'application/json');
  res.end(JSON.stringify({ status: 'ok', version: '1.0.0', minimist: minimist() }));
}).listen(3000, '0.0.0.0');
`;
const DOCKERFILE = `FROM node:24-bookworm-slim
WORKDIR /app
COPY client/package.json client/package-lock.json client/
RUN cd client && npm ci --ignore-scripts --no-audit --no-fund
COPY package.json server.js ./
EXPOSE 3000
CMD ["node", "server.js"]
`;

const docker = (...a) => execFileSync('docker', a, { encoding: 'utf8' }).trim();
const mine = () => docker('ps', '-a', '--filter', `label=slug=${SLUG}`, '--format', '{{.Names}}');

function cleanup() {
  const names = mine().split('\n').filter(Boolean);
  if (names.length) docker('rm', '-f', ...names);
  const images = docker('images', '--filter', `label=slug=${SLUG}`, '--format', '{{.ID}}').split('\n').filter(Boolean);
  if (images.length) docker('rmi', '-f', ...new Set(images));
}

test('live: auto-patch bumps client/ only, builds and deploys sandbox, passes the release check and promotes; production runs the fixed minimist', { skip: !LIVE && 'set AUTO_PATCH_LIVE_DEPLOY=1', timeout: 1_800_000 }, async () => {
  process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-auto-patch-deploy-'));
  process.env.ENCRYPTION_KEY = 'c'.repeat(64);
  process.env.LOG_LEVEL = process.env.LOG_LEVEL || 'error';
  process.env.BASE_URL = 'http://crane.test';
  const { initDb, getDb } = await import('../server/db.js');
  initDb();
  const db = getDb();
  const lg = await import('../server/services/localGit.js');
  const { pushFilesToManagedRepo, localBranchHeadSha } = await import('../server/services/managedRepo.js');
  const { deployApp, promoteApp } = await import('../server/services/deployer.js');
  const { getPortsForSlot } = await import('../server/services/portAllocator.js');
  const { scanApp } = await import('../server/services/appScan.js');
  const W = await import('../server/services/autoPatch/worker.js');

  const waitLive = async (id) => {
    for (let i = 0; i < 900; i++) {
      const row = db.prepare('SELECT id, status, log FROM deployments WHERE id = ?').get(id);
      if (['live', 'failed', 'rolled_back'].includes(row.status)) return row;
      await new Promise((r) => setTimeout(r, 1000));
    }
    throw new Error(`deployment #${id} did not finish`);
  };
  const appRow = () => db.prepare('SELECT * FROM apps WHERE slug = ?').get(SLUG);

  try {
    await lg.createAppRepo(SLUG);
    db.prepare(`INSERT INTO apps (name,slug,slot,source_type,repo_backend,branch) VALUES (?,?,?,'managed','local','main')`).run(SLUG, SLUG, SLOT);
    const files = {
      'package.json': ROOT_PKG, 'package-lock.json': ROOT_LOCK, 'server.js': SERVER, Dockerfile: DOCKERFILE,
      'client/package.json': CLIENT_PKG, 'client/package-lock.json': clientLock(),
    };
    await pushFilesToManagedRepo(appRow(), Object.entries(files).map(([path, content]) => ({ path, content })), { branch: 'main', deployOnPush: false, message: 'initial' });
    const tip = await localBranchHeadSha(appRow(), 'main');

    // The release a person deployed and promoted: production runs the tip.
    const sb0 = Number(db.prepare(`INSERT INTO deployments (app_id, env, status, commit_hash) VALUES (?, 'sandbox', 'pending', ?)`).run(appRow().id, tip.slice(0, 8)).lastInsertRowid);
    await deployApp(sb0, appRow(), 'sandbox', getPortsForSlot(SLOT));
    const sbRow = await waitLive(sb0);
    assert.equal(sbRow.status, 'live', sbRow.log);
    // Setup only: production must be running the vulnerable release, as an app
    // promoted before the advisory was published is. Today's release check
    // would refuse that promote, so the platform release check is switched off
    // for this one promote (and the production deploy it starts) and the default
    // policy is restored right after it;
    // auto-patch below runs under the default policy.
    db.prepare("INSERT INTO settings (key, value) VALUES ('classification_policy', ?)").run(JSON.stringify({ release_check_mode: 'off' }));
    const p0 = await promoteApp(appRow(), null, {});
    const prodRow = await waitLive(Number(p0.deployment_id));
    db.prepare("DELETE FROM settings WHERE key = 'classification_policy'").run();
    assert.equal(prodRow.status, 'live', prodRow.log);
    const before = JSON.parse(docker('exec', `appcrane-${SLUG}-production`, 'cat', 'client/node_modules/minimist/package.json')).version;
    console.log(`before: production #${prodRow.id} runs minimist ${before}`);
    assert.equal(before, '1.2.5');

    // The real scan of production opens the vulnerability request.
    const scan = await scanApp(db, appRow(), 'production', 'deploy');
    const finding = JSON.parse(scan.findings_json || '[]').find((f) => f.name === 'minimist');
    assert.ok(finding, `the scan did not report minimist: ${scan.status} ${scan.error || ''} ${scan.findings_json}`);
    console.log(`scan: ${finding.name}@${finding.version} ${finding.ids.join(',')} fixed ${finding.fixed}`);
    const req = db.prepare('SELECT id, app_slug, vuln_key FROM enhancement_requests WHERE app_slug = ? AND vuln_key LIKE ?').get(SLUG, '%"minimist"%');
    assert.ok(req, 'no vulnerability request was opened');

    W._setAutoPatchDepsForTests({
      pollMs: 1000, healthSettleMs: 0,
      fetchAdvisories: async (ids) => ({ records: new Map(ids.map((id) => [id, { id, summary: 'Code injection (test stub)', database_specific: { cwe_ids: ['CWE-94'] } }])), failures: new Map() }),
    });
    const r = await W.processRequest(db, req);
    const run = db.prepare('SELECT * FROM auto_patch_runs WHERE id = ?').get(r.run_id);
    console.log(`auto-patch: ${r.action}${r.reason ? ` (${r.reason})` : ''}; commit ${String(run.commit_sha).slice(0, 12)}, sandbox #${run.sandbox_deployment_id}, production #${run.production_deployment_id}, lockfiles ${run.lockfiles_json}`);
    if (r.action !== 'applied') {
      for (const id of [run.sandbox_deployment_id, run.production_deployment_id].filter(Boolean)) console.log(db.prepare('SELECT log FROM deployments WHERE id = ?').get(id).log);
    }
    assert.equal(r.action, 'applied', r.reason);
    for (const id of [run.sandbox_deployment_id, run.production_deployment_id]) {
      const d = db.prepare('SELECT env, status, log FROM deployments WHERE id = ?').get(id);
      console.log(`deployment #${id} (${d.env}, ${d.status}):\n${d.log.split('\n').filter((l) => /Cloned successfully|Lockfile|Image ready|Release check|auto-patch delta|Container .*healthy|health check passed|DEPLOY|is live|Supply-chain verify: OK/i.test(l)).map((l) => `  ${l}`).join('\n')}`);
    }
    const rc = db.prepare('SELECT id, trigger, mode, result, blocked, checks_json FROM release_checks WHERE id = ?').get(run.release_check_id);
    console.log(`release check #${rc.id} (${rc.trigger}): result ${rc.result}, blocked ${rc.blocked}; ${JSON.parse(rc.checks_json).map((c) => `${c.label}: ${c.status}`).join(' | ')}`);
    console.log(`  dependencies: ${JSON.parse(rc.checks_json).find((c) => c.id === 'dependencies')?.reasons.join(' / ')}`);

    const commit = await localBranchHeadSha(appRow(), 'main');
    const changed = execFileSync('git', [`--git-dir=${lg.repoPath(SLUG)}`, 'diff-tree', '--no-commit-id', '--name-only', '-r', commit], { encoding: 'utf8' }).trim();
    assert.equal(changed, 'client/package-lock.json');
    const live = db.prepare("SELECT id, commit_sha FROM deployments WHERE app_id = ? AND env = 'production' AND status = 'live' ORDER BY id DESC LIMIT 1").get(appRow().id);
    assert.equal(live.id, run.production_deployment_id);
    assert.equal(live.commit_sha, commit);
    const after = JSON.parse(docker('exec', `appcrane-${SLUG}-production`, 'cat', 'client/node_modules/minimist/package.json')).version;
    const served = docker('exec', `appcrane-${SLUG}-production`, 'node', '-e', "fetch('http://127.0.0.1:3000').then(r=>r.text()).then(t=>console.log(t))");
    console.log(`after: production #${live.id} (commit ${commit.slice(0, 12)}) runs minimist ${after}; the app answers ${served}`);
    assert.equal(after, '1.2.6');
    assert.equal(JSON.parse(served).minimist, '1.2.6');
  } finally {
    cleanup();
    console.log(`cleanup: containers labelled slug=${SLUG}: [${mine()}]; auto-patch helpers: [${docker('ps', '-a', '--filter', 'label=appcrane.container.type=auto-patch', '--format', '{{.Names}}')}]; proxies: [${docker('ps', '-a', '--filter', 'label=appcrane.container.type=auto-patch-proxy', '--format', '{{.Names}}')}]; images: [${docker('images', '--filter', `label=slug=${SLUG}`, '--format', '{{.Repository}}:{{.Tag}}')}]`);
  }
});
