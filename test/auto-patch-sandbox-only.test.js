import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync } from 'fs';
import { tmpdir } from 'os';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';

// Dependency auto-patch on an app that exists only in sandbox: the fix is
// deployed there and the run stops. The network, docker, git and the deployer
// are recording stubs; promoting or filing a promotion request records a call.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-ap-sandbox-only-'));
process.env.ENCRYPTION_KEY = 'f'.repeat(64);
process.env.LOG_LEVEL = 'error';
process.env.BASE_URL = 'http://crane.test';
delete process.env.CRANE_DOMAIN;

const FIX = join(dirname(fileURLToPath(import.meta.url)), 'fixtures', 'auto-patch');
const read = (f) => readFileSync(join(FIX, f), 'utf8');
const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { openVulnRequests, syncVulnRequests } = await import('../server/services/vulnRequests.js');
const { setAppOptOut } = await import('../server/services/autoPatch/policy.js');
const { patchSection } = await import('../server/services/governance/patch.js');
const { alertNewFindings, _setVulnAlertDepsForTests } = await import('../server/services/vulnAlerts.js');
const RC = await import('../server/services/releaseCheck.js');
const W = await import('../server/services/autoPatch/worker.js');

const H = 3600_000;
const TIP = 'a'.repeat(40);
const BUMP = 'b'.repeat(40);
const REVERT = 'c'.repeat(40);
const ownerId = Number(db.prepare("INSERT INTO users (name,email,role,active,api_key_hash,kind) VALUES ('Olga','olga@acme.test','user',1,'h1','human')").run().lastInsertRowid);
const owner = db.prepare('SELECT * FROM users WHERE id = ?').get(ownerId);
const appId = Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type,repo_backend,branch) VALUES ('svc','svc',940,'managed','local','main')").run().lastInsertRowid);
db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(appId, ownerId);
const app = db.prepare('SELECT * FROM apps WHERE id = ?').get(appId);

const FINDING = { name: 'minimist', version: '1.2.5', ecosystem: 'npm', ids: ['GHSA-RCE1'], fixed: '1.2.6' };
const OLD = { name: 'lodash', version: '4.17.15', ecosystem: 'npm', ids: ['GHSA-OLD1'], fixed: '4.17.21' };
const NEW = { name: 'axios', version: '0.21.0', ecosystem: 'npm', ids: ['GHSA-NEW1'], fixed: '0.21.1' };
const ADVISORY = { id: 'GHSA-RCE1', summary: 'Code injection in minimist', database_specific: { cwe_ids: ['CWE-94'] } };
const FILES = { 'package.json': read('base.package.json'), 'package-lock.json': read('base.package-lock.json') };
const notFound = () => Object.assign(new Error('nope'), { code: 'FILE_NOT_FOUND' });

let S;
let calls;
let vulnReq;
const scanRow = (env, findings) => db.prepare(`INSERT INTO app_vuln_scans (app_id, env, source, ecosystem, status, package_count, findings_json, scanned_at)
  VALUES (?, ?, 'deploy', 'npm', ?, 4, ?, datetime('now', '+1 second'))`).run(appId, env, findings.length ? 'findings' : 'ok', findings.length ? JSON.stringify(findings) : null);

beforeEach(() => {
  for (const t of ['auto_patch_runs', 'enhancement_comments', 'enhancement_requests', 'audit_log', 'events', 'email_queue', 'deployments', 'health_state', 'app_auto_patch', 'app_vuln_scans', 'vuln_alerts', 'promotion_requests', 'release_checks', 'app_production_approval']) db.prepare(`DELETE FROM ${t}`).run();
  db.prepare("DELETE FROM settings WHERE key = 'auto_approve_rce_fixes'").run();
  db.prepare("INSERT INTO deployments (app_id, env, status, commit_hash, commit_sha, finished_at) VALUES (?, 'sandbox', 'live', ?, ?, datetime('now', '-1 day'))").run(appId, TIP.slice(0, 8), TIP);
  scanRow('sandbox', [FINDING, OLD]);
  openVulnRequests(db, app, 'sandbox', 'deploy', [FINDING]);
  vulnReq = db.prepare('SELECT id, app_slug, vuln_key FROM enhancement_requests').get();
  S = { tip: TIP, after: [OLD], deploys: ['live', 'live'], down: [false, false], at: {}, restore: false, publishedAgoH: 48 };
  calls = { push: [], deploy: [], risk: [], promote: 0, promotionRequest: 0, releaseCheck: 0, bump: 0 };
  W._setAutoPatchDepsForTests({
    now: () => Date.now(), pollMs: 1, healthSettleMs: 0, deployTimeoutMs: 2000,
    fetchAdvisories: async () => ({ records: new Map([['GHSA-RCE1', ADVISORY]]), failures: new Map() }),
    queryOsv: async () => ({ ok: true, findings: [] }),
    versionInfo: async () => ({ published: new Date(Date.now() - S.publishedAgoH * H), deprecated: null }),
    branchHead: async () => S.tip,
    readFile: async (_a, path) => { if (path in FILES) return { content: FILES[path] }; throw notFound(); },
    listDir: async () => Object.keys(FILES).map((name) => ({ name, isFile: true, isDirectory: false })),
    runBump: async (a) => { calls.bump++; await S.at.bump?.(); return { packageJson: a.packageJson, packageLock: read('transitive.package-lock.json') }; },
    push: async (_a, files, opts) => {
      calls.push.push({ files, opts });
      if (calls.push.length === 2 && S.revertFails) throw new Error('branch moved');
      return { commit: { sha: calls.push.length === 1 ? BUMP : REVERT } };
    },
    deployApp: async (id, _a, env, _p, opts) => {
      const n = calls.deploy.push({ id, env, opts }) - 1;
      const sha = opts?.targetCommit || BUMP;
      if (S.deploys[n] === 'live') db.prepare("UPDATE deployments SET status = 'rolled_back' WHERE app_id = ? AND env = ? AND status = 'live'").run(appId, env);
      db.prepare("UPDATE deployments SET status = ?, commit_hash = ?, commit_sha = ?, finished_at = datetime('now') WHERE id = ?").run(S.deploys[n], sha.slice(0, 8), sha, id);
      db.prepare("INSERT OR REPLACE INTO health_state (app_id, env, is_down, last_check_at) VALUES (?, 'sandbox', ?, datetime('now'))").run(appId, S.down[n] ? 1 : 0);
      scanRow('sandbox', S.after);
      await S.at.deployed?.();
    },
    promoteApp: async () => { calls.promote++; return { deployment_id: 1 }; },
    requestPromotion: async () => { calls.promotionRequest++; return { request: { id: 1 } }; },
    runReleaseCheck: async () => { calls.releaseCheck++; return { id: 1, blocked: false, result: 'pass', checks: [] }; },
    admitHelper: async () => ({ allowed: true }),
    refuseDeployForMemory: async () => {},
    assessRisk: async ({ env }) => { calls.risk.push(env); return { at_risk: !!S.atRisk, summary: '/app/data.db' }; },
    coderState: async () => ({ live: false }),
    restoreInProgress: async () => S.restore,
    resolveCommit: async (_s, h) => [TIP, BUMP, REVERT].find((o) => o.startsWith(String(h))) || null,
  });
});

const run = () => W.processRequest(db, vulnReq);
const row = () => db.prepare('SELECT * FROM auto_patch_runs').get();
const audits = (action) => db.prepare('SELECT * FROM audit_log WHERE action = ?').all(action);
const mails = () => db.prepare("SELECT subject, body_text FROM email_queue WHERE source = 'auto-patch'").all();
const prodRows = () => db.prepare("SELECT COUNT(*) n FROM deployments WHERE env = 'production'").get().n;
const nothingReleased = () => {
  assert.equal(calls.promote, 0, 'never promotes');
  assert.equal(calls.promotionRequest, 0, 'never files a promotion request');
  assert.equal(db.prepare('SELECT COUNT(*) n FROM promotion_requests').get().n, 0);
  assert.ok(calls.deploy.every((c) => c.env === 'sandbox'));
};
const liveProduction = (sha) => db.prepare("INSERT INTO deployments (app_id, env, status, commit_hash, commit_sha, finished_at) VALUES (?, 'production', 'live', ?, ?, datetime('now'))").run(appId, sha && sha.slice(0, 8), sha);

test('no production release: fixed in sandbox, never promoted, and every record says sandbox only', async () => {
  const r = await run();
  assert.equal(r.action, 'applied_sandbox', r.reason);
  nothingReleased();
  assert.equal(prodRows(), 0);
  assert.equal(calls.releaseCheck, 0);
  assert.equal(calls.push.length, 1);
  assert.equal(calls.push[0].opts.expectParent, TIP);
  assert.deepEqual(calls.risk, ['sandbox'], 'the data-loss check reads the one environment that is redeployed');

  const x = row();
  assert.equal(x.status, 'applied_sandbox');
  assert.equal(x.production_deployment_id, null);
  assert.equal(x.promotion_request_id, null);
  assert.equal(x.reason, `fixed in sandbox #${x.sandbox_deployment_id}; this app has no live production release.`);

  assert.equal(audits('change.auto_approved').length, 0, 'that action means production');
  const a = audits('change.auto_patch_sandbox_only');
  assert.equal(a.length, 1);
  assert.equal(JSON.parse(a[0].detail).outcome, 'applied_sandbox');
  assert.match(db.prepare("SELECT summary FROM events WHERE kind = 'change.auto_patch_sandbox_only'").get().summary, /in sandbox; no live production release/);

  const note = db.prepare('SELECT * FROM enhancement_comments').get();
  assert.match(note.body, /in sandbox only .*this app has no live production release/);
  assert.equal(note.status, 'resolved');

  const m = mails();
  assert.equal(m.length, 1);
  assert.match(m[0].subject, /Auto-patched minimist 1\.2\.5 → 1\.2\.6 in sandbox only; the app has no live production release/);
  assert.match(m[0].body_text, /nothing was released to production/);
  assert.doesNotMatch(m[0].body_text, /shipped|Production deployment|promoted/);

  const g = patchSection(db, { nowMs: Date.now() + 1000, sinceMs: Date.now() - H });
  assert.equal(g.runs.counts.applied.total, 0, 'not counted as applied to production');
  assert.equal(g.runs.counts.applied_sandbox.dependency, 1);
  assert.equal(g.runs.recent[0].status, 'applied_sandbox');
});

test('the request closes by the scans, like any other: the clean sandbox scan closes it, a run alone does not', async () => {
  await run();
  const status = () => db.prepare('SELECT status FROM enhancement_requests WHERE id = ?').get(vulnReq.id).status;
  assert.equal(status(), 'new');
  syncVulnRequests(db, app, db.prepare("SELECT * FROM app_vuln_scans WHERE env = 'sandbox' ORDER BY id DESC LIMIT 1").get());
  assert.equal(status(), 'done');
});

test('dual approval for production on: still no promotion request, there is nothing to promote', async () => {
  db.prepare('INSERT INTO app_production_approval (app_id, enabled) VALUES (?, 1)').run(appId);
  assert.equal((await run()).action, 'applied_sandbox');
  nothingReleased();
});

test('the branch tip is not the commit live in sandbox: back to a person, nothing pushed or deployed', async () => {
  S.tip = 'd'.repeat(40);
  const r = await run();
  assert.equal(r.action, 'fallback');
  assert.match(r.reason, /changes that are not live in sandbox \(main is at dddddddddddd, sandbox deployment #\d+ runs aaaaaaaaaaaa\)/);
  assert.equal(calls.bump + calls.push.length + calls.deploy.length, 0);
});

test('sandbox has no recorded commit: back to a person', async () => {
  db.prepare("UPDATE deployments SET commit_hash = NULL, commit_sha = NULL WHERE env = 'sandbox'").run();
  const r = await run();
  assert.equal(r.action, 'fallback');
  assert.match(r.reason, /sandbox deployment #\d+ is live but has no commit recorded/);
  assert.equal(calls.push.length, 0);
});

test('production is live without a recorded commit: back to a person with exactly that reason, sandbox untouched', async () => {
  liveProduction(null);
  const r = await run();
  assert.equal(r.action, 'fallback');
  assert.match(r.reason, /^production deployment #\d+ is live but has no commit recorded, so auto-patch cannot prove what production runs; a person must redeploy production first\.$/);
  assert.equal(calls.bump + calls.push.length + calls.deploy.length, 0);
  assert.equal(audits('change.auto_patch_sandbox_only').length, 0);
});

for (const [name, fields] of [['live', { status: 'live' }], ['being deployed', { status: 'building' }]]) {
  test(`a production release is ${name} by the time the run ends: not promoted, handed to a person, the fix stays in sandbox`, async () => {
    S.at.deployed = () => db.prepare("INSERT INTO deployments (app_id, env, status, commit_hash, commit_sha) VALUES (?, 'production', ?, ?, ?)").run(appId, fields.status, TIP.slice(0, 8), TIP);
    const r = await run();
    assert.equal(r.action, 'fallback');
    assert.match(r.reason, /production deployment #\d+ \(\w+\) appeared while this run was in progress; nothing was promoted/);
    nothingReleased();
    assert.equal(calls.push.length, 1, 'no revert: the fix is healthy in sandbox and waits for a person to promote it');
    assert.equal(audits('change.auto_patch_fallback').length, 1);
    assert.match(mails()[0].subject, /back to you/);
  });
}

test('opted out, or the platform switch off: the app is not touched', async () => {
  setAppOptOut(db, app, { opted_out: true }, owner);
  const r = await run();
  assert.equal(r.action, 'skip');
  assert.match(r.reason, /opted out/);
  db.prepare('DELETE FROM app_auto_patch').run();
  db.prepare("INSERT INTO settings (key, value) VALUES ('auto_approve_rce_fixes', 'false')").run();
  assert.equal((await run()).action, 'skip');
  assert.equal(calls.bump + calls.push.length + calls.deploy.length, 0);
});

test('opted out while the bump is prepared: nothing is pushed or deployed', async () => {
  S.at.bump = () => setAppOptOut(db, app, { opted_out: true }, owner);
  const r = await run();
  assert.equal(r.action, 'fallback');
  assert.match(r.reason, /turned off while this run was in progress .*nothing was changed/);
  assert.equal(calls.push.length + calls.deploy.length, 0);
});

test('a fixed version younger than the cooldown waits', async () => {
  S.publishedAgoH = 2;
  assert.equal((await run()).action, 'deferred');
  assert.equal(calls.bump, 0);
});

test('a redeploy of sandbox would lose data: back to a person', async () => {
  S.atRisk = true;
  const r = await run();
  assert.equal(r.action, 'fallback');
  assert.match(r.reason, /redeploy of sandbox would lose data/);
  assert.equal(calls.push.length + calls.deploy.length, 0);
});

for (const [name, setup, re] of [
  ['the sandbox build fails', () => { S.deploys = ['failed', 'live']; }, /sandbox deployment #\d+ ended failed/],
  ['sandbox fails its health check', () => { S.down = [true, false]; }, /is failing its health check/],
  ['the advisory is still found after the fix', () => { S.after = [FINDING, OLD]; }, /GHSA-RCE1 on minimist is still in the release/],
  ['the fix adds a vulnerable package', () => { S.after = [OLD, NEW]; }, /1 fixable finding\(s\) sandbox did not have before: axios@0\.21\.0/],
]) {
  test(`${name}: the bump is reverted, the reverted commit is deployed to sandbox, a person is told`, async () => {
    setup();
    const r = await run();
    assert.equal(r.action, 'fallback');
    assert.match(r.reason, re);
    assert.match(r.reason, /the bump commit was reverted and sandbox was redeployed without it/);
    assert.equal(calls.push[1].opts.expectParent, BUMP);
    assert.equal(calls.push[1].files.find((f) => f.path === 'package-lock.json').content, FILES['package-lock.json']);
    assert.deepEqual(calls.deploy.map((c) => [c.env, c.opts?.targetCommit]), [['sandbox', undefined], ['sandbox', REVERT]]);
    assert.equal(row().sandbox_deployment_id, calls.deploy[0].id, 'the run names the deployment that failed');
    nothingReleased();
  });
}

test('a failed undo is reported as one', async () => {
  S.down = [true, true];
  assert.match((await run()).reason, /redeploying sandbox without it \(#\d+\) is failing its health check; a person must check sandbox/);
});

test('a revert that cannot be pushed leaves sandbox alone and says so', async () => {
  S.down = [true, false];
  S.revertFails = true;
  assert.match((await run()).reason, /could not be reverted \(branch moved\).*sandbox was not redeployed; a person must check sandbox/);
  assert.equal(calls.deploy.length, 1);
});

test('sandbox cannot be scanned before the fix: deferred, nothing changed', async () => {
  db.prepare('UPDATE app_vuln_scans SET scanned_at = datetime(\'now\', \'-3 days\')').run();
  RC._setReleaseCheckDepsForTests({ scanApp: async () => ({ status: 'error', error: 'OSV query failed' }) });
  try {
    const r = await run();
    assert.equal(r.action, 'deferred');
    assert.match(r.reason, /sandbox could not be scanned before the fix .*OSV query failed/);
    assert.equal(calls.push.length, 0);
  } finally { RC._setReleaseCheckDepsForTests(null); }
});

test('a scan after the fix that read nothing, or failed, is not a pass', async () => {
  const target = { kind: 'npm', ecosystem: 'npm', name: 'minimist', advisory: 'GHSA-RCE1' };
  const before = { ok: true, findings: [FINDING] };
  assert.equal((await RC.compareSandboxScans(before, { ok: true, scanned: false, findings: [] }, target)).ok, false);
  assert.equal((await RC.compareSandboxScans(before, { ok: false, error: 'down' }, target)).why, 'down');
  assert.equal((await RC.compareSandboxScans(before, { ok: true, scanned: true, findings: [] }, target)).ok, true);
});

test('a live production release keeps the production path: promoted, recorded as applied', async () => {
  liveProduction(TIP);
  scanRow('production', [FINDING]);
  const r = await run();
  assert.equal(calls.promote, 1, r.reason);
  assert.deepEqual(calls.risk, ['sandbox', 'production']);
  assert.notEqual(r.action, 'applied_sandbox');
});

test('the "new vulnerability" mail promises a sandbox fix only', async () => {
  _setVulnAlertDepsForTests({ fetchAdvisories: async () => ({ records: new Map([['GHSA-RCE1', ADVISORY]]) }), usesLocalRepo: async () => true });
  try {
    const scan = db.prepare("SELECT * FROM app_vuln_scans WHERE env = 'sandbox'").get();
    await alertNewFindings(db, app, scan);
    const text = db.prepare("SELECT body_text FROM email_queue WHERE source = 'vuln-alert'").get().body_text;
    assert.match(text, /Auto-patch will try this fix by itself, in sandbox only: this app has no live production release/);
    assert.doesNotMatch(text, /then production/);
  } finally { _setVulnAlertDepsForTests(null); }
});
