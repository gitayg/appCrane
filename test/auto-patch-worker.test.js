import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync } from 'fs';
import { tmpdir } from 'os';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';

// The RCE auto-patch worker end to end, with the network, docker, git and the
// deployer replaced by recording stubs. Each guardrail has a test that shows
// production is not touched when it fails.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-auto-patch-worker-'));
process.env.ENCRYPTION_KEY = 'f'.repeat(64);
process.env.LOG_LEVEL = 'error';
process.env.BASE_URL = 'http://crane.test';
delete process.env.CRANE_DOMAIN;

const FIX = join(dirname(fileURLToPath(import.meta.url)), 'fixtures', 'auto-patch');
const read = (f) => readFileSync(join(FIX, f), 'utf8');
const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { openVulnRequests } = await import('../server/services/vulnRequests.js');
const W = await import('../server/services/autoPatch/worker.js');
const { sendAutoPatchMail } = await import('../server/services/autoPatch/mail.js');
const { setAppOptOut } = await import('../server/services/autoPatch/policy.js');

const H = 3600_000;
const TIP = 'a'.repeat(40);
const BUMP = 'b'.repeat(40);
const REVERT = 'c'.repeat(40);

const ownerId = Number(db.prepare("INSERT INTO users (name,email,role,active,api_key_hash,kind) VALUES ('Olga','olga@acme.test','user',1,'h1','human')").run().lastInsertRowid);
const owner = db.prepare('SELECT * FROM users WHERE id = ?').get(ownerId);
function makeApp(slug, slot, local) {
  const id = Number(db.prepare(`INSERT INTO apps (name,slug,slot,source_type,repo_backend,branch) VALUES (?,?,?,'managed',?,'main')`)
    .run(slug, slug, slot, local ? 'local' : null).lastInsertRowid);
  db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(id, ownerId);
  return db.prepare('SELECT * FROM apps WHERE id = ?').get(id);
}
const app = makeApp('svc', 950, true);
const gh = makeApp('ghapp', 951, false);

const FINDING = { name: 'minimist', version: '1.2.5', ecosystem: 'npm', ids: ['GHSA-RCE1'], fixed: '1.2.6' };
const NOT_RCE = { name: 'lodash', version: '4.17.15', ecosystem: 'npm', ids: ['GHSA-PP01'], fixed: '4.17.19' };
for (const a of [app, gh]) {
  db.prepare(`INSERT INTO app_vuln_scans (app_id, env, source, ecosystem, status, package_count, findings_json)
    VALUES (?, 'production', 'deploy', 'npm', 'findings', 4, ?)`).run(a.id, JSON.stringify([FINDING, NOT_RCE]));
  openVulnRequests(db, a, 'production', 'deploy', [FINDING, NOT_RCE]);
}
const reqFor = (a, id) => db.prepare('SELECT id, app_slug, vuln_key FROM enhancement_requests WHERE app_slug = ? AND vuln_key LIKE ?').get(a.slug, `%"${id}"]`);

const ADVISORIES = {
  'GHSA-RCE1': { id: 'GHSA-RCE1', summary: 'Code injection in minimist', database_specific: { cwe_ids: ['CWE-94'] } },
  'GHSA-PP01': { id: 'GHSA-PP01', summary: 'Prototype Pollution in lodash', database_specific: { cwe_ids: ['CWE-1321'] } },
};
const BASE_FILES = { 'package.json': read('base.package.json'), 'package-lock.json': read('base.package-lock.json') };
// The branch tip's files, by repo path. Tests add subfolders (client/...) to it.
const repoFiles = { ...BASE_FILES };
const notFound = () => { const e = new Error('nope'); e.code = 'FILE_NOT_FOUND'; return e; };
// One folder of repoFiles, as listManagedRepoDir returns it.
function listDir(_a, dir) {
  const pre = dir ? `${dir}/` : '';
  const out = new Map();
  for (const path of Object.keys(repoFiles)) {
    if (!path.startsWith(pre)) continue;
    const [name, ...rest] = path.slice(pre.length).split('/');
    out.set(name, { name, isFile: rest.length === 0, isDirectory: rest.length > 0 });
  }
  if (dir && !out.size) throw notFound();
  return [...out.values()];
}

let S;
let calls;
function reset() {
  for (const k of Object.keys(repoFiles)) delete repoFiles[k];
  Object.assign(repoFiles, BASE_FILES);
  for (const t of ['auto_patch_runs', 'enhancement_comments', 'audit_log', 'events', 'email_queue', 'deployments', 'health_state', 'app_auto_patch']) db.prepare(`DELETE FROM ${t}`).run();
  db.prepare("DELETE FROM settings WHERE key = 'auto_approve_rce_fixes'").run();
  // Production runs the branch tip: the only state auto-patch may build on.
  db.prepare(`INSERT INTO deployments (app_id, env, status, commit_hash, finished_at) VALUES (?, 'production', 'live', ?, datetime('now', '-1 day'))`).run(app.id, TIP.slice(0, 8));
  S = {
    tip: TIP, onReleaseCheck: null, onPromote: null, objects: [TIP, BUMP, REVERT],
    now: Date.parse('2026-10-22T12:00:00Z'), publishedAgoH: 48, fixedHasAdvisory: false, bump: null,
    sandbox: 'live', sandboxDown: false, rcBlocked: false, prod: 'live', prodDown: false, coder: { live: false }, restore: false,
  };
  calls = { listed: [], bumpIn: [], push: [], deploy: [], promote: [], rollback: [], releaseCheck: 0, bump: 0, osv: 0, osvVersions: [], bumpTo: [], rcCtx: [] };
  W._setAutoPatchDepsForTests({
    now: () => S.now, pollMs: 1, healthSettleMs: 0, deployTimeoutMs: 2000,
    fetchAdvisories: async (ids) => ({ records: new Map(ids.map((i) => [i, ADVISORIES[i]])), failures: new Map() }),
    queryOsv: async (pkgs) => {
      calls.osv++;
      calls.osvVersions.push(pkgs.map((p) => p.version));
      if (S.osvDown && pkgs.length > 1) return { ok: false, findings: [], error: 'down' };
      const bad = (p) => (S.fixedHasAdvisory && p.version === '1.2.6') || (S.flagged || []).includes(p.version) || (S.flaggedPkgs || []).includes(`${p.name}@${p.version}`);
      return { ok: true, findings: pkgs.filter(bad).map((p) => ({ ...FINDING, name: p.name, version: p.version, ids: ['GHSA-NEW1'] })) };
    },
    versionInfo: async (name) => ({ published: new Date(S.now - (S.agoByName?.[name] ?? S.publishedAgoH) * H), deprecated: S.deprecated || null }),
    versionList: async () => { if (S.listDown) throw new Error('down'); return (S.versions || []).map((v) => ({ version: v.v, deprecated: v.dep || null, published: new Date(S.now - (v.agoH ?? 48) * H) })); },
    productionBaseline: async () => S.baseline || { ok: true, scan_id: 1, findings: [FINDING, NOT_RCE] },
    branchHead: async () => S.tip,
    readFile: async (_a, path) => { if (path in repoFiles) return { content: repoFiles[path] }; throw notFound(); },
    listDir: async (a, dir) => { calls.listed.push(dir); return listDir(a, dir); },
    runBump: async (a) => {
      calls.bump++; calls.bumpTo.push(a.version); calls.bumpIn.push(a.packageLock);
      if (S.bumpError) throw S.bumpError;
      return S.bump || { packageJson: a.packageJson, packageLock: read('transitive.package-lock.json').replaceAll('1.2.6', a.version) };
    },
    push: async (_a, files, opts) => { calls.push.push({ files: files.map((f) => f.path), opts }); return { commit: { sha: calls.push.length === 1 ? BUMP : REVERT } }; },
    deployApp: async (id, _a, env) => {
      calls.deploy.push({ id, env });
      db.prepare("UPDATE deployments SET status = ?, commit_hash = ?, commit_sha = ?, finished_at = datetime('now') WHERE id = ?").run(S.sandbox, BUMP.slice(0, 8), S.sandboxSha || null, id);
      db.prepare("INSERT OR REPLACE INTO health_state (app_id, env, is_down, last_check_at) VALUES (?, 'sandbox', ?, datetime('now'))").run(app.id, S.sandboxDown ? 1 : 0);
    },
    runReleaseCheck: async (ctx) => {
      calls.releaseCheck++; calls.rcCtx.push(ctx); await S.onReleaseCheck?.();
      if (S.rcChecks) {
        const id = Number(db.prepare(`INSERT INTO release_checks (app_id, env, trigger, candidate, data_classification, mode, result, blocked, checks_json)
          VALUES (?, 'production', 'auto-patch', 'x', 'internal', 'warn', 'warn', 0, ?)`).run(app.id, JSON.stringify(S.rcChecks)).lastInsertRowid);
        return { id, blocked: false, result: 'warn', checks: S.rcChecks };
      }
      return { id: 77, blocked: S.rcBlocked, result: S.rcBlocked ? 'fail' : 'pass', checks: S.rcBlocked ? [{ status: 'fail', label: 'Dependency scan', reasons: ['1 vulnerable package'] }] : [] };
    },
    promoteApp: async (a, userId, opts) => {
      calls.promote.push({ userId, opts });
      await S.onPromote?.();
      const id = Number(db.prepare(`INSERT INTO deployments (app_id, env, status, commit_hash, finished_at) VALUES (?, 'production', ?, ?, datetime('now', '-1 minute'))`).run(a.id, S.prod, BUMP.slice(0, 8)).lastInsertRowid);
      db.prepare("INSERT OR REPLACE INTO health_state (app_id, env, is_down, last_check_at) VALUES (?, 'production', ?, datetime('now', '+1 minute'))").run(a.id, S.prodDown ? 1 : 0);
      return { deployment_id: id };
    },
    rollbackApp: async (...a) => { calls.rollback.push(a); return { deployment_id: 999, rollback_to: 1 }; },
    admitHelper: async () => ({ allowed: true }),
    refuseDeployForMemory: async () => {},
    assessRisk: async () => ({ at_risk: false }),
    coderState: async () => S.coder,
    restoreInProgress: async () => S.restore,
    // The repository's objects: a hash resolves only when exactly one has that prefix.
    resolveCommit: async (_slug, h) => { const m = S.objects.filter((o) => o.startsWith(String(h))); return m.length === 1 ? m[0] : null; },
  });
}
beforeEach(reset);

const run = (a = app, id = 'GHSA-RCE1') => W.processRequest(db, reqFor(a, id));
const runRow = () => db.prepare("SELECT * FROM auto_patch_runs WHERE advisory_id = 'GHSA-RCE1' AND app_id = ?").get(app.id);
const audits = (action) => db.prepare('SELECT * FROM audit_log WHERE action = ?').all(action);

test('applied: every guardrail holds, production gets exactly the bump, one audit row, one event, one e-mail', async () => {
  const r = await run();
  assert.equal(r.action, 'applied', r.reason);
  const row = runRow();
  assert.equal(row.status, 'applied');
  assert.equal(row.from_version, '1.2.5');
  assert.equal(row.to_version, '1.2.6');
  assert.equal(row.commit_sha, BUMP);
  assert.deepEqual(calls.push.map((p) => p.files), [['package-lock.json']]);
  assert.equal(calls.push[0].opts.expectParent, TIP);
  assert.equal(calls.push[0].opts.deployOnPush, false);
  assert.equal(calls.promote.length, 1);
  assert.equal(calls.promote[0].userId, null);
  assert.equal(calls.promote[0].opts.expectSandboxDeploymentId, row.sandbox_deployment_id);
  assert.equal(calls.rollback.length, 0);

  const a = audits('change.auto_approved');
  assert.equal(a.length, 1);
  assert.equal(a[0].user_id, null);
  assert.equal(a[0].actor_kind, 'system');
  const d = JSON.parse(a[0].detail);
  assert.equal(d.actor, 'AppCrane auto-patch');
  assert.match(d.policy, /security auto-patch policy v2/);
  assert.equal(d.advisory, 'GHSA-RCE1');
  assert.equal(d.outcome, 'applied');
  assert.equal(d.sandbox_deployment_id, row.sandbox_deployment_id);
  assert.equal(d.production_deployment_id, row.production_deployment_id);
  assert.equal(db.prepare("SELECT COUNT(*) n FROM events WHERE kind = 'change.auto_approved'").get().n, 1);

  const notes = db.prepare('SELECT * FROM enhancement_comments WHERE enhancement_id = ?').all(row.request_id);
  assert.equal(notes.length, 1);
  assert.equal(notes[0].author_name, 'AppCrane auto-patch');
  assert.equal(notes[0].status, 'resolved');

  assert.equal(db.prepare("SELECT COUNT(*) n FROM email_queue WHERE source = 'auto-patch' AND to_email = 'olga@acme.test'").get().n, 1);
  assert.equal(sendAutoPatchMail(db, app, row), 0, 'a second send is deduped');
  const sweep = await W.runAutoPatchSweep(db);
  assert.ok(!sweep.results.some((x) => x.request_id === row.request_id), 'not looked at again');
  assert.equal(db.prepare("SELECT COUNT(*) n FROM email_queue WHERE source = 'auto-patch'").get().n, 1);
  assert.equal(audits('change.auto_approved').length, 1);
});

test('fallback: the fixed version has an advisory of its own and no later release in its major; nothing is committed', async () => {
  S.fixedHasAdvisory = true;
  S.versions = [{ v: '1.2.6' }, { v: '2.0.0' }];
  const r = await run();
  assert.equal(r.action, 'fallback');
  assert.match(r.reason, /^minimist@1\.2\.6 has advisories of its own \(GHSA-NEW1\) and no later 1\.x release/);
  assert.doesNotMatch(r.reason, /deprecated on npm \(/);
  assert.equal(calls.push.length, 0);
  assert.equal(calls.promote.length, 0);
  const note = db.prepare('SELECT * FROM enhancement_comments').get();
  assert.equal(note.status, 'open');
  assert.match(note.body, /did not apply/);
  assert.equal(audits('change.auto_patch_fallback').length, 1);
  assert.equal(db.prepare("SELECT COUNT(*) n FROM email_queue WHERE source = 'auto-patch'").get().n, 1);
});

test('cooldown: a fix published 2h ago is deferred, then applied once 24h have passed', async () => {
  S.publishedAgoH = 2;
  const r = await run();
  assert.equal(r.action, 'deferred');
  assert.equal(calls.push.length, 0);
  assert.equal(calls.bump, 0);
  assert.ok(runRow().retry_after, JSON.stringify(runRow()));
  assert.equal(W.candidateRequests(db, S.now).some((c) => c.app_slug === 'svc' && c.vuln_key.includes('GHSA-RCE1')), false, 'not retried before the cooldown');
  assert.equal(db.prepare("SELECT COUNT(*) n FROM email_queue WHERE source = 'auto-patch'").get().n, 0);
  S.now += 23 * H;
  S.publishedAgoH = 25;
  assert.equal(W.candidateRequests(db, S.now).some((c) => c.app_slug === 'svc' && c.vuln_key.includes('GHSA-RCE1')), true);
  assert.equal((await run()).action, 'applied');
});

test('sandbox health fails: back to a person, the bump is reverted, production untouched', async () => {
  S.sandboxDown = true;
  const r = await run();
  assert.equal(r.action, 'fallback');
  assert.match(r.reason, /sandbox deployment #\d+ is failing its health check/);
  assert.equal(calls.promote.length, 0);
  assert.equal(calls.releaseCheck, 0);
  assert.equal(calls.push.length, 2);
  assert.equal(calls.push[1].opts.expectParent, BUMP);
  assert.equal(db.prepare("SELECT COUNT(*) n FROM deployments WHERE env = 'production'").get().n, 1, 'only the release that was already there');
});

test('sandbox deploy fails outright: back to a person, production untouched', async () => {
  S.sandbox = 'failed';
  const r = await run();
  assert.equal(r.action, 'fallback');
  assert.equal(calls.promote.length, 0);
});

test('release check refuses: no promote', async () => {
  S.rcBlocked = true;
  const r = await run();
  assert.equal(r.action, 'fallback');
  assert.match(r.reason, /release check #77 did not pass/);
  assert.equal(calls.promote.length, 0);
  assert.equal(runRow().release_check_id, 77);
});

test('production fails its deploy health gate: recorded as rolled back, owners told', async () => {
  S.prod = 'failed';
  const r = await run();
  assert.equal(r.action, 'rolled_back');
  const a = audits('change.auto_approved');
  assert.equal(a.length, 1);
  assert.equal(JSON.parse(a[0].detail).outcome, 'rolled_back');
  assert.equal(db.prepare("SELECT COUNT(*) n FROM email_queue WHERE source = 'auto-patch'").get().n, 1);
});

test('production goes live then fails health: automatic rollback', async () => {
  S.prodDown = true;
  const r = await run();
  assert.equal(r.action, 'rolled_back');
  assert.equal(calls.rollback.length, 1);
  assert.equal(calls.rollback[0][1], 'production');
});

test('a bump that moves an unrelated dependency is refused before anything is committed', async () => {
  const lock = JSON.parse(read('transitive.package-lock.json'));
  lock.packages['node_modules/ms'].version = '2.1.2';
  S.bump = { packageJson: repoFiles['package.json'], packageLock: JSON.stringify(lock, null, 2) };
  const r = await run();
  assert.equal(r.action, 'fallback');
  assert.match(r.reason, /changed more than minimist/);
  assert.equal(calls.push.length, 0);
});

// minimist 1.2.6 as if it required a new package of its own, minimist-core:
// that entry is in minimist's chain, so it may move, after the same checks.
function chainBump() {
  const lock = JSON.parse(read('transitive.package-lock.json'));
  lock.packages['node_modules/minimist'].dependencies = { 'minimist-core': '1.0.0' };
  lock.packages['node_modules/minimist-core'] = { version: '1.0.0', resolved: 'https://registry.npmjs.org/minimist-core/-/minimist-core-1.0.0.tgz', license: 'MIT' };
  return { packageJson: repoFiles['package.json'], packageLock: JSON.stringify(lock, null, 2) };
}

test('chain: a package the fixed version alone requires moves with it, after its own checks; the row, note, commit and e-mail name it', async () => {
  S.bump = chainBump();
  const r = await run();
  assert.equal(r.action, 'applied', r.reason);
  assert.equal(runRow().also_moved, '+minimist-core 1.0.0');
  assert.deepEqual(calls.osvVersions.at(-1), ['1.0.0'], 'OSV was asked about the moved version');
  assert.match(calls.push[0].opts.message, /Also moved by the resolver: \+minimist-core 1\.0\.0\./);
  const note = db.prepare('SELECT body FROM enhancement_comments').get().body;
  assert.match(note, /also moved what the fixed version requires: \+minimist-core 1\.0\.0/);
  const mail = db.prepare("SELECT body_text FROM email_queue WHERE source = 'auto-patch'").get();
  assert.match(mail.body_text, /Also moved, because the fixed version requires it: \+minimist-core 1\.0\.0/);
  assert.equal(JSON.parse(audits('change.auto_approved')[0].detail).also_moved, '+minimist-core 1.0.0');
});

test('chain: a moved package inside the cooldown defers the run, naming it; nothing is pushed', async () => {
  S.bump = chainBump();
  S.agoByName = { 'minimist-core': 2 };
  const r = await run();
  assert.equal(r.action, 'deferred');
  assert.match(r.reason, /also moves minimist-core@1\.0\.0 \(published [^)]+\), inside the policy's 24h cooldown/);
  assert.equal(calls.push.length, 0);
  assert.ok(runRow().retry_after);
});

test('chain: a moved package with an advisory of its own goes to a person, naming it; nothing is pushed', async () => {
  S.bump = chainBump();
  S.flaggedPkgs = ['minimist-core@1.0.0'];
  const r = await run();
  assert.equal(r.action, 'fallback');
  assert.match(r.reason, /also moves minimist-core@1\.0\.0, which has advisories of its own \(GHSA-NEW1\)/);
  assert.equal(calls.push.length, 0);
});

test('a non-RCE advisory is left to the human flow silently', async () => {
  const r = await run(app, 'GHSA-PP01');
  assert.equal(r.action, 'ineligible');
  assert.equal(calls.bump, 0);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM enhancement_comments').get().n, 0);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM email_queue').get().n, 0);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM audit_log').get().n, 0);
});

test('a GitHub-backed app is not touched at all', async () => {
  const r = await run(gh);
  assert.equal(r.action, 'skip');
  assert.match(r.reason, /not a crane-hosted/);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM auto_patch_runs WHERE app_id = ?').get(gh.id).n, 0);
  assert.equal(calls.osv + calls.bump + calls.push.length, 0);
});

test('one auto-patch per app at a time', async () => {
  db.prepare("INSERT INTO auto_patch_runs (app_id, advisory_id, ecosystem, package, status) VALUES (?, 'GHSA-OTHER', 'npm', 'x', 'running')").run(app.id);
  const r = await run();
  assert.equal(r.action, 'skip');
  assert.match(r.reason, /another auto-patch is running/);
  assert.equal(calls.push.length + calls.bump, 0);
  assert.throws(() => db.prepare("INSERT INTO auto_patch_runs (app_id, advisory_id, ecosystem, package, status) VALUES (?, 'GHSA-THIRD', 'npm', 'y', 'running')").run(app.id), /UNIQUE/);
});

test('a coder session with uncommitted work (or mid-turn) is never overridden', async () => {
  S.coder = { live: true, dirty: true };
  let r = await run();
  assert.equal(r.action, 'skip');
  assert.match(r.reason, /uncommitted work/);
  S.coder = { live: true, busy: true };
  r = await run();
  assert.equal(r.action, 'skip');
  assert.equal(db.prepare('SELECT COUNT(*) n FROM auto_patch_runs').get().n, 0);
  assert.equal(calls.push.length + calls.bump, 0);
});

test('skipped during a database restore, and when the app is opted out', async () => {
  S.restore = true;
  assert.match((await run()).reason, /restore/);
  S.restore = false;
  const admin = db.prepare("SELECT * FROM users WHERE id = ?").get(ownerId);
  setAppOptOut(db, app, { opted_out: true }, admin);
  assert.match((await run()).reason, /auto-patch is off/);
  assert.equal(calls.push.length + calls.bump, 0);
  void owner;
});

const { setPolicy } = await import('../server/services/autoPatch/policy.js');
const platformAdmin = () => {
  const id = db.prepare("SELECT id FROM users WHERE email = 'pa@acme.test'").get()?.id
    ?? Number(db.prepare("INSERT INTO users (name,email,role,active,api_key_hash,kind) VALUES ('Pat','pa@acme.test','platform_admin',1,'h2','human')").run().lastInsertRowid);
  return db.prepare('SELECT * FROM users WHERE id = ?').get(id);
};
const prodRows = () => db.prepare("SELECT COUNT(*) n FROM deployments WHERE env = 'production'").get().n;

test('the branch has a commit production does not run: back to a person, nothing pushed or promoted', async () => {
  S.tip = 'd'.repeat(40);
  const r = await run();
  assert.equal(r.action, 'fallback');
  assert.match(r.reason, /changes that are not in production/);
  assert.equal(calls.bump, 0);
  assert.equal(calls.push.length, 0);
  assert.equal(calls.deploy.length, 0);
  assert.equal(calls.promote.length, 0);
  assert.equal(prodRows(), 1);
});

test('neither production nor sandbox has a live release: back to a person, nothing pushed', async () => {
  db.prepare("DELETE FROM deployments WHERE env = 'production'").run();
  const r = await run();
  assert.equal(r.action, 'fallback');
  assert.match(r.reason, /no live production release and no live sandbox release either/);
  assert.equal(calls.push.length + calls.promote.length, 0);
});

for (const [name, flip, re] of [
  ['the platform switch is turned off', () => setPolicy(db, { enabled: false }, platformAdmin()), /turned off .*platform setting is off/],
  ['the app is opted out', () => setAppOptOut(db, app, { opted_out: true }, owner), /turned off .*opted out/],
  ['a database restore starts', () => { S.restore = true; }, /database restore started/],
]) {
  test(`${name} between sandbox and promote: no promote, the bump is reverted, owners told`, async () => {
    S.onReleaseCheck = flip;
    const r = await run();
    assert.equal(r.action, 'fallback');
    assert.match(r.reason, re);
    assert.match(r.reason, /nothing was promoted/);
    assert.equal(calls.promote.length, 0);
    assert.equal(calls.push.length, 2, 'bump, then its revert');
    assert.equal(calls.push[1].opts.expectParent, BUMP);
    assert.match(calls.push[1].opts.message, /not promoted/);
    assert.equal(prodRows(), 1);
    assert.equal(runRow().status, 'fallback');
    assert.equal(audits('change.auto_patch_fallback').length, 1);
    assert.equal(db.prepare("SELECT COUNT(*) n FROM email_queue WHERE source = 'auto-patch'").get().n, 1);
  });
}

test('production changed between sandbox and promote: no promote', async () => {
  S.onReleaseCheck = () => db.prepare(`INSERT INTO deployments (app_id, env, status, commit_hash) VALUES (?, 'production', 'live', 'eeeeeeee')`).run(app.id);
  const r = await run();
  assert.equal(r.action, 'fallback');
  assert.match(r.reason, /production changed/);
  assert.equal(calls.promote.length, 0);
});

test('turned off after promote: an unhealthy production is not rolled back by the worker, and owners are told to act', async () => {
  S.prodDown = true;
  S.onPromote = () => setPolicy(db, { enabled: false }, platformAdmin());
  const r = await run();
  assert.equal(r.action, 'fallback');
  assert.match(r.reason, /automatic rollback did not run because auto-patch was turned off/);
  assert.equal(calls.rollback.length, 0);
  const mail = db.prepare("SELECT subject FROM email_queue WHERE source = 'auto-patch'").get();
  assert.match(mail.subject, /NOT rolled back/);
});

test('a restore that starts after promote stops the worker\'s rollback too', async () => {
  S.prodDown = true;
  S.onPromote = () => { S.restore = true; };
  const r = await run();
  assert.equal(r.action, 'fallback');
  assert.match(r.reason, /database restore started/);
  assert.equal(calls.rollback.length, 0);
});

test('a tip that shares production\'s short hash but is a different commit: back to a person', async () => {
  const crafted = TIP.slice(0, 8) + '9'.repeat(32);
  S.tip = crafted;
  db.prepare("UPDATE deployments SET commit_sha = ? WHERE env = 'production'").run(TIP);
  const r = await run();
  assert.equal(r.action, 'fallback');
  assert.match(r.reason, /changes that are not in production/);
  assert.equal(calls.push.length + calls.promote.length + calls.bump, 0);
});

test('an older production row whose short hash is ambiguous in the repository: back to a person', async () => {
  S.tip = TIP;
  S.objects = [TIP, TIP.slice(0, 8) + '9'.repeat(32), BUMP, REVERT];
  const r = await run();
  assert.equal(r.action, 'fallback');
  assert.match(r.reason, /does not name exactly one commit/);
  assert.equal(calls.push.length + calls.promote.length + calls.bump, 0);
});

test('a production row with the full SHA recorded is matched exactly, without resolving the short hash', async () => {
  db.prepare("UPDATE deployments SET commit_sha = ?, commit_hash = 'zzzzzzzz' WHERE env = 'production'").run(TIP);
  const r = await run();
  assert.equal(r.action, 'applied', r.reason);
});

test('sandbox reports a build sharing the bump\'s short hash but a different commit: no promote', async () => {
  S.sandboxSha = BUMP.slice(0, 8) + '7'.repeat(32);
  const r = await run();
  assert.equal(r.action, 'fallback');
  assert.match(r.reason, /not the bump commit/);
  assert.equal(calls.promote.length, 0);
});

test('a deprecated fix with no later release in its major is not shipped: back to a person, nothing committed', async () => {
  S.deprecated = 'Bad release. Please use minimist@1.2.5 instead.';
  S.versions = [{ v: '1.2.5' }, { v: '1.2.6', dep: S.deprecated }, { v: '2.0.0' }, { v: '1.3.0-beta.1' }];
  const r = await run();
  assert.equal(r.action, 'fallback');
  assert.match(r.reason, /is deprecated on npm \("Bad release/);
  assert.match(r.reason, /no later 1\.x release/);
  assert.equal(calls.bump + calls.push.length + calls.promote.length, 0);
  assert.ok(!calls.bumpTo.includes('2.0.0') && !calls.bumpTo.includes('1.2.5'), 'neither another major nor the maintainer\'s suggestion');
});

test('a deprecated fix: the next non-deprecated release in the same major is shipped, everywhere the version is named', async () => {
  S.deprecated = 'Bad release. Please use minimist@1.2.5 instead.';
  S.versions = [{ v: '1.2.5' }, { v: '1.2.6', dep: S.deprecated }, { v: '1.2.7', dep: 'also bad' }, { v: '1.2.8' }, { v: '1.2.9' }, { v: '2.0.0' }];
  const r = await run();
  assert.equal(r.action, 'applied', r.reason);
  assert.deepEqual(calls.bumpTo, ['1.2.8']);
  assert.equal(runRow().to_version, '1.2.8');
  assert.match(calls.push[0].opts.message, /bump minimist 1\.2\.5 -> 1\.2\.8/);
  assert.deepEqual(calls.osvVersions.at(-1), ['1.2.8', '1.2.9'], 'OSV is asked about the candidates, in order');
});

test('a deprecated fix: a candidate with an advisory of its own is skipped for the next one', async () => {
  S.deprecated = 'Bad release.';
  S.versions = [{ v: '1.2.6', dep: S.deprecated }, { v: '1.2.7' }, { v: '1.2.8' }];
  S.flagged = ['1.2.7'];
  const r = await run();
  assert.equal(r.action, 'applied', r.reason);
  assert.deepEqual(calls.bumpTo, ['1.2.8']);
});

test('a deprecated fix: every candidate has advisories → a person; another major is never chosen', async () => {
  S.deprecated = 'Bad release.';
  S.versions = [{ v: '1.2.6', dep: S.deprecated }, { v: '1.2.7' }, { v: '2.0.0' }];
  S.flagged = ['1.2.7'];
  const r = await run();
  assert.equal(r.action, 'fallback');
  assert.match(r.reason, /every later 1\.x release is deprecated or has advisories of its own \(1\.2\.7 \(advisories GHSA-NEW1\)\)/);
  assert.equal(calls.bump, 0);
});

test('a deprecated fix: the chosen version waits out the cooldown; a clean one past it is preferred to a newer one inside it', async () => {
  S.deprecated = 'Bad release.';
  S.versions = [{ v: '1.2.6', dep: S.deprecated }, { v: '1.2.7', agoH: 2 }];
  const r = await run();
  assert.equal(r.action, 'deferred');
  assert.match(r.reason, /minimist@1\.2\.7 is the first clean 1\.x release .* applied after/);
  assert.equal(calls.bump, 0);
  assert.ok(runRow().retry_after);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM enhancement_comments').get().n, 1, 'the wait is noted on the request');

  reset();
  S.deprecated = 'Bad release.';
  S.versions = [{ v: '1.2.6', dep: S.deprecated }, { v: '1.2.7', agoH: 30 }, { v: '1.2.8', agoH: 1 }];
  assert.equal((await run()).action, 'applied');
  assert.deepEqual(calls.bumpTo, ['1.2.7']);
});

test('a deprecated fix: OSV down while candidates are checked defers, nothing committed', async () => {
  S.deprecated = 'Bad release.';
  S.versions = [{ v: '1.2.6', dep: S.deprecated }, { v: '1.2.7' }, { v: '1.2.8' }];
  S.osvDown = true;
  const r = await run();
  assert.equal(r.action, 'deferred');
  assert.equal(calls.bump, 0);
});

test('a fix with advisories of its own: the next clean release in the same major is shipped', async () => {
  S.fixedHasAdvisory = true;
  S.flagged = ['1.2.8'];
  S.versions = [{ v: '1.2.5' }, { v: '1.2.6' }, { v: '1.2.7', dep: 'bad' }, { v: '1.2.8' }, { v: '1.2.9' }, { v: '1.3.0' }, { v: '2.0.0' }];
  const r = await run();
  assert.equal(r.action, 'applied', r.reason);
  assert.deepEqual(calls.bumpTo, ['1.2.9']);
  assert.equal(runRow().to_version, '1.2.9');
  assert.equal(calls.promote.length, 1);
});

test('a fix with advisories of its own: every later release flagged → a person, with the advisories and not a deprecation as the cause', async () => {
  S.fixedHasAdvisory = true;
  S.flagged = ['1.2.7'];
  S.versions = [{ v: '1.2.6' }, { v: '1.2.7' }, { v: '2.0.0' }];
  const r = await run();
  assert.equal(r.action, 'fallback');
  assert.match(r.reason, /^minimist@1\.2\.6 has advisories of its own \(GHSA-NEW1\) and every later 1\.x release is deprecated or has advisories of its own \(1\.2\.7 \(advisories GHSA-NEW1\)\)/);
  assert.doesNotMatch(r.reason, /is deprecated on npm/);
  assert.equal(calls.bump + calls.push.length, 0);
});

test('a fix with advisories of its own: a candidate inside the cooldown is waited for, with the cause named', async () => {
  S.fixedHasAdvisory = true;
  S.versions = [{ v: '1.2.6' }, { v: '1.2.7', agoH: 2 }];
  const r = await run();
  assert.equal(r.action, 'deferred');
  assert.match(r.reason, /^minimist@1\.2\.6 has advisories of its own \(GHSA-NEW1\); minimist@1\.2\.7 is the first clean 1\.x release .* applied after/);
  assert.equal(calls.bump, 0);
});

test('a fix with advisories of its own: OSV or the registry unreachable while choosing defers, nothing committed', async () => {
  S.fixedHasAdvisory = true;
  S.versions = [{ v: '1.2.6' }, { v: '1.2.7' }, { v: '1.2.8' }];
  S.osvDown = true;
  assert.equal((await run()).action, 'deferred');
  reset();
  S.fixedHasAdvisory = true;
  S.listDown = true;
  const r = await run();
  assert.equal(r.action, 'deferred');
  assert.match(r.reason, /did not list the releases/);
  assert.equal(calls.bump, 0);
});

test('a fix both deprecated and flagged names both causes', async () => {
  S.fixedHasAdvisory = true;
  S.deprecated = 'Bad release.';
  S.versions = [{ v: '1.2.6', dep: S.deprecated }];
  const r = await run();
  assert.equal(r.action, 'fallback');
  assert.match(r.reason, /^minimist@1\.2\.6 is deprecated on npm \("Bad release\."\) and has advisories of its own \(GHSA-NEW1\) and no later/);
});

test('a clean release more than 50 releases after the fix is still found', async () => {
  S.fixedHasAdvisory = true;
  const later = Array.from({ length: 60 }, (_, i) => `1.2.${7 + i}`);
  S.versions = [{ v: '1.2.6' }, ...later.map((v) => ({ v }))];
  S.flagged = later.slice(0, 59);
  const r = await run();
  assert.equal(r.action, 'applied', r.reason);
  assert.deepEqual(calls.bumpTo, ['1.2.66']);
});

test('delta mode: the release check gets the production baseline and the target; the promote carries the same delta', async () => {
  const r = await run();
  assert.equal(r.action, 'applied', r.reason);
  const ctx = calls.rcCtx[0];
  assert.equal(ctx.mode, 'auto-patch-delta');
  assert.equal(ctx.userId, null);
  assert.deepEqual(ctx.delta.target, { kind: 'npm', ecosystem: 'npm', name: 'minimist', advisory: 'GHSA-RCE1', version: '1.2.5' });
  assert.equal(ctx.delta.baseline.ok, true);
  assert.equal(calls.promote[0].opts.releaseCheckDelta, ctx.delta);
});

test('delta mode: the audit row, the note-bearing e-mail and the run name the pre-existing findings', async () => {
  S.rcChecks = [{ id: 'dependencies', status: 'warn', label: 'Dependency scan', reasons: ['1 pre-existing finding(s) unchanged: lodash@4.17.15 (GHSA-PP01)'],
    delta: { baseline_scan_id: 1, pre_existing: ['lodash@4.17.15 (GHSA-PP01)'] } }];
  const r = await run();
  assert.equal(r.action, 'applied', r.reason);
  const d = JSON.parse(audits('change.auto_approved')[0].detail);
  assert.deepEqual(d.pre_existing_findings, ['lodash@4.17.15 (GHSA-PP01)']);
  const mail = db.prepare("SELECT body_text FROM email_queue WHERE source = 'auto-patch'").get();
  assert.match(mail.body_text, /Already in production before this fix, unchanged by it \(1\): lodash@4\.17\.15 \(GHSA-PP01\)/);
});

test('the npm helper\'s network cannot be confined: back to a person, nothing committed or deployed', async () => {
  const { EgressError } = await import('../server/services/autoPatch/egress.js');
  S.bumpError = new EgressError('docker network create --internal failed');
  const r = await run();
  assert.equal(r.action, 'fallback');
  assert.match(r.reason, /could not be confined to the npm registry .*nothing ran/);
  assert.equal(calls.push.length + calls.deploy.length + calls.promote.length, 0);
});

// ---------------------------------------------------------------------------
// Subfolder npm projects: a server at the root plus a frontend in client/, each
// with its own package-lock.json. The scan reads both, so auto-patch does too.
// ---------------------------------------------------------------------------

// A root lockfile that does not lock minimist@1.2.5 (it has 1.2.6).
const CLEAN_ROOT_LOCK = read('transitive.package-lock.json');
const pushed = () => calls.push.map((p) => p.files);
const mailText = () => db.prepare("SELECT body_text FROM email_queue WHERE source = 'auto-patch'").get()?.body_text || '';

test('subfolder: minimist locked only in client/ is bumped there, and the commit writes client/package-lock.json', async () => {
  repoFiles['package-lock.json'] = CLEAN_ROOT_LOCK;
  repoFiles['client/package.json'] = BASE_FILES['package.json'];
  repoFiles['client/package-lock.json'] = BASE_FILES['package-lock.json'];
  const r = await run();
  assert.equal(r.action, 'applied', r.reason);
  assert.equal(calls.bump, 1);
  assert.equal(calls.bumpIn[0], BASE_FILES['package-lock.json'], 'npm ran on the client lockfile');
  assert.deepEqual(pushed(), [['client/package-lock.json']]);
  assert.match(calls.push[0].opts.message, /In client\/package-lock\.json\./);
  assert.deepEqual(JSON.parse(audits('change.auto_approved')[0].detail).lockfiles, ['client/package-lock.json']);
  assert.match(db.prepare('SELECT body FROM enhancement_comments').get().body, /1\.2\.5 → 1\.2\.6 in client\/package-lock\.json under/);
  assert.match(mailText(), /Lockfile: client\/package-lock\.json/);
});

test('subfolder: a direct dependency in client/ writes client/package.json too, and a revert restores both', async () => {
  repoFiles['package-lock.json'] = CLEAN_ROOT_LOCK;
  const pkg = JSON.parse(BASE_FILES['package.json']);
  pkg.dependencies.minimist = '^1.2.5';
  repoFiles['client/package.json'] = JSON.stringify(pkg, null, 2);
  const lock = JSON.parse(BASE_FILES['package-lock.json']);
  lock.packages[''].dependencies.minimist = '^1.2.5';
  repoFiles['client/package-lock.json'] = JSON.stringify(lock, null, 2);
  const pkgAfter = { ...pkg, dependencies: { ...pkg.dependencies, minimist: '^1.2.6' } };
  const lockAfter = JSON.parse(repoFiles['client/package-lock.json']);
  lockAfter.packages[''].dependencies.minimist = '^1.2.6';
  Object.assign(lockAfter.packages['node_modules/minimist'], JSON.parse(CLEAN_ROOT_LOCK).packages['node_modules/minimist']);
  S.bump = { packageJson: JSON.stringify(pkgAfter, null, 2), packageLock: JSON.stringify(lockAfter, null, 2) };
  S.sandbox = 'failed';
  const r = await run();
  assert.equal(r.action, 'fallback');
  assert.deepEqual(pushed(), [['client/package-lock.json', 'client/package.json'], ['client/package-lock.json', 'client/package.json']]);
  assert.equal(calls.promote.length, 0);
});

test('subfolder: minimist locked at the root and in client/ is bumped in both, in one commit', async () => {
  repoFiles['client/package.json'] = BASE_FILES['package.json'];
  repoFiles['client/package-lock.json'] = BASE_FILES['package-lock.json'];
  const r = await run();
  assert.equal(r.action, 'applied', r.reason);
  assert.equal(calls.bump, 2);
  assert.deepEqual(pushed(), [['package-lock.json', 'client/package-lock.json']]);
  assert.match(calls.push[0].opts.message, /In package-lock\.json, client\/package-lock\.json\./);
  assert.match(mailText(), /Lockfiles: package-lock\.json, client\/package-lock\.json/);
});

for (const [what, setup, re] of [
  ['its own .npmrc', () => { repoFiles['client/.npmrc'] = 'registry=https://npm.example.test/\n'; }, /^client\/ has \.npmrc; only a plain package-lock\.json/],
  ['its own yarn.lock', () => { repoFiles['client/yarn.lock'] = '# yarn\n'; }, /^client\/ has yarn\.lock/],
  ['npm workspaces of its own', () => {
    repoFiles['client/package.json'] = JSON.stringify({ ...JSON.parse(BASE_FILES['package.json']), workspaces: ['packages/*'] });
  }, /^client\/ uses npm workspaces \(client\/package\.json\)/],
  ['a root package.json declaring workspaces', () => {
    repoFiles['package-lock.json'] = CLEAN_ROOT_LOCK;
    repoFiles['package.json'] = JSON.stringify({ ...JSON.parse(BASE_FILES['package.json']), workspaces: ['client'] });
  }, /^client\/ is a member of the npm workspace declared in package\.json \(pattern "client"\)/],
  ['a lock entry resolved off the public registry', () => {
    repoFiles['client/package-lock.json'] = BASE_FILES['package-lock.json'].replace('https://registry.npmjs.org/minimist/', 'https://npm.example.test/minimist/');
  }, /^minimist in client\/package-lock\.json resolves from a registry other than the public npm registry/],
  ['no package.json', () => { delete repoFiles['client/package.json']; }, /^client\/ has package-lock\.json but no package\.json/],
]) {
  test(`subfolder: client/ with ${what} refuses the whole run, naming the folder; the root is not patched either`, async () => {
    repoFiles['client/package.json'] = BASE_FILES['package.json'];
    repoFiles['client/package-lock.json'] = BASE_FILES['package-lock.json'];
    setup();
    const r = await run();
    assert.equal(r.action, 'fallback');
    assert.match(r.reason, re);
    assert.equal(calls.bump + calls.push.length + calls.deploy.length + calls.promote.length, 0);
  });
}

test('a root .npmrc refuses a run that would patch only client/', async () => {
  repoFiles['package-lock.json'] = CLEAN_ROOT_LOCK;
  repoFiles['.npmrc'] = 'registry=https://npm.example.test/\n';
  repoFiles['client/package.json'] = BASE_FILES['package.json'];
  repoFiles['client/package-lock.json'] = BASE_FILES['package-lock.json'];
  const r = await run();
  assert.equal(r.action, 'fallback');
  assert.match(r.reason, /^the repository root has \.npmrc/);
  assert.equal(calls.bump + calls.push.length, 0);
});

test('lockfiles under node_modules, dist, a dot-folder or deeper than 3 levels are not considered; the refusal lists what was checked', async () => {
  repoFiles['package-lock.json'] = CLEAN_ROOT_LOCK;
  for (const dir of ['node_modules/jspdf', 'dist', 'build', '.cache', 'a/b/c/d']) {
    repoFiles[`${dir}/package.json`] = BASE_FILES['package.json'];
    repoFiles[`${dir}/package-lock.json`] = BASE_FILES['package-lock.json'];
  }
  const r = await run();
  assert.equal(r.action, 'fallback');
  assert.equal(r.reason, 'minimist@1.2.5 is not in any package-lock.json of the repository (checked package-lock.json).');
  for (const skipped of ['node_modules', 'dist', 'build', '.cache', 'a/b/c/d']) assert.ok(!calls.listed.includes(skipped), `${skipped} was listed`);
  assert.ok(calls.listed.includes('a/b/c'), 'depth 3 is still walked');
  assert.equal(calls.bump + calls.push.length, 0);
});

test('nothing locks the vulnerable version: the refusal names every lockfile it checked', async () => {
  repoFiles['package-lock.json'] = CLEAN_ROOT_LOCK;
  repoFiles['client/package.json'] = BASE_FILES['package.json'];
  repoFiles['client/package-lock.json'] = CLEAN_ROOT_LOCK;
  repoFiles['services/api/package.json'] = BASE_FILES['package.json'];
  repoFiles['services/api/package-lock.json'] = CLEAN_ROOT_LOCK;
  const r = await run();
  assert.equal(r.action, 'fallback');
  assert.equal(r.reason, 'minimist@1.2.5 is not in any package-lock.json of the repository (checked package-lock.json, client/package-lock.json, services/api/package-lock.json).');
  assert.match(mailText(), /checked package-lock\.json, client\/package-lock\.json, services\/api\/package-lock\.json/);
});

test('no package-lock.json anywhere the scan reads: refused with the reason', async () => {
  delete repoFiles['package-lock.json'];
  const r = await run();
  assert.equal(r.action, 'fallback');
  assert.match(r.reason, /^the repository has no package-lock\.json in the folders the dependency scan reads/);
});

// ---------------------------------------------------------------------------
// Local-path dependencies, workspace membership, empty tooling files, and the
// lockfile list kept on the run row.
// ---------------------------------------------------------------------------

const withClient = (lockOverride) => {
  repoFiles['package-lock.json'] = CLEAN_ROOT_LOCK;
  repoFiles['client/package.json'] = BASE_FILES['package.json'];
  repoFiles['client/package-lock.json'] = lockOverride || BASE_FILES['package-lock.json'];
};
const lockWith = (text, edit) => { const l = JSON.parse(text); edit(l); return JSON.stringify(l, null, 2); };

for (const [what, setup, re] of [
  ['client/package.json declares file:../shared', () => {
    withClient();
    repoFiles['client/package.json'] = JSON.stringify({ ...JSON.parse(BASE_FILES['package.json']), dependencies: { ...JSON.parse(BASE_FILES['package.json']).dependencies, shared: 'file:../shared' } });
  }, /^client\/ depends on a local path: shared \(file:\.\.\/shared\) in client\/package\.json\. The npm helper sees only/],
  ['client/package.json declares a relative path', () => {
    withClient();
    repoFiles['client/package.json'] = JSON.stringify({ ...JSON.parse(BASE_FILES['package.json']), devDependencies: { ui: '../ui' } });
  }, /^client\/ depends on a local path: ui \(\.\.\/ui\) in client\/package\.json/],
  ['client/package-lock.json has a link: true entry', () => withClient(lockWith(BASE_FILES['package-lock.json'], (l) => {
    l.packages['node_modules/shared'] = { resolved: '../shared', link: true };
  })), /^client\/ depends on a local path: node_modules\/shared \(a link to \.\.\/shared\) in client\/package-lock\.json/],
  ['client/package-lock.json has a folder package outside node_modules', () => withClient(lockWith(BASE_FILES['package-lock.json'], (l) => {
    l.packages['../shared'] = { name: 'shared', version: '1.0.0' };
  })), /^client\/ depends on a local path: \.\.\/shared \(a local folder package\) in client\/package-lock\.json/],
  ['client/package-lock.json resolves a tarball from file:', () => withClient(lockWith(BASE_FILES['package-lock.json'], (l) => {
    l.packages['node_modules/vendored'] = { version: '1.0.0', resolved: 'file:vendor/vendored-1.0.0.tgz' };
  })), /^client\/ depends on a local path: node_modules\/vendored \(file:vendor\/vendored-1\.0\.0\.tgz\)/],
  ['the root package.json declares link:', () => {
    repoFiles['package.json'] = JSON.stringify({ ...JSON.parse(BASE_FILES['package.json']), optionalDependencies: { tools: 'link:./tools' } });
  }, /^the repository root depends on a local path: tools \(link:\.\/tools\) in package\.json/],
  ['the root lockfile has a legacy file: dependency', () => {
    repoFiles['package-lock.json'] = lockWith(BASE_FILES['package-lock.json'], (l) => { l.dependencies = { shared: { version: 'file:shared' } }; });
  }, /^the repository root depends on a local path: shared \(file:shared\) in package-lock\.json/],
]) {
  test(`local path: ${what} is refused before npm runs, naming the folder and the dependency`, async () => {
    setup();
    const r = await run();
    assert.equal(r.action, 'fallback');
    assert.match(r.reason, re);
    assert.equal(calls.bump + calls.push.length, 0);
  });
}

for (const [what, workspaces, dir, expect] of [
  ['packages/* does not take in client/', ['packages/*'], 'client', null],
  ['a member through packages/*', ['packages/*'], 'packages/web', /^packages\/web\/ is a member of the npm workspace declared in package\.json \(pattern "packages\/\*"\)/],
  ['a member through the { packages } form', { packages: ['./client/'] }, 'client', /^client\/ is a member .* \(pattern "\.\/client\/"\)/],
  ['a member through **', ['apps/**'], 'apps/web/ui', /^apps\/web\/ui\/ is a member .* \(pattern "apps\/\*\*"\)/],
  ['apps/** does not take in tools/', ['apps/**'], 'tools', null],
  ['a negated pattern is not understood', ['packages/*', '!packages/legacy'], 'client', /has the workspace pattern "!packages\/legacy", which auto-patch does not understand, so it cannot tell whether client\/ is a member/],
  ['braces are not understood', ['{apps,libs}/*'], 'client', /workspace pattern "\{apps,libs\}\/\*", which auto-patch does not understand/],
  ['a workspaces object without packages cannot be read', { nohoist: ['**'] }, 'client', /has a workspaces field auto-patch cannot read, so it cannot tell whether client\/ is a member/],
]) {
  test(`workspaces: ${what}`, async () => {
    repoFiles['package-lock.json'] = CLEAN_ROOT_LOCK;
    repoFiles['package.json'] = JSON.stringify({ ...JSON.parse(BASE_FILES['package.json']), workspaces });
    repoFiles[`${dir}/package.json`] = BASE_FILES['package.json'];
    repoFiles[`${dir}/package-lock.json`] = BASE_FILES['package-lock.json'];
    const r = await run();
    if (!expect) {
      assert.equal(r.action, 'applied', r.reason);
      assert.deepEqual(pushed(), [[`${dir}/package-lock.json`]]);
    } else {
      assert.equal(r.action, 'fallback');
      assert.match(r.reason, expect);
      assert.equal(calls.bump + calls.push.length, 0);
    }
  });
}

test('workspaceMember: literal, *, ** and dot-folders', async () => {
  const { workspaceMember } = await import('../server/services/autoPatch/workspaceMatch.js');
  assert.deepEqual(workspaceMember(['client'], 'client'), { member: true, pattern: 'client' });
  assert.deepEqual(workspaceMember(['client'], 'client/sub'), { member: false });
  assert.deepEqual(workspaceMember(['pkg-*'], 'pkg-a'), { member: true, pattern: 'pkg-*' });
  assert.deepEqual(workspaceMember(['pkg-*'], 'lib-a'), { member: false });
  assert.deepEqual(workspaceMember(['**'], 'a/b/c'), { member: true, pattern: '**' });
  assert.deepEqual(workspaceMember(['*'], '.hidden'), { member: false });
  assert.deepEqual(workspaceMember(['a/**/c'], 'a/c'), { member: true, pattern: 'a/**/c' });
  assert.deepEqual(workspaceMember(['a?'], 'ab'), { unsupported: 'a?' });
  assert.deepEqual(workspaceMember(['a**'], 'ab'), { unsupported: 'a**' });
});

test('an empty or whitespace-only .npmrc, yarn.lock, pnpm-lock.yaml or npm-shrinkwrap.json counts as absent, as before', async () => {
  withClient();
  repoFiles['.npmrc'] = '  \n';
  repoFiles['client/.npmrc'] = '';
  repoFiles['client/yarn.lock'] = '\n';
  repoFiles['client/pnpm-lock.yaml'] = '';
  repoFiles['client/npm-shrinkwrap.json'] = ' ';
  const r = await run();
  assert.equal(r.action, 'applied', r.reason);
  assert.deepEqual(pushed(), [['client/package-lock.json']]);
});

test('the lockfile list is stored on the run row when patching starts', async () => {
  repoFiles['client/package.json'] = BASE_FILES['package.json'];
  repoFiles['client/package-lock.json'] = BASE_FILES['package-lock.json'];
  S.sandbox = 'failed';
  const r = await run();
  assert.equal(r.action, 'fallback');
  assert.deepEqual(JSON.parse(runRow().lockfiles_json), ['package-lock.json', 'client/package-lock.json']);
});

test('a run a restart interrupted names its lockfiles in the audit row and the e-mail', async () => {
  const req = reqFor(app, 'GHSA-RCE1');
  db.prepare(`INSERT INTO auto_patch_runs (app_id, request_id, advisory_id, ecosystem, package, from_version, to_version, status, lockfiles_json)
    VALUES (?, ?, 'GHSA-RCE1', 'npm', 'minimist', '1.2.5', '1.2.6', 'running', ?)`).run(app.id, req.id, JSON.stringify(['client/package-lock.json']));
  assert.equal(W.recoverInterruptedRuns(db), 1);
  const d = JSON.parse(audits('change.auto_patch_fallback')[0].detail);
  assert.deepEqual(d.lockfiles, ['client/package-lock.json']);
  assert.match(d.reason, /AppCrane restarted/);
  assert.match(mailText(), /Lockfile: client\/package-lock\.json/);
});

test('a deferred run picked up again forgets the lockfiles of its earlier attempt', async () => {
  const req = reqFor(app, 'GHSA-RCE1');
  db.prepare(`INSERT INTO auto_patch_runs (app_id, request_id, advisory_id, ecosystem, package, status, lockfiles_json)
    VALUES (?, ?, 'GHSA-RCE1', 'npm', 'minimist', 'deferred', ?)`).run(app.id, req.id, JSON.stringify(['old/package-lock.json']));
  S.fixedHasAdvisory = true;
  const r = await run();
  assert.equal(r.action, 'fallback');
  assert.equal(runRow().lockfiles_json, null);
  assert.equal(JSON.parse(audits('change.auto_patch_fallback')[0].detail).lockfiles, undefined);
});

// Git, hosted-shorthand, tarball-URL and off-registry dependencies: the helper
// reaches only registry.npmjs.org, so these are refused before npm runs.
const clientPkgWith = (sec, dep, spec) => {
  const pkg = JSON.parse(BASE_FILES['package.json']);
  pkg[sec] = { ...(pkg[sec] || {}), [dep]: spec };
  return JSON.stringify(pkg, null, 2);
};
for (const [what, setup, re] of [
  ['a git+ssh dependency', () => { withClient(); repoFiles['client/package.json'] = clientPkgWith('dependencies', 'ui', 'git+ssh://git@github.com/acme/ui.git'); },
    /^client\/ depends on a package from outside the public npm registry: ui \(git\+ssh:\/\/git@github\.com\/acme\/ui\.git\) in client\/package\.json\. The npm helper can reach only registry\.npmjs\.org/],
  ['a github: dependency', () => { withClient(); repoFiles['client/package.json'] = clientPkgWith('devDependencies', 'ui', 'github:acme/ui'); }, /^client\/ depends on a package from outside .*ui \(github:acme\/ui\) in client\/package\.json/],
  ['a user/repo shorthand', () => { withClient(); repoFiles['client/package.json'] = clientPkgWith('optionalDependencies', 'ui', 'acme/ui'); }, /ui \(acme\/ui\) in client\/package\.json/],
  ['a #committish', () => { withClient(); repoFiles['client/package.json'] = clientPkgWith('dependencies', 'ui', 'acme/ui#v1.2.0'); }, /ui \(acme\/ui#v1\.2\.0\) in client\/package\.json/],
  ['an https tarball', () => { withClient(); repoFiles['client/package.json'] = clientPkgWith('peerDependencies', 'ui', 'https://cdn.example.test/ui-1.0.0.tgz'); }, /ui \(https:\/\/cdn\.example\.test\/ui-1\.0\.0\.tgz\) in client\/package\.json/],
  ['an unrelated lock entry resolved from git', () => withClient(lockWith(BASE_FILES['package-lock.json'], (l) => {
    l.packages['node_modules/ms'].resolved = 'git+ssh://git@github.com/vercel/ms.git#1d2a3b4c';
  })), /^client\/ depends on a package from outside .*node_modules\/ms \(git\+ssh:\/\/git@github\.com\/vercel\/ms\.git#1d2a3b4c\) in client\/package-lock\.json/],
  ['an unrelated lock entry resolved from another registry', () => withClient(lockWith(BASE_FILES['package-lock.json'], (l) => {
    l.packages['node_modules/lodash'].resolved = 'https://npm.example.test/lodash/-/lodash-4.17.15.tgz';
  })), /node_modules\/lodash \(https:\/\/npm\.example\.test\/lodash\/-\/lodash-4\.17\.15\.tgz\) in client\/package-lock\.json/],
  ['a legacy lock dependency on github', () => {
    repoFiles['package-lock.json'] = lockWith(BASE_FILES['package-lock.json'], (l) => { l.dependencies = { ui: { version: 'github:acme/ui#abc123' } }; });
  }, /^the repository root depends on a package from outside .*ui \(github:acme\/ui#abc123\) in package-lock\.json/],
]) {
  test(`remote: ${what} is refused before npm runs, naming the folder and the dependency`, async () => {
    setup();
    const r = await run();
    assert.equal(r.action, 'fallback');
    assert.match(r.reason, re);
    assert.equal(calls.bump + calls.push.length, 0);
  });
}

test('remote: an npm: alias of a registry range is not refused', async () => {
  withClient();
  repoFiles['client/package.json'] = clientPkgWith('dependencies', 'lo', 'npm:lodash@^4.17.15');
  const r = await run();
  assert.equal(r.action, 'applied', r.reason);
});

test('dual approval for production: the fix stops in sandbox, a promotion request is filed by the system, and the run reads "awaiting approval"', async () => {
  const PA = await import('../server/services/productionApproval.js');
  db.prepare('DELETE FROM promotion_requests').run();
  db.prepare('INSERT OR REPLACE INTO app_production_approval (app_id, enabled) VALUES (?, 1)').run(app.id);
  try {
    const r = await run();
    assert.equal(r.action, 'awaiting_approval', r.reason);
    assert.equal(calls.promote.length, 0, 'auto-patch never promotes while dual approval is on');
    const row = runRow();
    assert.equal(row.status, 'awaiting_approval');
    assert.match(row.reason, /promotion request #\d+ is waiting/);
    const req = db.prepare('SELECT * FROM promotion_requests WHERE id = ?').get(row.promotion_request_id);
    assert.equal(req.status, 'pending');
    assert.equal(req.source, 'auto-patch');
    assert.equal(req.requested_by, null);
    assert.equal(req.owner_approved_at, null, 'the system approves no side');
    assert.equal(req.admin_approved_at, null, 'the system approves no side');
    assert.equal(req.sandbox_deployment_id, row.sandbox_deployment_id);
    assert.ok(JSON.parse(req.promote_opts_json).releaseCheckDelta, 'the request carries the release-check delta the promote would use');
    assert.equal(audits('change.auto_patch_awaiting_approval').length, 1);
    assert.equal(audits('change.auto_patch_fallback').length, 0, 'not recorded as a failure');
    const mail = db.prepare("SELECT subject FROM email_queue WHERE source = 'auto-patch'").all();
    assert.equal(mail.length, 1);
    assert.match(mail[0].subject, /awaiting approval for production/);

    // Owner and platform admin approve: the promote runs pinned to that sandbox, and the run settles.
    const adminId = Number(db.prepare("INSERT INTO users (name,email,role,active,api_key_hash,kind) VALUES ('Ada','ada@acme.test','platform_admin',1,'h-ada','human')").run().lastInsertRowid);
    const promoted = [];
    PA._setPromoteForTests(async (a, userId, opts) => {
      promoted.push(opts);
      const id = Number(db.prepare(`INSERT INTO deployments (app_id, env, status, commit_hash, finished_at) VALUES (?, 'production', 'live', ?, datetime('now', '-1 minute'))`).run(a.id, BUMP.slice(0, 8)).lastInsertRowid);
      db.prepare("INSERT OR REPLACE INTO health_state (app_id, env, is_down, last_check_at) VALUES (?, 'production', ?, datetime('now', '+1 minute'))").run(a.id, S.prodDown ? 1 : 0);
      return { deployment_id: id, status: 'pending', version: null, from_sandbox: opts.expectSandboxDeploymentId };
    });
    const freshApp = db.prepare('SELECT * FROM apps WHERE id = ?').get(app.id);
    const o = await PA.approveRequest({ db, app: freshApp, user: owner, requestId: req.id });
    assert.equal(o.promoted, undefined);
    const a2 = await PA.approveRequest({ db, app: freshApp, user: db.prepare('SELECT * FROM users WHERE id = ?').get(adminId), requestId: req.id });
    const prodId = Number(a2.promoted.deployment_id);
    assert.equal(promoted[0].expectSandboxDeploymentId, row.sandbox_deployment_id);
    assert.ok(promoted[0].releaseCheckDelta);
    await PA._settlementsForTests();
    const settled = runRow();
    assert.equal(settled.status, 'applied', settled.reason);
    assert.equal(settled.production_deployment_id, prodId);
    assert.equal(audits('change.auto_approved').length, 1, 'recorded like a run the worker promoted itself');
    assert.equal(db.prepare("SELECT COUNT(*) n FROM email_queue WHERE source = 'auto-patch'").get().n, 2, 'awaiting approval, then applied');
  } finally {
    PA._setPromoteForTests(null);
    db.prepare('DELETE FROM app_production_approval WHERE app_id = ?').run(app.id);
    db.prepare("UPDATE users SET active = 0, role = 'user' WHERE email = 'ada@acme.test'").run();
  }
});

test('dual approval for production: an approved-later promote that fails its health check is rolled back, as the worker\'s own promote is', async () => {
  const PA = await import('../server/services/productionApproval.js');
  db.prepare('DELETE FROM promotion_requests').run();
  db.prepare('INSERT OR REPLACE INTO app_production_approval (app_id, enabled) VALUES (?, 1)').run(app.id);
  const both = Number(db.prepare("INSERT INTO users (name,email,role,active,api_key_hash,kind) VALUES ('Bo','bo@acme.test','platform_admin',1,'h-bo','human')").run().lastInsertRowid);
  db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(app.id, both);
  try {
    const r = await run();
    assert.equal(r.action, 'awaiting_approval', r.reason);
    S.prodDown = true;
    PA._setPromoteForTests(async (a) => {
      const id = Number(db.prepare(`INSERT INTO deployments (app_id, env, status, commit_hash, finished_at) VALUES (?, 'production', 'live', ?, datetime('now', '-1 minute'))`).run(a.id, BUMP.slice(0, 8)).lastInsertRowid);
      db.prepare("INSERT OR REPLACE INTO health_state (app_id, env, is_down, last_check_at) VALUES (?, 'production', 1, datetime('now', '+1 minute'))").run(a.id);
      return { deployment_id: id, status: 'pending' };
    });
    const freshApp = db.prepare('SELECT * FROM apps WHERE id = ?').get(app.id);
    await PA.approveRequest({ db, app: freshApp, user: db.prepare('SELECT * FROM users WHERE id = ?').get(both), requestId: runRow().promotion_request_id });
    await PA._settlementsForTests();
    assert.equal(runRow().status, 'rolled_back', runRow().reason);
    assert.equal(calls.rollback.length, 1);
  } finally {
    PA._setPromoteForTests(null);
    db.prepare('DELETE FROM app_production_approval WHERE app_id = ?').run(app.id);
    db.prepare('DELETE FROM app_user_roles WHERE user_id = ?').run(both);
    db.prepare("UPDATE users SET active = 0, role = 'user' WHERE id = ?").run(both);
  }
});

test('dual approval for production: a rejected request puts the run back with a person', async () => {
  const PA = await import('../server/services/productionApproval.js');
  db.prepare('DELETE FROM promotion_requests').run();
  db.prepare('INSERT OR REPLACE INTO app_production_approval (app_id, enabled) VALUES (?, 1)').run(app.id);
  try {
    await run();
    const freshApp = db.prepare('SELECT * FROM apps WHERE id = ?').get(app.id);
    PA.rejectRequest({ db, app: freshApp, user: owner, requestId: runRow().promotion_request_id, note: 'not now' });
    await PA._settlementsForTests();
    assert.equal(runRow().status, 'fallback');
    assert.match(runRow().reason, /ended rejected \(not now\)/);
    assert.equal(audits('change.auto_patch_fallback').length, 1);
  } finally {
    PA._setPromoteForTests(null);
    db.prepare('DELETE FROM app_production_approval WHERE app_id = ?').run(app.id);
    db.prepare("UPDATE users SET active = 0, role = 'user' WHERE email = 'ada@acme.test'").run();
  }
});

// Policy v2: an advisory rated high or critical is acted on like an RCE one,
// and the mail, the note and the audit say why without calling it RCE.
const withAdvisory = async (record, fn) => {
  const orig = ADVISORIES['GHSA-RCE1'];
  ADVISORIES['GHSA-RCE1'] = record;
  try { return await fn(); } finally { ADVISORIES['GHSA-RCE1'] = orig; }
};
const HIGH = {
  id: 'GHSA-RCE1', summary: 'minimist vulnerable to Regular Expression Denial of Service',
  database_specific: { cwe_ids: ['CWE-1333'], severity: 'HIGH' },
  severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H' }],
};

test('a high-severity advisory that is not RCE is applied, and everything says why', async () => {
  await withAdvisory(HIGH, async () => {
    const r = await run();
    assert.equal(r.action, 'applied', r.reason);
    assert.equal(calls.promote.length, 1);
    const cls = JSON.parse(runRow().classification_json);
    assert.equal(cls.kind, 'high-severity');
    assert.equal(cls.rce, false);
    const d = JSON.parse(audits('change.auto_approved')[0].detail);
    assert.equal(d.advisory_kind, 'high-severity');
    assert.equal(d.why, 'high severity (CVSS 7.5)');
    const m = db.prepare("SELECT body_text, body_html FROM email_queue WHERE source = 'auto-patch'").get();
    assert.match(m.body_text, /A dependency fix for an advisory rated high severity \(CVSS 7\.5\)/);
    assert.match(m.body_text, /Why it qualifies: high severity \(CVSS 7\.5\)/);
    for (const t of [m.body_text, m.body_html]) assert.doesNotMatch(t, /remote.code.execution|\bRCE\b/i);
  });
});

test('a medium label with a critical v3 score is applied, and the audit and e-mail state both', async () => {
  const rec = { ...HIGH, database_specific: { cwe_ids: ['CWE-119'], severity: 'MODERATE' }, severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }] };
  await withAdvisory(rec, async () => {
    const r = await run();
    assert.equal(r.action, 'applied', r.reason);
    const both = 'medium severity by its label, critical by CVSS 9.8';
    assert.equal(JSON.parse(audits('change.auto_approved')[0].detail).why, both);
    const m = db.prepare("SELECT body_text FROM email_queue WHERE source = 'auto-patch'").get();
    assert.ok(m.body_text.includes(`an advisory rated ${both} passed`), m.body_text);
  });
});

test('a medium advisory, and a withdrawn high one, stay with a person', async () => {
  for (const [rec, why] of [
    [{ ...HIGH, database_specific: { cwe_ids: ['CWE-1333'], severity: 'MODERATE' }, severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N' }] }, /medium severity \(CVSS 5\.3\)/],
    [{ ...HIGH, withdrawn: '2026-12-01T00:00:00Z' }, /withdrawn/],
  ]) {
    reset();
    await withAdvisory(rec, async () => {
      const r = await run();
      assert.equal(r.action, 'ineligible');
      assert.match(runRow().reason, why);
      assert.equal(calls.push.length + calls.promote.length + calls.deploy.length, 0);
    });
  }
});
