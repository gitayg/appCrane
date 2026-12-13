import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// Runtime auto-patch on apps that exist only in sandbox: the commit sandbox
// runs is rebuilt there on a patched base and the run stops. Docker, the
// registry, git and the deployer are recording stubs.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-rt-sandbox-only-'));
process.env.ENCRYPTION_KEY = 'f'.repeat(64);
process.env.LOG_LEVEL = 'error';
process.env.BASE_URL = 'http://crane.test';
delete process.env.CRANE_DOMAIN;

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const W = await import('../server/services/autoPatch/runtimeWorker.js');
const A = await import('../server/services/autoPatch/runtimeAdvisories.js');
const { setAppOptOut } = await import('../server/services/autoPatch/policy.js');

const TIP = 'a'.repeat(40);
const OLD_DIGEST = `sha256:${'01'.repeat(32)}`;
const NEW_DIGEST = `sha256:${'02'.repeat(32)}`;
const ownerId = Number(db.prepare("INSERT INTO users (name,email,role,active,api_key_hash,kind) VALUES ('Olga','olga@acme.test','user',1,'h1','human')").run().lastInsertRowid);
const owner = db.prepare('SELECT * FROM users WHERE id = ?').get(ownerId);
function makeApp(slug, slot, source, backend, url) {
  const id = Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type,repo_backend,branch,github_url) VALUES (?,?,?,?,?,'main',?)").run(slug, slug, slot, source, backend, url).lastInsertRowid);
  db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(id, ownerId);
  return db.prepare('SELECT * FROM apps WHERE id = ?').get(id);
}
const shop = makeApp('shop', 970, 'managed', 'local', null);
const blog = makeApp('blog', 971, 'github', null, 'https://github.com/acme/blog');

let S;
let calls;
const live = (a, env, sha = TIP) => Number(db.prepare(`INSERT INTO deployments (app_id, env, status, commit_hash, commit_sha, php_version, finished_at) VALUES (?, ?, 'live', ?, ?, '8.3', datetime('now', '-1 day'))`)
  .run(a.id, env, sha?.slice(0, 8) ?? null, sha).lastInsertRowid);
beforeEach(() => {
  for (const t of ['runtime_patch_runs', 'runtime_advisory_notices', 'enhancement_comments', 'enhancement_requests', 'audit_log', 'events', 'email_queue', 'deployments', 'health_state', 'app_auto_patch', 'promotion_requests']) db.prepare(`DELETE FROM ${t}`).run();
  live(shop, 'sandbox');
  S = { tip: TIP, sandboxVersion: '8.3.36', deploy: 'live', down: false, atRisk: false, versions: { production: '8.3.36', sandbox: '8.3.35' } };
  calls = { deploy: [], promote: 0, promotionRequest: 0, releaseCheck: 0, rollback: [], retag: [], risk: [] };
  W._setRuntimePatchDepsForTests({
    now: () => Date.now(), pollMs: 1, healthSettleMs: 0, deployTimeoutMs: 2000,
    inspect: async (slug, env) => ({ image_id: `sha256:img-${slug}-${env}`, runtime: 'php', version: S.versions[env], base_image: 'php:8.3-apache', base_digest: OLD_DIGEST }),
    advisories: (rt, v) => A.runtimeAdvisories(rt, v, { osvRecords: [], releaseFn: async () => null }),
    currentDigest: async () => NEW_DIGEST,
    containerImage: async (slug, env) => `appcrane-${slug}-${env}:aaaaaaaa-rt1`,
    imageVersion: async () => S.sandboxVersion,
    imageBase: async () => ({ image: 'php:8.3-apache', digest: NEW_DIGEST }),
    retag: async (f, t) => { calls.retag.push([f, t]); },
    branchHead: async () => S.tip,
    usesLocalRepo: async (a) => a.repo_backend === 'local',
    resolveCommit: async () => TIP,
    deployApp: async (id, a, env, _p, opts) => {
      calls.deploy.push({ slug: a.slug, env, opts });
      db.prepare("UPDATE deployments SET status = ?, finished_at = datetime('now') WHERE id = ?").run(S.deploy, id);
      db.prepare("INSERT OR REPLACE INTO health_state (app_id, env, is_down, last_check_at) VALUES (?, 'sandbox', ?, datetime('now'))").run(a.id, S.down ? 1 : 0);
      await S.onDeployed?.();
    },
    promoteApp: async () => { calls.promote++; return { deployment_id: 1 }; },
    requestPromotion: async () => { calls.promotionRequest++; return { request: { id: 1 } }; },
    runReleaseCheck: async () => { calls.releaseCheck++; return { id: 1, blocked: false, result: 'pass', checks: [] }; },
    rollbackApp: async (a, env) => { calls.rollback.push([a.slug, env]); return { deployment_id: 999, rollback_to: 1 }; },
    refuseDeployForMemory: async () => {},
    assessRisk: async ({ env }) => { calls.risk.push(env); await S.onRisk?.(); return { at_risk: S.atRisk, summary: '/var/www/html/data.db' }; },
    coderState: async () => ({ live: false }),
    restoreInProgress: async () => false,
    ports: async () => ({ be: 1 }),
  });
});
const sweep = () => W.runRuntimePatchSweep(db);
const lastRun = () => db.prepare('SELECT * FROM runtime_patch_runs ORDER BY id DESC').get();
const nothingReleased = () => {
  assert.equal(calls.promote, 0, 'never promotes');
  assert.equal(calls.promotionRequest, 0, 'never files a promotion request');
  assert.ok(calls.deploy.every((c) => c.env === 'sandbox'));
};

test('no production release: sandbox is rebuilt on the patched base, nothing is promoted, every record says sandbox only', async () => {
  const r = await sweep();
  assert.equal(r.rows.length, 1);
  assert.equal(r.rows[0].sandbox_only, true);
  assert.equal(r.rows[0].handling, 'auto');
  assert.match(r.rows[0].why, /rebuilds sandbox on the patched base; this app has no live production release/);
  assert.equal(r.results[0].action, 'applied_sandbox', r.results[0].reason);
  assert.deepEqual(calls.deploy, [{ slug: 'shop', env: 'sandbox', opts: { targetCommit: TIP, freshBase: true } }]);
  nothingReleased();
  assert.equal(calls.releaseCheck, 0);
  assert.deepEqual(calls.risk, ['sandbox']);
  assert.deepEqual(calls.retag, [['appcrane-shop-sandbox:aaaaaaaa-rt1', 'appcrane-shop-sandbox:aaaaaaaa']], 'a later plain redeploy reuses the patched image');

  const run = lastRun();
  assert.equal(run.status, 'applied_sandbox');
  assert.equal(run.production_deployment_id, null);
  assert.equal(run.to_version, '8.3.36');
  const req = db.prepare('SELECT status, done_note FROM enhancement_requests WHERE id = ?').get(run.request_id);
  assert.deepEqual({ ...req }, { status: 'done', done_note: 'Closed automatically: sandbox now runs PHP 8.3.36; this app has no live production release.' });
  assert.match(db.prepare('SELECT body FROM enhancement_comments').get().body, /in sandbox only .*no live production release/);
  assert.deepEqual(db.prepare("SELECT action FROM audit_log WHERE action LIKE 'change.%'").all().map((x) => x.action), ['change.auto_patch_sandbox_only']);
  const m = db.prepare("SELECT subject, body_text FROM email_queue WHERE source = 'runtime-patch'").get();
  assert.match(m.subject, /Rebuilt on patched PHP 8\.3\.36 in sandbox only; the app has no live production release/);
  assert.doesNotMatch(m.body_text, /shipped it to production|Production deployment/);
});

test('data written inside the sandbox container: never redeployed automatically', async () => {
  S.atRisk = true;
  const r = await sweep();
  assert.equal(r.results[0].action, 'fallback');
  assert.match(r.results[0].reason, /redeploy of sandbox would lose data/);
  assert.equal(calls.deploy.length, 0);
});

test('the branch tip is not the commit live in sandbox: back to a person, nothing built', async () => {
  S.tip = 'd'.repeat(40);
  const r = await sweep();
  assert.equal(r.results[0].action, 'fallback');
  assert.match(r.results[0].reason, /changes that are not live in sandbox/);
  assert.equal(calls.deploy.length, 0);
});

test('opted out: listed for a person, not rebuilt; opted out just before the deploy: nothing changed', async () => {
  setAppOptOut(db, shop, { opted_out: true }, owner);
  const r = await sweep();
  assert.equal(r.rows[0].handling, 'person');
  assert.match(r.rows[0].why, /opted out/);
  assert.equal(r.results.length, 0);
  db.prepare('DELETE FROM app_auto_patch').run();
  S.onRisk = () => setAppOptOut(db, shop, { opted_out: true }, owner);
  const r2 = await sweep();
  assert.match(r2.results[0].reason, /turned off while this run was in progress .*nothing was changed/);
  assert.equal(calls.deploy.length, 0);
});

test('a production release appears during the rebuild: not promoted, a person is told', async () => {
  S.onDeployed = () => live(shop, 'production');
  const r = await sweep();
  assert.equal(r.results[0].action, 'fallback');
  assert.match(r.results[0].reason, /production deployment #\d+ \(live\) appeared while this run was in progress; nothing was promoted/);
  nothingReleased();
});

test('the rebuilt sandbox is unhealthy: sandbox goes back to its previous release', async () => {
  S.down = true;
  const r = await sweep();
  assert.equal(r.results[0].action, 'fallback');
  assert.match(r.results[0].reason, /is failing its health check; this app has no live production release and sandbox was rolled back to deployment #1/);
  assert.deepEqual(calls.rollback, [['shop', 'sandbox']]);
});

test('the rebuild fails: the deploy kept the previous release running, so nothing is rolled back', async () => {
  S.deploy = 'failed';
  const r = await sweep();
  assert.match(r.results[0].reason, /ended failed; this app has no live production release\.$/);
  assert.equal(calls.rollback.length, 0);
});

test('a GitHub app only in sandbox is rebuilt at its exact commit, and needs the full commit on record', async () => {
  db.prepare('DELETE FROM deployments').run();
  const id = live(blog, 'sandbox');
  db.prepare('UPDATE deployments SET commit_sha = NULL WHERE id = ?').run(id);
  const r = await sweep();
  assert.match(r.results[0].reason, /sandbox deployment #\d+ has no full commit recorded/);
  db.prepare('DELETE FROM runtime_patch_runs').run();
  db.prepare('UPDATE deployments SET commit_sha = ? WHERE id = ?').run(TIP, id);
  assert.equal((await sweep()).results[0].action, 'applied_sandbox');
  assert.equal(calls.deploy[0].opts.targetCommit, TIP);
});

test('production is live and already patched, only sandbox is behind: still a person, as before', async () => {
  live(shop, 'production');
  const r = await sweep();
  assert.equal(r.rows[0].env, 'sandbox');
  assert.equal(r.rows[0].handling, 'person');
  assert.equal(r.rows[0].sandbox_only, undefined);
  assert.equal(calls.deploy.length, 0);
});
