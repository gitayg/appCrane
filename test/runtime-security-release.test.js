import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// A hosted runtime older than its line's latest security release (read from
// nodejs.org / php.net) is behind even when OSV has no advisory yet. Fixtures
// are trimmed copies of the real documents, fetched 2026-12-12.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-runtime-release-'));
process.env.ENCRYPTION_KEY = 'f'.repeat(64);
process.env.LOG_LEVEL = 'error';
process.env.BASE_URL = 'http://crane.test';
delete process.env.CRANE_DOMAIN;

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const R = await import('../server/services/autoPatch/runtimeReleases.js');
const A = await import('../server/services/autoPatch/runtimeAdvisories.js');
const W = await import('../server/services/autoPatch/runtimeWorker.js');
const { inspectContainerRuntime } = await import('../server/services/autoPatch/runtimeInspect.js');
const { runtimePatchMail } = await import('../server/services/autoPatch/runtimeMail.js');
const { latestSecurityRelease: nodeHostRelease } = await import('../server/services/nodeSecurity.js');
const { afterSelfUpdate } = await import('../server/services/hostUpdateJob.js');

const NODE_INDEX = JSON.parse(readFileSync(new URL('./fixtures/runtime-releases/node-index.json', import.meta.url), 'utf8'));
const PHP_RELEASES = JSON.parse(readFileSync(new URL('./fixtures/runtime-releases/php-releases.json', import.meta.url), 'utf8'));
const served = (url) => (url.startsWith('https://nodejs.org/') ? NODE_INDEX : url.startsWith('https://www.php.net/') ? PHP_RELEASES : null);
const fixtureFetch = async (url) => ({ ok: true, json: async () => served(url) });
const releaseFn = (rt, line) => R.latestSecurityRelease(rt, line, { fetchImpl: fixtureFetch, cache: null });

test('runtimeReleases: newest security release of a Node major and a PHP branch, from the real document shapes', async () => {
  const at = (rt, line) => R.latestSecurityRelease(rt, line, { fetchImpl: fixtureFetch, cache: null });
  assert.deepEqual(await at('node', 24), { version: '24.24.0', url: 'https://nodejs.org/en/blog/release/v24.24.0' });
  assert.equal((await at('node', 22)).version, '22.24.0');
  assert.equal((await at('node', 26)).version, '26.15.0');
  assert.equal(await at('node', 27), null, 'an alpha is not a security release');
  assert.deepEqual(await at('php', '8.3'), { version: '8.3.37', url: 'https://www.php.net/releases/8_3_37.php' });
  assert.deepEqual(await at('php', '8.4'), { version: '8.4.28', url: 'https://www.php.net/releases/8_4_28.php' });
  assert.equal(await at('php', '8.6'), null, '8.6.0 carries no security tag');
  assert.equal(await at('php', '7.4'), null);
  assert.equal(R.phpSecurityRelease({ '8.5.12': PHP_RELEASES['8.5.12'] }, '8.5').url, 'https://www.php.net/releases/8_5_12.php', 'announcement given as a page');
  assert.equal(await at('python', '3.12'), null);
  assert.equal(R.nodeSecurityRelease([{ version: 'v24.24.1', security: false }, ...NODE_INDEX], 24).version, '24.24.0', 'a newer non-security release is not the target');
  assert.equal(await nodeHostRelease(24, { fetchImpl: fixtureFetch }), '24.24.0', 'nodeSecurity keeps its string answer');
});

test('runtimeReleases: offline, an HTTP error or a strange body is null, never a throw', async () => {
  for (const fetchImpl of [
    async () => { throw new Error('offline'); },
    async () => ({ ok: false, status: 503, json: async () => ({}) }),
    async () => ({ ok: true, json: async () => { throw new SyntaxError('not json'); } }),
    async () => ({ ok: true, json: async () => 'nonsense' }),
  ]) {
    assert.equal(await R.latestSecurityRelease('node', 24, { fetchImpl, cache: null }), null);
    assert.equal(await R.latestSecurityRelease('php', '8.3', { fetchImpl, cache: null }), null);
  }
});

test('runtimeReleases: one fetch per document per hour, a failure is retried after 5 minutes', async () => {
  let t = 1_000_000;
  const now = () => t;
  const cache = new Map();
  let calls = 0;
  const fetchImpl = async (url) => { calls++; return fixtureFetch(url); };
  for (const major of [24, 22, 26]) await R.latestSecurityRelease('node', major, { fetchImpl, cache, now });
  assert.equal(calls, 1, 'one index.json for three lines');
  t += R.CACHE_MS + 1;
  await R.latestSecurityRelease('node', 24, { fetchImpl, cache, now });
  assert.equal(calls, 2, 'refetched after the hour');

  const failing = new Map();
  let tries = 0;
  const down = async () => { tries++; throw new Error('offline'); };
  await R.latestSecurityRelease('php', '8.3', { fetchImpl: down, cache: failing, now });
  await R.latestSecurityRelease('php', '8.3', { fetchImpl: down, cache: failing, now });
  assert.equal(tries, 1);
  t += R.FAILURE_CACHE_MS + 1;
  await R.latestSecurityRelease('php', '8.3', { fetchImpl: down, cache: failing, now });
  assert.equal(tries, 2);
});

test('runtimeAdvisories: a version behind its security release is affected with kind security-release; RCE still wins the kind', async () => {
  const r = await A.runtimeAdvisories('node', '24.23.0', { osvRecords: [], releaseFn });
  assert.deepEqual([r.affected, r.fixedVersion, r.kind, r.unsupportedBranch], [true, '24.24.0', 'security-release', false]);
  assert.deepEqual(r.advisories, [{ id: 'node-security-release-24.24.0', aliases: [], summary: 'Node.js 24.24.0 is a security release',
    fixed: '24.24.0', sameBranch: true, source: 'release', rce: false, url: 'https://nodejs.org/en/blog/release/v24.24.0' }]);
  const same = await A.runtimeAdvisories('node', '24.24.0', { osvRecords: [], releaseFn });
  assert.deepEqual([same.affected, same.kind, same.advisories.length], [false, null, 0]);
  const both = await A.runtimeAdvisories('node', '22.22.0', { osvRecords: [], releaseFn });
  assert.deepEqual([both.kind, both.fixedVersion, both.advisories.map((a) => a.id)], ['rce', '22.24.0', ['CVE-2026-111497', 'node-security-release-22.24.0']]);
  const php = await A.runtimeAdvisories('php', '8.3.0', { osvRecords: [], releaseFn });
  assert.deepEqual([php.affected, php.fixedVersion, php.kind], [true, '8.3.37', 'rce'], 'PHP2Shell (bundled) is RCE; the release raises the target');
  const offline = await A.runtimeAdvisories('node', '24.23.0', { osvRecords: [], releaseFn: async () => null });
  assert.equal(offline.affected, false, 'without the release list only advisories count, as before');
  assert.equal(A.kindOfAdvisories('node-security-release-24.24.0'), 'security-release');
  assert.equal(A.kindOfAdvisories('CVE-2026-111497, node-security-release-22.24.0'), 'rce');
});

test('inspect: Node is asked inside the container when the image sets no NODE_VERSION', async () => {
  const seen = [];
  const run = async (args) => {
    seen.push(args.join(' '));
    if (args[0] === 'inspect') return JSON.stringify({ State: { Running: true }, Image: 'sha256:x', Config: { Image: 'appcrane-api-production:1' } });
    if (args[0] === 'image') return JSON.stringify({ Env: ['PATH=/usr/bin'], Labels: {} });
    if (args.includes('php')) throw new Error('php: not found');
    if (args.includes('node')) return '24.23.0\n';
    throw new Error(args.join(' '));
  };
  const info = await inspectContainerRuntime('api', 'production', { run, probe: ['php', 'node'] });
  assert.deepEqual([info.runtime, info.version, info.version_source], ['node', '24.23.0', 'exec']);
  assert.ok(seen.includes('exec appcrane-api-production node -p process.versions.node'), seen.join('\n'));
});

const TIP = 'a'.repeat(40);
const OLD_DIGEST = `sha256:${'01'.repeat(32)}`;
const NEW_DIGEST = `sha256:${'02'.repeat(32)}`;
const ownerId = Number(db.prepare("INSERT INTO users (name,email,role,active,api_key_hash,kind) VALUES ('Olga','olga@acme.test','user',1,'h1','human')").run().lastInsertRowid);
db.prepare("INSERT INTO users (name,email,role,active,api_key_hash,kind) VALUES ('Ada','ada@acme.test','platform_admin',1,'h2','human')").run();
const appId = Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type,repo_backend,branch) VALUES ('api','api',980,'managed','local','main')").run().lastInsertRowid);
db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(appId, ownerId);

let S, calls;
function reset() {
  for (const t of ['runtime_patch_runs', 'runtime_advisory_notices', 'enhancement_comments', 'enhancement_requests', 'audit_log', 'events', 'email_queue', 'deployments', 'health_state', 'app_auto_patch', 'auto_patch_runs']) db.prepare(`DELETE FROM ${t}`).run();
  db.prepare("DELETE FROM settings WHERE key IN ('auto_approve_rce_fixes', 'auto_rebuild_security_releases')").run();
  for (const env of ['production', 'sandbox']) {
    db.prepare(`INSERT INTO deployments (app_id, env, status, commit_hash, commit_sha, base_image, finished_at) VALUES (?, ?, 'live', ?, ?, 'node:24-alpine', datetime('now', '-1 day'))`).run(appId, env, TIP.slice(0, 8), TIP);
  }
  S = { version: '24.23.0', rebuilt: '24.24.0', images: {}, dual: false, noImageEnv: false };
  calls = { deploy: [], promote: [], request: [], probes: [] };
  W._setRuntimePatchDepsForTests({
    now: () => Date.now(), pollMs: 1, healthSettleMs: 0, deployTimeoutMs: 2000,
    inspect: async (slug, env, probe) => {
      calls.probes.push(probe);
      return { image_id: `sha256:img-${slug}`, runtime: 'node', version: S.images[`${slug}/${env}`] ? S.rebuilt : S.version, version_source: 'exec', base_image: 'node:24-alpine', base_digest: OLD_DIGEST };
    },
    advisories: (rt, v) => A.runtimeAdvisories(rt, v, { osvRecords: [], releaseFn }),
    currentDigest: async () => NEW_DIGEST,
    containerImage: async (slug, env) => S.images[`${slug}/${env}`] || `appcrane-${slug}-${env}:aaaaaaaa`,
    imageVersion: async () => (S.noImageEnv ? null : S.rebuilt),
    imageBase: async () => ({ image: 'node:24-alpine', digest: NEW_DIGEST }),
    retag: async () => {},
    branchHead: async () => TIP,
    usesLocalRepo: async () => true,
    resolveCommit: async (_s, h) => (TIP.startsWith(String(h)) ? TIP : null),
    deployApp: async (id, a, env, _p, opts) => {
      calls.deploy.push({ id, env, opts });
      db.prepare("UPDATE deployments SET status = 'live', finished_at = datetime('now') WHERE id = ?").run(id);
      db.prepare("INSERT OR REPLACE INTO health_state (app_id, env, is_down, last_check_at) VALUES (?, 'sandbox', 0, datetime('now'))").run(a.id);
      S.images[`${a.slug}/sandbox`] = `appcrane-${a.slug}-sandbox:aaaaaaaa-rt1`;
    },
    productionBaseline: async () => ({ ok: true, scan_id: 1, findings: [] }),
    runReleaseCheck: async () => { await S.onReleaseCheck?.(); return { id: 77, blocked: false, result: 'pass', checks: [] }; },
    promoteApp: async (a, userId, opts) => {
      calls.promote.push({ app: a.slug, opts });
      const id = Number(db.prepare(`INSERT INTO deployments (app_id, env, status, commit_hash, commit_sha, finished_at) VALUES (?, 'production', 'live', ?, ?, datetime('now', '-1 minute'))`).run(a.id, TIP.slice(0, 8), TIP).lastInsertRowid);
      db.prepare("INSERT OR REPLACE INTO health_state (app_id, env, is_down, last_check_at) VALUES (?, 'production', 0, datetime('now', '+1 minute'))").run(a.id);
      S.images[`${a.slug}/production`] = `appcrane-${a.slug}-production:aaaaaaaa-rt2`;
      return { deployment_id: id };
    },
    rollbackApp: async () => ({ deployment_id: 999, rollback_to: 1 }),
    refuseDeployForMemory: async () => {},
    assessRisk: async () => ({ at_risk: false }),
    coderState: async () => ({ live: false }),
    restoreInProgress: async () => false,
    ports: async () => ({ be: 1 }),
    dualApprovalOn: async () => S.dual,
    requestPromotion: async (x) => { calls.request.push(x); return { request: { id: 41 } }; },
  });
}
beforeEach(reset);

test('worker, setting on: a Node app behind its security release is rebuilt through the RCE path, and nobody is told it is a code-execution flaw', async () => {
  const r = await W.runRuntimePatchSweep(db);
  assert.deepEqual(r.rows.map((x) => [x.env, x.kind, x.fixed_version, x.handling, x.release_url]), [
    ['production', 'security-release', '24.24.0', 'auto', 'https://nodejs.org/en/blog/release/v24.24.0'],
    ['sandbox', 'security-release', '24.24.0', 'auto', 'https://nodejs.org/en/blog/release/v24.24.0'],
  ]);
  assert.equal(r.checked, 1);
  assert.ok(calls.probes.every((p) => p.includes('node')), JSON.stringify(calls.probes));
  const res = r.results.find((x) => x.app === 'api');
  assert.equal(res.action, 'applied', res.reason);
  assert.deepEqual(calls.deploy.map((c) => [c.env, c.opts]), [['sandbox', { targetCommit: TIP, freshBase: true }]]);
  assert.equal(calls.promote.length, 1);
  const run = db.prepare('SELECT * FROM runtime_patch_runs WHERE app_id = ?').get(appId);
  assert.deepEqual([run.advisory_key, run.from_version, run.to_version], ['node-security-release-24.24.0', '24.23.0', '24.24.0']);
  const audit = JSON.parse(db.prepare("SELECT detail FROM audit_log WHERE action = 'change.auto_approved'").get().detail);
  assert.equal(audit.advisory_kind, 'security-release');

  const owner = db.prepare("SELECT * FROM email_queue WHERE source = 'runtime-patch'").all();
  assert.equal(owner.length, 1);
  assert.match(owner[0].body_text || owner[0].text || JSON.stringify(owner[0]), /a Node security release \(24\.24\.0\) fixes this version/);
  assert.doesNotMatch(JSON.stringify(owner[0]), /remote-code-execution/);
  const admin = db.prepare("SELECT * FROM email_queue WHERE source = 'runtime-advisory'").all();
  assert.equal(admin.length, 1);
  assert.equal(admin[0].subject, '[AppCrane] 1 app run a runtime that a newer security release fixes (Node security release 24.24.0)');
  assert.doesNotMatch(JSON.stringify(admin[0]), /remote-code-execution/);
  const req = db.prepare('SELECT message FROM enhancement_requests WHERE id = ?').get(run.request_id);
  assert.match(req.message, /a Node\.js security release \(24\.24\.0\) fixes this version/);
});

test('worker: an image with no NODE_VERSION is verified after the rebuild by asking Node inside the container', async () => {
  S.noImageEnv = true;
  const r = await W.runRuntimePatchSweep(db);
  assert.equal(r.results[0].action, 'applied', r.results[0].reason);
  assert.equal(db.prepare('SELECT to_version FROM runtime_patch_runs WHERE app_id = ?').get(appId).to_version, '24.24.0');
});

test('worker: turning the setting off while a rebuild runs stops it before production', async () => {
  S.onReleaseCheck = () => db.prepare("INSERT INTO settings (key, value) VALUES ('auto_rebuild_security_releases', 'false')").run();
  const r = await W.runRuntimePatchSweep(db);
  assert.equal(r.results[0].action, 'fallback');
  assert.match(r.results[0].reason, /automatic rebuilds for security releases were turned off while this run was in progress/);
  assert.equal(calls.promote.length, 0);
});

test('worker, setting off: the same app is handled by a person, nothing is deployed, and the admins are still told', async () => {
  db.prepare("INSERT INTO settings (key, value) VALUES ('auto_rebuild_security_releases', 'false')").run();
  const r = await W.runRuntimePatchSweep(db);
  assert.deepEqual(r.rows.map((x) => x.handling), ['person', 'person']);
  assert.match(r.rows[0].why, /automatic rebuilds for security releases are off: rebuild the app on Node\.js 24\.24\.0 or later/);
  assert.deepEqual([calls.deploy.length, calls.promote.length, r.results.length], [0, 0, 0]);
  assert.equal(db.prepare("SELECT COUNT(*) n FROM email_queue WHERE source = 'runtime-advisory'").get().n, 1);
});

test('worker, per-app opt-out and dual approval are honoured for security releases', async () => {
  db.prepare("INSERT INTO app_auto_patch (app_id, opted_out, set_by, set_by_role) VALUES (?, 1, ?, 'owner')").run(appId, ownerId);
  const off = await W.runRuntimePatchSweep(db);
  assert.match(off.rows[0].why, /auto-patch is off: opted out by the app owner/);
  assert.equal(calls.deploy.length, 0);

  db.prepare('DELETE FROM app_auto_patch').run();
  db.prepare('DELETE FROM runtime_advisory_notices').run();
  S.dual = true;
  const r = await W.runRuntimePatchSweep(db);
  assert.equal(r.results[0].action, 'awaiting_approval', r.results[0].reason);
  assert.equal(calls.promote.length, 0, 'production waits for both approvals');
  assert.equal(calls.request.length, 1);
});

test('mail wording: a security release is named as one, an RCE run keeps its wording', () => {
  const app = { slug: 'api' };
  const base = { runtime: 'php', from_version: '8.3.30', to_version: '8.3.37', fixed_version: '8.3.37', base_image: 'php:8.3-apache', commit_sha: TIP, sandbox_deployment_id: 1, production_deployment_id: 2 };
  for (const status of ['applied', 'awaiting_approval', 'rolled_back', 'fallback']) {
    const m = runtimePatchMail(app, { ...base, status, advisory_key: 'php-security-release-8.3.37', reason: 'x', ...(status === 'fallback' ? { production_deployment_id: null } : {}) });
    assert.doesNotMatch(`${m.subject}\n${m.text}`, /remote-code-execution/, status);
    if (status !== 'rolled_back') assert.match(m.text, /a PHP security release \(8\.3\.37\) fixes this version/, status);
  }
  const rce = runtimePatchMail(app, { ...base, status: 'applied', advisory_key: 'CVE-2026-109618' });
  assert.match(rce.text, /remote-code-execution flaw/);
});

test('afterSelfUpdate: the runtime check runs once after the host step and is recorded; its failure never fails the update', async () => {
  const file = join(mkdtempSync(join(tmpdir(), 'rt-sweep-')), 'p.json');
  const fakeDb = { prepare: () => ({ all: () => [] }) };
  const hostResult = (reboot = 'not_needed') => async () => ({ caddy: { status: 'current', message: '' }, reboot: { status: reboot, message: '' } });
  const audits = [];
  let seenDb;
  const out = await afterSelfUpdate({
    file, db: fakeDb, audit: (a, d) => audits.push([a, d]), run: hostResult(),
    sweep: async (d) => { seenDb = d; return { checked: 4, rows: [{ slug: 'a' }, { slug: 'a' }, { slug: 'b' }], results: [{ action: 'applied' }, { action: 'skip' }] }; },
  });
  assert.equal(seenDb, fakeDb);
  assert.deepEqual(audits[0], ['host-update', { caddy: { status: 'current', message: '' }, reboot: { status: 'not_needed', message: '' }, runtimes: { checked: 4, behind: 2, rebuilds: 1 } }]);
  assert.equal(out.reboot.status, 'not_needed');

  const failed = [];
  const r2 = await afterSelfUpdate({ file, db: fakeDb, audit: (a, d) => failed.push([a, d]), run: hostResult(), sweep: async () => { throw new Error('docker is down'); } });
  assert.equal(r2.caddy.status, 'current', 'the update result survives');
  assert.deepEqual(failed[0][1].runtimes, { error: 'docker is down' });

  let swept = 0;
  const rebooting = [];
  await afterSelfUpdate({ file, db: fakeDb, audit: (a, d) => rebooting.push(d), run: hostResult('scheduled'), sweep: async () => { swept++; return {}; } });
  assert.equal(swept, 0, 'no rebuild is started into a reboot');
  assert.match(rebooting[0].runtimes.skipped, /reboots in 1 minute/);
});
