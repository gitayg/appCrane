import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// Image auto-patch end to end (services/autoPatch/imageWorker.js), with the
// registry, OSV, the scanner, the deployer and the database dump/restore
// replaced by recording stubs. A bookstack-shaped app: linuxserver/bookstack,
// a managed MariaDB that sandbox shares with production.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-image-worker-'));
process.env.ENCRYPTION_KEY = 'f'.repeat(64);
process.env.LOG_LEVEL = 'error';
process.env.BASE_URL = 'http://crane.test';
delete process.env.CRANE_DOMAIN;

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const W = await import('../server/services/autoPatch/imageWorker.js');
const { compareSandboxScans } = await import('../server/services/releaseCheck.js');

const D_OLD = `sha256:${'01'.repeat(32)}`;
const D_NEW = `sha256:${'02'.repeat(32)}`;
const REPO = 'linuxserver/bookstack';
const CRIT = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';
const LOW = 'CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N';
const OSV_DOWN = new Set();
const ADVISORIES = {
  'CVE-2026-0001': CRIT, 'CVE-2026-0002': CRIT, 'CVE-2026-0003': LOW, 'CVE-2026-0009': LOW, 'CVE-2026-0010': CRIT,
};

const ownerId = Number(db.prepare("INSERT INTO users (name,email,role,active,api_key_hash,kind) VALUES ('Olga','olga@acme.test','user',1,'h1','human')").run().lastInsertRowid);
const appId = Number(db.prepare(`INSERT INTO apps (name,slug,slot,source_type,branch,image_ref) VALUES ('BookStack','bookstack',970,'image','main',?)`).run(`${REPO}:26.05.4`).lastInsertRowid);
db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(appId, ownerId);
const appRow = () => db.prepare('SELECT * FROM apps WHERE id = ?').get(appId);

const f = (name, version, ids, fixed = 'x') => ({ name, version, ecosystem: 'alpine', ids, fixed });
// A finding no package layer can fix (not an OS package).
const g = (name, version, ids, fixed = 'x') => ({ name, version, ecosystem: 'composer', ids, fixed });
const BEFORE = [f('curl', '8.1', ['CVE-2026-0001']), f('php83', '8.3.1', ['CVE-2026-0002', 'CVE-2026-0003']), f('zlib', '1.2', ['CVE-2026-0004'], null)];

let S, calls, ids;
function seedLive(env, digest) {
  return Number(db.prepare(`INSERT INTO deployments (app_id, env, status, version, commit_hash, image_ref, finished_at) VALUES (?, ?, 'live', '26.05.4', ?, ?, datetime('now', '-1 day'))`)
    .run(appId, env, digest, `${REPO}@${digest}`).lastInsertRowid);
}
function reset({ production = true } = {}) {
  for (const t of ['email_queue', 'image_package_layers', 'image_patch_runs', 'enhancement_comments', 'enhancement_requests', 'audit_log', 'deployments', 'health_state', 'app_auto_patch', 'promotion_requests', 'app_production_approval', 'app_settings']) db.prepare(`DELETE FROM ${t}`).run();
  db.prepare("DELETE FROM settings WHERE key = 'auto_approve_rce_fixes'").run();
  db.prepare('UPDATE apps SET image_ref = ? WHERE id = ?').run(`${REPO}:26.05.4`, appId);
  ids = { prod: production ? seedLive('production', D_OLD) : null, sandbox: seedLive('sandbox', D_OLD) };
  S = {
    tags: ['26.05.4', '26.09.3', 'v26.12-ls304', 'latest'],
    digests: { [`${REPO}:26.09.3`]: D_NEW, [`${REPO}:26.05.4`]: D_OLD },
    before: BEFORE, after: [f('php83', '8.3.9', ['CVE-2026-0003']), f('zlib', '1.2', ['CVE-2026-0004'], null), f('musl', '1.2', ['CVE-2026-0009'])],
    sandbox: 'live', sandboxDown: false, prodStatus: 'live', prodDown: false, rcFail: false,
    dbRows: [{ engine: 'mariadb', db_name: 'bookstack_db' }],
  };
  calls = { deploy: [], promote: [], rollback: [], dump: [], restore: [], removed: [], rc: [], request: [], build: [], rmi: [] };
  S.build = null;
  W._setImagePatchDepsForTests({
    now: () => Date.now(), pollMs: 1, healthSettleMs: 0, deployTimeoutMs: 2000,
    latestScan: async (_db, _id, env) => ({ id: 7, status: 'findings', findings_json: JSON.stringify(S.before), scanned_at: '2999-01-01 00:00:00', env }),
    fetchAdvisories: async (list) => ({ records: new Map(list.filter((i) => ADVISORIES[i]).map((i) => [i, { id: i, severity: [{ type: 'CVSS_V3', score: ADVISORIES[i] }] }])), failures: new Map(list.filter((i) => !ADVISORIES[i]).map((i) => [i, OSV_DOWN.has(i) ? 'HTTP 503' : 'HTTP 404'])) }),
    listTags: async () => S.tags,
    currentDigest: async (ref) => S.digests[ref] || D_OLD,
    deployApp: async (id, a, env, _ports, opts) => {
      calls.deploy.push({ id, env, opts });
      const digest = S.digests[opts.imageRef] || D_OLD;
      db.prepare("UPDATE deployments SET status = ?, image_ref = ?, package_layer_id = ?, finished_at = datetime('now') WHERE id = ?").run(S.sandbox, `${REPO}@${digest}`, opts.packageLayerId ?? null, id);
      if (S.sandbox === 'live') db.prepare("UPDATE deployments SET status = 'rolled_back' WHERE app_id = ? AND env = 'sandbox' AND status = 'live' AND id != ?").run(a.id, id);
      db.prepare("INSERT OR REPLACE INTO health_state (app_id, env, is_down, last_check_at) VALUES (?, 'sandbox', ?, datetime('now'))").run(a.id, S.sandboxDown ? 1 : 0);
    },
    scanApp: async () => ({ id: 8, status: S.after.length ? 'findings' : 'ok', findings_json: S.after.length ? JSON.stringify(S.after) : null }),
    productionBaseline: async () => ({ ok: true, scan_id: 7, findings: S.before }),
    runReleaseCheck: async (ctx) => { calls.rc.push(ctx); return { id: 55, blocked: S.rcFail, result: S.rcFail ? 'fail' : 'pass', checks: S.rcFail ? [{ status: 'fail', label: 'Dependencies', reasons: ['no'] }] : [] }; },
    promoteApp: async (a, userId, opts) => {
      calls.promote.push({ userId, opts });
      const sb = db.prepare("SELECT * FROM deployments WHERE app_id = ? AND env = 'sandbox' AND status = 'live' ORDER BY id DESC").get(a.id);
      const id = Number(db.prepare(`INSERT INTO deployments (app_id, env, status, image_ref, package_layer_id, finished_at) VALUES (?, 'production', ?, ?, ?, datetime('now', '-1 minute'))`).run(a.id, S.prodStatus, sb.image_ref, sb.package_layer_id ?? null).lastInsertRowid);
      if (S.prodStatus === 'live') db.prepare("UPDATE deployments SET status = 'rolled_back' WHERE app_id = ? AND env = 'production' AND status = 'live' AND id != ?").run(a.id, id);
      db.prepare("INSERT OR REPLACE INTO health_state (app_id, env, is_down, last_check_at) VALUES (?, 'production', ?, datetime('now', '+1 minute'))").run(a.id, S.prodDown ? 1 : 0);
      return { deployment_id: id };
    },
    rollbackApp: async (a, env, to) => {
      calls.rollback.push([env, to]);
      const id = Number(db.prepare(`INSERT INTO deployments (app_id, env, status, image_ref, finished_at) VALUES (?, ?, 'live', ?, datetime('now'))`).run(a.id, env, `${REPO}@${D_OLD}`).lastInsertRowid);
      db.prepare("UPDATE deployments SET status = 'rolled_back' WHERE app_id = ? AND env = ? AND status = 'live' AND id != ?").run(a.id, env, id);
      return { deployment_id: id, rollback_to: to };
    },
    refuseDeployForMemory: async () => {},
    assessRisk: async () => ({ at_risk: false }),
    restoreInProgress: async () => false,
    ports: async () => ({ be: 1 }),
    dualApprovalOn: async (_db, id) => !!db.prepare('SELECT enabled FROM app_production_approval WHERE app_id = ?').get(id)?.enabled,
    requestPromotion: async (a) => { calls.request.push(a); return { request: { id: 31 } }; },
    dbRows: async (scope) => (scope.tenant ? [] : S.dbRows),
    dumpScope: async (scope, dir, base) => { calls.dump.push({ scope, base }); return S.dbRows.map((r) => ({ engine: r.engine, tenant: '', db_name: r.db_name, file: `${dir}/${base}.${r.engine}.dump`, size_bytes: 10 })); },
    snapshotDir: async (name) => `/snap/${name}`,
    removeDir: async (dir) => { calls.removed.push(dir); },
    restoreDbs: async ({ snapshot }) => { calls.restore.push(snapshot); },
    buildLayer: async (a) => {
      calls.build.push(a);
      if (S.build) throw S.build;
      return { layerRef: 'appcrane-pkglayer-bookstack:k', imageId: 'sha256:' + '0c'.repeat(32), versions: Object.fromEntries(a.packages.map((p) => [p.name, p.fixed])) };
    },
    removeImage: async (ref) => { calls.rmi.push(ref); },
  });
}
beforeEach(() => reset());

const sweep = () => W.runImagePatchSweep(db);
const lastRun = () => db.prepare('SELECT * FROM image_patch_runs WHERE app_id = ? ORDER BY id DESC').get(appId);

test('survey: only fixable advisories rated RCE, high or critical make a row', async () => {
  const rows = await W.surveyImages(db);
  assert.equal(rows.length, 1);
  assert.deepEqual(rows[0].advisories, ['CVE-2026-0001', 'CVE-2026-0002']);
  assert.equal(rows[0].handling, 'auto', rows[0].why);
  S.before = [f('php83', '8.3.1', ['CVE-2026-0003'])];
  assert.equal((await W.surveyImages(db)).length, 0, 'a low advisory alone is not acted on');
});

test('happy path: snapshot, sandbox on the newer tag, rescan, release check, promote, app moves to the new tag', async () => {
  const r = await sweep();
  assert.equal(r.results[0].action, 'applied', r.results[0].reason);
  assert.equal(calls.deploy.length, 1);
  assert.equal(calls.deploy[0].env, 'sandbox');
  assert.deepEqual(calls.deploy[0].opts, { imageRef: `${REPO}:26.09.3` });
  assert.deepEqual(calls.dump.map((x) => x.base), ['before-sandbox'], 'sandbox shares production\'s database: dumped before the sandbox deploy');
  assert.equal(calls.promote.length, 1);
  assert.equal(calls.promote[0].userId, null);
  const t = calls.promote[0].opts.releaseCheckDelta.target;
  assert.equal(t.kind, 'image');
  assert.deepEqual(t.advisories, ['CVE-2026-0001', 'CVE-2026-0002']);
  assert.deepEqual(t.allowed_added, ['alpine|musl|CVE-2026-0009'], 'a new low finding of the newer base is allowed and named');
  assert.equal(calls.rollback.length, 0);
  assert.equal(calls.restore.length, 0);
  assert.equal(calls.removed.length, 1, 'the snapshot is removed once production is healthy');
  assert.equal(appRow().image_ref, `${REPO}:26.09.3`);
  const run = lastRun();
  assert.equal(run.status, 'applied');
  assert.equal(run.to_image, `${REPO}@${D_NEW}`);
  assert.match(run.reason, /2 of 2 advisories are gone, 1 new medium or low finding/);
  const req = db.prepare('SELECT * FROM enhancement_requests WHERE id = ?').get(run.request_id);
  assert.equal(req.status, 'done');
  assert.equal(req.kind, 'image-patch');
  assert.equal(db.prepare("SELECT COUNT(*) n FROM audit_log WHERE action = 'change.auto_approved'").get().n, 1);
  assert.deepEqual(JSON.parse(run.fixed_json), ['CVE-2026-0001', 'CVE-2026-0002']);
  assert.deepEqual(JSON.parse(run.remaining_json), []);
  const mail = db.prepare("SELECT to_email, subject, body_text FROM email_queue WHERE source = 'image-patch'").all();
  assert.equal(mail.length, 1, 'one e-mail to the owner');
  assert.equal(mail[0].to_email, 'olga@acme.test');
  assert.match(mail[0].subject, /Moved linuxserver\/bookstack:26\.05\.4 → linuxserver\/bookstack:26\.09\.3 in production/);
  assert.match(mail[0].body_text, /Gone after the fix \(2\): CVE-2026-0001, CVE-2026-0002/);
});

test('sandbox fails its health check: sandbox rolled back, database restored, app keeps its tag, production untouched', async () => {
  S.sandboxDown = true;
  const r = await sweep();
  assert.equal(r.results[0].action, 'fallback');
  assert.match(r.results[0].reason, /failing its health check/);
  assert.match(r.results[0].reason, /restored from the snapshot/);
  assert.deepEqual(calls.rollback, [['sandbox', ids.sandbox]]);
  assert.equal(calls.restore.length, 1);
  assert.equal(calls.restore[0].dumps[0].db_name, 'bookstack_db');
  assert.equal(calls.promote.length, 0);
  assert.equal(appRow().image_ref, `${REPO}:26.05.4`);
});

test('advisories still present: reverted and deferred; the same digest is not deployed again', async () => {
  S.before = [g('laravel/framework', '11.0', ['CVE-2026-0001']), g('symfony/http-kernel', '7.0', ['CVE-2026-0002'])];
  S.after = S.before;
  const r = await sweep();
  assert.equal(r.results[0].action, 'deferred');
  assert.match(r.results[0].reason, /none of the 2 advisories is gone/);
  assert.equal(calls.restore.length, 1);
  assert.equal(calls.promote.length, 0);
  assert.equal(appRow().image_ref, `${REPO}:26.05.4`);
  db.prepare('UPDATE image_patch_runs SET retry_after = NULL').run();
  calls.deploy = [];
  const r2 = await sweep();
  assert.equal(r2.results[0].action, 'deferred');
  assert.match(r2.results[0].reason, /already tried/);
  assert.equal(calls.deploy.length, 0);
});

test('the newer tag brings a new critical advisory: reverted, back to a person', async () => {
  S.after = [f('musl', '1.2', ['CVE-2026-0010'])];
  const r = await sweep();
  assert.equal(r.results[0].action, 'fallback');
  assert.match(r.results[0].reason, /brings 1 fixable finding\(s\) rated RCE, high or critical.*CVE-2026-0010/);
  assert.equal(calls.restore.length, 1);
  assert.equal(calls.promote.length, 0);
});

test('a new finding OSV could not be asked about stays unreadable whatever Trivy rates it: reverted, back to a person', async () => {
  OSV_DOWN.add('CVE-2026-0021');
  try {
    S.after = [{ ...f('zlib', '1.3', ['CVE-2026-0021'], '1.4'), severities: { 'CVE-2026-0021': 'MEDIUM' } }];
    const r = await sweep();
    assert.equal(r.results[0].action, 'fallback', r.results[0].reason);
    assert.match(r.results[0].reason, /CVE-2026-0021, could not be read/);
    assert.equal(calls.promote.length, 0);
  } finally { OSV_DOWN.delete('CVE-2026-0021'); }
});

test('a new finding OSV has no record of (404) and Trivy rates MEDIUM is allowed', async () => {
  S.after = [{ ...f('zlib', '1.3', ['CVE-2026-0022'], '1.4'), severities: { 'CVE-2026-0022': 'MEDIUM' } }];
  const r = await sweep();
  assert.equal(r.results[0].action, 'applied', r.results[0].reason);
});

test('survey: Trivy CRITICAL does not make an advisory eligible when OSV could not be asked (only a 404 lets Trivy rate it)', async () => {
  OSV_DOWN.add('CVE-2026-0023');
  try {
    S.tags = ['26.05.4'];
    S.before = [{ ...f('busybox', '1.36', ['CVE-2026-0023'], '1.37'), severities: { 'CVE-2026-0023': 'CRITICAL' } }];
    const rows = await W.surveyImages(db);
    assert.deepEqual(rows[0]?.advisories || [], []);
  } finally { OSV_DOWN.delete('CVE-2026-0023'); }
});

test('no production release: sandbox only, applied_sandbox, nothing promoted', async () => {
  reset({ production: false });
  const r = await sweep();
  assert.equal(r.results[0].action, 'applied_sandbox', r.results[0].reason);
  assert.equal(calls.promote.length, 0);
  assert.equal(calls.rc.length, 0);
  assert.equal(appRow().image_ref, `${REPO}:26.09.3`);
});

test('auto-patch off: nothing is deployed or dumped', async () => {
  db.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('auto_approve_rce_fixes', 'false')").run();
  const r = await sweep();
  assert.equal(r.results.length, 0);
  assert.equal(r.rows[0].handling, 'person');
  assert.match(r.rows[0].why, /auto-patch is off/);
  assert.equal(calls.deploy.length + calls.dump.length, 0);
  assert.equal(lastRun(), undefined);
});

test('dual approval with a shared database: refuses before touching anything', async () => {
  db.prepare('INSERT INTO app_production_approval (app_id, enabled) VALUES (?, 1)').run(appId);
  const r = await sweep();
  assert.equal(r.results[0].action, 'fallback');
  assert.match(r.results[0].reason, /shares production's database/);
  assert.equal(calls.deploy.length + calls.dump.length, 0);
});

test('dual approval with a separate sandbox database: a promotion request, awaiting approval', async () => {
  db.prepare('INSERT INTO app_production_approval (app_id, enabled) VALUES (?, 1)').run(appId);
  db.prepare('INSERT INTO app_settings (app_id, separate_sandbox_db) VALUES (?, 1)').run(appId);
  const r = await sweep();
  assert.equal(r.results[0].action, 'awaiting_approval', r.results[0].reason);
  assert.equal(calls.request[0].source, 'image-patch');
  assert.equal(calls.promote.length, 0);
  assert.equal(appRow().image_ref, `${REPO}:26.05.4`, 'the tag moves when production does');
});

test('production unhealthy after the promote: production and sandbox rolled back, database restored', async () => {
  S.prodDown = true;
  const r = await sweep();
  assert.equal(r.results[0].action, 'rolled_back');
  assert.deepEqual(calls.rollback, [['production', ids.prod], ['sandbox', ids.sandbox]]);
  assert.equal(calls.restore.length, 1);
  assert.equal(appRow().image_ref, `${REPO}:26.05.4`);
});

test('nothing newer upstream: deferred without deploying', async () => {
  S.tags = ['26.05.4'];
  S.before = [g('laravel/framework', '11.0', ['CVE-2026-0001'])];
  const r = await sweep();
  assert.equal(r.results[0].action, 'deferred');
  assert.match(r.results[0].reason, /waiting for upstream/);
  assert.equal(calls.deploy.length, 0);
});

test('the same tag with a newer image under it is redeployed under that tag', async () => {
  S.tags = ['26.05.4'];
  S.digests[`${REPO}:26.05.4`] = D_NEW;
  const r = await sweep();
  assert.equal(r.results[0].action, 'applied', r.results[0].reason);
  assert.deepEqual(calls.deploy[0].opts, { imageRef: `${REPO}:26.05.4` });
});

test('release check delta for an image: an allowed new low finding passes, a target still present does not', async () => {
  const before = { ok: true, scanned: true, findings: BEFORE };
  const target = { kind: 'image', to_ref: 'x:2', advisories: ['CVE-2026-0001', 'CVE-2026-0002'], allowed_added: ['alpine|musl|CVE-2026-0009'] };
  const ok = await compareSandboxScans(before, { ok: true, scanned: true, findings: [f('musl', '1.2', ['CVE-2026-0009'])] }, target);
  assert.equal(ok.ok, true, ok.why);
  const notAllowed = await compareSandboxScans(before, { ok: true, scanned: true, findings: [f('musl', '1.2', ['CVE-2026-0009'])] }, { ...target, allowed_added: [] });
  assert.equal(notAllowed.ok, false);
  const still = await compareSandboxScans(before, { ok: true, scanned: true, findings: BEFORE }, target);
  assert.equal(still.ok, false);
  assert.match(still.why, /none of the 2 advisories/);
});

// ---------------------------------------------------------------------------
// OS-package layer (v2.174.0): no newer tag fixes the OS packages
// ---------------------------------------------------------------------------

const layerRow = () => db.prepare('SELECT * FROM image_package_layers ORDER BY id DESC').get();
const OS_BEFORE = [
  f('nginx', '1.30.8-r2', ['CVE-2026-0001'], '1.30.9-r0'),
  f('dbus-libs', '1.16.2-r2', ['CVE-2026-0002', 'CVE-2026-0003'], '1.16.6-r0'),
  g('laravel/framework', '11.0', ['CVE-2026-0010']),
];

test('layer: no newer tag, so the OS packages are upgraded in a layer on the running digest, tested in sandbox and promoted', async () => {
  S.tags = ['26.05.4'];
  S.before = OS_BEFORE;
  S.after = [g('laravel/framework', '11.0', ['CVE-2026-0010'])];
  const r = await sweep();
  assert.equal(r.results[0].action, 'applied', r.results[0].reason);
  assert.equal(calls.build.length, 1);
  assert.equal(calls.build[0].baseRef, `${REPO}@${D_OLD}`, 'built on the digest production runs');
  assert.equal(calls.build[0].distro, 'alpine');
  assert.deepEqual(calls.build[0].packages.map((p) => [p.name, p.fixed]), [['dbus-libs', '1.16.6-r0'], ['nginx', '1.30.9-r0']],
    'exactly the packages with an eligible advisory; the composer finding is not an OS package');
  const layer = layerRow();
  assert.deepEqual(calls.deploy[0].opts, { imageRef: `${REPO}@${D_OLD}`, packageLayerId: layer.id });
  assert.deepEqual(calls.dump.map((x) => x.base), ['before-sandbox']);
  assert.equal(calls.promote.length, 1);
  const t = calls.promote[0].opts.releaseCheckDelta.target;
  assert.deepEqual(t.advisories, ['CVE-2026-0001', 'CVE-2026-0002'], 'the layer is judged on the advisories it was built for');
  assert.equal(layer.status, 'active');
  assert.equal(layer.base_digest, D_OLD);
  assert.equal(appRow().image_ref, `${REPO}:26.05.4`, 'the tag does not change');
  const prod = db.prepare("SELECT * FROM deployments WHERE env = 'production' AND status = 'live'").get();
  assert.equal(prod.package_layer_id, layer.id, 'production runs the layer');
  const run = lastRun();
  assert.equal(run.method, 'packages');
  assert.equal(run.layer_id, layer.id);
  assert.match(run.to_ref, /with dbus-libs 1\.16\.6-r0, nginx 1\.30\.9-r0/);
  const req = db.prepare('SELECT * FROM enhancement_requests WHERE id = ?').get(run.request_id);
  assert.match(req.message, /^Upgrade the OS packages of/);
  assert.equal(req.status, 'done');
});

test('layer: the rescan still reports an advisory the layer was for: reverted, layer retired, back to a person', async () => {
  S.tags = ['26.05.4'];
  S.before = OS_BEFORE;
  S.after = [f('nginx', '1.30.9-r0', ['CVE-2026-0001'], '1.30.10-r0')];
  const r = await sweep();
  assert.equal(r.results[0].action, 'fallback');
  assert.match(r.results[0].reason, /still reports 1 of its 2 advisories \(CVE-2026-0001\)/);
  assert.deepEqual(calls.rollback, [['sandbox', ids.sandbox]]);
  assert.equal(calls.restore.length, 1);
  assert.equal(calls.promote.length, 0);
  assert.equal(layerRow().status, 'retired');
  assert.deepEqual(calls.rmi, ['appcrane-pkglayer-bookstack:k'], 'a retired layer nothing runs is removed');
  const run = lastRun();
  assert.deepEqual(JSON.parse(run.remaining_json), ['CVE-2026-0001']);
  const mail = db.prepare("SELECT subject, body_text FROM email_queue WHERE source = 'image-patch'").all();
  assert.equal(mail.length, 1);
  assert.match(mail[0].subject, /Image auto-patch did not fix .*: back to you/);
  assert.match(mail[0].body_text, /Method: OS-package layer on the same image/);
  assert.match(mail[0].body_text, /Still reported \(1\): CVE-2026-0001/);
});

test('layer: refused (a repository not on the mirror list) goes to a person before anything is deployed', async () => {
  S.tags = ['26.05.4'];
  S.before = OS_BEFORE;
  const { LayerRefused } = await import('../server/services/autoPatch/packageLayer.js');
  S.build = new LayerRefused("the image's package repositories are not only alpine's own mirrors (mirror.example.test)");
  const r = await sweep();
  assert.equal(r.results[0].action, 'fallback');
  assert.match(r.results[0].reason, /mirror\.example\.test/);
  assert.equal(calls.deploy.length, 0);
  assert.equal(calls.dump.length, 0, 'no snapshot either: nothing changed');
  assert.equal(layerRow().status, 'retired');
});

test('layer: a build failure that may pass later defers the run', async () => {
  S.tags = ['26.05.4'];
  S.before = OS_BEFORE;
  S.build = new Error('docker build failed: temporary failure resolving dl-cdn.alpinelinux.org');
  const r = await sweep();
  assert.equal(r.results[0].action, 'deferred');
  assert.match(r.results[0].reason, /could not be built.*will retry/);
  assert.equal(calls.deploy.length, 0);
});

test('order: a newer tag is tried first; when it did not fix the OS packages, the retry builds a layer', async () => {
  S.before = OS_BEFORE;
  S.after = OS_BEFORE;
  const r = await sweep();
  assert.equal(r.results[0].action, 'deferred');
  assert.equal(calls.build.length, 0, 'the tag comes first');
  assert.deepEqual(calls.deploy[0].opts, { imageRef: `${REPO}:26.09.3` });
  db.prepare('UPDATE image_patch_runs SET retry_after = NULL').run();
  calls.deploy = [];
  S.after = [g('laravel/framework', '11.0', ['CVE-2026-0010'])];
  const r2 = await sweep();
  assert.equal(r2.results[0].action, 'applied', r2.results[0].reason);
  assert.equal(calls.build.length, 1);
  assert.equal(calls.deploy[0].opts.packageLayerId, layerRow().id);
});

test('a later tag move retires the layer on the old digest; the new base is judged by its own scan', async () => {
  S.tags = ['26.05.4'];
  S.before = OS_BEFORE;
  S.after = [g('laravel/framework', '11.0', ['CVE-2026-0010'])];
  assert.equal((await sweep()).results[0].action, 'applied');
  const old = layerRow();
  S.tags = ['26.05.4', '26.09.3'];
  S.before = [f('curl', '8.1', ['CVE-2026-0001'])];
  S.after = [];
  db.prepare('DELETE FROM image_patch_runs').run();
  const r = await sweep();
  assert.equal(r.results[0].action, 'applied', r.results[0].reason);
  assert.equal(appRow().image_ref, `${REPO}:26.09.3`);
  assert.equal(db.prepare('SELECT status FROM image_package_layers WHERE id = ?').get(old.id).status, 'retired');
});

test('an advisory OSV has no record of is rated by Trivy\'s severity in the scan (bookstack\'s alpine CVEs: OSV answers 404)', async () => {
  S.tags = ['26.05.4'];
  S.before = [
    { ...f('apache2-utils', '2.4.71-r0', ['CVE-2026-137827', 'CVE-2026-130902'], '2.4.72-r0'), severities: { 'CVE-2026-137827': 'CRITICAL', 'CVE-2026-130902': 'LOW' } },
    { ...f('nginx', '1.30.8-r2', ['CVE-2026-141128'], '1.30.9-r0'), severities: { 'CVE-2026-141128': 'MEDIUM' } },
    f('musl', '1.2', ['CVE-2026-777'], '1.3'),
  ];
  const rows = await W.surveyImages(db);
  assert.deepEqual(rows[0].advisories, ['CVE-2026-137827'], 'CRITICAL counts; MEDIUM, LOW and an unrated unknown do not');
  S.after = [];
  const r = await sweep();
  assert.equal(r.results[0].action, 'applied', r.results[0].reason);
  assert.deepEqual(calls.build[0].packages.map((p) => p.name), ['apache2-utils'], 'nginx is only medium: not upgraded');
});
