import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import express from 'express';

// Dual approval for production (services/productionApproval.js, migration 326),
// driven through the real routes, the real MCP tools and the real promoteApp /
// deployApp. docker and git are shims that fail, so a deploy that gets past the
// gate stops at its first git or docker call; what matters here is whether the
// gate let it start.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-dual-approval-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'd'.repeat(64);
process.env.LOG_LEVEL = 'error';
const SHIM = join(ROOT, 'bin');
mkdirSync(SHIM, { recursive: true });
writeFileSync(join(SHIM, 'docker'), '#!/bin/sh\necho "no docker" >&2\nexit 1\n', { mode: 0o755 });
writeFileSync(join(SHIM, 'git'), '#!/bin/sh\necho "no git" >&2\nexit 1\n', { mode: 0o755 });
process.env.PATH = `${SHIM}:${process.env.PATH}`;

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
const PA = await import('../server/services/productionApproval.js');
const { promoteApp, deployApp } = await import('../server/services/deployer.js');
const { callTool } = await import('../server/services/mcpTools.js');
const { triggerAutoDeploys } = await import('../server/services/deployTrigger.js');
const { deployArtifact } = await import('../server/services/artifactDeploy.js');

after(async () => {
  const { stopHealthChecker } = await import('../server/services/healthChecker.js');
  stopHealthChecker();
  try { rmSync(ROOT, { recursive: true, force: true }); } catch (_) {}
});

function mkUser(name, role = 'user') {
  const key = generateApiKey('dhk_user');
  const id = Number(db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES (?,?,?,?,1,'human')")
    .run(name, `${name}@t.test`, role, hashApiKey(key)).lastInsertRowid);
  return { id, key, name };
}
const userRow = (u) => db.prepare('SELECT * FROM users WHERE id = ?').get(u.id);

const owner = mkUser('owner');
const owner2 = mkUser('owner2');
const member = mkUser('member');
const admin = mkUser('padmin', 'platform_admin');
const admin2 = mkUser('padmin2', 'platform_admin');
const both = mkUser('bothroles', 'platform_admin');
const ownerB = mkUser('ownerb');

let slot = 300;
function mkApp(slug, owners = [owner, owner2], { gate = true, members = [member] } = {}) {
  const id = Number(db.prepare(
    "INSERT INTO apps (name, slug, slot, source_type, github_url, branch) VALUES (?, ?, ?, 'managed', ?, 'main')",
  ).run(slug, slug, slot++, `https://github.com/acme/${slug}`).lastInsertRowid);
  for (const env of ['production', 'sandbox']) {
    db.prepare('INSERT INTO health_configs (app_id, env) VALUES (?, ?)').run(id, env);
    db.prepare('INSERT INTO health_state (app_id, env) VALUES (?, ?)').run(id, env);
  }
  for (const o of owners) db.prepare("INSERT INTO app_user_roles (app_id, user_id, app_role) VALUES (?, ?, 'owner')").run(id, o.id);
  for (const m of members) db.prepare("INSERT INTO app_user_roles (app_id, user_id, app_role) VALUES (?, ?, 'user')").run(id, m.id);
  db.prepare("INSERT INTO webhook_configs (app_id, token, secret) VALUES (?, ?, 'x')").run(id, `tok-${slug}`);
  if (gate) db.prepare('INSERT INTO app_production_approval (app_id, enabled) VALUES (?, 1)').run(id);
  const sb = liveSandbox(id);
  return { ...db.prepare('SELECT * FROM apps WHERE id = ?').get(id), sb };
}
function liveSandbox(appId, version = '1.0.0') {
  db.prepare("UPDATE deployments SET status = 'rolled_back' WHERE app_id = ? AND env = 'sandbox' AND status = 'live'").run(appId);
  return Number(db.prepare("INSERT INTO deployments (app_id, env, version, status, commit_hash, finished_at) VALUES (?, 'sandbox', ?, 'live', 'abc1234', datetime('now'))")
    .run(appId, version).lastInsertRowid);
}
const prodRows = (a) => db.prepare("SELECT * FROM deployments WHERE app_id = ? AND env = 'production' ORDER BY id").all(a.id);
const reqRow = (id) => db.prepare('SELECT * FROM promotion_requests WHERE id = ?').get(id);

async function settled(id) {
  let row;
  for (let i = 0; i < 200; i++) {
    row = db.prepare('SELECT * FROM deployments WHERE id = ?').get(id);
    if (!['pending', 'building', 'deploying'].includes(row.status)) break;
    await new Promise((r) => setTimeout(r, 25));
  }
  return row;
}
/** The production deploy a promotion started was not refused by the dual-approval check. */
async function passedGate(deploymentId) {
  const row = await settled(deploymentId);
  assert.doesNotMatch(`${row.failure_reason || ''} ${row.log || ''}`, /need approval from an app owner and a platform admin/, 'deployApp refused an approved promotion');
  return row;
}

const deployRoutes = (await import('../server/routes/deploy.js')).default;
const approvalRoutes = (await import('../server/routes/productionApproval.js')).default;
const { errorHandler } = await import('../server/utils/errors.js');
const api = express();
api.use(express.json());
api.use('/api/apps', deployRoutes);
api.use('/api/apps', approvalRoutes);
api.use(errorHandler);
const server = api.listen(0, '127.0.0.1');
await new Promise((r) => server.once('listening', r));
after(() => server.close());
const base = `http://127.0.0.1:${server.address().port}`;

async function call(u, method, path, body) {
  const r = await fetch(base + path, { method, headers: { 'Content-Type': 'application/json', 'X-API-Key': u.key }, ...(body !== undefined && { body: JSON.stringify(body) }) });
  const text = await r.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* not json */ }
  return { status: r.status, body: json };
}
const promote = (u, a) => call(u, 'POST', `/api/apps/${a.slug}/promote`, {});
const approve = (u, a, id, body = {}) => call(u, 'POST', `/api/apps/${a.slug}/promotion-requests/${id}/approve`, body);

test('the switch: off by default, only a platform admin turns it on or off, audited; members see it', async () => {
  const a = mkApp('dual-toggle', [owner], { gate: false });
  let r = await call(member, 'GET', `/api/apps/${a.slug}/production-approval`);
  assert.equal(r.status, 200);
  assert.equal(r.body.enabled, false);
  assert.equal(r.body.can_change, false);

  r = await call(owner, 'PUT', `/api/apps/${a.slug}/production-approval`, { enabled: true });
  assert.equal(r.status, 403, 'an owner cannot turn it on');
  assert.equal(PA.dualApprovalOn(db, a.id), false);

  r = await call(admin, 'PUT', `/api/apps/${a.slug}/production-approval`, { enabled: 'yes' });
  assert.equal(r.status, 400);
  r = await call(admin, 'PUT', `/api/apps/${a.slug}/production-approval`, { enabled: true });
  assert.equal(r.status, 200);
  assert.equal(r.body.enabled, true);
  assert.equal(PA.dualApprovalOn(db, a.id), true);
  assert.equal(db.prepare("SELECT COUNT(*) n FROM audit_log WHERE app_id = ? AND action = 'production_approval.enabled' AND user_id = ?").get(a.id, admin.id).n, 1);

  r = await call(member, 'GET', `/api/apps/${a.slug}/production-approval`);
  assert.equal(r.body.enabled, true, 'a member sees it is on');

  r = await call(owner, 'PUT', `/api/apps/${a.slug}/production-approval`, { enabled: false });
  assert.equal(r.status, 403, 'an owner cannot turn it off either');
  r = await call(admin, 'PUT', `/api/apps/${a.slug}/production-approval`, { enabled: false });
  assert.equal(r.status, 200);
  assert.equal(PA.dualApprovalOn(db, a.id), false);
  assert.equal(db.prepare("SELECT COUNT(*) n FROM audit_log WHERE app_id = ? AND action = 'production_approval.disabled'").get(a.id).n, 1);
});

test('off: an owner promote is exactly today\'s promote, and no request is created', async () => {
  const a = mkApp('dual-off', [owner], { gate: false });
  const r = await promote(owner, a);
  assert.equal(r.status, 202, JSON.stringify(r.body));
  assert.ok(r.body.deployment?.id, 'a production deployment started');
  assert.equal(r.body.approval_required, undefined);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM promotion_requests WHERE app_id = ?').get(a.id).n, 0);
  await passedGate(r.body.deployment.id);
});

test('owner requests -> 202 pending with the owner side approved; a platform admin approves -> promoted from the pinned sandbox', async () => {
  const a = mkApp('dual-owner-first');
  const before = prodRows(a).length;
  const r = await promote(owner, a);
  assert.equal(r.status, 202, JSON.stringify(r.body));
  assert.equal(r.body.approval_required, true);
  const v = r.body.request;
  assert.equal(v.status, 'pending');
  assert.equal(v.sandbox_deployment_id, a.sb);
  assert.equal(v.owner.approved, true);
  assert.equal(v.owner.by.id, owner.id);
  assert.equal(v.admin.approved, false);
  assert.equal(prodRows(a).length, before, 'nothing reached production');

  const g = await call(admin, 'GET', `/api/apps/${a.slug}/production-approval`);
  assert.equal(g.body.pending.id, v.id);
  assert.equal(g.body.pending.can_approve_admin, true);
  assert.equal(g.body.pending.can_approve_owner, false);

  const ok = await approve(admin, a, v.id);
  assert.equal(ok.status, 200, JSON.stringify(ok.body));
  assert.ok(ok.body.deployment.id);
  const row = reqRow(v.id);
  assert.equal(row.status, 'promoted');
  assert.equal(row.admin_approved_by, admin.id);
  assert.equal(row.result_deployment_id, ok.body.deployment.id);
  assert.equal(ok.body.deployment.from_sandbox, a.sb, 'promoted the pinned sandbox deployment');
  const dep = await passedGate(ok.body.deployment.id);
  assert.match(dep.log || '', /Cloning managed repo/, 'the production build started');
});

test('platform admin requests -> pending until an owner approves', async () => {
  const a = mkApp('dual-admin-first');
  const r = await promote(admin, a);
  assert.equal(r.status, 202);
  assert.equal(r.body.request.admin.approved, true);
  assert.equal(r.body.request.owner.approved, false);
  assert.equal(prodRows(a).length, 0);
  const again = await approve(admin2, a, r.body.request.id);
  assert.equal(again.status, 409, 'a second platform admin does not stand in for the owner');
  const ok = await approve(owner2, a, r.body.request.id);
  assert.equal(ok.status, 200, JSON.stringify(ok.body));
  assert.equal(reqRow(r.body.request.id).status, 'promoted');
  await passedGate(ok.body.deployment.id);
});

test('one person who is both an owner and a platform admin promotes at once', async () => {
  const a = mkApp('dual-both', [owner, both]);
  const r = await promote(both, a);
  assert.equal(r.status, 202, JSON.stringify(r.body));
  assert.ok(r.body.deployment?.id, 'promoted immediately');
  assert.equal(r.body.request.status, 'promoted');
  assert.equal(r.body.request.owner.by.id, both.id);
  assert.equal(r.body.request.admin.by.id, both.id);
  await passedGate(r.body.deployment.id);
});

test('reject: either side can reject; a rejected request cannot be approved', async () => {
  const a = mkApp('dual-reject');
  const r = await promote(owner, a);
  const rej = await call(admin, 'POST', `/api/apps/${a.slug}/promotion-requests/${r.body.request.id}/reject`, { note: 'not this week' });
  assert.equal(rej.status, 200);
  assert.equal(reqRow(r.body.request.id).status, 'rejected');
  assert.equal(reqRow(r.body.request.id).decision_note, 'not this week');
  const late = await approve(admin, a, r.body.request.id);
  assert.equal(late.status, 409);
  assert.equal(prodRows(a).length, 0);
  const byMember = await promote(owner, a);
  const m = await call(member, 'POST', `/api/apps/${a.slug}/promotion-requests/${byMember.body.request.id}/reject`, {});
  assert.equal(m.status, 403, 'a plain member cannot reject');
});

test('cancel: only the requester; a new request supersedes the open one', async () => {
  const a = mkApp('dual-cancel');
  const first = await promote(owner, a);
  const second = await promote(owner2, a);
  assert.equal(reqRow(first.body.request.id).status, 'superseded');
  assert.equal(second.body.request.status, 'pending');
  const notMine = await call(owner, 'POST', `/api/apps/${a.slug}/promotion-requests/${second.body.request.id}/cancel`);
  assert.equal(notMine.status, 403);
  const mine = await call(owner2, 'POST', `/api/apps/${a.slug}/promotion-requests/${second.body.request.id}/cancel`);
  assert.equal(mine.status, 200);
  assert.equal(reqRow(second.body.request.id).status, 'cancelled');
  assert.equal(prodRows(a).length, 0);
});

test('expire: a request not approved in 7 days expires and cannot be approved', async () => {
  const a = mkApp('dual-expire');
  const r = await promote(owner, a);
  const row = reqRow(r.body.request.id);
  assert.equal(Math.round((Date.parse(row.expires_at + 'Z') - Date.parse(row.created_at + 'Z')) / 86400000), 7);
  db.prepare("UPDATE promotion_requests SET expires_at = datetime('now', '-1 minute') WHERE id = ?").run(row.id);
  assert.equal(PA.expireStaleRequests(db), 1);
  assert.equal(reqRow(row.id).status, 'expired');
  const late = await approve(admin, a, row.id);
  assert.equal(late.status, 409);
  assert.equal(prodRows(a).length, 0);
});

test('sandbox changed after the request: nothing is promoted, the request fails with the reason', async () => {
  const a = mkApp('dual-sb-changed');
  const r = await promote(owner, a);
  const newer = liveSandbox(a.id, '1.1.0');
  const res = await approve(admin, a, r.body.request.id);
  assert.equal(res.status, 409, JSON.stringify(res.body));
  assert.equal(res.body.error.code, 'SANDBOX_CHANGED');
  const row = reqRow(r.body.request.id);
  assert.equal(row.status, 'failed');
  assert.match(row.decision_note, new RegExp(`pinned deployment #${a.sb}, sandbox now runs #${newer}`));
  assert.equal(prodRows(a).length, 0, 'nothing reached production');
});

test('direct production deploys are refused with the gate on: REST deploy, REST upload, MCP deploy, MCP deploy_artifact, artifactDeploy', async () => {
  const a = mkApp('dual-direct');
  const before = db.prepare('SELECT COUNT(*) n FROM deployments WHERE app_id = ?').get(a.id).n;
  const r = await call(owner, 'POST', `/api/apps/${a.slug}/deploy/production`, {});
  assert.equal(r.status, 409);
  assert.equal(r.body.error.code, 'PRODUCTION_APPROVAL_REQUIRED');
  assert.match(r.body.error.message, /request a promotion/);

  const fd = new FormData();
  fd.append('env', 'production');
  fd.append('file', new Blob([Buffer.from('not really a tarball')]), 'bundle.tgz');
  const up = await fetch(`${base}/api/apps/${a.slug}/deploy/upload`, { method: 'POST', headers: { 'X-API-Key': owner.key }, body: fd });
  assert.equal(up.status, 409);
  assert.equal((await up.json()).error.code, 'PRODUCTION_APPROVAL_REQUIRED');

  await assert.rejects(callTool(userRow(owner), 'appcrane_deploy', { slug: a.slug, env: 'production' }), /need approval from an app owner and a platform admin/);
  await assert.rejects(callTool(userRow(owner), 'appcrane_deploy_artifact', { slug: a.slug, env: 'production', token: 'nope' }), /need approval from an app owner and a platform admin/);
  const tmp = join(ROOT, 'x.tgz');
  writeFileSync(tmp, 'x');
  await assert.rejects(deployArtifact({ app: a, env: 'production', filePath: tmp, filename: 'x.tgz', userId: owner.id }), /need approval/);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM deployments WHERE app_id = ?').get(a.id).n, before, 'no deployment row was written');
});

test('MCP appcrane_promote with the gate on returns the pending request as text', async () => {
  const a = mkApp('dual-mcp');
  const out = await callTool(userRow(owner), 'appcrane_promote', { slug: a.slug });
  const body = JSON.parse(out.content[0].text);
  assert.equal(body.status, 'awaiting_approval');
  assert.equal(body.request.owner.approved, true);
  assert.equal(body.request.admin.approved, false);
  assert.match(body.message, /App owner: approved by owner; Platform admin: waiting/);
  assert.equal(prodRows(a).length, 0);
});

test('deploy-on-push: production is skipped and recorded, sandbox still deploys', async () => {
  const a = mkApp('dual-push');
  db.prepare('UPDATE webhook_configs SET auto_deploy_sandbox = 1, auto_deploy_prod = 1 WHERE app_id = ?').run(a.id);
  const config = db.prepare('SELECT wc.*, a.id as app_id, a.slug FROM webhook_configs wc JOIN apps a ON a.id = wc.app_id WHERE wc.app_id = ?').get(a.id);
  const started = [];
  const deliveries = [];
  const triggered = await triggerAutoDeploys({
    config, branch: 'main', commitSha: 'deadbeef', commitMessage: 'm', logDelivery: (d) => deliveries.push(d),
    deps: { deployApp: async (id, _app, env) => { started.push(env); }, getPortsForSlot: () => ({}) },
  });
  assert.deepEqual(started, ['sandbox']);
  const prod = triggered.find((t) => t.env === 'production');
  assert.equal(prod.status, 'needs_approval');
  assert.ok(deliveries.some((d) => d.actionTaken === 'skipped_needs_approval'));
  assert.equal(prodRows(a).length, 0);
});

test('authz: an owner of app B cannot approve app A\'s request, by either slug', async () => {
  const a = mkApp('dual-authz-a');
  const b = mkApp('dual-authz-b', [ownerB]);
  const r = await promote(admin, a);
  const viaA = await approve(ownerB, a, r.body.request.id);
  assert.equal(viaA.status, 403, 'not assigned to app A');
  const viaB = await approve(ownerB, b, r.body.request.id);
  assert.equal(viaB.status, 404, 'a request of another app is not found under app B');
  assert.equal(reqRow(r.body.request.id).owner_approved_at, null);
  assert.equal(reqRow(r.body.request.id).status, 'pending');
});

test('roles are read at decision time: an owner demoted, or a platform admin demoted, cannot approve', async () => {
  const a = mkApp('dual-demoted');
  const r = await promote(admin, a);
  db.prepare("UPDATE app_user_roles SET app_role = 'admin' WHERE app_id = ? AND user_id = ?").run(a.id, owner2.id);
  const o = await approve(owner2, a, r.body.request.id);
  assert.equal(o.status, 403, JSON.stringify(o.body));

  const r2 = await promote(owner, a);
  db.prepare("UPDATE users SET role = 'user' WHERE id = ?").run(admin2.id);
  db.prepare("INSERT INTO app_user_roles (app_id, user_id, app_role) VALUES (?, ?, 'user')").run(a.id, admin2.id);
  const ad = await approve(admin2, a, r2.body.request.id);
  assert.equal(ad.status, 403, JSON.stringify(ad.body));
  assert.equal(reqRow(r2.body.request.id).admin_approved_at, null);
  assert.equal(prodRows(a).length, 0);
  db.prepare("UPDATE users SET role = 'platform_admin' WHERE id = ?").run(admin2.id);
});

test('defence in depth: with the gate on, promoteApp and a production deployApp refuse anything but an approved promotion; a rollback-style redeploy passes', async () => {
  const a = mkApp('dual-depth');
  await assert.rejects(promoteApp(a, admin.id), (e) => e.code === 'PRODUCTION_APPROVAL_REQUIRED');
  assert.equal(prodRows(a).length, 0);

  const id = Number(db.prepare("INSERT INTO deployments (app_id, env, status) VALUES (?, 'production', 'pending')").run(a.id).lastInsertRowid);
  await assert.rejects(deployApp(id, a, 'production', {}, {}), (e) => e.code === 'PRODUCTION_APPROVAL_REQUIRED');
  const row = db.prepare('SELECT * FROM deployments WHERE id = ?').get(id);
  assert.equal(row.status, 'failed');
  assert.match(row.failure_reason, /need approval/);

  const bogus = Number(db.prepare("INSERT INTO deployments (app_id, env, status) VALUES (?, 'production', 'pending')").run(a.id).lastInsertRowid);
  await assert.rejects(deployApp(bogus, a, 'production', {}, { approvedPromotionId: 999999 }), (e) => e.code === 'PRODUCTION_APPROVAL_REQUIRED');

  const redeploy = Number(db.prepare("INSERT INTO deployments (app_id, env, status) VALUES (?, 'production', 'pending')").run(a.id).lastInsertRowid);
  await deployApp(redeploy, a, 'production', {}, { releaseCheck: 'skip', targetCommit: 'abc1234' }).catch(() => {});
  await passedGate(redeploy);
});

test('a request a restart left "promoting" is failed at boot, so it does not block the next one', async () => {
  const a = mkApp('dual-restart');
  const r = await promote(owner, a);
  db.prepare("UPDATE promotion_requests SET status = 'promoting' WHERE id = ?").run(r.body.request.id);
  const blocked = await promote(owner, a);
  assert.equal(blocked.status, 409);
  assert.equal(PA.recoverInterruptedPromotions(db), 1);
  assert.equal(reqRow(r.body.request.id).status, 'failed');
  const next = await promote(owner, a);
  assert.equal(next.status, 202);
  assert.equal(next.body.request.status, 'pending');
});
