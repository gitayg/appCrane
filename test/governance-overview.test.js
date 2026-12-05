import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import express from 'express';
import { proInstalled } from './pro-overlay.js';

// Governance overview (services/governance/*, routes/governance.js): every
// section's counts on a seeded database with a fixed `now`, the 30-day window
// edges, platform-admin-only access, and CSV formula escaping. gVisor and
// egress are AppCrane Pro: with the overlay their rows count and their signals
// rank; without it the rows say pro_required and the signals are not counted.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-governance-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.LOG_LEVEL = 'error';
const SHIM = join(ROOT, 'bin');
mkdirSync(SHIM, { recursive: true });
writeFileSync(join(SHIM, 'docker'), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
process.env.PATH = `${SHIM}:${process.env.PATH}`;

const { initDb, getDb } = await import('../server/db.js');
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
const { errorHandler } = await import('../server/utils/errors.js');
const { governanceOverview } = await import('../server/services/governance/overview.js');
const { ownershipSummary } = await import('../server/services/ownership/report.js');
initDb();
const db = getDb();

const NOW = new Date('2026-11-30T12:00:00Z');
const SINCE = '2026-10-31 12:00:00'; // NOW - 30 days
const JUST_BEFORE = '2026-10-31 11:59:59';
const AFTER_NOW = '2026-11-30 12:00:01';

function mkUser(name, role = 'user', kind = 'human') {
  const key = generateApiKey(role === 'platform_admin' ? 'dhk_admin' : 'dhk_user');
  const id = Number(db.prepare('INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES (?,?,?,?,1,?)')
    .run(name, `${name}@t.test`, role, hashApiKey(key), kind).lastInsertRowid);
  return { id, key, name };
}
const admin = mkUser('admin', 'platform_admin');
const owner = mkUser('owner');
const plain = mkUser('plain');
const agent = mkUser('bot', 'user', 'agent');

let slot = 900;
const mkApp = (slug, extra = {}) => {
  const id = Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type) VALUES (?,?,?,'managed')").run(slug.toUpperCase(), slug, slot++).lastInsertRowid);
  for (const [k, v] of Object.entries(extra)) db.prepare(`UPDATE apps SET ${k} = ? WHERE id = ?`).run(v, id);
  return id;
};
const hi = mkApp('gov-hi', { auth_mode: 'headless' });
const mid = mkApp('gov-mid', { visibility: 'public', public_access: 1 });
const low = mkApp('gov-low');
const un = mkApp('gov-un');
db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(mid, owner.id);

// ── risk ──
const ai = db.prepare('INSERT INTO app_ai_profile (app_id, ai_use, annex_iii_category) VALUES (?, ?, ?)');
ai.run(hi, 'annex_iii', 'employment'); ai.run(mid, 'assistive', null); ai.run(low, 'none', null);
const intake = db.prepare("INSERT INTO app_intake (app_id, data_classification, status, submitted_at) VALUES (?, ?, ?, ?)");
intake.run(hi, 'restricted', 'approved', '2026-01-01 00:00:00');
intake.run(mid, 'confidential', 'approved', '2026-01-01 00:00:00');
intake.run(low, 'public', 'pending', '2026-11-20 12:00:00');
db.prepare('INSERT INTO app_production_approval (app_id, enabled) VALUES (?, 1)').run(mid);
db.prepare('INSERT INTO app_egress (app_id, enforced) VALUES (?, 1)').run(low);
const rt = db.prepare('INSERT INTO app_container_runtime (app_id, runtime) VALUES (?, ?)');
rt.run(hi, 'runc'); rt.run(mid, 'runsc'); rt.run(low, 'runsc'); rt.run(un, 'runc');
const dep = db.prepare('INSERT INTO deployments (app_id, env, status, version, log, deployed_by, started_at, commit_hash) VALUES (?,?,?,?,?,?,?,?)');
const hiLive = Number(dep.run(hi, 'production', 'live', '1.0.0', 'Deploying', null, '2026-09-01 00:00:00', null).lastInsertRowid);
const midLive = Number(dep.run(mid, 'production', 'live', '2.0.0', 'Deploying', null, '2026-09-01 00:00:00', null).lastInsertRowid);
db.prepare("INSERT INTO deploy_attestations (deployment_id, app_id, env, image_ref, status) VALUES (?, ?, 'production', 'img', 'signed')").run(midLive, mid);
void hiLive;
db.prepare("INSERT INTO app_owner_orphans (app_id, cause, orphaned_at) VALUES (?, 'test', '2026-11-01 00:00:00')").run(hi);

// ── patch ──
const alert = db.prepare('INSERT INTO vuln_alerts (app_id, ecosystem, package, advisory_id, alerted_at) VALUES (?,?,?,?,?)');
alert.run(hi, 'npm', 'lodash', 'GHSA-old', '2026-09-01 00:00:00');
alert.run(hi, 'npm', 'lodash', 'GHSA-new', '2026-11-01 00:00:00');
alert.run(mid, 'npm', 'express', 'GHSA-mid', '2026-11-15 00:00:00');
const scan = db.prepare('INSERT INTO app_vuln_scans (app_id, env, source, ecosystem, status, package_count, findings_json, scanned_at) VALUES (?,?,?,?,?,?,?,?)');
scan.run(hi, 'production', 'scheduled', 'npm', 'findings', 10, JSON.stringify([
  { name: 'lodash', version: '4.17.15', ecosystem: 'npm', ids: ['GHSA-old', 'GHSA-new'], fixed: '4.17.21' },
  { name: 'tar', version: '1.0.0', ecosystem: 'npm', ids: ['GHSA-tar'], fixed: null },
]), '2026-11-29 00:00:00');
scan.run(mid, 'sandbox', 'scheduled', 'npm', 'error', 0, null, '2026-11-29 00:00:00');
const apr = db.prepare("INSERT INTO auto_patch_runs (app_id, advisory_id, ecosystem, package, status, started_at) VALUES (?, 'GHSA-x', 'npm', 'pkg', ?, ?)");
apr.run(hi, 'applied', '2026-11-20 00:00:00');
apr.run(hi, 'fallback', '2026-11-01 00:00:00');
apr.run(hi, 'awaiting_approval', '2026-11-29 00:00:00');
apr.run(hi, 'applied', SINCE);        // on the edge: in
apr.run(hi, 'applied', JUST_BEFORE);  // a second earlier: out
apr.run(hi, 'applied', AFTER_NOW);    // after now: out
apr.run(hi, 'ineligible', '2026-11-02 00:00:00');
db.prepare("INSERT INTO runtime_patch_runs (app_id, advisory_key, runtime, prod_image_id, status, started_at) VALUES (?, 'php-1', 'php', 'sha256:x', 'rolled_back', '2026-11-10 00:00:00')").run(mid);

// ── approvals ──
const pr = db.prepare('INSERT INTO promotion_requests (app_id, status, sandbox_deployment_id, sandbox_version, requested_by, created_at, expires_at) VALUES (?,?,?,?,?,?,?)');
pr.run(mid, 'pending', 1, '2.1.0', owner.id, '2026-11-25 12:00:00', '2026-12-02 12:00:00');
pr.run(hi, 'promoted', 1, '1.1.0', owner.id, '2026-11-01 00:00:00', '2026-11-08 00:00:00');
const cap = db.prepare("INSERT INTO capability_requests (app_id, capability, status, created_at) VALUES (?, 'managed_database', ?, ?)");
cap.run(mid, 'pending', '2026-11-10 12:00:00');
cap.run(hi, 'pending', '2026-11-28 12:00:00');
cap.run(low, 'approved', '2026-11-01 00:00:00');
const camp = db.prepare("INSERT INTO access_review_campaigns (name, status, started_at, due_at, grace_until) VALUES (?, ?, ?, ?, ?)");
camp.run('Q4 overdue', 'open', '2026-10-20 00:00:00', '2026-11-20 00:00:00', '2026-11-27 00:00:00');
camp.run('Q4 on time', 'open', '2026-11-25 00:00:00', '2026-12-10 00:00:00', '2026-12-17 00:00:00');
camp.run('Restricted on time', 'open', '2026-11-26 00:00:00', '2026-12-20 00:00:00', '2026-12-27 00:00:00');
camp.run('Q3', 'closed', '2026-07-01 00:00:00', '2026-08-01 00:00:00', '2026-08-08 00:00:00');
db.prepare("INSERT INTO app_owner_transfers (app_id, nominee_user_id, kind, status, created_at, expires_at) VALUES (?, ?, 'orphan', 'pending', '2026-11-26 12:00:00', '2026-12-10 12:00:00')").run(hi, plain.id);

// ── production changes ──
dep.run(hi, 'production', 'live', '1.2.0', 'Deploying from main', admin.id, '2026-11-05 10:00:00', 'abcdef1234567890');
dep.run(hi, 'production', 'rolled_back', '1.3.0', 'Promote from sandbox #5 - same image', owner.id, '2026-11-06 10:00:00', null);
dep.run(hi, 'production', 'live', '1.2.0', 'Rollback to deployment #3', admin.id, '2026-11-07 10:00:00', null);
dep.run(hi, 'production', 'live', '1.4.0', 'Deploying', null, SINCE, null);        // edge: in, automatic
dep.run(hi, 'production', 'live', '0.9.0', 'Deploying', admin.id, JUST_BEFORE, null); // out
dep.run(hi, 'sandbox', 'live', '1.5.0', 'Deploying', admin.id, '2026-11-08 10:00:00', null); // sandbox: out
const aud = db.prepare('INSERT INTO audit_log (user_id, app_id, action, detail, actor_kind, created_at) VALUES (?,?,?,?,?,?)');
const J = JSON.stringify;
aud.run(admin.id, hi, 'env-set', J({ method: 'PUT', params: { slug: 'gov-hi', env: 'production' } }), 'human', '2026-11-10 00:00:00');
aud.run(admin.id, hi, 'env-set', J({ method: 'PUT', params: { slug: 'gov-hi', env: 'sandbox' } }), 'human', '2026-11-10 00:00:01');
aud.run(admin.id, hi, 'env-delete', J({ params: { slug: 'gov-hi', env: 'production', key: '=SUM(1,2)' } }), 'human', '2026-11-11 00:00:00');
aud.run(admin.id, hi, 'env_file.replace', J({ env: 'production', path: '.env' }), 'human', '2026-11-12 00:00:00');
aud.run(agent.id, hi, 'mcp.appcrane_set_secret', J({ tool: 'appcrane_set_secret', args: { slug: 'gov-hi', env: 'production', key: 'API_URL', value: '[REDACTED]' }, ok: true }), 'agent', '2026-11-13 00:00:00');
aud.run(agent.id, hi, 'mcp.appcrane_set_secret', J({ tool: 'appcrane_set_secret', args: { slug: 'gov-hi', env: 'production', key: 'X' }, ok: false, error: 'refused' }), 'agent', '2026-11-13 00:00:01');
aud.run(agent.id, hi, 'mcp.appcrane_set_secret', J({ tool: 'appcrane_set_secret', args: { slug: 'gov-hi', key: 'Y' }, ok: true }), 'agent', '2026-11-13 00:00:02'); // sandbox by default
aud.run(admin.id, mid, 'production_approval.enabled', J({ slug: 'gov-mid' }), 'human', '2026-11-14 00:00:00');
aud.run(owner.id, mid, 'promotion_request.created', J({ request_id: 1 }), 'human', '2026-11-25 12:00:00');
aud.run(owner.id, mid, 'promotion_request.rejected', J({ request_id: 9, note: '=HYPERLINK("http://x","y")' }), 'human', '2026-11-26 00:00:00');
aud.run(owner.id, mid, 'promotion-request-approve', J({ method: 'POST' }), 'human', '2026-11-25 13:00:00'); // middleware twin: out
aud.run(null, hi, 'change.auto_approved', J({ package: 'lodash', to_version: '4.17.21', outcome: 'applied' }), 'system', '2026-11-20 00:00:00');
aud.run(admin.id, hi, 'deploy', J({ params: { slug: 'gov-hi', env: 'production' } }), 'human', '2026-11-05 10:00:00'); // same release as the deployments row: out
aud.run(admin.id, hi, 'env-set', 'legacy plain text detail', 'human', '2026-11-15 00:00:00'); // not JSON: out, no error
aud.run(admin.id, null, 'login', J({}), 'human', '2026-11-15 00:00:00');
aud.run(admin.id, hi, 'env-set', J({ params: { env: 'production' } }), 'human', JUST_BEFORE); // out
aud.run(admin.id, hi, 'env-set', J({ params: { env: 'production' } }), 'human', AFTER_NOW); // out
aud.run(admin.id, mid, 'app-intake-approve', J({ comment: 'ok' }), 'human', SINCE); // edge: in

const api = express();
api.use(express.json());
api.use('/api', (await import('../server/routes/governance.js')).default);
api.use(errorHandler);
const server = await new Promise((r) => { const s = api.listen(0, '127.0.0.1', () => r(s)); });
const BASE = `http://127.0.0.1:${server.address().port}`;
after(() => { server.closeAllConnections?.(); server.unref(); server.close(); });
const call = async (path, who) => {
  const r = await fetch(`${BASE}${path}`, { headers: { 'X-API-Key': who.key } });
  return { status: r.status, headers: r.headers, text: await r.text() };
};

const o = governanceOverview(db, { now: NOW });
const byKey = (list, key) => list.find((x) => x.key === key);

test('window and generated_at come from now', () => {
  assert.equal(o.generated_at, '2026-11-30T12:00:00.000Z');
  assert.deepEqual(o.window, { days: 30, from: '2026-10-31T12:00:00.000Z', to: '2026-11-30T12:00:00.000Z' });
});

test('risk: AI Act classes, data classification, controls and the riskiest apps', () => {
  const r = o.risk;
  assert.equal(r.apps_total, 4);
  assert.deepEqual(Object.fromEntries(r.ai_act.map((c) => [c.key, c.count])),
    { annex_iii: 1, decisions_about_people: 0, assistive: 1, none: 1, not_answered: 1 });
  assert.deepEqual(byKey(r.ai_act, 'not_answered').apps.map((a) => a.slug), ['gov-un']);
  assert.deepEqual(Object.fromEntries(r.data_classification.map((c) => [c.key, c.count])),
    { restricted: 1, confidential: 1, internal: 1, public: 1 });
  const c = Object.fromEntries(r.controls.map((x) => [x.key, [x.count, x.of]]));
  assert.deepEqual(c.no_sign_in, [1, 4]);
  assert.deepEqual(c.open_to_all, [1, 4]);
  assert.deepEqual(c.no_owner, [1, 4]);
  const GVISOR = proInstalled('gvisor');
  const EGRESS = proInstalled('egress');
  const ctl = (key) => r.controls.find((x) => x.key === key);
  if (GVISOR) {
    assert.deepEqual(c.gvisor, [2, 4]);
    assert.equal(ctl('gvisor').pro_required, undefined);
  } else {
    assert.equal(ctl('gvisor').pro_required, 'gvisor');
    assert.deepEqual([ctl('gvisor').count, ctl('gvisor').apps], [0, []]);
  }
  if (EGRESS) {
    assert.deepEqual(c.egress_enforced, [1, 4]);
    assert.equal(r.platform.egress_mode, 'open');
  } else {
    assert.equal(ctl('egress_enforced').pro_required, 'egress');
    assert.deepEqual([ctl('egress_enforced').count, ctl('egress_enforced').apps], [0, []]);
    assert.equal(r.platform.egress_mode, null);
  }
  assert.deepEqual(r.platform.pro_required, [...(GVISOR ? [] : ['gvisor']), ...(EGRESS ? [] : ['egress'])]);
  assert.deepEqual(c.dual_approval, [1, 4]);
  assert.deepEqual(c.production_signed, [1, 2]);
  assert.equal(r.riskiest[0].slug, 'gov-hi');
  const hiSignals = r.riskiest[0].signals.map((s) => s.key).sort();
  const proSignals = [...(EGRESS ? ['egress_open'] : []), ...(GVISOR ? ['no_gvisor'] : [])];
  assert.deepEqual(hiSignals, ['annex_iii', ...proSignals, 'no_dual_approval', 'no_owner', 'no_sign_in', 'open_advisories', 'restricted', 'unsigned_production'].sort());
  assert.equal(r.riskiest[0].score, 3 + 3 + 2 + 2 + 2 + 1 + 1 + proSignals.length);
  assert.equal(r.riskiest[0].open_advisories, 2);
});

test('approvals: open counts per kind, oldest first, overdue campaigns, links', () => {
  const a = o.approvals;
  const k = Object.fromEntries(a.kinds.map((x) => [x.key, x]));
  assert.equal(k.promotions.count, 1);
  assert.equal(k.promotions.items[0].app.slug, 'gov-mid');
  assert.equal(k.promotions.items[0].age_days, 5);
  assert.match(k.promotions.items[0].detail, /app owner and platform admin/);
  assert.equal(k.promotions.items[0].link, '/app?slug=gov-mid&tab=overview');
  assert.equal(k.capabilities.count, 2);
  assert.deepEqual(k.capabilities.items.map((i) => i.age_days), [20, 2]);
  assert.equal(k.access_reviews.count, 3);
  assert.equal(k.access_reviews.overdue, 1);
  assert.equal(k.access_reviews.items[0].overdue, true);
  assert.match(k.access_reviews.items[0].link, /^\/access-reviews\/campaigns\/\d+$/);
  assert.equal(k.owner_transfers.count, 1);
  assert.equal(k.intake.count, 1);
  assert.equal(k.intake.items[0].app.slug, 'gov-low');
  assert.equal(a.total, 1 + 2 + 3 + 1 + 1);
  assert.equal(a.oldest_age_days, 41);
});

test('patch: scan state, open advisories by age, auto-patch runs in the window', () => {
  const p = o.patch;
  assert.equal(p.severity, null);
  assert.match(p.severity_note, /not recorded/);
  const prod = p.scans.by_env.find((e) => e.env === 'production');
  assert.deepEqual([prod.apps_with_findings, prod.findings, prod.advisories, prod.fixable, prod.no_fix], [1, 2, 3, 1, 1]);
  assert.equal(p.scans.by_env.find((e) => e.env === 'sandbox').errors, 1);
  assert.equal(p.scans.never_scanned, 2);
  assert.deepEqual([p.open_advisories.count, p.open_advisories.apps], [3, 2]);
  assert.equal(p.open_advisories.oldest[0].advisory, 'GHSA-old');
  assert.equal(p.open_advisories.oldest[0].age_days, 90);
  const runs = p.runs.counts;
  assert.equal(runs.applied.dependency, 2, 'the run on the window start is in; one second earlier and after now are out');
  assert.equal(runs.fallback.total, 1);
  assert.equal(runs.awaiting_approval.total, 1);
  assert.equal(runs.rolled_back.runtime, 1);
  assert.equal(runs.ineligible.total, 1);
  assert.equal(p.runs.recent.length, 5);
  assert.ok(p.runs.recent.every((r) => ['applied', 'awaiting_approval', 'fallback', 'rolled_back'].includes(r.status)));
});

test('production changes: releases from deployments, other changes from audit_log, window edges', () => {
  const c = o.production_changes;
  const cat = Object.fromEntries(c.by_category.map((x) => [x.key, x.count]));
  assert.deepEqual(cat, { deploy: 2, promote: 1, rollback: 1, config: 4, approval: 3, dual_approval: 1, auto_patch: 1 });
  assert.equal(c.total, 13);
  assert.equal(c.rows.length, 13);
  assert.equal(c.truncated, false);
  const times = c.rows.map((r) => r.time);
  assert.deepEqual(times, [...times].sort().reverse(), 'newest first');
  assert.ok(!c.rows.some((r) => r.audit_action === 'deploy' || r.audit_action === 'promotion-request-approve'));
  const auto = c.rows.find((r) => r.source === 'release' && r.time === '2026-10-31T12:00:00.000Z');
  assert.equal(auto.actor, null);
  const mcp = c.rows.find((r) => r.audit_action === 'mcp.appcrane_set_secret');
  assert.equal(mcp.actor.kind, 'agent');
  assert.equal(mcp.action, 'Set production secret API_URL (MCP)');
  assert.equal(c.rows.find((r) => r.category === 'promote').outcome, 'replaced');
});

test('audit integrity: not verified, then verified, then problems', () => {
  assert.equal(o.audit_integrity.status, 'not_verified');
  db.prepare("INSERT INTO audit_chain_verifications (ran_at, ok, checked) VALUES ('2026-11-29 12:00:00', 1, 42)").run();
  const v = governanceOverview(db, { now: NOW }).audit_integrity;
  assert.deepEqual([v.status, v.checked, v.last_verified_age_days], ['verified', 42, 1]);
  db.prepare("INSERT INTO audit_chain_verifications (ran_at, ok, checked, problems) VALUES ('2026-11-30 00:00:00', 0, 42, ?)").run(JSON.stringify({ problems: [{ type: 'changed' }], total: 1 }));
  const bad = governanceOverview(db, { now: NOW }).audit_integrity;
  assert.deepEqual([bad.status, bad.problems], ['problems', 1]);
});

test('ownership is the ownership service summary, linked to /ownership', () => {
  assert.deepEqual(o.ownership, { ...ownershipSummary(db, { now: NOW }), link: '/ownership' });
});

test('platform admin only: an app owner and a plain user get 403, an admin 200', async () => {
  for (const path of ['/api/governance/overview', '/api/governance/export.json', '/api/governance/production-changes.csv']) {
    assert.equal((await call(path, owner)).status, 403, `${path} owner`);
    assert.equal((await call(path, plain)).status, 403, `${path} plain`);
    assert.equal((await call(path, agent)).status, 403, `${path} agent`);
    const r = await call(path, admin);
    assert.equal(r.status, 200, `${path} admin`);
  }
  const denied = await call('/api/governance/overview', owner);
  assert.doesNotMatch(denied.text, /gov-hi/, 'a refusal names no app');
  assert.equal((await fetch(`${BASE}/api/governance/overview`)).status, 401);
});

test('exports: JSON attachment and CSV are audited', async () => {
  const before = db.prepare("SELECT COUNT(*) AS n FROM audit_log WHERE action = 'governance-export'").get().n;
  const j = await call('/api/governance/export.json', admin);
  assert.match(j.headers.get('content-disposition'), /attachment; filename="governance-\d{4}-\d{2}-\d{2}\.json"/);
  assert.ok(JSON.parse(j.text).risk);
  const c = await call('/api/governance/production-changes.csv', admin);
  assert.match(c.headers.get('content-type'), /text\/csv/);
  assert.match(c.headers.get('content-disposition'), /production-changes-\d{4}-\d{2}-\d{2}\.csv/);
  const after = db.prepare("SELECT COUNT(*) AS n FROM audit_log WHERE action = 'governance-export'").get().n;
  assert.equal(after - before, 2);
});

test('CSV: a cell a spreadsheet would run as a formula is kept as text', async () => {
  const { toCsv } = await import('../server/services/evidencePack/util.js');
  const { CSV_COLUMNS, changesCsvRows } = await import('../server/services/governance/changes.js');
  const csv = toCsv(changesCsvRows(o.production_changes), CSV_COLUMNS);
  const lines = csv.trim().split('\r\n');
  assert.equal(lines[0], CSV_COLUMNS.join(','));
  assert.equal(lines.length, 1 + o.production_changes.rows.length);
  // The env-delete key '=SUM(1,2)' lands inside the action text, which does not
  // start with '='; the rejection note is a whole cell and must be defused.
  assert.ok(csv.includes(`"'=HYPERLINK(""http://x"",""y"")"`), 'note prefixed with an apostrophe and quoted');
  assert.ok(!/(^|,)=HYPERLINK/m.test(csv), 'no cell starts with =');
  assert.ok(csv.includes('"Deleted production variable =SUM(1,2)"'), 'a comma forces quoting');
  for (const line of lines.slice(1)) assert.ok(!/(^|,)[=+@]/.test(line.replace(/"[^"]*"/g, '""')), `unquoted formula cell in: ${line}`);
});
