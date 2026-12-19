import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { db, mkUser, mkApp, assign } from './capability-harness.mjs';

// GET /api/nav/attention: the sidebar badge counts, per caller. Each count is
// checked against the list its own page shows, and a caller who is not a
// platform admin gets no platform-admin counts at all.

const { governanceOverview } = await import('../server/services/governance/overview.js');
const { ownershipSummary } = await import('../server/services/ownership/report.js');
const { createCampaign } = await import('../server/services/accessReviews/campaigns.js');

const ADMIN_IDS = ['governance', 'ownership', 'intake', 'capability-approvals', 'access-review-campaigns', 'reconcile', 'needs-attention'];

let server;
let BASE;
before(async () => {
  const api = express();
  api.use(express.json());
  api.use('/api', (await import('../server/routes/capabilities.js')).default);
  api.use('/api', (await import('../server/routes/accessReviews.js')).default);
  api.use('/api', (await import('../server/routes/navAttention.js')).default);
  api.use((await import('../server/utils/errors.js')).errorHandler);
  server = await new Promise((res) => { const s = api.listen(0, '127.0.0.1', () => res(s)); });
  BASE = `http://127.0.0.1:${server.address().port}`;
});
after(() => { server?.closeAllConnections?.(); server?.close(); });

async function call(who, method, path, body) {
  const headers = { 'Content-Type': 'application/json' };
  if (who) headers['X-API-Key'] = who.key;
  const r = await fetch(`${BASE}${path}`, { method, headers, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
  return { status: r.status, body: await r.json().catch(() => null) };
}
const counts = async (who) => {
  const r = await call(who, 'GET', '/api/nav/attention');
  assert.equal(r.status, 200, JSON.stringify(r.body));
  return r.body.counts;
};

const PA = mkUser({ name: 'Nav Admin', role: 'platform_admin' });
const owner = mkUser({ name: 'Nav Owner' });
const member = mkUser({ name: 'Nav Member' });
const app = mkApp('nav-attn');
assign(app, owner, 'owner');
assign(app, member, 'user');

test('unauthenticated callers are refused', async () => {
  assert.equal((await call(null, 'GET', '/api/nav/attention')).status, 401);
});

test('capability approvals: pending requests plus unreviewed grandfathered grants, same as the page lists', async () => {
  const before = (await counts(PA))['capability-approvals'];
  const req = await call(owner, 'POST', `/api/apps/${app.slug}/capability-requests`, { capability: 'headless', scope: {}, reason: 'status page' });
  assert.equal(req.status, 201, JSON.stringify(req.body));
  db.prepare(`INSERT INTO capability_requests (app_id, capability, origin, status, requested_scope, scope, reason)
              VALUES (?, 'public_visibility', 'grandfathered', 'approved', '{}', '{}', 'already in use')`).run(app.id);

  const after = await counts(PA);
  assert.equal(after['capability-approvals'], before + 2);
  const pending = (await call(PA, 'GET', '/api/capability-requests?status=pending')).body.requests.length;
  const unreviewed = (await call(PA, 'GET', '/api/capability-requests?status=unreviewed')).body.requests.length;
  assert.equal(after['capability-approvals'], pending + unreviewed, 'the badge equals the Pending and Unreviewed tabs together');
  assert.equal(after.governance, governanceOverview(db).approvals.total, 'Governance badge equals its Open approvals tile');
  const own = ownershipSummary(db);
  assert.equal(after.ownership, own.orphaned + own.dormant);
});

test('a caller who is not a platform admin gets no platform-admin counts', async () => {
  for (const who of [owner, member]) {
    const c = await counts(who);
    for (const id of ADMIN_IDS) assert.equal(id in c, false, `${id} must not be sent to a non-admin`);
  }
});

test('reconcile counts open findings only; intake counts pending reviews', async () => {
  const base = await counts(PA);
  db.prepare("INSERT INTO reconcile_findings (fingerprint, kind, severity, status) VALUES ('nav-a', 'orphan_dir', 'warning', 'open')").run();
  db.prepare("INSERT INTO reconcile_findings (fingerprint, kind, severity, status) VALUES ('nav-b', 'orphan_dir', 'warning', 'auto_fixed')").run();
  db.prepare("INSERT INTO reconcile_findings (fingerprint, kind, severity, status) VALUES ('nav-c', 'probe_paused', 'info', 'open')").run();
  const other = mkApp('nav-intake');
  db.prepare("INSERT OR REPLACE INTO app_intake (app_id, status) VALUES (?, 'pending')").run(other.id);
  const now = await counts(PA);
  assert.equal(now.reconcile, base.reconcile + 1);
  assert.equal(now.intake, base.intake + 1);
});

test('My reviews: reviews assigned to me and still undecided; drops to 0 once decided; members get 0', async () => {
  const campaignId = createCampaign(db, { createdBy: PA.id, notify: false }).id;
  assert.equal((await counts(owner))['access-reviews'], 1, 'the owner reviews their one app');
  assert.equal((await counts(member))['access-reviews'], 0);
  assert.equal((await counts(PA))['access-review-campaigns'], 0, 'not overdue yet');

  const mine = (await call(owner, 'GET', '/api/access-reviews/mine')).body.reviews;
  const review = mine.find((r) => r.campaign.id === campaignId);
  for (const item of review.items) {
    const d = await call(owner, 'POST', `/api/access-reviews/items/${item.id}/decision`, { decision: 'keep' });
    assert.equal(d.status, 200, JSON.stringify(d.body));
  }
  assert.equal((await counts(owner))['access-reviews'], 0);

  db.prepare("UPDATE access_review_campaigns SET escalated_at = datetime('now') WHERE id = ?").run(campaignId);
  assert.equal((await counts(PA))['access-review-campaigns'], 1);
});
