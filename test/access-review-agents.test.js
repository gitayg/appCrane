import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import express from 'express';

// Agents in access reviews (services/accessReviews/agentItems.js, migration
// 351): personal MCP keys, MCP OAuth connections, Crew agent tokens, app
// sign-in keys and personal API keys are reviewed in the same campaigns as
// people's access, over real HTTP against an ephemeral server.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-access-review-agents-'));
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
const ar = await import('../server/services/accessReviews/index.js');
initDb();
const db = getDb();

let n = 0;
const rnd = () => `${Date.now()}-${++n}-${Math.random()}`;
function mkUser(name, { role = 'user', apiKey = false, kind = 'human', scope = null } = {}) {
  const key = apiKey ? generateApiKey(role === 'platform_admin' ? 'dhk_admin' : 'dhk_user') : null;
  const id = Number(db.prepare('INSERT INTO users (name,email,role,api_key_hash,active,kind,mcp_app_scope) VALUES (?,?,?,?,1,?,?)')
    .run(name, `${name}@t.test`, role, key ? hashApiKey(key) : null, kind, scope).lastInsertRowid);
  const tok = `sess-${rnd()}`;
  db.prepare("INSERT INTO identity_sessions (user_id, token_hash, expires_at) VALUES (?, ?, datetime('now', '+1 day'))").run(id, hashApiKey(tok));
  return { id, key, tok, name };
}
const admin1 = mkUser('admin1', { role: 'platform_admin', apiKey: true });
const admin2 = mkUser('admin2', { role: 'platform_admin' });
const ownerX = mkUser('ownerx');
const memberX = mkUser('memberx');
const alice = mkUser('alice', { apiKey: true });
const bob = mkUser('bob', { apiKey: true });
const robot = mkUser('robot', { role: 'platform_admin', kind: 'agent' });

const mkApp = (slug, slot) => Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type) VALUES (?,?,?,'managed')").run(slug.toUpperCase(), slug, slot).lastInsertRowid);
const appX = mkApp('agx', 811);
const appY = mkApp('agy', 812);
const role = db.prepare('INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,?)');
role.run(appX, ownerX.id, 'owner');
role.run(appX, memberX.id, 'user');

// alice's API key: issued 60 days ago, never used -> recommended revoke.
db.prepare("UPDATE users SET api_key_issued_at = datetime('now', '-60 days') WHERE id = ?").run(alice.id);
// bob's API key: used today.
db.prepare("UPDATE users SET api_key_last_used_at = datetime('now') WHERE id = ?").run(bob.id);

const bp = Number(db.prepare("INSERT INTO mcp_scope_blueprints (name, scopes, apps) VALUES ('agx-only', 'mcp:read', '[\"agx\"]')").run().lastInsertRowid);
const mcpKey = (userId, extra = {}) => Number(db.prepare(`INSERT INTO user_mcp_keys (user_id, key_hash, label, blueprint_id, coder_session_id, app_id, revoked_at)
  VALUES (?, ?, ?, ?, ?, ?, ?)`).run(userId, hashApiKey(rnd()), extra.label ?? null, extra.blueprint ?? null, extra.coder ?? null, extra.appId ?? null, extra.revoked ?? null).lastInsertRowid);
const keyScoped = mcpKey(memberX.id, { label: 'triage bot', blueprint: bp });
const keyAlice = mcpKey(alice.id, { label: 'laptop' });
db.prepare("UPDATE user_mcp_keys SET last_used_at = datetime('now') WHERE id = ?").run(keyAlice);
const keyCoder = mcpKey(ownerX.id, { coder: 'cs-1', appId: appX });
const keyRevoked = mcpKey(alice.id, { revoked: '2026-01-01 00:00:00' });

db.prepare("INSERT INTO oauth_clients (client_id, client_name, redirect_uris, grant_types, token_endpoint_auth_method) VALUES ('c1', 'Claude', '[]', '[]', 'none')").run();
const grant = (userId, scope = 'mcp', blueprint = null) => Number(db.prepare("INSERT INTO oauth_grants (user_id, client_id, scope, resource, blueprint_id) VALUES (?, 'c1', ?, 'r', ?)")
  .run(userId, scope, blueprint).lastInsertRowid);
const grantAlice = grant(alice.id);
const grantMemberX = grant(memberX.id, 'mcp:read', bp);
db.prepare("INSERT INTO oauth_tokens (token_hash, grant_id, kind, expires_at) VALUES (?, ?, 'access', datetime('now', '+1 hour'))").run(hashApiKey(rnd()), grantAlice);

const agent = Number(db.prepare("INSERT INTO crew_agents (name, owner_user_id, kind) VALUES ('alice-bot', ?, 'hosted')").run(alice.id).lastInsertRowid);
const crewTok = Number(db.prepare("INSERT INTO crew_agent_tokens (agent_id, token_hash, hint) VALUES (?, ?, 'abcdef')").run(agent, hashApiKey(rnd())).lastInsertRowid);
const coderAgent = Number(db.prepare("INSERT INTO crew_agents (name, owner_user_id, kind, app_id) VALUES ('agx-coder', ?, 'hosted', ?)").run(ownerX.id, appX).lastInsertRowid);
const coderTok = Number(db.prepare("INSERT INTO crew_agent_tokens (agent_id, token_hash, hint) VALUES (?, ?, 'zzzzzz')").run(coderAgent, hashApiKey(rnd())).lastInsertRowid);

const appKey = Number(db.prepare("INSERT INTO user_app_keys (user_id, app_id, key_hash, label, expires_at) VALUES (?, ?, ?, 'uploader', datetime('now', '+30 days'))")
  .run(memberX.id, appX, hashApiKey(rnd())).lastInsertRowid);

const api = express();
api.use(express.json());
api.use('/api', (await import('../server/routes/accessReviews.js')).default);
api.use(errorHandler);
const server = await new Promise((r) => { const s = api.listen(0, '127.0.0.1', () => r(s)); });
const BASE = `http://127.0.0.1:${server.address().port}`;
after(() => { server.closeAllConnections?.(); server.unref(); server.close(); });

const call = async (method, path, who, body, { viaKey = false } = {}) => {
  const auth = viaKey ? { 'X-API-Key': who.key } : { Authorization: `Bearer ${who.tok}` };
  const r = await fetch(`${BASE}${path}`, { method, headers: { ...auth, 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  let json = null;
  try { json = JSON.parse(text); } catch (_) {}
  return { status: r.status, body: json, text };
};
const decideAgent = (who, item, decision, opts) => call('POST', `/api/access-reviews/agent-items/${item.id}/decision`, who, { decision }, opts);

let campaign;
let reviewX;
let platformReview;
const find = (review, kind, credentialId) => review.agent_items.find(a => a.kind === kind && a.credential_id === credentialId);

test('a campaign lists live agent credentials: single-app ones in that app review, the rest in the platform review; internal keys are left out', async () => {
  const r = await call('POST', '/api/access-reviews/campaigns', admin1, {});
  assert.equal(r.status, 201, r.text);
  campaign = r.body.campaign;
  assert.equal(campaign.agent_items, 9);
  const detail = await call('GET', `/api/access-reviews/campaigns/${campaign.id}`, admin1);
  reviewX = detail.body.reviews.find(x => x.app_id === appX);
  platformReview = detail.body.reviews.find(x => x.kind === 'platform');
  assert.ok(!detail.body.reviews.find(x => x.app_id === appY), 'no people, no credentials: nothing to review');

  assert.deepEqual(reviewX.agent_items.map(a => [a.kind, a.credential_id]).sort(),
    [['app_key', appKey], ['mcp_key', keyScoped], ['oauth_grant', grantMemberX]].sort());
  assert.deepEqual(platformReview.agent_items.map(a => [a.kind, a.credential_id]).sort(),
    [['api_key', admin1.id], ['api_key', alice.id], ['api_key', bob.id], ['crew_token', crewTok], ['mcp_key', keyAlice], ['oauth_grant', grantAlice]].sort());
  const all = [...reviewX.agent_items, ...platformReview.agent_items];
  assert.ok(!all.some(a => a.kind === 'mcp_key' && [keyCoder, keyRevoked].includes(a.credential_id)), 'coder-session and revoked keys are not reviewed');
  assert.ok(!all.some(a => a.kind === 'crew_token' && a.credential_id === coderTok), 'app coder agents are not reviewed');

  const scoped = find(reviewX, 'mcp_key', keyScoped);
  assert.equal(scoped.owner_user_id, memberX.id);
  assert.equal(scoped.owner_name, 'memberx');
  assert.equal(scoped.label, 'triage bot');
  assert.equal(scoped.blueprint, 'agx-only');
  assert.deepEqual(scoped.apps, ['agx']);
  assert.match(scoped.scopes, /mcp:read/);
  assert.ok(scoped.credential_created_at && scoped.expires_at);
  assert.equal(scoped.never_used, true);
  assert.equal(scoped.unused, false, 'created today: not unused yet');
  assert.equal(scoped.recommendation, null);

  const aliceKey = find(platformReview, 'api_key', alice.id);
  assert.equal(aliceKey.never_used, true);
  assert.equal(aliceKey.unused, true);
  assert.equal(aliceKey.recommendation, 'revoke');
  assert.match(aliceKey.recommendation_reason, /Never used/);
  assert.equal(find(platformReview, 'api_key', bob.id).unused, false);
  assert.equal(find(platformReview, 'mcp_key', keyAlice).apps, null);
  assert.equal(find(platformReview, 'oauth_grant', grantAlice).label, 'Claude');
  assert.match(find(platformReview, 'crew_token', crewTok).label, /^alice-bot/);
  assert.equal(campaign.agent_recommended_revoke, 1);

  const start = db.prepare("SELECT * FROM email_queue WHERE source = 'access-review' AND idempotency_key = ?").get(`access-review:start:${campaign.id}:${ownerX.id}`);
  assert.match(start.body_text, /agent credential/);
  assert.match(start.body_text, /AGX: 2 access\(es\), 3 agent credential\(s\) to review/);
  assert.ok(start.body_html && start.body_html.includes('Open my reviews') && start.body_html.includes('agent credential'), 'branded html part');
});

test('authz: a non-reviewer cannot see or decide; an API key or an agent identity cannot decide on agent credentials', async () => {
  const item = find(platformReview, 'mcp_key', keyAlice);
  assert.equal((await decideAgent(ownerX, item, 'keep')).status, 404);
  assert.equal((await decideAgent(alice, item, 'revoke')).status, 404);
  const byKey = await decideAgent(admin1, item, 'revoke', { viaKey: true });
  assert.equal(byKey.status, 403);
  assert.equal(byKey.body.error.code, 'SESSION_REQUIRED');
  // robot is an agent identity holding platform admin, so it is listed as a reviewer, and still refused.
  assert.ok(platformReview.reviewers.some(r => r.user_id === robot.id));
  const byAgent = await decideAgent(robot, item, 'revoke');
  assert.equal(byAgent.status, 403);
  assert.equal(byAgent.body.error.code, 'SESSION_REQUIRED');
  const adminOnApp = await decideAgent(admin1, find(reviewX, 'mcp_key', keyScoped), 'revoke');
  assert.equal(adminOnApp.status, 403, 'the app has an owner: platform admins see the review but do not decide');
  assert.equal(db.prepare('SELECT revoked_at FROM user_mcp_keys WHERE id = ?').get(keyAlice).revoked_at, null);
  assert.equal((await decideAgent(admin1, item, 'maybe')).status, 400);
});

const audits = (action) => db.prepare('SELECT * FROM audit_log WHERE action = ? ORDER BY id').all(action).map(a => ({ ...a, d: JSON.parse(a.detail) }));

test('Revoke revokes each kind through its own path, audited; Keep only records', async () => {
  // App review, decided by the app owner.
  let r = await decideAgent(ownerX, find(reviewX, 'mcp_key', keyScoped), 'revoke');
  assert.equal(r.status, 200, r.text);
  assert.equal(r.body.item.revoke_result, 'revoked');
  assert.ok(db.prepare('SELECT revoked_at FROM user_mcp_keys WHERE id = ?').get(keyScoped).revoked_at);
  r = await decideAgent(ownerX, find(reviewX, 'app_key', appKey), 'revoke');
  assert.equal(r.body.item.revoke_result, 'revoked');
  assert.ok(db.prepare('SELECT revoked_at FROM user_app_keys WHERE id = ?').get(appKey).revoked_at);
  r = await decideAgent(ownerX, find(reviewX, 'oauth_grant', grantMemberX), 'keep');
  assert.equal(r.status, 200);
  assert.equal(r.body.item.decision, 'keep');
  assert.equal(r.body.item.revoke_result, null);
  assert.equal(db.prepare('SELECT revoked_at FROM oauth_grants WHERE id = ?').get(grantMemberX).revoked_at, null, 'Keep changes nothing');

  // Platform review, decided by a platform admin.
  r = await decideAgent(admin1, find(platformReview, 'oauth_grant', grantAlice), 'revoke');
  assert.equal(r.body.item.revoke_result, 'revoked');
  assert.ok(db.prepare('SELECT revoked_at FROM oauth_grants WHERE id = ?').get(grantAlice).revoked_at);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM oauth_tokens WHERE grant_id = ? AND revoked_at IS NULL').get(grantAlice).n, 0, 'its tokens end with it');
  r = await decideAgent(admin1, find(platformReview, 'crew_token', crewTok), 'revoke');
  assert.equal(r.body.item.revoke_result, 'revoked');
  assert.ok(db.prepare('SELECT revoked_at FROM crew_agent_tokens WHERE id = ?').get(crewTok).revoked_at);
  assert.equal(db.prepare('SELECT status FROM crew_agents WHERE id = ?').get(agent).status, 'active', 'the agent stays; only its token ends');
  r = await decideAgent(admin1, find(platformReview, 'mcp_key', keyAlice), 'revoke');
  assert.equal(r.body.item.revoke_result, 'revoked');
  r = await decideAgent(admin1, find(platformReview, 'api_key', alice.id), 'revoke', undefined);
  assert.equal(r.body.item.revoke_result, 'revoked');
  const a = db.prepare('SELECT api_key_hash, api_key_expired_hash FROM users WHERE id = ?').get(alice.id);
  assert.match(a.api_key_hash, /^expired:/);
  // bob rotated his key after the campaign started: the reviewed key is gone and the new one is untouched.
  db.prepare('UPDATE users SET api_key_hash = ? WHERE id = ?').run(hashApiKey(generateApiKey('dhk_user')), bob.id);
  r = await decideAgent(admin1, find(platformReview, 'api_key', bob.id), 'revoke');
  assert.equal(r.body.item.revoke_result, 'already_gone');
  assert.doesNotMatch(db.prepare('SELECT api_key_hash FROM users WHERE id = ?').get(bob.id).api_key_hash, /^expired:/);

  assert.equal(audits('user-mcp-key-revoke-admin').length, 2);
  assert.equal(audits('user-mcp-key-revoke-admin')[0].d.reason, 'access review');
  assert.equal(audits('user-app-key-revoke-admin').length, 1);
  assert.equal(audits('oauth-grant-revoked-by-admin').length, 1);
  assert.equal(audits('crew.token.revoke').length, 1);
  assert.equal(audits('user-api-key-revoke-admin').length, 1);
  const decisions = audits('access-review-agent-decision');
  assert.equal(decisions.length, 8);
  assert.deepEqual(decisions.map(x => x.d.decision), ['revoke', 'revoke', 'keep', 'revoke', 'revoke', 'revoke', 'revoke', 'revoke']);
  assert.equal(decisions[0].app_id, appX);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM events WHERE kind = 'access_review.agent_decision'").get().n, 8);
  assert.equal((await decideAgent(admin1, find(platformReview, 'mcp_key', keyAlice), 'keep')).status, 409, 'decided once');
});

test('your own credential: you may revoke it, but keeping it needs another reviewer; a review completes only with its agent items decided', async () => {
  const own = find(platformReview, 'api_key', admin1.id);
  const self = await decideAgent(admin1, own, 'keep');
  assert.equal(self.status, 403);
  assert.equal(self.body.error.code, 'SELF_REVIEW');
  assert.equal((await decideAgent(admin2, own, 'keep')).status, 200);

  // reviewX: every agent item decided, but its people are not yet.
  assert.equal(db.prepare('SELECT status FROM access_reviews WHERE id = ?').get(reviewX.id).status, 'pending');
  for (const it of reviewX.items) {
    const r = await call('POST', `/api/access-reviews/items/${it.id}/decision`, ownerX, { decision: 'keep' });
    assert.equal(r.status, 200, r.text);
  }
  assert.equal(db.prepare('SELECT status FROM access_reviews WHERE id = ?').get(reviewX.id).status, 'completed');
});

test('the report and the evidence export carry agent credentials and their decisions', async () => {
  const csv = await call('GET', `/api/access-reviews/campaigns/${campaign.id}/report?format=csv`, admin1);
  assert.equal(csv.status, 200);
  const [head, ...rows] = csv.text.trim().split('\n');
  assert.match(head, /,item_type,credential_kind,credential_id,credential_label,scopes,blueprint,apps_limited_to,/);
  const agentRows = rows.filter(l => l.includes(',agent_credential,'));
  assert.equal(agentRows.length, 9);
  assert.ok(agentRows.some(l => l.includes('memberx@t.test') && l.includes(',revoke,') && l.includes(',mcp_key,') && l.includes(',agx,')));
  assert.ok(agentRows.some(l => l.includes('alice@t.test') && l.includes(',api_key,') && l.includes(',revoke,')));
  const json = await call('GET', `/api/access-reviews/campaigns/${campaign.id}/report`, admin1);
  const pr = json.body.reviews.find(r => r.kind === 'platform');
  assert.equal(pr.agent_items.find(a => a.kind === 'crew_token').decision, 'revoke');
  const ev = ar.getAccessReviewEvidence({ from: '2000-01-01', to: '2999-12-31' });
  assert.equal(ev.csv.split('\n').filter(l => l.includes(',agent_credential,')).length, 9);
});

test('policy: agent_unused_days sets the unused threshold, validated', () => {
  assert.equal(ar.getPolicy(db).agent_unused_days, 30);
  assert.throws(() => ar.setPolicy(db, { agent_unused_days: 0 }, admin1.id), /agent_unused_days/);
  assert.equal(ar.setPolicy(db, { agent_unused_days: 90 }, admin1.id).agent_unused_days, 90);
});

test("a deactivated owner's credential is recommended for revoke whatever its last use", async () => {
  const { collectAgentCredentials } = await import('../server/services/accessReviews/agentItems.js');
  db.prepare("UPDATE oauth_grants SET last_used_at = datetime('now') WHERE id = ?").run(grantMemberX);
  db.prepare('UPDATE users SET active = 0 WHERE id = ?').run(memberX.id);
  const it = collectAgentCredentials(db).find(c => c.kind === 'oauth_grant' && c.credential_id === grantMemberX);
  assert.equal(it.unused, 0);
  assert.equal(it.owner_active, 0);
  assert.equal(it.recommendation, 'revoke');
  assert.match(it.recommendation_reason, /deactivated/);
  db.prepare('UPDATE users SET active = 1 WHERE id = ?').run(memberX.id);
});

test('a credential that expired by date after the campaign started is already_gone, not revoked', async () => {
  const { revokeCredential } = await import('../server/services/accessReviews/agentItems.js');
  // API key whose api_key_expires_at has passed but whose hash was not yet swept.
  const carol = mkUser('carol', { apiKey: true });
  db.prepare("UPDATE users SET api_key_expires_at = datetime('now', '-1 hour') WHERE id = ?").run(carol.id);
  const hash = db.prepare('SELECT api_key_hash FROM users WHERE id = ?').get(carol.id).api_key_hash;
  const fp = (await import('crypto')).createHash('sha256').update(`access-review:${hash}`).digest('hex').slice(0, 32);
  assert.equal(revokeCredential(db, { kind: 'api_key', credential_id: carol.id, key_fingerprint: fp }, admin1.id, {}), 'already_gone');
  assert.match(db.prepare('SELECT api_key_hash FROM users WHERE id = ?').get(carol.id).api_key_hash, /^expired:/, 'moved aside as the expiry sweep would, so no hash-only lookup still matches it');
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM users WHERE api_key_hash = ?").get(hash).n, 0);
  // OAuth connection past its lifetime but never revoked.
  const old = grant(carol.id);
  db.prepare("UPDATE oauth_grants SET created_at = datetime('now', '-400 days') WHERE id = ?").run(old);
  assert.equal(revokeCredential(db, { kind: 'oauth_grant', credential_id: old }, admin1.id, {}), 'already_gone');
  assert.equal(db.prepare('SELECT revoked_at FROM oauth_grants WHERE id = ?').get(old).revoked_at, null);
});
