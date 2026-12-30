import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import express from 'express';
import AdmZip from 'adm-zip';

// Approve from Teams (services/teamsBot/, services/accessDecision.js). Microsoft
// is a stub: its signing key is made here, and what the bot sends is recorded.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-teams-bot-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.CRANE_DOMAIN = 'crane.test.local';
process.env.LOG_LEVEL = 'silent';

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
const { _setVerifyFetchForTests, OPENID_URL } = await import('../server/services/teamsBot/verify.js');
const { _setConnectorFetchForTests, checkServiceUrl } = await import('../server/services/teamsBot/connector.js');
const { _setAnswerWithinForTests } = await import('../server/services/teamsBot/inbound.js');
const { refreshCards } = await import('../server/services/teamsBot/post.js');
const { saveBot } = await import('../server/services/teamsBot/config.js');
const pc = await import('../server/services/platformChat.js');
const PA = await import('../server/services/productionApproval.js');
const botRoutes = await import('../server/routes/teamsBot.js');
const { errorHandler } = await import('../server/utils/errors.js');

const APP = '11111111-1111-4111-8111-111111111111';
const TENANT = '22222222-2222-4222-8222-222222222222';
const SVC = 'https://smba.trafficmanager.net/emea/22222222/';
const TEAM = '19:team@thread.tacv2';
const CHAN = '19:ops@thread.tacv2';

const good = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const other = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const jwk = (k, kid, endorsements) => ({ ...k.publicKey.export({ format: 'jwk' }), kid, endorsements });
const json = (o, status = 200) => new Response(JSON.stringify(o), { status });
_setVerifyFetchForTests(async (url) => (url === OPENID_URL ? json({ jwks_uri: 'https://login.botframework.com/v1/.well-known/keys' })
  : json({ keys: [jwk(good, 'k1', ['msteams']), jwk(good, 'k2', ['webchat'])] })));

const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
function token(over = {}, { key = good.privateKey, kid = 'k1', alg = 'RS256' } = {}) {
  const now = Math.floor(Date.now() / 1000);
  const body = `${b64({ alg, kid, typ: 'JWT' })}.${b64({ iss: 'https://api.botframework.com', aud: APP, nbf: now - 10, exp: now + 600, serviceurl: SVC, ...over })}`;
  return `Bearer ${body}.${alg === 'none' ? '' : crypto.sign('RSA-SHA256', Buffer.from(body), key).toString('base64url')}`;
}

let sent = [];
let members = {};
let tokenStatus = 200;
let putStatus = 200;
let rosterMs = 0;
_setConnectorFetchForTests(async (url, init) => {
  const u = String(url);
  sent.push({ url: u, method: init.method, auth: init.headers.Authorization, body: init.body && init.headers['Content-Type'] === 'application/json' ? JSON.parse(init.body) : init.body });
  if (u.startsWith('https://login.microsoftonline.com/')) return tokenStatus === 200 ? json({ access_token: 'bot-token', expires_in: 3600 }) : json({ error_description: 'AADSTS7000215: Invalid client secret' }, tokenStatus);
  if (init.method === 'PUT') return json({}, putStatus);
  const m = /\/members\/(.+)$/.exec(u);
  if (m) { if (rosterMs) await new Promise((x) => setTimeout(x, rosterMs)); const r = members[decodeURIComponent(m[1])]; return r ? json(r) : json({}, 404); }
  if (u.endsWith('/v3/conversations')) return json({ id: `${CHAN};messageid=1`, activityId: `act-${sent.length}` });
  if (u.endsWith('/conversations')) return json({ conversations: [{ id: TEAM }, { id: CHAN, name: 'Ops Alerts' }] });
  if (u.includes('/v3/teams/')) return json({ name: 'IT' });
  return json({ id: 'r1' });
});

function mkUser(name, role = 'user', extra = {}) {
  const key = generateApiKey('dhk_user');
  const id = Number(db.prepare('INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES (?,?,?,?,?,?)')
    .run(name, extra.email || `${name}@corp.test`, role, hashApiKey(key), extra.active ?? 1, extra.kind || 'human').lastInsertRowid);
  members[`29:${name}`] = { aadObjectId: `oid-${name}`, tenantId: TENANT, userRole: 'user', userPrincipalName: extra.email || `${name}@corp.test`, email: extra.email || `${name}@corp.test`, ...extra.member };
  return { id, key, name };
}
const owner = mkUser('owner');
const admin = mkUser('padmin', 'platform_admin');
const plain = mkUser('plain');
const appAdmin = mkUser('appadmin');
mkUser('visitor', 'platform_admin', { member: { userRole: 'guest' } });
mkUser('elsewhere', 'platform_admin', { member: { tenantId: '33333333-3333-4333-8333-333333333333' } });
mkUser('gone', 'platform_admin', { active: 0 });

const appId = Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type,github_url,branch) VALUES ('Expenses','expenses',201,'managed','https://github.com/x/y','main')").run().lastInsertRowid);
const role = (u, r) => db.prepare('INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,?)').run(appId, u.id, r);
role(owner, 'owner'); role(appAdmin, 'admin'); role(plain, 'user');
db.prepare('INSERT INTO app_production_approval (app_id, enabled) VALUES (?, 1)').run(appId);
db.prepare("INSERT INTO deployments (app_id, env, version, status, commit_hash) VALUES (?, 'sandbox', '1.4.0', 'live', 'abc123')").run(appId);
const app = () => db.prepare('SELECT * FROM apps WHERE id = ?').get(appId);
const row = (u) => db.prepare('SELECT * FROM users WHERE id = ?').get(u.id);
const roleOf = (u) => db.prepare('SELECT app_role FROM app_user_roles WHERE app_id = ? AND user_id = ?').get(appId, u.id)?.app_role ?? null;

const api = express();
api.use('/api/teams-bot', botRoutes.messagesRouter);
api.use(express.json());
api.use('/api/apps', (await import('../server/routes/accessRequests.js')).default);
api.use('/api/settings', botRoutes.default);
api.use(errorHandler);
const server = await new Promise((r) => { const s = api.listen(0, '127.0.0.1', () => r(s)); });
const base = `http://127.0.0.1:${server.address().port}`;
after(() => { server.close(); try { rmSync(ROOT, { recursive: true, force: true }); } catch { /* temp dir */ } });

async function teams(activity, auth = token()) {
  const r = await fetch(`${base}/api/teams-bot/messages`, { method: 'POST', headers: { 'content-type': 'application/json', ...(auth && { authorization: auth }) }, body: JSON.stringify({ channelId: 'msteams', serviceUrl: SVC, ...activity }) });
  const t = await r.text();
  return { status: r.status, body: t ? JSON.parse(t) : null };
}
async function call(u, method, path, body) {
  const r = await fetch(base + path, { method, headers: { 'X-API-Key': u.key, 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
  return { status: r.status, body: await r.json().catch(() => null) };
}
const where = { conversation: { id: `${CHAN};messageid=1`, conversationType: 'channel', tenantId: TENANT }, channelData: { tenant: { id: TENANT }, team: { id: TEAM }, channel: { id: CHAN } } };
const press = (name, data, auth, over = {}) => teams({ ...where, type: 'invoke', name: 'adaptiveCard/action', from: { id: `29:${name}`, aadObjectId: `oid-${name}` }, value: { action: { type: 'Action.Execute', verb: 'appcrane-decide', data } }, ...over }, auth);
const install = () => teams({ ...where, type: 'installationUpdate', action: 'add', channelData: { ...where.channelData, settings: { selectedChannel: { id: CHAN } } } });
const channel = () => db.prepare("SELECT * FROM platform_chat_channels WHERE kind = 'teams-bot'").get();
const askAccess = (u, note = '') => Number(db.prepare("INSERT INTO enhancement_requests (app_slug, user_id, user_name, message, status, kind) VALUES ('expenses', ?, ?, ?, 'new', 'access')").run(u.id, u.name, `Access request for app "Expenses"\n${note}`).lastInsertRowid);
const isCard = (r) => r.body?.type === 'application/vnd.microsoft.card.adaptive';
const cardText = (c) => JSON.stringify(c);

let n = 0;
const asker = () => mkUser(`asker${++n}`);

beforeEach(() => {
  sent = []; tokenStatus = 200; putStatus = 200;
  _setAnswerWithinForTests(8000);
  saveBot({ appId: APP, tenantId: TENANT, secret: 'azure-secret', userId: admin.id });
  db.prepare('UPDATE teams_bot SET direct_release = 0').run();
  db.prepare('DELETE FROM platform_chat_channels').run();
  db.prepare('DELETE FROM promotion_requests').run();
  pc._resetForTests?.();
});

test('only a request Microsoft signed for this bot is read', async () => {
  const a = { ...where, type: 'installationUpdate', action: 'add' };
  const now = Math.floor(Date.now() / 1000);
  const bad = {
    'no token': null, 'not a token': 'Bearer x', 'another key': token({}, { key: other.privateKey }), 'unknown key id': token({}, { kid: 'k9' }),
    'no signature': token({}, { alg: 'none' }), 'another bot': token({ aud: 'x' }), 'another issuer': token({ iss: 'https://sts.windows.net/x/' }),
    expired: token({ exp: now - 400 }), 'not yet valid': token({ nbf: now + 400 }), 'no expiry': token({ exp: undefined }),
    'another service': token({ serviceurl: 'https://smba.trafficmanager.net/amer/' }), 'no service': token({ serviceurl: undefined }), 'key not for Teams': token({}, { kid: 'k2' }),
  };
  for (const [why, t] of Object.entries(bad)) assert.equal((await teams(a, t)).status, 403, why);
  assert.equal((await teams({ ...a, channelId: 'webchat' })).status, 403, 'another channel');
  assert.equal(channel(), undefined);
  assert.equal(sent.length, 0, 'nothing is sent for a refused request');
  db.prepare('DELETE FROM teams_bot').run();
  assert.equal((await teams(a)).status, 404, 'no bot: no endpoint');
});

test('the bot token goes to Microsoft\'s hosts only', async () => {
  for (const u of ['http://smba.trafficmanager.net/', 'https://evil.test/', 'https://smba.trafficmanager.net.evil.test/', 'https://smba.trafficmanager.net@evil.test/', 'https://smba.trafficmanager.net:8443/', 'https://a.b.botframework.com/', '']) assert.throws(() => checkServiceUrl(u), u);
  assert.equal(checkServiceUrl(SVC), SVC.slice(0, -1));
  const evil = 'https://evil.test/';
  await teams({ ...where, serviceUrl: evil, type: 'installationUpdate', action: 'add' }, token({ serviceurl: evil }));
  assert.equal(sent.length, 0);
  assert.equal(channel(), undefined);
});

test('a team that adds the bot appears switched off, gets alerts once chosen, and goes when it is removed', async () => {
  assert.equal((await install()).status, 200);
  const c = channel();
  assert.equal(c.name, 'it-ops-alerts');
  assert.equal(c.events_json, '[]');
  await install();
  assert.equal(db.prepare('SELECT COUNT(*) n FROM platform_chat_channels').get().n, 1);
  assert.equal(pc.channelView(c).kind, 'teams-bot');
  pc.setChannelEvents(c.id, ['app_down'], db);
  pc.setChannelEvents(c.id, [], db);
  await teams({ ...where, type: 'installationUpdate', action: 'remove' });
  assert.equal(channel(), undefined);

  await teams({ ...where, type: 'installationUpdate', action: 'add', channelData: { tenant: { id: 'ffffffff-ffff-4fff-8fff-ffffffffffff' }, team: { id: TEAM } } });
  assert.equal(channel(), undefined, 'another company\'s team is ignored');

  await teams({ ...where, type: 'message', text: '<at>AppCrane</at> hi', from: { id: '29:owner' } });
  assert.ok(channel(), 'a mention lists that channel');
  assert.match(sent.at(-1).body.text, /now listed/);
});

async function cardPosted() {
  for (let i = 0; i < 100 && !db.prepare('SELECT 1 FROM teams_cards').get(); i++) await new Promise((r) => setTimeout(r, 20));
}

async function postAccess() {
  await install();
  db.prepare('UPDATE platform_chat_channels SET events_json = ?').run(JSON.stringify(['access_request', 'approval_waiting']));
  const u = asker();
  const id = askAccess(u, 'my secret reason');
  await pc.sendPlatformAlert('access_request', { key: `a${id}`, title: 't', lines: [], url: 'https://x', button: 'b', subject: { kind: 'access', id } });
  await cardPosted();
  return { u, id };
}

test('access: the owner approves from the card, which then says so', async () => {
  const { u, id } = await postAccess();
  const posted = sent.find((s) => s.method === 'POST' && s.url.endsWith('/v3/conversations'));
  assert.equal(posted.auth, 'Bearer bot-token');
  const content = posted.body.activity.attachments[0].content;
  assert.match(cardText(content), /Action\.Execute/);
  assert.doesNotMatch(cardText(content), /my secret reason/);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM teams_cards WHERE open = 1').get().n, 1);

  const r = await press('owner', { kind: 'access', id, decision: 'approve' });
  assert.ok(isCard(r), JSON.stringify(r));
  assert.match(cardText(r.body.value), /now has access/);
  assert.doesNotMatch(cardText(r.body.value), /Action\.Execute/);
  assert.equal(roleOf(u), 'user');
  const a = db.prepare("SELECT * FROM audit_log WHERE action = 'teams-bot-decision' ORDER BY id DESC LIMIT 1").get();
  assert.equal(a.user_id, owner.id);
  await refreshCards();
  assert.equal(db.prepare('SELECT COUNT(*) n FROM teams_cards WHERE open = 1').get().n, 0);
  assert.ok(sent.some((s) => s.method === 'PUT'), 'the card everyone sees was changed');
  const again = await press('padmin', { kind: 'access', id, decision: 'deny' });
  assert.ok(isCard(again), 'a second press shows what was decided');
  assert.equal(roleOf(u), 'user');
});

test('access: a denial keeps them out and tells them, with the reason', async () => {
  const { u, id } = await postAccess();
  assert.ok(isCard(await press('padmin', { kind: 'access', id, decision: 'deny', note: 'Use the shared one' })));
  assert.equal(roleOf(u), null);
  const m = db.prepare("SELECT * FROM email_queue WHERE source = 'access-denied' ORDER BY id DESC LIMIT 1").get();
  assert.match(m.body_text, /Use the shared one/);
  assert.equal(m.to_email, `${u.name}@corp.test`);
});

test('nobody else can decide, whatever the button says', async () => {
  const { u, id } = await postAccess();
  const go = (name, over) => press(name, { kind: 'access', id, decision: 'approve' }, undefined, over);
  const said = {
    plain: /app admin or a platform admin/, visitor: /this company/, elsewhere: /this company/, gone: /does not match/,
  };
  for (const [name, re] of Object.entries(said)) {
    const r = await go(name);
    assert.equal(r.body.type, 'application/vnd.microsoft.activity.message', name);
    assert.match(r.body.value, re, name);
  }
  assert.match((await go('owner', { from: { id: '29:owner', aadObjectId: 'oid-other' } })).body.value, /this company/, 'the roster must name the same account');
  assert.match((await go('owner', { from: { id: '29:owner' } })).body.value, /who you are/);
  assert.equal((await go('owner', { channelData: { tenant: { id: 'ffffffff-ffff-4fff-8fff-ffffffffffff' } } })).body, null, 'another tenant');
  members['29:two'] = { aadObjectId: 'oid-two', tenantId: TENANT, userPrincipalName: 'owner@corp.test', email: 'padmin@corp.test' };
  assert.match((await go('two')).body.value, /does not match one/, 'two people: neither');
  members['29:svc'] = { aadObjectId: 'oid-svc', tenantId: TENANT, userPrincipalName: 'bot@corp.test' };
  db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES ('svc','bot@corp.test','platform_admin','x',1,'agent')").run();
  assert.match((await go('svc')).body.value, /does not match/, 'an agent is not a person');
  assert.equal(roleOf(u), null);
  for (const data of [{ kind: 'access', id: 'x', decision: 'approve' }, { kind: 'users', id, decision: 'approve' }, { kind: 'access', id, decision: 'maybe' }, undefined]) await press('owner', data);
  assert.equal(roleOf(u), null);
  const enh = Number(db.prepare("INSERT INTO enhancement_requests (app_slug, user_id, user_name, message, status, kind) VALUES ('expenses', ?, 'x', 'Add a button', 'new', 'feature')").run(u.id).lastInsertRowid);
  await press('owner', { kind: 'access', id: enh, decision: 'approve' });
  assert.equal(db.prepare('SELECT status FROM enhancement_requests WHERE id = ?').get(enh).status, 'new', 'a feature request is not an access request');
});

const ask = () => PA.requestPromotion({ db, app: app(), user: row(plain), source: 'user' });
const pending = () => db.prepare('SELECT * FROM promotion_requests ORDER BY id DESC LIMIT 1').get();

test('release: Teams links to AppCrane until a platform admin allows approving there', async () => {
  await install();
  db.prepare('UPDATE platform_chat_channels SET events_json = ?').run(JSON.stringify(['approval_waiting']));
  await ask();
  await cardPosted();
  const id = pending().id;
  const first = cardText(sent.find((s) => s.url.endsWith('/v3/conversations')).body.activity);
  assert.match(first, new RegExp(`/decide\\?app=expenses&release=${id}`));
  assert.doesNotMatch(first, /"decision":"approve"/);

  const r = await press('owner', { kind: 'release', id, decision: 'approve' });
  assert.match(r.body.value, /Approve this one in AppCrane/);
  assert.equal(pending().owner_approved_at, null, 'a made-up button changes nothing');

  assert.equal((await call(plain, 'PUT', '/api/settings/teams-bot/direct-release', { direct_release: true })).status, 403);
  assert.equal((await call(admin, 'PUT', '/api/settings/teams-bot/direct-release', { direct_release: true })).status, 200);
  assert.match((await press('plain', { kind: 'release', id, decision: 'approve' })).body.value, /Only an app owner/);
  const ok = await press('owner', { kind: 'release', id, decision: 'approve' });
  assert.ok(isCard(ok), JSON.stringify(ok));
  assert.ok(pending().owner_approved_at);
  assert.equal(pending().admin_approved_at, null, 'one person is one side');
  assert.match((await press('owner', { kind: 'release', id, decision: 'approve' })).body.value, /already approved/);
});

test('release: rejecting works in Teams, and a card decided elsewhere or expired changes too', async () => {
  await install();
  db.prepare('UPDATE platform_chat_channels SET events_json = ?').run(JSON.stringify(['approval_waiting']));
  await ask();
  await cardPosted();
  const id = pending().id;
  assert.equal(await refreshCards(), 0, 'nothing to change yet');
  db.prepare("UPDATE promotion_requests SET expires_at = '2020-01-01 00:00:00' WHERE id = ?").run(id);
  putStatus = 503;
  await refreshCards();
  assert.equal(db.prepare('SELECT open FROM teams_cards').get().open, 1, 'tried again later');
  putStatus = 200;
  assert.equal(await refreshCards(), 1);
  assert.match(cardText(sent.at(-1).body), /expired/);
  await ask();
  const r = await press('owner', { kind: 'release', id: pending().id, decision: 'reject', note: 'Not this week' });
  assert.match(cardText(r.body.value), /rejected by owner/);
  assert.equal(pending().status, 'rejected');
  assert.doesNotMatch(cardText(r.body.value), /Not this week/, 'the reason stays in AppCrane');
});

test('a slow decision is answered in time and finishes', async () => {
  const { u, id } = await postAccess();
  _setAnswerWithinForTests(20);
  rosterMs = 200;
  const r = await press('owner', { kind: 'access', id, decision: 'approve' });
  rosterMs = 0;
  assert.match(r.body.value, /working on it/);
  for (let i = 0; i < 100 && !roleOf(u); i++) await new Promise((x) => setTimeout(x, 20));
  assert.equal(roleOf(u), 'user');
});

test('settings: platform admin only, checked with Microsoft, and the secret never comes back', async () => {
  const body = { app_id: APP, tenant_id: TENANT, secret: 'new-secret' };
  for (const [m, p] of [['GET', ''], ['PUT', ''], ['DELETE', ''], ['GET', '/package']]) assert.equal((await call(owner, m, `/api/settings/teams-bot${p}`, m === 'PUT' ? body : undefined)).status, 403);
  tokenStatus = 401;
  const bad = await call(admin, 'PUT', '/api/settings/teams-bot', body);
  assert.equal(bad.status, 400);
  assert.match(JSON.stringify(bad.body), /client secret is wrong/);
  tokenStatus = 200;
  const ok = await call(admin, 'PUT', '/api/settings/teams-bot', body);
  assert.equal(ok.body.endpoint, 'https://crane.test.local/api/teams-bot/messages');
  assert.doesNotMatch(JSON.stringify(ok.body), /secret/);
  assert.equal((await call(admin, 'PUT', '/api/settings/teams-bot', { app_id: APP, tenant_id: '33333333-3333-4333-8333-333333333333' })).status, 400, 'the saved secret is never sent for another tenant');
  assert.equal((await call(admin, 'PUT', '/api/settings/teams-bot', { app_id: 'x', tenant_id: TENANT, secret: 's' })).status, 400);
  const z = await fetch(`${base}/api/settings/teams-bot/package`, { headers: { 'X-API-Key': admin.key } });
  const zip = new AdmZip(Buffer.from(await z.arrayBuffer()));
  assert.deepEqual(zip.getEntries().map((e) => e.entryName).sort(), ['color.png', 'manifest.json', 'outline.png']);
  const m = JSON.parse(zip.readAsText('manifest.json'));
  assert.equal(m.bots[0].botId, APP);
  assert.ok(m.name.short.length <= 30 && m.description.short.length <= 80 && m.description.full.length <= 4000);
  const png = zip.readFile('color.png');
  assert.deepEqual([png.readUInt32BE(16), png.readUInt32BE(20)], [192, 192]);
  await install();
  assert.equal((await call(admin, 'DELETE', '/api/settings/teams-bot')).body.bot, null);
  assert.equal(channel(), undefined);
});

test('the page behind the link: owner, app admin and platform admin, for that app\'s own request', async () => {
  const u = asker();
  const id = askAccess(u, 'for month end');
  const p = `/api/apps/expenses/access-requests/${id}`;
  for (const who of [plain, u]) {
    assert.equal((await call(who, 'GET', p)).status, 403, who.name);
    assert.equal((await call(who, 'POST', `${p}/decide`, { decision: 'approve' })).status, 403, who.name);
  }
  const seen = (await call(owner, 'GET', p)).body;
  assert.equal(seen.request.note, 'for month end');
  assert.equal(seen.app.can_manage, true);
  assert.equal((await call(appAdmin, 'GET', p)).body.app.can_manage, false);
  const other = asker();
  const byAdmin = `/api/apps/expenses/access-requests/${askAccess(other)}/decide`;
  assert.equal((await call(appAdmin, 'POST', byAdmin, { decision: 'approve' })).body.request.status, 'approved');
  assert.equal(roleOf(other), 'user', 'an app admin lets people in as users');
  const second = Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type,github_url,branch) VALUES ('Other','other',202,'managed','https://github.com/x/z','main')").run().lastInsertRowid);
  db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(second, owner.id);
  assert.equal((await call(owner, 'GET', `/api/apps/other/access-requests/${id}`)).status, 404);
  assert.equal((await call(owner, 'POST', `${p}/decide`, { decision: 'x' })).status, 400);
  assert.equal((await call(owner, 'POST', `${p}/decide`, { decision: 'approve' })).body.request.status, 'approved');
  assert.equal((await call(owner, 'POST', `${p}/decide`, { decision: 'approve' })).status, 409);
  const mine = askAccess(appAdmin);
  await call(owner, 'POST', `/api/apps/expenses/access-requests/${mine}/decide`, { decision: 'approve' });
  assert.equal(roleOf(appAdmin), 'admin', 'approving never lowers a role');
});
