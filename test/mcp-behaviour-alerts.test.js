import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, readFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { randomBytes } from 'crypto';
import express from 'express';

// MCP behaviour alerts (v2.193.0, services/mcpBehaviour/): each of the five
// rules fires on a synthetic sequence and stays quiet on ordinary traffic,
// alerts are deduplicated per (credential, rule, hour), each new alert is one
// 'mcp.alert' event and one branded mail per recipient, the thresholds are
// protected settings, and the admin API is platform-admin only. Alerting only:
// the calls themselves are answered as before.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-mcp-behaviour-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'f'.repeat(64);
process.env.LOG_LEVEL = 'error';

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
const detector = await import('../server/services/mcpBehaviour/detector.js');
const alerts = await import('../server/services/mcpBehaviour/alerts.js');
const config = await import('../server/services/mcpBehaviour/config.js');
const { networkOf, clientFamilyOf, credentialOf } = await import('../server/services/mcpBehaviour/credential.js');
const { observeMcpRequest } = await import('../server/services/mcpBehaviour/index.js');
const { toEcs } = await import('../server/services/siem/mapping.js');

const user = (name, role) => {
  const key = generateApiKey('dhk_t');
  const id = Number(db.prepare("INSERT INTO users (name,username,email,role,api_key_hash,active,kind) VALUES (?,?,?,?,?,1,'human')")
    .run(name, name, `${name}@t.test`, role, hashApiKey(key)).lastInsertRowid);
  return { id, key };
};
const ADMIN = user('pa', 'platform_admin');
const OWNER = user('owner', 'user');
const PLAIN = user('plain', 'user');

let seq = 0;
const cred = (over = {}) => ({ key: `mcp_key:${900 + (++seq)}`, kind: 'mcp_key', label: `key ${seq}`, ownerId: OWNER.id, ...over });
const T0 = Date.parse('2026-12-21T10:00:00Z');
const call = (c, nowMs, over = {}) => detector.observe({
  cred: c, surface: 'appcrane', method: 'tools/call', tool: 'appcrane_list_apps', args: {}, outcome: 'ok',
  readOnly: true, ip: '203.0.113.7', userAgent: 'claude-code/2.1.0', ...over,
}, nowMs);
const rows = (c, rule) => db.prepare('SELECT * FROM mcp_behaviour_alerts WHERE credential_key = ? AND (? IS NULL OR rule = ?) ORDER BY id').all(c.key, rule ?? null, rule ?? null);
const setSetting = (k, v) => {
  db.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(k, v);
  config.resetConfigCache();
};

beforeEach(() => {
  for (const k of config.KEYS) db.prepare('DELETE FROM settings WHERE key = ?').run(k);
  config.resetConfigCache();
  alerts._resetAlertsForTests();
});

after(() => rmSync(ROOT, { recursive: true, force: true }));

// ── burst ─────────────────────────────────────────────────────────────────

test('burst: quiet below the floor, fires once on the 121st call in a minute', () => {
  const quiet = cred();
  for (let i = 0; i < 120; i++) call(quiet, T0 + i * 400);
  assert.equal(rows(quiet, 'burst').length, 0, '120 calls in a minute is at the floor, not above it');

  const loud = cred();
  for (let i = 0; i < 200; i++) call(loud, T0 + i * 250);
  const r = rows(loud, 'burst');
  assert.equal(r.length, 1);
  const ev = JSON.parse(r[0].evidence);
  assert.equal(ev.calls_this_minute, 121);
  assert.equal(ev.threshold, 120);
});

test('burst: once there is a baseline, multiplier x baseline sets the bar above the floor', () => {
  setSetting('mcp_alert_burst_floor', '50');
  const c = cred();
  // 40 minutes of 30 calls a minute.
  for (let m = 0; m < 40; m++) for (let i = 0; i < 30; i++) call(c, T0 + m * 60_000 + i * 1000);
  // 200 calls next minute: above the floor (50) but below 10 x ~30.
  for (let i = 0; i < 200; i++) call(c, T0 + 40 * 60_000 + i * 200);
  assert.equal(rows(c, 'burst').length, 0, 'normal for this credential: no alert');
  // 600 in the minute after: above 10 x the baseline (which the 200 raised).
  for (let i = 0; i < 600; i++) call(c, T0 + 41 * 60_000 + i * 90);
  const r = rows(c, 'burst');
  assert.equal(r.length, 1);
  const ev = JSON.parse(r[0].evidence);
  assert.ok(ev.threshold > 200 && ev.threshold < 600, `threshold ${ev.threshold}`);
  assert.ok(ev.baseline_minutes >= 30);
});

// ── read then exfil ───────────────────────────────────────────────────────

test('read_then_exfil: a reveal on one app then set_secret on another within the window', () => {
  const c = cred();
  call(c, T0, { tool: 'appcrane_reveal_secret', args: {}, slug: 'billing' });
  call(c, T0 + 60_000, { tool: 'appcrane_set_secret', slug: 'billing', readOnly: false });
  assert.equal(rows(c, 'read_then_exfil').length, 0, 'writing back to the same app is not the pattern');
  call(c, T0 + 120_000, { tool: 'appcrane_set_secret', slug: 'scratch', readOnly: false });
  const r = rows(c, 'read_then_exfil');
  assert.equal(r.length, 1);
  assert.equal(r[0].severity, 'critical');
  const ev = JSON.parse(r[0].evidence);
  assert.equal(ev.pattern, 'set_secret_elsewhere');
  assert.equal(ev.secret_reads[0].app, 'billing');
  assert.equal(ev.then.app, 'scratch');
  assert.doesNotMatch(r[0].evidence, /value/i, 'no argument values in the evidence');
});

test('read_then_exfil: an outbound-capable call or a GitHub passthrough call counts; after the window nothing does', () => {
  const a = cred();
  call(a, T0, { tool: 'appcrane_cat', slug: 'billing' });
  call(a, T0 + 30_000, { tool: 'appcrane_crew_send', readOnly: false });
  assert.equal(JSON.parse(rows(a, 'read_then_exfil')[0].evidence).pattern, 'outbound');

  const g = cred();
  call(g, T0, { tool: 'appcrane_reveal_secret', slug: 'billing' });
  call(g, T0 + 30_000, { surface: 'github', tool: 'github:create_issue', readOnly: false });
  assert.equal(rows(g, 'read_then_exfil').length, 1);

  const late = cred();
  call(late, T0, { tool: 'appcrane_reveal_secret', slug: 'billing' });
  call(late, T0 + 11 * 60_000, { tool: 'appcrane_set_secret', slug: 'scratch', readOnly: false });
  assert.equal(rows(late, 'read_then_exfil').length, 0, '11 minutes later is outside the default 10-minute window');

  const plain = cred();
  call(plain, T0, { tool: 'appcrane_set_secret', slug: 'scratch', readOnly: false });
  call(plain, T0 + 1000, { tool: 'appcrane_deploy', slug: 'other', args: { env: 'sandbox' }, readOnly: false });
  assert.equal(rows(plain, 'read_then_exfil').length, 0, 'writes without a secret read are ordinary traffic');
});

// ── first high-risk scope ─────────────────────────────────────────────────

test('first_high_risk_scope: production deploy alerts once, sandbox never; refused calls are not a use', () => {
  const c = cred();
  call(c, T0, { tool: 'appcrane_deploy', args: { env: 'sandbox' }, slug: 'a', readOnly: false });
  assert.equal(rows(c, 'first_high_risk_scope').length, 0);
  call(c, T0 + 1000, { tool: 'appcrane_deploy', args: { env: 'production' }, slug: 'a', readOnly: false, outcome: 'denied' });
  assert.equal(rows(c, 'first_high_risk_scope').length, 0, 'a refusal is not a use');
  call(c, T0 + 2000, { tool: 'appcrane_deploy', args: { env: 'production' }, slug: 'a', readOnly: false });
  call(c, T0 + 3000, { tool: 'appcrane_promote', slug: 'a', readOnly: false });
  call(c, T0 + 2 * 3600_000, { tool: 'appcrane_deploy', args: { env: 'production' }, slug: 'b', readOnly: false });
  const r = rows(c, 'first_high_risk_scope');
  assert.equal(r.length, 1, 'once per scope per credential, ever');
  assert.equal(JSON.parse(r[0].evidence).scope, 'mcp:deploy');
  call(c, T0 + 3 * 3600_000, { tool: 'appcrane_delete_app', slug: 'a', readOnly: false });
  assert.equal(rows(c, 'first_high_risk_scope').length, 2, 'a different high-risk scope is its own first use');
});

test('first_high_risk_scope: scopes the owner used through MCP in the last 30 days are learned for a credential met while learning', () => {
  const u = user('veteran', 'user');
  db.prepare("INSERT INTO audit_log (user_id, action, detail) VALUES (?, 'mcp.appcrane_deploy', ?)")
    .run(u.id, JSON.stringify({ tool: 'appcrane_deploy', args: { slug: 'a', env: 'production' }, ok: true, error: null }));
  const c = cred({ ownerId: u.id });
  call(c, T0, { tool: 'appcrane_deploy', args: { env: 'production' }, slug: 'a', readOnly: false });
  assert.equal(rows(c, 'first_high_risk_scope').length, 0);
  call(c, T0 + 1000, { tool: 'appcrane_grant_app_access', slug: 'a', readOnly: false });
  assert.equal(rows(c, 'first_high_risk_scope').length, 1, 'a scope never used before still alerts');
});

// ── new client ────────────────────────────────────────────────────────────

test('new_client: the first network and client are learned silently, a new /24 or a new client family alerts', () => {
  const c = cred();
  call(c, T0, { ip: '198.51.100.10' });
  call(c, T0 + 1000, { ip: '198.51.100.200' });
  assert.equal(rows(c, 'new_client').length, 0, 'same /24');
  call(c, T0 + 2000, { ip: '192.0.2.5' });
  let r = rows(c, 'new_client');
  assert.equal(r.length, 1);
  assert.equal(JSON.parse(r[0].evidence).new_network, '192.0.2.0/24');
  call(c, T0 + 2 * 3600_000, { ip: '192.0.2.9', userAgent: 'python-httpx/0.27' });
  r = rows(c, 'new_client');
  assert.equal(r.length, 2);
  assert.equal(JSON.parse(r[1].evidence).new_client_family, 'python-httpx');
  assert.equal(JSON.parse(r[1].evidence).new_network, null);
});

test('networkOf and clientFamilyOf never keep a full address', () => {
  assert.equal(networkOf('203.0.113.77'), '203.0.113.0/24');
  assert.equal(networkOf('::ffff:203.0.113.77'), '203.0.113.0/24');
  assert.equal(networkOf('2001:db8:abcd:12::1'), '2001:db8:abcd::/48');
  assert.equal(networkOf('2001:db8::1'), '2001:db8:0::/48');
  assert.equal(clientFamilyOf('Claude-Code/2.1.0 (cli)'), 'claude-code');
  assert.equal(clientFamilyOf(''), '(none)');
});

// ── denial storm ──────────────────────────────────────────────────────────

test('denial_storm: 19 refusals in 5 minutes are quiet, the 20th alerts', () => {
  const c = cred();
  for (let i = 0; i < 19; i++) call(c, T0 + i * 10_000, { tool: 'appcrane_delete_app', outcome: 'denied', reason: 'insufficient_scope' });
  assert.equal(rows(c, 'denial_storm').length, 0);
  call(c, T0 + 190_000, { tool: 'appcrane_delete_app', outcome: 'denied', reason: 'insufficient_scope' });
  const r = rows(c, 'denial_storm');
  assert.equal(r.length, 1);
  assert.equal(JSON.parse(r[0].evidence).refusals, 20);

  const slow = cred();
  for (let i = 0; i < 40; i++) call(slow, T0 + i * 60_000, { outcome: 'denied', reason: 'forbidden' });
  assert.equal(rows(slow, 'denial_storm').length, 0, 'one refusal a minute never fills a 5-minute window of 20');
});

// ── dedup, event, mail ────────────────────────────────────────────────────

test('dedup per (credential, rule, hour): one row with a count, one event, one mail per recipient', () => {
  const c = cred();
  const before = db.prepare("SELECT COUNT(*) AS n FROM events WHERE kind = 'mcp.alert'").get().n;
  const mails = db.prepare("SELECT COUNT(*) AS n FROM email_queue WHERE source = 'mcp-alert'").get().n;
  for (let round = 0; round < 3; round++) {
    for (let i = 0; i < 20; i++) call(c, T0 + round * 300_000 + i * 1000, { outcome: 'denied', reason: 'forbidden' });
  }
  const r = rows(c, 'denial_storm');
  assert.equal(r.length, 1);
  assert.equal(r[0].count, 3);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM events WHERE kind = 'mcp.alert'").get().n - before, 1);
  const sent = db.prepare("SELECT to_email, subject, body_text, body_html FROM email_queue WHERE source = 'mcp-alert' ORDER BY id").all().slice(mails);
  assert.deepEqual(sent.map((m) => m.to_email).sort(), ['owner@t.test', 'pa@t.test']);
  // The next hour is a new alert.
  for (let i = 0; i < 20; i++) call(c, T0 + 3600_000 + i * 1000, { outcome: 'denied', reason: 'forbidden' });
  assert.equal(rows(c, 'denial_storm').length, 2);
});

test('mail is branded with a "You get this because" footer for each recipient, and says nothing was blocked', () => {
  const c = cred({ label: 'laptop' });
  const start = db.prepare("SELECT COALESCE(MAX(id), 0) AS n FROM email_queue").get().n;
  call(c, T0, { tool: 'appcrane_delete_app', slug: 'a', readOnly: false });
  const sent = db.prepare("SELECT to_email, subject, body_text, body_html FROM email_queue WHERE source = 'mcp-alert' AND id > ?").all(start);
  assert.equal(sent.length, 2);
  for (const m of sent) {
    assert.match(m.subject, /MCP behaviour alert: First high-risk scope for personal MCP key "laptop"/);
    assert.match(m.body_html, /You get this because/);
    assert.match(m.body_html, /AppCrane/);
    assert.match(m.body_text, /did not block anything/);
  }
  assert.match(sent.find((m) => m.to_email === 'owner@t.test').body_html, /credential named above is yours/);
  assert.match(sent.find((m) => m.to_email === 'pa@t.test').body_html, /platform admin/);
  const src = readFileSync(new URL('../server/services/mcpBehaviour/alerts.js', import.meta.url), 'utf8');
  assert.match(src, /const html = brandedFromText\(/);
});

test('SIEM: the event is kind mcp.alert with the rule and credential, mapped as intrusion detection, no secrets', () => {
  const c = cred();
  call(c, T0, { tool: 'appcrane_reveal_secret', slug: 'billing' });
  call(c, T0 + 1000, { tool: 'appcrane_set_secret', slug: 'other', readOnly: false });
  const row = db.prepare("SELECT * FROM events WHERE kind = 'mcp.alert' AND ref_id = ?").get(rows(c, 'read_then_exfil')[0].id);
  assert.ok(row);
  assert.equal(row.severity, 'critical');
  assert.equal(row.user_id, OWNER.id);
  const data = JSON.parse(row.data);
  assert.equal(data.rule, 'read_then_exfil');
  assert.equal(data.caller.ref, c.key);
  assert.equal(data.evidence.then.app, 'other');
  assert.equal(data.blocked, false);
  const ecs = toEcs(row, { instance: 't' });
  assert.deepEqual(ecs.event.category, ['intrusion_detection']);
  assert.equal(ecs.event.kind, 'alert');
});

test('turned off: nothing is observed', () => {
  setSetting('mcp_alerts_enabled', '0');
  const c = cred();
  for (let i = 0; i < 300; i++) call(c, T0 + i * 100, { outcome: 'denied' });
  assert.equal(rows(c).length, 0);
});

// ── route-level observation ───────────────────────────────────────────────

test('observeMcpRequest reads the outcome from the answer: Forbidden and 403 are refusals', () => {
  const req = { user: { id: OWNER.id, username: 'owner' }, user_mcp_key: { id: 4242, label: 'k' }, auth_kind: 'mcp_key', ip: '203.0.113.1', headers: {}, get: () => 'claude-code/1' };
  assert.equal(credentialOf(req).key, 'mcp_key:4242');
  assert.equal(credentialOf({ ...req, user_mcp_key: { id: 9, coder: { slug: 'a' } } }), null, 'coder keys are not watched');
  assert.equal(credentialOf({ ...req, user_mcp_key: { id: 'oauth-77', label: 'Claude', oauth: { grant_id: 77, client_id: 'https://claude.ai/x' } } }).key, 'oauth:77');
  for (let i = 0; i < 20; i++) {
    observeMcpRequest(req, { method: 'tools/call', params: { name: 'appcrane_delete_app', arguments: { slug: 'a' } }, status: i % 2 ? 403 : 200, body: { error: { message: 'Forbidden: nope' } }, readOnlyTools: new Set() });
  }
  assert.equal(rows({ key: 'mcp_key:4242' }, 'denial_storm').length, 1);
});

const { getToolCatalog } = await import('../server/services/mcpTools.js');
const READ_ONLY = new Set(getToolCatalog().filter((t) => t.readOnly).map((t) => t.name));
const rpc = (req, method, params, over = {}) => observeMcpRequest(req, { method, params, status: 200, body: { result: {} }, readOnlyTools: READ_ONLY, ...over });
const reqFrom = (base, ip, ua = 'claude-code/1') => ({ ...base, ip, get: () => ua });

test('dashboard sessions: no new_client and no first_high_risk_scope (Settings > MCP pings from anywhere); exfil still alerts', () => {
  const base = { user: { id: PLAIN.id, username: 'plain' }, auth_kind: 'session', headers: {} };
  const key = `session:${PLAIN.id}`;
  assert.equal(credentialOf(reqFrom(base, '203.0.113.1')).key, key);
  rpc(reqFrom(base, '203.0.113.1', 'mozilla/5.0'), 'ping', {});
  rpc(reqFrom(base, '198.51.100.4', 'mozilla/5.0'), 'ping', {});
  rpc(reqFrom(base, '192.0.2.4', 'curl/8'), 'tools/call', { name: 'appcrane_list_apps', arguments: {} });
  rpc(reqFrom(base, '100.64.0.9', 'python-httpx/0.27'), 'tools/call', { name: 'appcrane_list_apps', arguments: {} });
  assert.equal(rows({ key }, 'new_client').length, 0, 'a session moving networks or browsers is not a new client');
  rpc(reqFrom(base, '100.64.0.9'), 'tools/call', { name: 'appcrane_reveal_secret', arguments: { slug: 'billing', key: 'K' } });
  assert.equal(rows({ key }, 'first_high_risk_scope').length, 0, 'the signed-in person, not a new credential');
  rpc(reqFrom(base, '100.64.0.9'), 'tools/call', { name: 'appcrane_set_secret', arguments: { slug: 'scratch', key: 'K', value: 'v' } });
  assert.equal(rows({ key }, 'read_then_exfil').length, 1, 'a stolen session reading then sending out still alerts');
});

test('protocol-only methods (ping, initialize, tools/list, notifications/*) count toward neither new_client nor burst', () => {
  setSetting('mcp_alert_burst_floor', '10');
  const base = { user: { id: OWNER.id, username: 'owner' }, user_mcp_key: { id: 5151, label: 'proto' }, auth_kind: 'mcp_key', headers: {} };
  const key = 'mcp_key:5151';
  rpc(reqFrom(base, '203.0.113.1'), 'tools/call', { name: 'appcrane_list_apps', arguments: {} });
  for (const m of ['ping', 'initialize', 'tools/list', 'notifications/initialized']) rpc(reqFrom(base, '198.51.100.9', 'other-client/1'), m, {});
  assert.equal(rows({ key }, 'new_client').length, 0, 'a ping from a new network is not a call');
  for (let i = 0; i < 50; i++) rpc(reqFrom(base, '203.0.113.1'), 'ping', {});
  assert.equal(rows({ key }, 'burst').length, 0, 'keep-alive pings are not a burst');
  rpc(reqFrom(base, '198.51.100.9'), 'tools/call', { name: 'appcrane_list_apps', arguments: {} });
  assert.equal(rows({ key }, 'new_client').length, 1, 'a real call from the new network still alerts');
});

test('old tool names are judged as the tool callTool runs (TOOL_NAME_ALIASES)', () => {
  const base = { user: { id: OWNER.id, username: 'owner' }, user_mcp_key: { id: 5252, label: 'alias' }, auth_kind: 'mcp_key', headers: {} };
  const key = 'mcp_key:5252';
  const r0 = reqFrom(base, '203.0.113.1');
  rpc(r0, 'tools/call', { name: 'appcrane_reveal_secret', arguments: { slug: 'billing', key: 'K' } });
  rpc(r0, 'tools/call', { name: 'appcrane_get_env', arguments: { slug: 'other' } });
  assert.equal(rows({ key }, 'read_then_exfil').length, 0, 'appcrane_get_env is appcrane_get_secret: read-only, not a write elsewhere');
  rpc(r0, 'tools/call', { name: 'mcp__appcrane__appcrane_set_env', arguments: { slug: 'scratch', key: 'K', value: 'v' } });
  const r = rows({ key }, 'read_then_exfil');
  assert.equal(r.length, 1);
  const ev = JSON.parse(r[0].evidence);
  assert.equal(ev.pattern, 'set_secret_elsewhere');
  assert.equal(ev.then.tool, 'appcrane_set_secret');
});

// ── settings and API ──────────────────────────────────────────────────────

const session = (userId) => {
  const tok = randomBytes(24).toString('base64url');
  db.prepare(`INSERT INTO identity_sessions (user_id, token_hash, expires_at, created_at) VALUES (?, ?, datetime('now','+1 day'), datetime('now'))`).run(userId, hashApiKey(tok));
  return tok;
};
const api = express();
api.set('trust proxy', false);
api.use(express.json());
api.use('/api/settings/protected', (await import('../server/routes/protectedSettings.js')).default);
api.use('/api/behaviour-alerts', (await import('../server/routes/behaviourAlerts.js')).default);
api.use('/api/mcp', (await import('../server/routes/mcp.js')).default);
api.use((await import('../server/utils/errors.js')).errorHandler);
const server = await new Promise((res) => { const s = api.listen(0, '127.0.0.1', () => res(s)); });
after(() => { server.closeAllConnections?.(); server.close(); });
const BASE = `http://127.0.0.1:${server.address().port}`;
const req = async (method, path, headers, body) => {
  const r = await fetch(`${BASE}${path}`, { method, headers: { ...headers, 'Content-Type': 'application/json' }, ...(body !== undefined && { body: JSON.stringify(body) }) });
  return { status: r.status, body: await r.json().catch(() => null) };
};

test('thresholds are protected settings: lowering detection needs a step-up, the new value takes effect', async () => {
  const fresh = session(ADMIN.id);
  const raise = await req('PUT', '/api/settings/protected/mcp_alert_burst_floor', { Authorization: `Bearer ${fresh}` }, { value: 500 });
  assert.equal(raise.status, 200, JSON.stringify(raise.body));
  assert.equal(raise.body.effective, 500);
  assert.equal(config.readConfig().burstFloor, 500, 'the cache is dropped on write');
  const viaKey = await req('PUT', '/api/settings/protected/mcp_alerts_enabled', { 'X-API-Key': ADMIN.key }, { value: false });
  assert.equal(viaKey.status, 403, 'an API key cannot change it');
  const low = await req('PUT', '/api/settings/protected/mcp_alert_denials_count', { Authorization: `Bearer ${fresh}` }, { value: 1 });
  assert.equal(low.status, 400, 'below the minimum');
  const audit = db.prepare("SELECT detail FROM audit_log WHERE action = 'protected-setting-change' ORDER BY id DESC LIMIT 1").get();
  assert.equal(JSON.parse(audit.detail).weakens, true);
});

test('admin API: platform admin lists and acknowledges; a plain user and an MCP key are refused', async () => {
  const c = cred();
  call(c, T0, { tool: 'appcrane_platform_policy', readOnly: false });
  const id = rows(c, 'first_high_risk_scope')[0].id;

  const plain = await req('GET', '/api/behaviour-alerts', { 'X-API-Key': PLAIN.key });
  assert.equal(plain.status, 403);

  const mcpKey = `dhk_mcp_${randomBytes(16).toString('hex')}`;
  db.prepare('INSERT INTO user_mcp_keys (user_id, key_hash, label) VALUES (?, ?, ?)').run(ADMIN.id, hashApiKey(mcpKey), 'admin agent');
  const viaMcp = await req('GET', '/api/behaviour-alerts', { 'X-API-Key': mcpKey });
  assert.equal(viaMcp.status, 403, 'personal MCP keys reach only /api/mcp');

  const list = await req('GET', '/api/behaviour-alerts', { 'X-API-Key': ADMIN.key });
  assert.equal(list.status, 200);
  assert.equal(list.body.blocking, false);
  assert.ok(list.body.alerts.some((a) => a.id === id));
  assert.equal(list.body.rules.length, 5);
  assert.equal(list.body.settings.find((s) => s.key === 'mcp_alert_burst_floor').default, 120);

  const ack = await req('POST', `/api/behaviour-alerts/${id}/ack`, { 'X-API-Key': ADMIN.key });
  assert.equal(ack.status, 200);
  assert.equal(ack.body.changed, true);
  assert.ok(ack.body.alert.acked_at);
  const again = await req('POST', `/api/behaviour-alerts/${id}/ack`, { 'X-API-Key': ADMIN.key });
  assert.equal(again.body.changed, false);
  const open = await req('GET', '/api/behaviour-alerts?status=open', { 'X-API-Key': ADMIN.key });
  assert.ok(!open.body.alerts.some((a) => a.id === id));
  assert.equal((await req('POST', '/api/behaviour-alerts/999999/ack', { 'X-API-Key': ADMIN.key })).status, 404);
  assert.equal((await req('POST', `/api/behaviour-alerts/${id}/ack`, { 'X-API-Key': PLAIN.key })).status, 403);
  assert.ok(db.prepare("SELECT 1 FROM audit_log WHERE action = 'mcp-behaviour-alert-ack'").get());
});

test('POST /api/mcp: a burst is alerted and every call is still answered (alerting only)', async () => {
  setSetting('mcp_alert_burst_floor', '10');
  const mcpKey = `dhk_mcp_${randomBytes(16).toString('hex')}`;
  const keyId = Number(db.prepare('INSERT INTO user_mcp_keys (user_id, key_hash, label) VALUES (?, ?, ?)').run(OWNER.id, hashApiKey(mcpKey), 'busy').lastInsertRowid);
  // 30 calls: even split across a minute boundary, one side has 15 (> 10).
  for (let i = 0; i < 30; i++) {
    const r = await req('POST', '/api/mcp', { 'X-API-Key': mcpKey }, { jsonrpc: '2.0', id: i, method: 'tools/call', params: { name: 'appcrane_list_apps', arguments: {} } });
    assert.equal(r.status, 200);
    assert.ok(r.body.result, JSON.stringify(r.body));
  }
  const r = rows({ key: `mcp_key:${keyId}` }, 'burst');
  assert.equal(r.length, 1);
  assert.equal(r[0].credential_label, 'busy');
});
