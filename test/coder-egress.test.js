import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import net from 'net';
import http from 'http';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { randomBytes } from 'crypto';
import express from 'express';

// egress_coder_mode (services/egress/helperPolicy.js): the setting, the
// helper tokens, the proxy's verdicts for a helper container in each mode, the
// per-destination log with its retention, and the platform-admin routes.
// Without Docker; the containers themselves are test/coder-egress-live.test.js.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-coder-egress-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'c'.repeat(64);
process.env.LOG_LEVEL = 'error';
process.env.APPCRANE_EGRESS_PRIVATE_HOSTS = 'granted.t.test,other.t.test';

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { hashApiKey } = await import('../server/services/encryption.js');
const { errorHandler } = await import('../server/utils/errors.js');
const { ownedSettingRoute, guardedSettingKey } = await import('../server/services/settingsOwnedKeys.js');
const proxyMod = await import('../server/services/egress/proxy.js');
const P = await import('../server/services/egress/helperPolicy.js');
const egressRoutes = await import('../server/routes/egress.js');

proxyMod._setEgressResolverForTests(async () => [{ address: '127.0.0.1', family: 4 }]);
const target = http.createServer((req, res) => res.end(`TARGET_OK ${req.url}`));
await new Promise((r) => target.listen(0, '127.0.0.1', r));
const TPORT = target.address().port;
const running = await proxyMod.ensureEgressProxy('127.0.0.1', 0);
const PPORT = running.server.address().port;

function mkUser(role) {
  const tag = randomBytes(4).toString('hex');
  const id = db.prepare("INSERT INTO users (name, email, username, role, api_key_hash, active, kind) VALUES (?, ?, ?, ?, ?, 1, 'human')")
    .run(`u${tag}`, `u${tag}@t.test`, `u${tag}`, role, hashApiKey(randomBytes(16).toString('hex'))).lastInsertRowid;
  const token = randomBytes(24).toString('base64url');
  db.prepare("INSERT INTO identity_sessions (user_id, token_hash, expires_at) VALUES (?, ?, datetime('now', '+1 day'))").run(id, hashApiKey(token));
  return { id, token };
}
const ADMIN = mkUser('platform_admin');
const USER = mkUser('user');
const appId = db.prepare("INSERT INTO apps (name, slug, slot, source_type) VALUES ('cegr', 'cegr', 851, 'github')").run().lastInsertRowid;
const APP = db.prepare('SELECT * FROM apps WHERE id = ?').get(appId);
db.prepare(`INSERT INTO capability_requests (app_id, capability, origin, status, requested_scope, scope, reason)
  VALUES (?, 'egress', 'request', 'approved', ?, ?, 'test')`).run(appId, JSON.stringify({ hosts: [`granted.t.test:${TPORT}`] }), JSON.stringify({ hosts: [`granted.t.test:${TPORT}`] }));

const server = express();
server.use(express.json());
server.use('/api/egress', egressRoutes.adminRouter);
server.use(errorHandler);
const listener = await new Promise((r) => { const s = server.listen(0, '127.0.0.1', () => r(s)); });
const BASE = `http://127.0.0.1:${listener.address().port}`;

after(async () => {
  listener.close();
  target.close();
  await proxyMod.stopEgressProxy();
  rmSync(ROOT, { recursive: true, force: true });
});

const setMode = (m) => db.prepare("INSERT INTO settings (key, value) VALUES ('egress_coder_mode', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(m);
beforeEach(() => { db.prepare("DELETE FROM settings WHERE key = 'egress_coder_mode'").run(); db.prepare('DELETE FROM helper_egress_log').run(); });

const basic = (t) => `Basic ${Buffer.from(`egress:${t}`).toString('base64')}`;
function connectThrough(hostPort, token) {
  return new Promise((resolve, reject) => {
    const s = net.connect(PPORT, '127.0.0.1', () => s.write(`CONNECT ${hostPort} HTTP/1.1\r\nHost: ${hostPort}\r\nProxy-Authorization: ${basic(token)}\r\n\r\n`));
    let buf = '';
    let sent = false;
    s.on('data', (d) => {
      buf += d.toString();
      if (!sent && buf.startsWith('HTTP/1.1 200')) { sent = true; s.write('GET /through HTTP/1.0\r\nHost: x\r\n\r\n'); }
    });
    s.on('end', () => resolve(buf));
    s.on('error', reject);
    setTimeout(() => { s.destroy(); resolve(buf); }, 3000);
  });
}
function plainThrough(url, token) {
  return new Promise((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port: PPORT, method: 'GET', path: url, headers: { 'proxy-authorization': basic(token) } }, (res) => {
      let b = ''; res.on('data', (c) => { b += c; }); res.on('end', () => resolve({ status: res.statusCode, body: b }));
    });
    r.on('error', reject);
    r.end();
  });
}
async function call(method, path, body, who) {
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers: { 'Content-Type': 'application/json', ...(who ? { Authorization: `Bearer ${who.token}` } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  let json = null;
  try { json = await res.json(); } catch (_) {}
  return { status: res.status, body: json };
}
const rows = () => db.prepare('SELECT kind, app_slug, host, port, decision, mode, hits FROM helper_egress_log ORDER BY id').all();

test('the mode defaults to observe; a change is validated and audited with before and after', () => {
  assert.equal(P.coderEgressMode(), 'observe');
  assert.throws(() => P.setCoderEgressMode('enforced', { id: ADMIN.id }), /mode must be one of off, observe, enforce/);
  P.setCoderEgressMode('enforce', { id: ADMIN.id });
  assert.equal(P.coderEgressMode(), 'enforce');
  const a = db.prepare("SELECT detail FROM audit_log WHERE action = 'egress-coder-mode' ORDER BY id DESC LIMIT 1").get();
  assert.deepEqual(JSON.parse(a.detail), { from: 'observe', to: 'enforce' });
});

test('the generic settings writer and the snapshot import are pointed at the owning route', () => {
  assert.equal(ownedSettingRoute('egress_coder_mode'), 'PUT /api/egress/coder');
  assert.deepEqual(guardedSettingKey('egress_coder_mode'), { route: 'PUT /api/egress/coder' });
  assert.equal(ownedSettingRoute('egress_mode'), 'PUT /api/egress/settings');
});

test('one token per app and kind, a run with no app included; the proxy resolves each back', () => {
  const coder = P.helperToken(appId, 'coder');
  assert.equal(P.helperToken(appId, 'coder'), coder);
  const ask = P.helperToken(appId, 'ask');
  const none = P.helperToken(null, 'agent');
  assert.notEqual(coder, ask);
  assert.equal(P.helperToken(null, 'agent'), none);
  assert.deepEqual({ ...P.resolveHelperToken(coder), app: P.resolveHelperToken(coder).app.slug }, { helper: true, kind: 'coder', app: 'cegr' });
  assert.deepEqual(P.resolveHelperToken(none), { helper: true, kind: 'agent', app: null });
  assert.equal(P.resolveHelperToken('acgh_nope'), null);
  assert.equal(P.resolveHelperToken('aceg_nope'), null);
  assert.throws(() => P.helperToken(appId, 'shell'), /unknown helper container kind/);
  const stored = db.prepare('SELECT token_hash, token_encrypted FROM helper_egress_tokens').all();
  assert.ok(!JSON.stringify(stored).includes(coder), 'token kept hashed and encrypted only');
});

test('enforce: the coder list and the app\'s own grants are allowed; anything else, and any IP literal, is refused', () => {
  const who = { helper: true, kind: 'coder', app: APP };
  const t = (host, port = 443) => P.helperDecision(who, { host, port }, 'enforce');
  for (const h of ['api.anthropic.com', 'platform.claude.com', 'github.com', 'codeload.github.com', 'objects.githubusercontent.com', 'registry.npmjs.org', 'pypi.org', 'files.pythonhosted.org']) assert.equal(t(h), null, h);
  assert.match(t('github.com', 80), /not on the coder allow-list/);
  assert.match(t('example.com'), /not on the coder allow-list/);
  assert.match(t('evil.api.anthropic.com'), /not on the coder allow-list/);
  assert.equal(t('granted.t.test', TPORT), null);
  assert.match(P.helperDecision({ helper: true, kind: 'agent', app: null }, { host: 'granted.t.test', port: TPORT }, 'enforce'), /not on the coder allow-list/);
  assert.match(t('1.1.1.1'), /IP address targets are refused/);
});

test('observe refuses nothing public, names or addresses, but never a private address', () => {
  const who = { helper: true, kind: 'coder', app: APP };
  assert.equal(P.helperDecision(who, { host: 'example.com', port: 8443 }, 'observe'), null);
  assert.equal(P.helperDecision(who, { host: '1.1.1.1', port: 443 }, 'observe'), null);
  assert.match(P.helperDecision(who, { host: '10.0.0.5', port: 443 }, 'observe'), /private/);
  assert.match(P.helperDecision(who, { host: '169.254.169.254', port: 80 }, 'observe'), /private/);
});

test('proxy, observe: a helper\'s connection to any host goes through and is logged', async () => {
  setMode('observe');
  const tok = P.helperToken(appId, 'coder');
  assert.match(await connectThrough(`other.t.test:${TPORT}`, tok), /200 Connection Established[^]*TARGET_OK \/through/);
  await connectThrough(`other.t.test:${TPORT}`, tok);
  assert.deepEqual(rows(), [{ kind: 'coder', app_slug: 'cegr', host: 'other.t.test', port: TPORT, decision: 'allowed', mode: 'observe', hits: 2 }]);
});

test('proxy, enforce: the app grant tunnels, any other host is refused with 403 and logged', async () => {
  setMode('enforce');
  const tok = P.helperToken(appId, 'crew');
  assert.match(await connectThrough(`granted.t.test:${TPORT}`, tok), /TARGET_OK \/through/);
  assert.match(await connectThrough(`other.t.test:${TPORT}`, tok), /^HTTP\/1\.1 403[^]*not on the coder allow-list/);
  assert.match(await connectThrough(`127.0.0.1:${TPORT}`, tok), /^HTTP\/1\.1 403[^]*IP address targets/);
  assert.equal((await plainThrough(`http://other.t.test:${TPORT}/x`, tok)).status, 403);
  const got = rows().map((r) => `${r.decision} ${r.host}:${r.port} ${r.mode} x${r.hits}`);
  assert.deepEqual(got, [`allowed granted.t.test:${TPORT} enforce x1`, `refused other.t.test:${TPORT} enforce x2`, `refused 127.0.0.1:${TPORT} enforce x1`]);
});

test('proxy, off: a container started under another mode still gets through, and nothing is logged', async () => {
  setMode('off');
  assert.match(await connectThrough(`other.t.test:${TPORT}`, P.helperToken(appId, 'ask')), /TARGET_OK/);
  assert.deepEqual(rows(), []);
});

test('proxy: a helper\'s absolute https:// request is forwarded over TLS (busybox wget), an app\'s still gets 400', async () => {
  setMode('observe');
  const helper = await plainThrough(`https://other.t.test:${TPORT}/`, P.helperToken(appId, 'agent'));
  assert.equal(helper.status, 502, 'the target speaks plain http, so the TLS handshake the proxy made fails');
  const appTok = (await import('../server/services/egress/policy.js')).egressToken(appId, 'production');
  assert.equal((await plainThrough(`https://other.t.test:${TPORT}/`, appTok)).status, 400);
});

test('the log keeps 30 days and at most 5000 rows', () => {
  const ins = db.prepare("INSERT INTO helper_egress_log (kind, app_slug, host, port, decision, mode, last_seen) VALUES ('coder', 'cegr', ?, 443, 'allowed', 'observe', ?)");
  ins.run('old.t.test', "2000-01-01 00:00:00");
  db.transaction(() => { for (let i = 0; i < P.LOG_MAX_ROWS + 5; i++) ins.run(`h${i}.t.test`, '2099-01-01 00:00:00'); })();
  P.pruneHelperEgressLog();
  assert.equal(db.prepare('SELECT COUNT(*) n FROM helper_egress_log').get().n, P.LOG_MAX_ROWS);
  assert.equal(db.prepare("SELECT 1 FROM helper_egress_log WHERE host = 'old.t.test'").get(), undefined);
});

test('routes: platform admin only; PUT needs a step-up; the log is grouped per kind and app and filterable', async () => {
  assert.equal((await call('GET', '/api/egress/coder')).status, 401);
  assert.equal((await call('GET', '/api/egress/coder', null, USER)).status, 403);
  assert.equal((await call('GET', '/api/egress/coder/log', null, USER)).status, 403);
  const g = await call('GET', '/api/egress/coder', null, ADMIN);
  assert.equal(g.status, 200);
  assert.equal(g.body.mode, 'observe');
  assert.deepEqual(g.body.modes, ['off', 'observe', 'enforce']);

  db.prepare("UPDATE identity_sessions SET created_at = datetime('now', '-3 hours') WHERE user_id = ?").run(ADMIN.id);
  const stale = await call('PUT', '/api/egress/coder', { mode: 'enforce' }, ADMIN);
  assert.equal(stale.status, 401, 'a session older than the step-up window');
  assert.equal(stale.body.code || stale.body.error?.code, 'STEP_UP_REQUIRED');
  assert.equal(P.coderEgressMode(), 'observe');
  db.prepare("UPDATE identity_sessions SET step_up_at = ? WHERE user_id = ?").run(new Date().toISOString(), ADMIN.id);
  assert.equal((await call('PUT', '/api/egress/coder', { mode: 'bogus' }, ADMIN)).status, 400);
  const put = await call('PUT', '/api/egress/coder', { mode: 'enforce' }, ADMIN);
  assert.equal(put.status, 200);
  assert.equal(put.body.mode, 'enforce');

  P.recordHelperEgress({ kind: 'coder', slug: 'cegr', host: 'a.t.test', port: 443, decision: 'allowed', mode: 'enforce' });
  P.recordHelperEgress({ kind: 'coder', slug: 'cegr', host: 'b.t.test', port: 443, decision: 'refused', mode: 'enforce', reason: 'x' });
  P.recordHelperEgress({ kind: 'agent', slug: null, host: 'a.t.test', port: 443, decision: 'allowed', mode: 'enforce' });
  const log = await call('GET', '/api/egress/coder/log', null, ADMIN);
  assert.equal(log.status, 200);
  const groups = Object.fromEntries(log.body.groups.map((x) => [`${x.kind}|${x.app}`, [x.allowed, x.refused, x.destinations.length]]));
  assert.deepEqual(groups, { 'coder|cegr': [1, 1, 2], 'agent|null': [1, 0, 1] });
  const refused = await call('GET', '/api/egress/coder/log?decision=refused&kind=coder', null, ADMIN);
  assert.deepEqual(refused.body.groups.map((x) => x.destinations.map((d) => d.host)), [['b.t.test']]);
  assert.equal((await call('GET', '/api/egress/coder/log?kind=shell', null, ADMIN)).status, 400);
});
