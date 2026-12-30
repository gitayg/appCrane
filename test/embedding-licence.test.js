import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'child_process';
import { mkdtempSync, rmSync, readFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { fileURLToPath } from 'url';
import { EventEmitter } from 'events';
import net from 'net';
import crypto from 'crypto';
import Database from 'better-sqlite3';

// Embedding needs an AppCrane Pro licence (v2.190.0, services/embeddingLicence.js):
//   1. an app's own "Allowed embedders" (apps.frame_ancestors), in the
//      Caddyfile, the /api/_crashed wake page and the sign-in chain;
//   2. the Launcher API, GET /api/launcher;
//   3. sign-in inside another site's frame.
// Without a licence the saved values are kept and not applied, a new list
// answers 402 PRO_REQUIRED, and the platform's same-site default, the
// dashboard's own frames and /launch stay free. A licence brings it all back.
//
// The first half runs the services in-process (a real signed licence, and the
// test hook); the second half drives two real server processes, one with no
// licence and one preloaded with test/fixtures/licensed.mjs.

const REPO = fileURLToPath(new URL('..', import.meta.url));
const ENCRYPTION_KEY = 'e'.repeat(64);
const CRANE_DOMAIN = 'crane.example.com';
const PORTAL = 'https://portal.other-company.test';
const SAME_SITE = `'self' https://*.example.com https://example.com`;

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-embed-licence-inproc-'));
process.env.ENCRYPTION_KEY = ENCRYPTION_KEY;
process.env.LOG_LEVEL = 'error';
process.env.CRANE_DOMAIN = CRANE_DOMAIN;

const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const rnd = (p) => `${p}_${crypto.randomBytes(16).toString('hex')}`;

// ---- in-process ------------------------------------------------------------

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const pro = await import('../server/pro/index.js');
const { installId } = await import('../server/services/installCheckin.js');
const E = await import('../server/services/embeddingLicence.js');
const { generateCaddyfile } = await import('../server/services/caddy.js');
const { frameLikeApp } = await import('../server/services/sleepWakeHandler.js');
const { frameAncestorsForRedirect } = await import('../server/utils/embed.js');

const ins = db.prepare('INSERT INTO apps (name, slug, slot, source_type, branch, frame_ancestors) VALUES (?, ?, ?, ?, ?, ?)');
const portalId = ins.run('Portal app', 'portal-app', 31, 'managed', 'main', `'self' ${PORTAL}`).lastInsertRowid;
const lockedId = ins.run('Locked', 'locked-app', 32, 'managed', 'main', `'none' ${PORTAL}`).lastInsertRowid;
ins.run('Plain', 'plain-app', 33, 'managed', 'main', null);
for (const id of [portalId, lockedId]) {
  db.prepare("INSERT INTO deployments (app_id, env, status) VALUES (?, 'production', 'live')").run(id);
  db.prepare("INSERT INTO deployments (app_id, env, status) VALUES (?, 'sandbox', 'live')").run(id);
}
const stored = (slug) => db.prepare('SELECT frame_ancestors FROM apps WHERE slug = ?').get(slug).frame_ancestors;
const appRow = (slug) => db.prepare('SELECT * FROM apps WHERE slug = ?').get(slug);
const fakeRes = () => {
  const r = new EventEmitter();
  r.headers = { 'x-frame-options': 'SAMEORIGIN' };
  r.removeHeader = (k) => { delete r.headers[k.toLowerCase()]; };
  r.set = (k, v) => { r.headers[k.toLowerCase()] = v; };
  return r;
};

function keyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return { privateKey, pub: publicKey.export({ format: 'der', type: 'spki' }).subarray(12).toString('base64') };
}
const K = keyPair();
function sign(payload) {
  const bytes = Buffer.from(JSON.stringify(payload));
  return `appcrane-pro-1.${bytes.toString('base64url')}.${crypto.sign(null, bytes, K.privateKey).toString('base64url')}`;
}
const setLicence = (t) => db.prepare("INSERT INTO settings (key, value) VALUES ('pro_licence', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(t);
const dropLicence = () => db.prepare("DELETE FROM settings WHERE key = 'pro_licence'").run();

test('embedding is a licensed feature with its own 402 message; the block says why', () => {
  assert.ok(pro.PRO_FEATURES.includes('embedding'));
  assert.ok(pro.LICENSED_FEATURES.includes('embedding'));
  pro._setLicensedForTests(false);
  try {
    assert.equal(E.embeddingLicensed(), false);
    let err;
    try { E.assertEmbeddingLicensed(); } catch (e) { err = e; }
    assert.equal(err?.status ?? err?.statusCode, 402);
    assert.equal(err.code, 'PRO_REQUIRED');
    assert.match(err.message, /^Embedding needs an AppCrane Pro licence\./);
    assert.match(err.message, /Saved settings are kept/);
    assert.equal(err.publicDetails.feature, 'embedding');
    const b = E.embeddingLicence();
    assert.equal(b.licensed, false);
    assert.equal(b.notice, E.EMBEDDING_LICENCE_NOTICE);
    assert.match(b.contact_url, /^https:\/\/appcrane\.dev\//);
    pro._setLicensedForTests(true);
    assert.doesNotThrow(() => E.assertEmbeddingLicensed());
    assert.deepEqual({ ...E.embeddingLicence(), contact_url: null, licence_page: null }, { licensed: true, notice: null, contact_url: null, licence_page: null });
  } finally { pro._setLicensedForTests(null); }
});

test('effectiveFrameAncestors: unlicensed reads as empty, never wider than the saved value', () => {
  assert.equal(E.effectiveFrameAncestors(`'self' ${PORTAL}`, true), `'self' ${PORTAL}`);
  // With the platform's same-site default in force the app gets that default.
  assert.equal(E.effectiveFrameAncestors(`'self' ${PORTAL}`, false, SAME_SITE), null);
  // With no platform default the app's list was its only framing limit: a lapse
  // keeps it to itself instead of emitting no policy at all (PR #48 review).
  assert.equal(E.effectiveFrameAncestors(`'self' ${PORTAL}`, false, null), "'self'");
  assert.equal(E.effectiveFrameAncestors("'self'", false, null), "'self'");
  assert.equal(E.effectiveFrameAncestors(null, false), null);
  assert.equal(E.effectiveFrameAncestors(null, false, null), null);
  // The opt-out only narrows: a lapsed licence must not open a locked app to the same-site default.
  assert.equal(E.effectiveFrameAncestors(`'none' ${PORTAL}`, false), "'none'");
  assert.equal(E.effectiveFrameAncestors("'none'", false), "'none'");
});

test('frameAncestorsWriteNeedsLicence: only a new list that opens something', () => {
  assert.equal(E.frameAncestorsWriteNeedsLicence(PORTAL, null), true);
  assert.equal(E.frameAncestorsWriteNeedsLicence(PORTAL, `'self' ${PORTAL}`), true);
  assert.equal(E.frameAncestorsWriteNeedsLicence(null, PORTAL), false, 'clearing is always allowed');
  assert.equal(E.frameAncestorsWriteNeedsLicence('', PORTAL), false);
  assert.equal(E.frameAncestorsWriteNeedsLicence("'none'", null), false, 'a bare none only narrows');
  assert.equal(E.frameAncestorsWriteNeedsLicence(PORTAL, PORTAL), false, 're-sending the stored value');
  // The stored value may predate normalisation: an echo of it is still an echo.
  assert.equal(E.frameAncestorsWriteNeedsLicence(`'self' ${PORTAL}`, `  'self'   ${PORTAL} `), false, 'echo of an unnormalised stored value');
});

test('Caddyfile: the app\'s own embedders only with a licence; the same-site default and the opt-out either way; settings kept', () => {
  pro._setLicensedForTests(false);
  let off;
  try { off = generateCaddyfile(); } finally { pro._setLicensedForTests(null); }
  assert.ok(!off.includes(PORTAL), 'an unlicensed Caddyfile names the outside embedder');
  assert.ok(off.includes(`frame-ancestors ${SAME_SITE}`), 'the platform same-site default stays free');
  assert.ok(off.includes(`frame-ancestors 'none'`), 'the opt-out still applies unlicensed');
  assert.equal(stored('portal-app'), `'self' ${PORTAL}`, 'the saved value is kept');

  pro._setLicensedForTests(true);
  let on;
  try { on = generateCaddyfile(); } finally { pro._setLicensedForTests(null); }
  assert.ok(on.includes(`frame-ancestors ${SAME_SITE} ${PORTAL}`), 'licensed: the outside embedder is back');
  assert.ok(on.includes(`frame-ancestors ${PORTAL}`), "licensed: 'none' + origin narrows to that origin");
});

test('a real licence (trial-free, grace included) turns it on; removing it turns it off again', () => {
  pro._setProForTests({ publicKeys: [K.pub] });
  try {
    const id = installId(process.env.DATA_DIR);
    // The licence's own features list does not name embedding: any valid licence counts.
    setLicence(sign({ licensee: 'Example Co', install_id: id, features: ['egress'], issued_at: '2026-01-01T00:00:00Z', expires_at: '2099-01-01T00:00:00Z' }));
    assert.equal(E.embeddingLicensed(), true);
    assert.ok(generateCaddyfile().includes(PORTAL));
    const ago = (d) => new Date(Date.now() - d * 86400000).toISOString();
    setLicence(sign({ licensee: 'Example Co', install_id: id, features: [], issued_at: ago(400), expires_at: ago(3) }));
    assert.equal(E.embeddingLicensed(), true, 'the 14-day grace counts');
    setLicence(sign({ licensee: 'Example Co', install_id: id, features: [], issued_at: ago(400), expires_at: ago(30) }));
    assert.equal(E.embeddingLicensed(), false, 'past the grace');
    assert.ok(!generateCaddyfile().includes(PORTAL));
    dropLicence();
    assert.equal(E.embeddingLicensed(), false);
    assert.equal(stored('portal-app'), `'self' ${PORTAL}`);
  } finally { dropLicence(); pro._setProForTests(null); }
});

test('/api/_crashed frameLikeApp follows the licence', () => {
  pro._setLicensedForTests(false);
  try {
    const r = fakeRes();
    frameLikeApp(db, appRow('portal-app'), r);
    assert.ok(!String(r.headers['content-security-policy']).includes(PORTAL));
    assert.match(r.headers['content-security-policy'], /frame-ancestors 'self' https:\/\/\*\.example\.com/);
    const l = fakeRes();
    frameLikeApp(db, appRow('locked-app'), l);
    assert.equal(l.headers['content-security-policy'], "frame-ancestors 'none'");
    pro._setLicensedForTests(true);
    const on = fakeRes();
    frameLikeApp(db, appRow('portal-app'), on);
    assert.ok(on.headers['content-security-policy'].includes(PORTAL));
  } finally { pro._setLicensedForTests(null); }
});

test('sign-in chain: frameAncestorsForRedirect is null without a licence', () => {
  pro._setLicensedForTests(false);
  try {
    assert.equal(frameAncestorsForRedirect(db, '/portal-app'), null);
    assert.equal(frameAncestorsForRedirect(db, '/plain-app'), null);
    pro._setLicensedForTests(true);
    assert.equal(frameAncestorsForRedirect(db, '/portal-app'), `${SAME_SITE} ${PORTAL}`);
  } finally { pro._setLicensedForTests(null); }
});

test('Caddy follows the licence: a save/remove reloads after the answer, and the watcher reloads on a lapse by time', async () => {
  // After PUT/DELETE /api/pro/licence: once the response is out, never before.
  const calls = [];
  const res = new EventEmitter();
  E.reloadCaddyForLicenceChange(res, 'licence saved', async (label) => { calls.push(label); });
  assert.deepEqual(calls, [], 'reloaded before the response went out');
  res.emit('finish');
  await new Promise((r) => setImmediate(r)); // let the after-response handler record its state
  assert.deepEqual(calls, ['licence saved']);
  const src = readFileSync(join(REPO, 'server/routes/pro.js'), 'utf8');
  const handler = (start) => { const i = src.indexOf(start); assert.ok(i >= 0, start); return src.slice(i, src.indexOf('\n});', i)); };
  assert.match(handler("router.put('/licence',"), /reloadCaddyForLicenceChange\(res, 'licence saved'\)/);
  assert.match(handler("router.delete('/licence',"), /reloadCaddyForLicenceChange\(res, 'licence removed'\)/);
  assert.match(handler("router.post('/licence-request/check',"), /if \(result === 'installed'\) reloadCaddyForLicenceChange\(res,/);
  assert.equal((src.match(/reloadCaddyForLicenceChange\(res,/g) || []).length, 3, 'no route beyond these three changes the licence');
  const boot = readFileSync(join(REPO, 'server/index.js'), 'utf8');
  assert.match(boot, /startEmbeddingLicenceWatch\(\)/);
  assert.match(boot, /startLicenceRequestWatch\(\{ onInstalled: checkEmbeddingLicence \}\)/, 'a licence that arrives by itself reloads Caddy too');

  // The watcher: the first tick records, a change reloads once, no change does nothing.
  E._resetEmbeddingWatchForTests();
  const reloads = [];
  const reload = async (l) => { reloads.push(l); };
  try {
    pro._setLicensedForTests(true);
    assert.equal(await E.checkEmbeddingLicence({ reload }), false);
    assert.equal(await E.checkEmbeddingLicence({ reload }), false);
    pro._setLicensedForTests(false); // expiry or the end of grace, no request involved
    assert.equal(await E.checkEmbeddingLicence({ reload }), true);
    assert.equal(await E.checkEmbeddingLicence({ reload }), false);
    pro._setLicensedForTests(true);
    assert.equal(await E.checkEmbeddingLicence({ reload }), true);
    assert.equal(reloads.length, 2);
    // A failed reload is not remembered: the next tick tries again (PR #48 review).
    const failing = []; let ok = false;
    const flaky = async (l) => { failing.push(l); return ok; };
    pro._setLicensedForTests(false);
    assert.equal(await E.checkEmbeddingLicence({ reload: flaky }), false, 'failed reload reports no change applied');
    assert.equal(await E.checkEmbeddingLicence({ reload: flaky }), false);
    ok = true;
    assert.equal(await E.checkEmbeddingLicence({ reload: flaky }), true, 'retried and applied');
    assert.equal(await E.checkEmbeddingLicence({ reload: flaky }), false);
    assert.equal(failing.length, 3);
    assert.ok(E.WATCH_INTERVAL_MS <= 10 * 60 * 1000);
  } finally { pro._setLicensedForTests(null); E._resetEmbeddingWatchForTests(); }
});

// ---- two real servers --------------------------------------------------------

async function freePort() {
  return new Promise((resolve) => {
    const s = net.createServer();
    s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
}

async function startServer({ licensed }) {
  const dataDir = mkdtempSync(join(tmpdir(), `crane-embed-licence-${licensed ? 'on' : 'off'}-`));
  const port = await freePort();
  const base = `http://127.0.0.1:${port}`;
  const args = licensed ? ['--import', './test/fixtures/licensed.mjs', 'server/index.js'] : ['server/index.js'];
  const child = spawn(process.execPath, args, {
    cwd: REPO,
    env: {
      ...process.env,
      DATA_DIR: dataDir, PORT: String(port), HOST: '127.0.0.1',
      ENCRYPTION_KEY, CRANE_DOMAIN, LOG_LEVEL: 'error',
      APPCRANE_PR_POLL_DISABLED: '1', APPCRANE_GH_MCP_DISABLED: '1',
    },
    stdio: 'ignore',
  });
  for (let i = 0; i < 120; i++) {
    try { const r = await fetch(`${base}/api/info`); if (r.ok) break; } catch (_) { /* booting */ }
    await new Promise((r) => setTimeout(r, 250));
  }
  const adminKey = rnd('dhk_admin');
  const d = new Database(join(dataDir, 'deployhub.db'));
  d.prepare("INSERT INTO users (name, email, role, api_key_hash, active, kind) VALUES ('admin', 'admin@example.com', 'platform_admin', ?, 1, 'human')").run(sha(adminKey));
  const a = d.prepare('INSERT INTO apps (name, slug, slot, source_type, branch, frame_ancestors) VALUES (?, ?, ?, ?, ?, ?)');
  a.run('Portal app', 'portal-app', 41, 'managed', 'main', `'self' ${PORTAL}`);
  a.run('Other', 'other-app', 42, 'managed', 'main', null);
  d.close();
  const q = (sql, ...p) => { const x = new Database(join(dataDir, 'deployhub.db')); try { return x.prepare(sql).get(...p); } finally { x.close(); } };
  async function call(method, path, { apiKey, body, headers = {} } = {}) {
    const h = { ...headers };
    if (apiKey) h['X-API-Key'] = apiKey;
    if (body !== undefined) h['Content-Type'] = 'application/json';
    const res = await fetch(base + path, { method, headers: h, redirect: 'manual', body: body === undefined ? undefined : JSON.stringify(body) });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch (_) {}
    return { status: res.status, body: json, res };
  }
  return { child, dataDir, base, adminKey, q, call };
}

let off, on;
before(async () => {
  off = await startServer({ licensed: false });
  on = await startServer({ licensed: true });
});

after(() => {
  for (const s of [off, on]) {
    try { s?.child.kill(); } catch (_) {}
    try { rmSync(s?.dataDir, { recursive: true, force: true }); } catch (_) {}
  }
  try { rmSync(process.env.DATA_DIR, { recursive: true, force: true }); } catch (_) {}
});

const fa = (r) => (r.res.headers.get('content-security-policy') || '').match(/frame-ancestors ([^;]+)/)?.[1] ?? null;

test('Launcher API: 401 without a credential first, then 402 unlicensed; 200 licensed', async () => {
  const anon = await off.call('GET', '/api/launcher');
  assert.equal(anon.status, 401, 'a missing credential is refused before the licence is read');
  const r = await off.call('GET', '/api/launcher', { apiKey: off.adminKey });
  assert.equal(r.status, 402);
  assert.equal(r.body.error.code, 'PRO_REQUIRED');
  assert.equal(r.body.error.feature, 'embedding');
  assert.match(r.body.error.message, /Launcher API/);
  assert.equal(r.body.apps, undefined, 'no app list leaks with the refusal');
  const ok = await on.call('GET', '/api/launcher', { apiKey: on.adminKey });
  assert.equal(ok.status, 200);
  assert.ok(Array.isArray(ok.body.apps));
});

test('Allowed embedders: a new list is 402 unlicensed and nothing changes; clearing and re-sending stay allowed', async () => {
  const r = await off.call('PUT', '/api/apps/portal-app', { apiKey: off.adminKey, body: { frame_ancestors: 'https://another.test' } });
  assert.equal(r.status, 402);
  assert.equal(r.body.error.code, 'PRO_REQUIRED');
  assert.equal(off.q("SELECT frame_ancestors FROM apps WHERE slug='portal-app'").frame_ancestors, `'self' ${PORTAL}`, 'the saved list is kept');
  // A 402 refuses the whole update, so other fields in the same body are not half-applied.
  const mixed = await off.call('PUT', '/api/apps/other-app', { apiKey: off.adminKey, body: { description: 'changed', frame_ancestors: PORTAL } });
  assert.equal(mixed.status, 402);
  assert.equal(off.q("SELECT description FROM apps WHERE slug='other-app'").description, null);
  const same = await off.call('PUT', '/api/apps/portal-app', { apiKey: off.adminKey, body: { frame_ancestors: `'self' ${PORTAL}`, description: 'kept' } });
  assert.equal(same.status, 200, 'a form that echoes the stored value still saves');
  const none = await off.call('PUT', '/api/apps/other-app', { apiKey: off.adminKey, body: { frame_ancestors: "'none'" } });
  assert.equal(none.status, 200, 'a bare none only narrows');
  const clear = await off.call('PUT', '/api/apps/other-app', { apiKey: off.adminKey, body: { frame_ancestors: null } });
  assert.equal(clear.status, 200, 'clearing is always allowed');

  const lic = await on.call('PUT', '/api/apps/other-app', { apiKey: on.adminKey, body: { frame_ancestors: PORTAL } });
  assert.equal(lic.status, 200);
  assert.equal(on.q("SELECT frame_ancestors FROM apps WHERE slug='other-app'").frame_ancestors, PORTAL);
});

test('the app payloads carry embedding_licence for the dashboard notice', async () => {
  const l = await off.call('GET', '/api/apps', { apiKey: off.adminKey });
  assert.equal(l.body.embedding_licence.licensed, false);
  assert.match(l.body.embedding_licence.notice, /^Embedding needs an AppCrane Pro licence/);
  const d = await off.call('GET', '/api/apps/portal-app', { apiKey: off.adminKey });
  assert.equal(d.body.embedding_licence.licensed, false);
  assert.equal(d.body.app.frame_ancestors, `'self' ${PORTAL}`, 'the saved value is still shown');
  const on1 = await on.call('GET', '/api/apps/portal-app', { apiKey: on.adminKey });
  assert.equal(on1.body.embedding_licence.licensed, true);
  assert.equal(on1.body.embedding_licence.notice, null);
});

test('sign-in inside a frame: SAMEORIGIN unlicensed at every hop; frameable licensed; full-page sign-in works', async () => {
  const verify = (s) => s.call('GET', '/api/identity/verify?app=portal-app', {
    headers: { Accept: 'text/html', 'X-Forwarded-Proto': 'https', 'X-Forwarded-Host': CRANE_DOMAIN, 'X-Forwarded-Uri': '/portal-app' },
  });
  for (const r of [
    await verify(off),
    await off.call('GET', '/login?redirect=%2Fportal-app', { headers: { Accept: 'text/html' } }),
    await off.call('GET', '/launch?redirect=%2Fportal-app', { headers: { Accept: 'text/html' } }),
  ]) {
    assert.ok(r.status === 302 || r.status === 200, `status ${r.status}`);
    assert.equal(fa(r), null, 'an unlicensed sign-in hop names frame-ancestors');
  }
  const login = await off.call('GET', '/login?redirect=%2Fportal-app', { headers: { Accept: 'text/html' } });
  assert.equal(login.res.headers.get('x-frame-options'), 'SAMEORIGIN');
  assert.equal(login.res.headers.get('location'), '/launch?redirect=%2Fportal-app', 'full-page sign-in still forwards');
  const v = await verify(off);
  assert.equal(v.status, 302);
  assert.equal(new URL(v.res.headers.get('location')).pathname, '/login');

  const lv = await verify(on);
  assert.equal(lv.res.headers.get('x-frame-options'), null);
  assert.equal(fa(lv), `${SAME_SITE} ${PORTAL}`);
  const ll = await on.call('GET', '/login?redirect=%2Fportal-app', { headers: { Accept: 'text/html' } });
  assert.equal(ll.res.headers.get('x-frame-options'), null);
  assert.equal(fa(ll), `${SAME_SITE} ${PORTAL}`);
});
