import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import http from 'http';
import crypto from 'crypto';
import express from 'express';

// App analytics on an injected clock: what a beacon may say (hostile input),
// which app and environment it counts for on each way an app is served, who may
// report for an app that needs sign-in, the daily caps, p75 from the buckets,
// retention, who may read the numbers, "Counts only", and that a beacon is
// never a visit for Idle reclaim.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-analytics-'));
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.CRANE_DOMAIN = 'crane.example.test';
process.env.CADDY_VISITS_LOG_FILE = join(process.env.DATA_DIR, 'visits.log');
process.env.LOG_LEVEL = 'error';

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { hashApiKey } = await import('../server/services/encryption.js');
const activity = await import('../server/services/envActivity.js');
const { setAggregatesOnly } = await import('../server/services/usageAnalytics.js');
const { bucketOf, summarize, EDGES, VITALS, METRICS } = await import('../server/services/appAnalytics/vitals.js');
const { normalizeBeacon, normalizePath, normalizeReferrer, OTHER } = await import('../server/services/appAnalytics/normalize.js');
const collect = await import('../server/services/appAnalytics/collect.js');
const { appAnalytics } = await import('../server/services/appAnalytics/report.js');
const { default: ingest, LIMITS } = await import('../server/routes/appAnalyticsIngest.js');
const { default: readRoutes } = await import('../server/routes/appAnalytics.js');
const { errorHandler } = await import('../server/utils/errors.js');
const { callTool } = await import('../server/services/mcpTools.js');
const { validateDistConsistency } = await import('../server/services/distValidator.js');
const { generateCaddyfile, setAccessLogDirCheck } = await import('../server/services/caddy.js');

const DAY = 86_400_000;
const PLATFORM = 'crane.example.test';
const sha = (v) => crypto.createHash('sha256').update(v).digest('hex');

let slot = 700;
function mkApp(slug, { authMode = 'authenticated', domain = null, cda = 0, bypass = null } = {}) {
  const id = Number(db.prepare(`INSERT INTO apps (name,slug,slot,source_type,auth_mode,domain,custom_domain_auth,auth_bypass_paths)
    VALUES (?,?,?,'managed',?,?,?,?)`).run(slug, slug, ++slot, authMode, domain, cda, bypass && JSON.stringify(bypass)).lastInsertRowid);
  for (const env of ['sandbox', 'production']) db.prepare("INSERT INTO deployments (app_id, env, status) VALUES (?, ?, 'live')").run(id, env);
  return db.prepare('SELECT * FROM apps WHERE id = ?').get(id);
}
function mkUser(name, role = 'user') {
  const id = Number(db.prepare('INSERT INTO users (name,email,role,active,api_key_hash) VALUES (?,?,?,1,?)').run(name, `${name}@t.test`, role, hashApiKey(`dhk_user_${name}`)).lastInsertRowid);
  db.prepare("INSERT INTO identity_sessions (user_id, token_hash, expires_at) VALUES (?, ?, datetime('now','+1 day'))").run(id, sha(`plat-${name}`));
  return { id, name, key: `dhk_user_${name}`, cookie: `cc_token=plat-${name}`, row: () => db.prepare('SELECT * FROM users WHERE id = ?').get(id) };
}
const appSession = (u, app, env) => {
  const token = `app-${u.name}-${app.slug}-${env}`;
  db.prepare(`INSERT INTO identity_sessions (user_id, token_hash, app_id, expires_at, scope, app_env, parent_token_hash)
    VALUES (?, ?, ?, datetime('now','+1 day'), 'app', ?, ?)`).run(u.id, sha(token), app.id, env, sha(`plat-${u.name}`));
  return `__Host-cc_app=${token}`;
};
const grant = (app, u, r) => db.prepare('INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,?)').run(app.id, u.id, r);

const open = mkApp('openapp', { authMode: 'headless' });
const open2 = mkApp('openapp2', { authMode: 'headless' });
const closed = mkApp('closed', { bypass: ['/public'] });
const domainOpen = mkApp('domopen', { domain: 'www.open-app.test' });
const domainAuth = mkApp('domauth', { domain: 'auth-app.test', cda: 1 });
const OWNER = mkUser('owner'), ADMIN = mkUser('appadmin'), MEMBER = mkUser('member'), STRANGER = mkUser('stranger');
const ROOT = mkUser('root', 'platform_admin');
grant(closed, OWNER, 'owner'); grant(closed, ADMIN, 'admin'); grant(closed, MEMBER, 'user');

const web = express();
web.set('trust proxy', 'loopback');
web.use('/__appcrane', ingest);
web.use(express.json());
web.use('/api', readRoutes);
web.use(errorHandler);
const server = await new Promise((r) => { const s = web.listen(0, '127.0.0.1', () => r(s)); });
after(() => { server.closeAllConnections?.(); server.close(); collect._resetAnalyticsForTests(); });

let ip = 0;
function request(path, { method = 'GET', host = PLATFORM, headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port: server.address().port, path, method, headers: { Host: host, ...headers } }, (res) => {
      let text = ''; res.on('data', (c) => { text += c; }); res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text }));
    });
    r.on('error', reject);
    r.end(body);
  });
}
const post = (beacon, { host = PLATFORM, cookie, headers = {}, raw } = {}) => request('/__appcrane/analytics', {
  method: 'POST', host,
  headers: {
    Origin: `https://${host}`, 'Sec-Fetch-Site': 'same-origin', 'Content-Type': 'text/plain;charset=UTF-8',
    'X-Forwarded-For': `10.0.${ip >> 8}.${ip++ & 255}`, 'User-Agent': 'Mozilla/5.0 Firefox/140.0', ...(cookie && { Cookie: cookie }), ...headers,
  },
  body: raw ?? JSON.stringify(beacon),
});
const view = (p, extra = {}) => ({ v: 1, t: 'view', p, d: 'desktop', ...extra });
const wipe = () => {
  collect._resetAnalyticsForTests();
  for (const t of ['daily', 'dims', 'vitals']) db.prepare(`DELETE FROM app_analytics_${t}`).run();
};
const views = (app, env = 'production') => appAnalytics(db, app, { env, days: 7 }).summary.views;
const allViews = () => { collect.flushAnalytics(db); return db.prepare('SELECT COALESCE(SUM(views), 0) AS n FROM app_analytics_daily').get().n; };
beforeEach(wipe);

// ── input ───────────────────────────────────────────────────────────────────

test('a path is stored without query, hash or mount, with e-mails, tokens and ids masked', () => {
  const cases = [
    ['/openapp/a/b?token=x#h', '/a/b'], ['/openapp', '/'], ['/openapp/', '/'], ['/OpenApp/x/', '/x'], ['/openapp-two/x', '/openapp-two/x'],
    ['/caf%C3%A9', '/café'], ['/bad%zz', '/bad%zz'], ['/a;jsessionid=1', '/a'],
    ['/u/jo%40ex.com/edit', '/u/[email]/edit'], ['/reset/3f2a9c71b04e4d55a1', '/reset/[id]'],
    ['/o/123e4567-e89b-12d3-a456-426614174000', '/o/[id]'], ['/o/1234', '/o/1234'],
    ['/blog/how-we-shipped-release-2026-in-3-days', '/blog/how-we-shipped-release-2026-in-3-days'],
    [`/${'x/'.repeat(150)}`, OTHER],
  ];
  for (const [raw, want] of cases) assert.equal(normalizePath(raw, '/openapp'), want, raw);
  for (const bad of ['', 'x', 'https://e.test/x', '/a%0Ab', '/a\u202Eb', '/a\u0000', null, 5, {}, ['/a']]) assert.equal(normalizePath(bad), null, JSON.stringify(bad));
});

test('a referrer is a host and nothing else', () => {
  assert.equal(normalizeReferrer('WWW.Example.com'), 'example.com');
  assert.equal(normalizeReferrer(''), '(direct)');
  assert.equal(normalizeReferrer(undefined), undefined);
  for (const bad of ['a b', 'x/y', 'https://x.test', '<img>', 'a:1', 'a..b', 'x'.repeat(254), 5, {}]) assert.equal(normalizeReferrer(bad), null, String(bad));
});

test('anything but the two closed shapes is refused', () => {
  assert.ok(normalizeBeacon(view('/a')));
  for (const b of [null, [], 'x', {}, { ...view('/a'), v: 2 }, { ...view('/a'), t: 'x' }, { ...view('/a'), d: 'fridge' }, { ...view('/a'), d: '__proto__' }, view('/a', { r: '<b>' })]) {
    assert.equal(normalizeBeacon(b), null, JSON.stringify(b));
  }
  const vit = (m) => normalizeBeacon({ v: 1, t: 'vitals', p: '/', d: 'mobile', m });
  assert.deepEqual(vit({ LCP: 2500, INP: 60_001, CLS: -1, FCP: '12', TTFB: null, constructor: 5 }).buckets, [['LCP', 2500]], 'an implausible value is dropped, the rest kept');
  for (const m of [{}, { LCP: 1e9 }, { LCP: NaN }, { evil: 1 }, null, [1]]) assert.equal(vit(m), null);
});

test('hostile requests get a bare status, are never echoed and count nothing', async () => {
  const xss = '<script>alert(1)</script>';
  const cases = [
    [400, { raw: xss }], [400, { raw: '' }], [400, { raw: 'null' }], [400, { raw: '[]' }], [400, { raw: '{"p":5}' }],
    [400, { raw: JSON.stringify(view('/openapp/', { d: xss })) }],
    [413, { raw: JSON.stringify(view('/openapp/' + 'a'.repeat(3000))) }],
    [415, { raw: 'x', headers: { 'Content-Encoding': 'gzip' } }],
    [403, { raw: JSON.stringify(view('/openapp/')), headers: { 'Sec-Fetch-Site': 'cross-site', Origin: 'https://evil.test' } }],
    [403, { raw: JSON.stringify(view('/openapp/')), headers: { 'Sec-Fetch-Site': 'same-site' } }],
    [403, { raw: JSON.stringify(view('/openapp/')), headers: { Origin: 'null' } }],
    [204, { raw: JSON.stringify(view('/nosuchapp/')) }],
    [204, { raw: JSON.stringify(view('/openapp/')), headers: { 'User-Agent': 'Googlebot/2.1' } }],
  ];
  for (const [status, o] of cases) {
    const r = await post(null, o);
    assert.equal(r.status, status, `${String(o.raw).slice(0, 60)} ${JSON.stringify(o.headers || {})}`);
    assert.equal(r.text, '');
    assert.equal(r.headers['access-control-allow-origin'], undefined);
  }
  assert.equal(allViews(), 0);
});

test('one address is rate-limited, and so is one app across addresses', async () => {
  const from = { headers: { 'X-Forwarded-For': '192.0.2.7' } };
  const codes = [];
  for (let i = 0; i < LIMITS.perIp.max + 5; i++) codes.push((await post(view('/nosuchapp/'), from)).status);
  assert.deepEqual([codes.filter((c) => c === 204).length, codes.filter((c) => c === 429).length], [LIMITS.perIp.max, 5]);
  assert.equal((await post(view('/openapp/'))).status, 204, 'another address is not affected');
  let ok = 0, over = 0;
  for (let i = 0; i < LIMITS.perApp.max + 3; i++) (await post(view('/openapp2-sandbox/'))).status === 204 ? ok++ : over++;
  assert.deepEqual([ok, over], [LIMITS.perApp.max, 3]);
  assert.equal(views(open2, 'sandbox'), LIMITS.perApp.max);
});

// ── which app ───────────────────────────────────────────────────────────────

test('/<slug> mounts: the page path names the app and environment, and a Referer that disagrees is dropped', async () => {
  await post(view('/openapp/a'), { headers: { Referer: `https://${PLATFORM}/openapp/a` } });
  await post(view('/openapp-sandbox/b'));
  await post(view('/openapp/c'), { headers: { Referer: `https://${PLATFORM}/openapp2/` } });
  await post(view('/openapp/d'), { headers: { Referer: `https://${PLATFORM}/openapp-sandbox/` } });
  assert.deepEqual(appAnalytics(db, open, { env: 'production', days: 7 }).pages, [{ value: '/a', views: 1 }]);
  assert.deepEqual(appAnalytics(db, open, { env: 'sandbox', days: 7 }).pages, [{ value: '/b', views: 1 }]);
  assert.equal(views(open2), 0);
});

test('own hosts and custom domains: the Host alone decides, whatever the page path says', async () => {
  db.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('app_isolation_domain', 'apps.example.test')").run();
  try {
    await post(view('/openapp2/x'), { host: 'openapp.apps.example.test' });
    await post(view('/openapp-sandbox/x'), { host: 'openapp-sandbox.apps.example.test' });
    await post(view('/openapp/x'), { host: 'www.open-app.test' });
    assert.equal((await post(view('/openapp/x'), { host: 'openapp2.apps.example.test', headers: { Origin: 'https://openapp.apps.example.test', 'Sec-Fetch-Site': 'same-site' } })).status, 403, 'another app\'s page');
    assert.deepEqual(appAnalytics(db, open, { env: 'production', days: 7 }).pages, [{ value: '/openapp2/x', views: 1 }]);
    assert.deepEqual(appAnalytics(db, open, { env: 'sandbox', days: 7 }).pages, [{ value: '/x', views: 1 }], 'the app\'s own mount is removed');
    assert.equal(views(domainOpen), 1);
    assert.equal(views(open2), 0);
    await post(view('/openapp/x'));
    assert.equal(allViews(), 3, 'isolated, the platform host serves no app page');
  } finally {
    db.prepare("DELETE FROM settings WHERE key = 'app_isolation_domain'").run();
  }
});

test('an app that needs sign-in counts only visitors who may open it, except on its exempt paths', async () => {
  const at = (n) => assert.equal(views(closed), n);
  await post(view('/closed/')); at(0);
  await post(view('/closed/'), { cookie: 'cc_token=made-up' }); at(0);
  await post(view('/closed/'), { cookie: STRANGER.cookie }); at(0);
  await post(view('/closed/'), { cookie: MEMBER.cookie }); at(1);
  await post(view('/closed/public/page')); at(2);
  await post(view('/public/page')); at(2);

  await post(view('/'), { host: 'auth-app.test' });
  assert.equal(views(domainAuth), 0);
  grant(domainAuth, MEMBER, 'user');
  await post(view('/'), { host: 'auth-app.test', cookie: appSession(MEMBER, closed, 'production') });
  assert.equal(views(domainAuth), 0, 'a session for another app');
  await post(view('/'), { host: 'auth-app.test', cookie: appSession(MEMBER, domainAuth, 'sandbox') });
  assert.equal(views(domainAuth), 0, 'a session for the other environment');
  await post(view('/'), { host: 'auth-app.test', cookie: appSession(MEMBER, domainAuth, 'production') });
  assert.equal(views(domainAuth), 1);
});

test('the script: right variant per host, cacheable, no request data in it', async () => {
  const onPlatform = await request('/__appcrane/analytics.js');
  const onDomain = await request('/__appcrane/analytics.js', { host: 'www.open-app.test' });
  assert.equal(onPlatform.status, 200);
  assert.match(onPlatform.headers['content-type'], /^application\/javascript/);
  assert.match(onPlatform.text, /var SHARED = true;/);
  assert.match(onDomain.text, /var SHARED = false;/);
  assert.equal((await request('/__appcrane/analytics.js', { headers: { 'If-None-Match': onPlatform.headers.etag } })).status, 304);
});

// ── storage ─────────────────────────────────────────────────────────────────

test('distinct pages and referrers per app and day are capped, across restarts too; totals stay exact', () => {
  const now = Date.parse('2026-11-20T10:00:00Z');
  const rec = (i) => collect.recordBeacon(open.id, 'production', { type: 'view', path: `/p${i}`, referrer: `h${i}.test`, device: 'desktop' }, { db, now });
  for (let i = 0; i < 150; i++) rec(i);
  collect.flushAnalytics(db, now);
  collect._resetAnalyticsForTests(); // a restart: what is in use that day comes from the table
  for (let i = 100; i < 400; i++) rec(i);
  collect.flushAnalytics(db, now);
  const n = (dim) => db.prepare('SELECT COUNT(*) AS n, SUM(views) AS v FROM app_analytics_dims WHERE app_id = ? AND dim = ?').get(open.id, dim);
  assert.deepEqual(n('page'), { n: collect.CAPS.page + 1, v: 450 });
  assert.deepEqual(n('referrer'), { n: collect.CAPS.referrer + 1, v: 450 });
  collect.recordBeacon(open2.id, 'production', { type: 'view', path: '/p399', device: 'desktop' }, { db, now });
  collect.flushAnalytics(db, now);
  assert.equal(db.prepare('SELECT value FROM app_analytics_dims WHERE app_id = ? AND dim = ?').get(open2.id, 'page').value, '/p399', 'another app has its own cap');
});

test('no write per beacon: a thousand views are one row per counter', () => {
  const now = Date.parse('2026-11-20T10:00:00Z');
  const changes = () => db.prepare('SELECT total_changes() AS n').get().n;
  collect.flushAnalytics(db, now);
  const before = changes();
  for (let i = 0; i < 1000; i++) collect.recordBeacon(open.id, 'production', { type: 'view', path: '/', referrer: '(direct)', device: 'mobile', firstToday: i < 3 }, { db, now });
  assert.equal(changes(), before);
  collect.flushAnalytics(db, now);
  assert.equal(changes() - before, 4);
  assert.deepEqual(db.prepare('SELECT views, visitors FROM app_analytics_daily WHERE app_id = ?').get(open.id), { views: 1000, visitors: 3 });
});

test('a deleted app takes its numbers with it, and a beacon counted just before does not lose the others', () => {
  const gone = mkApp('gone', { authMode: 'headless' });
  const v = { type: 'view', path: '/', device: 'desktop' };
  collect.recordBeacon(gone.id, 'production', v);
  collect.flushAnalytics(db);
  collect.recordBeacon(gone.id, 'production', v);
  collect.recordBeacon(open.id, 'production', v);
  db.prepare('DELETE FROM deployments WHERE app_id = ?').run(gone.id);
  db.prepare('DELETE FROM apps WHERE id = ?').run(gone.id);
  collect.flushAnalytics(db);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM app_analytics_dims WHERE app_id = ?').get(gone.id).n, 0);
  assert.equal(views(open), 1);
});

test('retention: 90 days by default, today included; a setting outside 7 to 400 is ignored', () => {
  const now = Date.parse('2026-11-20T10:00:00Z');
  const v = { type: 'view', path: '/', device: 'desktop' }, m = { type: 'vitals', device: 'desktop', buckets: [['LCP', 1000]] };
  for (const back of [0, 89, 90, 200]) for (const b of [v, m]) collect.recordBeacon(open.id, 'production', b, { db, now: now - back * DAY });
  collect.flushAnalytics(db, now);
  collect.pruneAnalytics(db, now);
  for (const t of ['daily', 'dims', 'vitals']) {
    assert.deepEqual(db.prepare(`SELECT DISTINCT day FROM app_analytics_${t} ORDER BY day`).all().map((r) => r.day), ['2026-08-23', '2026-11-20'], t);
  }
  assert.equal(appAnalytics(db, open, { env: 'production', days: 90, now }).summary.views, 2);
  for (const [raw, want] of [['30', 30], ['3', 90], ['9999', 90], ['x', 90]]) {
    process.env.APP_ANALYTICS_RETENTION_DAYS = raw;
    assert.equal(collect.retentionDays(), want, raw);
  }
  delete process.env.APP_ANALYTICS_RETENTION_DAYS;
});

// ── p75 ─────────────────────────────────────────────────────────────────────

test('both published limits of every metric are bucket edges, and edges ascend from 0', () => {
  for (const m of METRICS) {
    assert.ok(EDGES[m].includes(VITALS[m].good) && EDGES[m].includes(VITALS[m].poor), m);
    assert.equal(EDGES[m][0], 0);
    for (let i = 1; i < EDGES[m].length; i++) assert.ok(EDGES[m][i] > EDGES[m][i - 1]);
  }
});

test('p75 lies in the bucket of the true 75th percentile, and its rating equals the true one', () => {
  let seed = 7;
  const rnd = () => (seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648;
  for (const metric of METRICS) {
    for (const scale of [0.3, 0.9, 1.4, 3]) {
      const xs = Array.from({ length: 401 }, () => VITALS[metric].good * scale * (0.2 + 1.5 * rnd() ** 2));
      const s = summarize(metric, xs.map((v) => ({ le: bucketOf(metric, v), n: 1 })));
      const truth = [...xs].sort((a, b) => a - b)[Math.ceil(401 * 0.75) - 1];
      assert.equal(bucketOf(metric, s.p75), bucketOf(metric, truth), `${metric} x${scale}: ${s.p75} vs ${truth}`);
      assert.equal(s.rating, truth <= VITALS[metric].good ? 'good' : truth <= VITALS[metric].poor ? 'needs-improvement' : 'poor');
      assert.equal(s.counts.good, xs.filter((v) => v <= VITALS[metric].good).length);
      assert.equal(s.counts.poor, xs.filter((v) => v > VITALS[metric].poor).length);
    }
  }
});

test('p75 by hand: 4 of 8 in (2000, 2250], and the limits themselves', () => {
  const s = summarize('LCP', [{ le: 1000, n: 4 }, { le: 2250, n: 4 }]);
  assert.deepEqual(s, { p75: 2125, rating: 'good', samples: 8, counts: { good: 8, needs_improvement: 0, poor: 0 } });
  assert.equal(summarize('LCP', [{ le: 2500, n: 1 }]).rating, 'good');
  assert.equal(bucketOf('LCP', 2500), 2500);
  assert.equal(bucketOf('LCP', 2500.1), 2750);
  assert.equal(summarize('CLS', [{ le: 0, n: 9 }]).p75, 0);
  assert.equal(summarize('INP', []), null);
});

// ── readers ─────────────────────────────────────────────────────────────────

const get = (who, qs = '', slug = 'closed') => request(`/api/apps/${slug}/analytics${qs}`, { headers: who ? { 'X-API-Key': who.key } : {} });

test('the numbers are the app owner\'s and platform admins\', over HTTP and MCP', async () => {
  await post(view('/closed/x', { r: 'news.test', n: 1 }), { cookie: MEMBER.cookie });
  await post({ v: 1, t: 'vitals', p: '/closed/x', d: 'mobile', m: { LCP: 4100, CLS: 0 } }, { cookie: MEMBER.cookie });
  assert.equal((await get(null)).status, 401);
  for (const who of [ADMIN, MEMBER, STRANGER]) {
    assert.ok([403, 404].includes((await get(who)).status), who.name);
    await assert.rejects(() => callTool(who.row(), 'appcrane_app_analytics', { slug: 'closed' }), /Forbidden|not found/i, who.name);
  }
  for (const who of [OWNER, ROOT]) {
    const r = await get(who, '?env=production&days=7');
    assert.equal(r.status, 200);
    const j = JSON.parse(r.text);
    assert.deepEqual(j.summary, { views: 1, visitors_per_day: 1 });
    assert.deepEqual([j.pages, j.referrers, j.devices], [[{ value: '/x', views: 1 }], [{ value: 'news.test', views: 1 }], [{ value: 'desktop', views: 1 }]]);
    assert.equal(j.daily.length, 7);
    const lcp = j.vitals.find((v) => v.metric === 'LCP');
    assert.equal(lcp.rating, 'poor');
    assert.equal(lcp.by_device.mobile.samples, 1);
    assert.equal(lcp.by_device.desktop, null);
    assert.doesNotMatch(r.text, /member|@t\.test|user_id/i, 'nothing names the visitor');
    const viaMcp = await callTool(who.row(), 'appcrane_app_analytics', { slug: 'closed', days: 7 });
    assert.match(JSON.stringify(viaMcp), /news\.test/);
  }
  for (const qs of ['?days=8', '?days=7&days=30', '?env=staging', '?days=90;drop']) assert.equal((await get(OWNER, qs)).status, 400, qs);
});

test('"Counts only" folds pages and referrers seen fewer than five times into (other)', () => {
  const v = (path, n) => { for (let i = 0; i < n; i++) collect.recordBeacon(closed.id, 'production', { type: 'view', path, referrer: 'one.test', device: 'desktop' }); };
  v('/busy', 6); v('/team/jane', 1); v('/team/joe', 2);
  assert.equal(appAnalytics(db, closed, { env: 'production', days: 7 }).pages.length, 3);
  setAggregatesOnly(db, closed.id, true, OWNER.id);
  try {
    const r = appAnalytics(db, closed, { env: 'production', days: 7 });
    assert.equal(r.aggregates_only, true);
    assert.deepEqual(r.pages, [{ value: '/busy', views: 6 }, { value: OTHER, views: 3 }]);
  } finally { setAggregatesOnly(db, closed.id, false, OWNER.id); }
});

test('what is stored has no column a visitor could be named in', () => {
  const cols = ['daily', 'dims', 'vitals'].flatMap((t) => db.prepare(`PRAGMA table_info(app_analytics_${t})`).all().map((c) => c.name));
  assert.deepEqual([...new Set(cols)].sort(), ['app_id', 'day', 'device', 'dim', 'env', 'le', 'metric', 'n', 'value', 'views', 'visitors']);
});

// ── Idle reclaim ────────────────────────────────────────────────────────────

test('a beacon is not a visit: no activity, no app_visits row, no longer session', async () => {
  const session = () => db.prepare('SELECT * FROM identity_sessions WHERE token_hash = ?').get(sha('plat-member'));
  const before = session();
  await post(view('/closed/'), { cookie: MEMBER.cookie });
  await post(view('/openapp/'));
  assert.equal(views(closed), 1);
  activity.flushActivity(db);
  for (const a of [closed, open]) assert.equal(activity.activityOf(db, a.id, 'production').lastRequestAt, null);
  for (const t of ['env_activity_daily', 'env_activity_users', 'app_visits']) assert.equal(db.prepare(`SELECT COUNT(*) AS n FROM ${t}`).get().n, 0, t);
  assert.deepEqual(session(), before);
});

test('Caddyfile: a custom domain without sign-in sends only the analytics path to AppCrane, marked as not a visit', async () => {
  const policy = await import('../server/services/sleepPolicy.js');
  policy.setPlatformPolicy(db, { sandbox_idle_minutes: 0, inactive_days: 7, sandbox_schedule: 'off' }, null);
  setAccessLogDirCheck(() => true);
  const block = (cf, host) => { const s = cf.indexOf(`\n${host} {\n`); return cf.slice(s, cf.indexOf('\n}\n', s)); };
  assert.match(block(generateCaddyfile(), 'www.open-app.test'),
    /\n {4}@appcrane_analytics path \/__appcrane\/analytics \/__appcrane\/analytics\.js\n {4}handle @appcrane_analytics \{\n {8}log_append appcrane_skip 1\n {8}reverse_proxy 127\.0\.0\.1:5001\n {4}\}\n {4}reverse_proxy 127\.0\.0\.1:\d+\n/);
  policy.setPlatformPolicy(db, { sandbox_idle_minutes: 0, inactive_days: 0, sandbox_schedule: 'off' }, null);
  assert.match(block(generateCaddyfile(), 'www.open-app.test'), /\n {4}@appcrane_analytics path \/__appcrane\/analytics \/__appcrane\/analytics\.js\n {4}handle @appcrane_analytics \{\n {8}reverse_proxy 127\.0\.0\.1:5001\n {4}\}\n/);
});

test('a committed dist/ that loads the script is not reported as out of sync', () => {
  const dir = mkdtempSync(join(tmpdir(), 'crane-analytics-dist-'));
  mkdirSync(join(dir, 'dist'));
  writeFileSync(join(dir, 'dist', 'index.html'), '<script defer src="/__appcrane/analytics.js"></script>');
  assert.deepEqual(validateDistConsistency(dir).errors, []);
  writeFileSync(join(dir, 'dist', 'index.html'), '<script src="/assets/gone.js"></script>');
  assert.ok(validateDistConsistency(dir).errors.length);
});
