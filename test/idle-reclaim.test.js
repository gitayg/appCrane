import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import express from 'express';

// Idle reclaim: the inactive_days rule of the env sleeper, on by default.
// Visits only: the clock runs from the last request through the app's URL
// (only a visit restarts it; deploys and wakes do not);
// blocked envs are never stopped; the last visitor is captured on the real
// forward_auth -> noteRequest -> flushActivity path and shown by the sleep and
// least-used APIs. Docker is a recorded fake, as in env-sleep.test.js.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-idle-reclaim-'));
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.CRANE_DOMAIN = 'crane.test.local';
process.env.LOG_LEVEL = 'error';

const { initDb, getDb } = await import('../server/db.js');
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
initDb();
const db = getDb();

const policy = await import('../server/services/sleepPolicy.js');
const activity = await import('../server/services/envActivity.js');
const sleeper = await import('../server/services/envSleeper.js');
const wake = await import('../server/services/envWake.js');
const { sleepRow } = await import('../server/services/envSleepState.js');

const MIN = 60_000, DAY = 24 * 60 * MIN;
const T0 = Date.parse('2026-11-16T09:00:00Z');
const sql = (ms) => new Date(ms).toISOString().slice(0, 19).replace('T', ' ');

function mkUser(name, role = 'user') {
  const key = generateApiKey('dhk_user');
  const id = Number(db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES (?,?,?,?,1,'human')")
    .run(name, `${name}@t.test`, role, hashApiKey(key)).lastInsertRowid);
  return { id, key, role, name, email: `${name}@t.test` };
}
let slot = 500;
function mkApp(slug, { authMode = 'authenticated', deployedAt = T0 - 30 * DAY, extra = {} } = {}) {
  const id = Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type,auth_mode) VALUES (?,?,?,'managed',?)")
    .run(slug, slug, ++slot, authMode).lastInsertRowid);
  for (const [k, v] of Object.entries(extra)) db.prepare(`UPDATE apps SET ${k} = ? WHERE id = ?`).run(v, id);
  for (const env of ['sandbox', 'production']) {
    db.prepare("INSERT INTO deployments (app_id, env, status, started_at, finished_at) VALUES (?, ?, 'live', ?, ?)")
      .run(id, env, sql(deployedAt), sql(deployedAt));
  }
  return db.prepare('SELECT * FROM apps WHERE id = ?').get(id);
}

const calls = [];
const running = new Map();
wake._setWakeDepsForTests({
  verifyTrust: async () => {},
  docker: async (args) => {
    calls.push(args.join(' '));
    if (args[0] === 'stop') running.set(args[1], 'exited');
    if (args[0] === 'start') running.set(args[1], 'running');
    return '';
  },
  probe: async () => true,
  admit: async () => {},
  invalidate: async () => {},
  recoverSoon: async () => {},
  sleep: async () => {},
});
const listContainers = async () => running;
// Caddy is faked too (no request open), so no pass waits on its admin API.
const run = (now) => sleeper.runSleeper({ now: () => now, listContainers, processStart: 0, inFlight: async () => new Map() });
const up = (app) => { for (const e of ['sandbox', 'production']) running.set(`appcrane-${app.slug}-${e}`, 'running'); };
const stops = (name) => calls.filter(c => c === `stop ${name}`).length;

after(async () => {
  const { stopHealthChecker } = await import('../server/services/healthChecker.js');
  stopHealthChecker();
});

// ── default and clock ───────────────────────────────────────────────────────

test('a fresh install stops apps after 7 days without visitors by default', () => {
  assert.equal(policy.getPlatformPolicy(db).inactive_days, 7);
  const app = mkApp('fresh-default');
  assert.equal(policy.effectivePolicy(db, app.id).inactive_days, 7);
  assert.equal(policy.sleepEnabledAnywhere(db), true, 'the Caddy wake header gate is off with the default on');
});

test('visits only: a deploy older than the last visit does not matter, and the clock runs from that visit', async () => {
  const app = mkApp('visit-clock', { deployedAt: T0 - 30 * DAY });
  up(app);
  activity.ensureTracking(db, app.id, 'production', T0 - 30 * DAY);
  activity.noteRequest(app.id, 'production', null, T0 - 2 * DAY);
  activity.flushActivity(db, T0);
  const name = `appcrane-${app.slug}-production`;
  const d1 = sleeper.decide(db, app, 'production', T0 + 5 * DAY - MIN, { processStart: 0 });
  assert.equal(d1.action, 'none', `stopped ${JSON.stringify(d1)} 7 days after the deploy but under 7 days after the last visit`);
  const d2 = sleeper.decide(db, app, 'production', T0 + 5 * DAY, { processStart: 0 });
  assert.equal(d2.action, 'sleep');
  assert.equal(d2.reason, 'inactive');
  assert.equal(d2.why, '7 days without visitors');
  const f = sleeper.inactivityForecast(db, app, 'production');
  assert.equal(f.sleeps_at, T0 + 5 * DAY, 'the forecast and decide() read different clocks');
  await run(T0 + 5 * DAY);
  assert.equal(stops(name), 1);
});

test('a visit restarts the clock', async () => {
  const app = mkApp('visit-resets');
  up(app);
  activity.ensureTracking(db, app.id, 'production', T0 - 30 * DAY);
  activity.noteRequest(app.id, 'production', null, T0 - 6 * DAY);
  activity.flushActivity(db, T0);
  assert.equal(sleeper.decide(db, app, 'production', T0 + DAY + MIN, { processStart: 0 }).action, 'sleep');
  activity.noteRequest(app.id, 'production', null, T0 + DAY);
  assert.equal(sleeper.decide(db, app, 'production', T0 + DAY + MIN, { processStart: 0 }).action, 'none', 'a visit did not restart the clock');
  assert.equal(sleeper.decide(db, app, 'production', T0 + 8 * DAY - MIN, { processStart: 0 }).action, 'none');
  assert.equal(sleeper.decide(db, app, 'production', T0 + 8 * DAY, { processStart: 0 }).action, 'sleep');
});

test('a deploy does not restart the clock: weeks without visitors stops even a fresh deploy', () => {
  const app = mkApp('fresh-deploy', { deployedAt: T0 - 30 * DAY });
  activity.ensureTracking(db, app.id, 'production', T0 - 30 * DAY);
  assert.equal(sleeper.decide(db, app, 'production', T0, { processStart: 0 }).action, 'sleep');
  db.prepare("INSERT INTO deployments (app_id, env, status, started_at, finished_at) VALUES (?, 'production', 'live', ?, ?)")
    .run(app.id, sql(T0), sql(T0));
  assert.equal(sleeper.decide(db, app, 'production', T0 + MIN, { processStart: 0 }).action, 'sleep', 'a deploy restarted the visit clock');
});

test('blocked envs are never stopped; without the visits log their visits read "unknown"', async () => {
  const { lastVisitOf } = await import('../server/services/lastVisit.js');
  const headless = mkApp('blk-headless', { authMode: 'headless' });
  const bypass = mkApp('blk-bypass', { extra: { auth_bypass_paths: JSON.stringify(['/hook']) } });
  const domain = mkApp('blk-domain', { extra: { domain: 'blk.example.test' } });
  const cron = mkApp('blk-cron');
  db.prepare("INSERT INTO app_cron_jobs (app_id, env, name, schedule, command, enabled) VALUES (?, 'production', 'n', '* * * * *', 'true', 1)").run(cron.id);
  const blocked = [[headless, 'sandbox'], [headless, 'production'], [bypass, 'sandbox'], [bypass, 'production'], [domain, 'production'], [cron, 'production']];
  for (const a of [headless, bypass, domain, cron]) up(a);
  await run(T0);
  await run(T0 + 400 * DAY);
  for (const [a, env] of blocked) {
    assert.equal(stops(`appcrane-${a.slug}-${env}`), 0, `${a.slug} ${env} was stopped although AppCrane cannot see its visits`);
    assert.equal(sleeper.decide(db, a, env, T0 + 400 * DAY, { processStart: 0 }).action, 'none');
    // Cron blocks the stop but hides no request: its visits are known.
    assert.equal(lastVisitOf(db, a, env).visits_unknown, a !== cron, `${a.slug} ${env} visits_unknown is wrong`);
  }
  assert.equal(stops(`appcrane-${domain.slug}-sandbox`), 1, 'the custom domain blocks production only; its sandbox is reclaimed');
});

// ── last visitor on the real forward_auth path, and the APIs ────────────────

const identityRoutes = (await import('../server/routes/identity.js')).default;
const appsRoutes = (await import('../server/routes/apps.js')).default;
const sleepRoutes = (await import('../server/routes/sleep.js')).default;
const usageRoutes = (await import('../server/routes/usage.js')).default;
const { errorHandler } = await import('../server/utils/errors.js');
const api = express();
api.use(express.json());
api.use('/api/identity', identityRoutes);
api.use('/api/apps', appsRoutes);
api.use('/api', sleepRoutes);
api.use('/api', usageRoutes);
api.use(errorHandler);
const server = await new Promise(r => { const s = api.listen(0, '127.0.0.1', () => r(s)); });
const BASE = `http://127.0.0.1:${server.address().port}`;
after(() => { server.closeAllConnections?.(); server.close(); });

async function call(as, method, path, body, headers = {}) {
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers: { 'Content-Type': 'application/json', ...(as ? { 'X-API-Key': as.key } : {}), ...headers },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  const text = await res.text();
  let json; try { json = JSON.parse(text); } catch { json = text; }
  return { status: res.status, body: json };
}

const admin = mkUser('ir-admin', 'platform_admin');
const owner = mkUser('ir-owner');
const member = mkUser('ir-member');
const visited = mkApp('ir-visited');
for (const [u, r] of [[owner, 'owner'], [member, 'user']]) {
  db.prepare('INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,?)').run(visited.id, u.id, r);
}
const visit = (as) => call(as, 'GET', `/api/identity/verify?app=${visited.slug}&prefix=/${visited.slug}-sandbox`, undefined,
  { 'X-Forwarded-Uri': `/${visited.slug}-sandbox/`, 'X-Forwarded-Method': 'GET' });

test('the last visitor is captured per env on the forward_auth path and persisted by the flush', async () => {
  activity._resetActivityForTests();
  assert.equal((await visit(member)).status, 200);
  assert.equal(activity.activityOf(db, visited.id, 'sandbox').lastUserId, member.id, 'the pending visit lost its user');
  activity.flushActivity(db);
  let row = db.prepare("SELECT last_request_at, last_user_id FROM env_activity_last WHERE app_id = ? AND env = 'sandbox'").get(visited.id);
  assert.equal(row.last_user_id, member.id, 'the flush did not write the last visitor');
  assert.ok(row.last_request_at);
  await new Promise(r => setTimeout(r, 1100)); // stored to the second
  assert.equal((await visit(owner)).status, 200);
  activity.flushActivity(db);
  row = db.prepare("SELECT last_user_id FROM env_activity_last WHERE app_id = ? AND env = 'sandbox'").get(visited.id);
  assert.equal(row.last_user_id, owner.id, 'a newer visit did not replace the last visitor');
  assert.equal(db.prepare("SELECT last_user_id FROM env_activity_last WHERE app_id = ? AND env = 'production'").get(visited.id), undefined,
    'a sandbox visit was recorded for production');
});

test('GET /api/apps/:slug/sleep: last visit and visitor for the owner, a member is refused, no visitor when aggregates_only', async () => {
  const path = `/api/apps/${visited.slug}/sleep`;
  const o = await call(owner, 'GET', path);
  assert.equal(o.status, 200, JSON.stringify(o.body));
  const sb = o.body.envs.sandbox;
  assert.ok(sb.last_visit_at, 'no last visit');
  assert.equal(sb.last_visitor?.email, owner.email, JSON.stringify(sb));
  assert.equal(sb.last_visitor_hidden, null);
  assert.equal(sb.visits_unknown, false);
  assert.equal(o.body.envs.production.last_visit_at, null);

  const m = await call(member, 'GET', path);
  assert.equal(m.status, 403);
  assert.equal(m.body.error.code, 'OWNER_ONLY');
  assert.equal(m.body.envs, undefined);
  assert.ok(!JSON.stringify(m.body).includes(owner.email), 'an e-mail reached a member');
  const { lastVisitOf } = await import('../server/services/lastVisit.js');
  const hidden = lastVisitOf(db, visited, 'sandbox', { showVisitor: false });
  assert.equal(hidden.last_visit_at, sb.last_visit_at);
  assert.equal(hidden.last_visitor, null);
  assert.equal(hidden.last_visitor_hidden, 'role');

  const { setAggregatesOnly } = await import('../server/services/usageAnalytics.js');
  setAggregatesOnly(db, visited.id, true, owner.id);
  try {
    const h = await call(owner, 'GET', path);
    assert.equal(h.body.envs.sandbox.last_visitor, null);
    assert.equal(h.body.envs.sandbox.last_visitor_hidden, 'aggregates_only');
    const p = await call(admin, 'GET', '/api/usage/apps');
    const row = p.body.apps.find(a => a.slug === visited.slug);
    assert.ok(!JSON.stringify(row).includes(owner.email), 'the platform view named a visitor of an aggregates_only app');
  } finally {
    setAggregatesOnly(db, visited.id, false, owner.id);
  }
  assert.equal((await call(mkUser('ir-outsider'), 'GET', path)).status, 403);
});

test('GET /api/usage/apps (platform admin) lists each live env\'s last visit and visitor', async () => {
  assert.equal((await call(owner, 'GET', '/api/usage/apps')).status, 403);
  const r = await call(admin, 'GET', '/api/usage/apps');
  assert.equal(r.status, 200);
  const sb = r.body.apps.find(a => a.slug === visited.slug).envs.find(e => e.env === 'sandbox');
  assert.ok(sb.last_visit_at);
  assert.equal(sb.last_visitor?.email, owner.email);
  const headless = r.body.apps.find(a => a.slug === 'blk-headless').envs.find(e => e.env === 'production');
  assert.equal(headless.visits_unknown, true);
});

test('a stopped env shows the note on the sleep card and in the app list', async () => {
  running.set(`appcrane-${visited.slug}-production`, 'running');
  const r = await wake.sleepEnv(visited, 'production', 'inactive', { inactive_days: 7 });
  assert.equal(r.ok, true);
  const expected = `Stopped after 7 days without visitors on ${r.slept_at.slice(0, 10)}. It starts again on the next visit.`;
  assert.equal((await call(member, 'GET', `/api/apps/${visited.slug}/sleep`)).status, 403);
  const s = await call(owner, 'GET', `/api/apps/${visited.slug}/sleep`);
  assert.equal(s.body.envs.production.note, expected);
  assert.equal(s.body.envs.sandbox.note, null);
  const list = await call(owner, 'GET', '/api/apps');
  const row = list.body.apps.find(a => a.slug === visited.slug);
  assert.equal(row.production.health.status, 'sleeping');
  assert.equal(row.production.health.note, expected);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM email_queue WHERE app_id = ?").get(visited.id).n, 0, 'idle reclaim sent an e-mail');
  await wake.wakeEnv(visited, 'production', { reason: 'request' });
  const after = await call(owner, 'GET', `/api/apps/${visited.slug}/sleep`);
  assert.equal(after.body.envs.production.note, null, 'the note outlived the wake');
});

test('platform admins set N (0 = off); an app still overrides it', async () => {
  const r = await call(admin, 'PUT', '/api/sleep/defaults', { inactive_days: 0 });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.defaults.inactive_days, 0);
  const app = mkApp('ir-off');
  activity.ensureTracking(db, app.id, 'production', T0 - 30 * DAY);
  assert.deepEqual(sleeper.decide(db, app, 'production', T0, { processStart: 0 }), { action: 'none', why: 'off' });
  policy.setAppPolicy(db, app.id, { inactive_days: 14 }, null);
  assert.equal(sleeper.decide(db, app, 'production', T0, { processStart: 0 }).why, '14 days without visitors');
  await call(admin, 'PUT', '/api/sleep/defaults', { inactive_days: 7 });
});
