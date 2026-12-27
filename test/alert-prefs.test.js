import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import express from 'express';

// Per-person alert preferences (migration 332, services/alertPrefs.js): who may
// set what, precedence of a per-app row over the "all my apps" default, the
// recipient filter, real senders honouring it, and GET/PUT /api/me/alert-prefs.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-alert-prefs-'));
after(() => rmSync(process.env.DATA_DIR, { recursive: true, force: true }));
process.env.ENCRYPTION_KEY = 'e'.repeat(64);

const { initDb, getDb } = await import('../server/db.js');
const { hashApiKey } = await import('../server/services/encryption.js');
initDb();
const db = getDb();
const prefs = await import('../server/services/alertPrefs.js');

const mkUser = (name, role = 'user') => Number(db.prepare("INSERT INTO users (name,email,role,active,kind,api_key_hash) VALUES (?,?,?,1,'human',?)")
  .run(name, `${name}@example.com`, role, hashApiKey(`key-${name}`)).lastInsertRowid);
let slot = 700;
const mkApp = (slug) => Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type) VALUES (?,?,?,'managed')").run(slug, slug, slot++).lastInsertRowid);
const grant = (appId, userId, role) => db.prepare('INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,?)').run(appId, userId, role);

const root = mkUser('root', 'platform_admin');
const owner = mkUser('owner');
const appAdmin = mkUser('appadmin');
const member = mkUser('member');
const viewer = mkUser('viewer');
const alpha = mkApp('alpha');
const beta = mkApp('beta');
const gamma = mkApp('gamma');
grant(alpha, owner, 'owner');
grant(beta, owner, 'owner');
grant(alpha, appAdmin, 'admin');
grant(alpha, member, 'user');
grant(alpha, viewer, 'none'); // app_user_roles has no 'viewer' role (CHECK: none|user|admin|owner)

beforeEach(() => db.prepare('DELETE FROM alert_prefs').run());

const status = (fn) => { try { fn(); return 'ok'; } catch (e) { return e.status; } };

test('eligibility: admin sees every app, owner and app admin only theirs, member and viewer none', () => {
  assert.deepEqual(prefs.eligibleApps(db, root).map((a) => a.slug).sort(), ['alpha', 'beta', 'gamma']);
  assert.ok(prefs.eligibleApps(db, root).every((a) => a.role === 'platform_admin'));
  assert.deepEqual(prefs.eligibleApps(db, owner).map((a) => [a.slug, a.role]), [['alpha', 'owner'], ['beta', 'owner']]);
  assert.deepEqual(prefs.eligibleApps(db, appAdmin).map((a) => [a.slug, a.role]), [['alpha', 'admin']]);
  assert.deepEqual(prefs.eligibleApps(db, member), []);
  assert.deepEqual(prefs.eligibleApps(db, viewer), []);
});

test('setPref refuses: server families for non-admins, apps not eligible, bad family or combination', () => {
  assert.equal(status(() => prefs.setPref(db, owner, { appId: null, family: 'server', enabled: false })), 403);
  assert.equal(status(() => prefs.setPref(db, owner, { appId: null, family: 'jobs', enabled: false })), 403);
  assert.equal(status(() => prefs.setPref(db, owner, { appId: gamma, family: 'disk', enabled: false })), 403);
  assert.equal(status(() => prefs.setPref(db, member, { appId: alpha, family: 'disk', enabled: false })), 403);
  assert.equal(status(() => prefs.setPref(db, owner, { appId: alpha, family: 'nope', enabled: false })), 400);
  assert.equal(status(() => prefs.setPref(db, owner, { appId: alpha, family: 'disk', enabled: 'no' })), 400);
  assert.equal(status(() => prefs.setPref(db, owner, { appId: null, family: 'disk', enabled: null })), 400);
  assert.equal(status(() => prefs.setPref(db, root, { appId: alpha, family: 'server', enabled: false })), 400);
  assert.equal(status(() => prefs.setPref(db, root, { appId: null, family: 'jobs', enabled: false })), 'ok');
  assert.equal(status(() => prefs.setPref(db, root, { appId: gamma, family: 'outage', enabled: false })), 'ok');
  assert.equal(status(() => prefs.setPref(db, appAdmin, { appId: alpha, family: 'outage', enabled: false })), 'ok');
});

test('precedence: no rows sends, default row applies, per-app row overrides it, null clears the override', () => {
  assert.equal(prefs.wantsAlert(db, owner, alpha, 'disk'), true);
  prefs.setPref(db, owner, { appId: null, family: 'disk', enabled: false });
  assert.equal(prefs.wantsAlert(db, owner, alpha, 'disk'), false);
  assert.equal(prefs.wantsAlert(db, owner, beta, 'disk'), false);
  prefs.setPref(db, owner, { appId: alpha, family: 'disk', enabled: true });
  assert.equal(prefs.wantsAlert(db, owner, alpha, 'disk'), true);
  assert.equal(prefs.wantsAlert(db, owner, beta, 'disk'), false);
  prefs.setPref(db, owner, { appId: alpha, family: 'disk', enabled: null });
  assert.equal(prefs.wantsAlert(db, owner, alpha, 'disk'), false);
  prefs.setPref(db, owner, { appId: beta, family: 'outage', enabled: false });
  assert.equal(prefs.wantsAlert(db, owner, beta, 'outage'), false);
  assert.equal(prefs.wantsAlert(db, owner, alpha, 'outage'), true);
  assert.equal(prefs.wantsAlert(db, owner, beta, 'capacity'), true);
});

test('getPrefs reflects defaults, per-app overrides, and server scope only for admins', () => {
  prefs.setPref(db, owner, { appId: null, family: 'capacity', enabled: false });
  prefs.setPref(db, owner, { appId: beta, family: 'outage', enabled: false });
  const p = prefs.getPrefs(db, owner);
  assert.deepEqual(p.families.map((f) => [f.key, f.label, f.scope]), [
    ['outage', 'Outages', 'app'], ['disk', 'Disk', 'app'], ['capacity', 'Capacity', 'app'],
    ['app_jobs', 'Scheduled jobs', 'app'], ['app_errors', 'App errors', 'app'],
    ['server', 'Server resources', 'server'], ['jobs', 'Background jobs', 'server'], ['weekly', 'Monday summary', 'person'],
  ]);
  assert.deepEqual(p.defaults, { outage: true, disk: true, capacity: false, app_jobs: true, app_errors: true });
  assert.equal(p.server, null);
  assert.deepEqual(p.person, { weekly: true });
  assert.throws(() => prefs.setPref(db, owner, { appId: alpha, family: 'weekly', enabled: false }), /own mail/);
  assert.deepEqual(p.apps.find((a) => a.slug === 'beta').prefs, { outage: false, disk: null, capacity: null, app_jobs: null, app_errors: null });
  prefs.setPref(db, root, { appId: null, family: 'server', enabled: false });
  assert.deepEqual(prefs.getPrefs(db, root).server, { server: false, jobs: true });
});

test('filterRecipients keeps element shape and order, keeps unknown addresses, matches e-mail case-insensitively', () => {
  prefs.setPref(db, owner, { appId: alpha, family: 'outage', enabled: false });
  assert.deepEqual(prefs.filterRecipients(db, ['stranger@example.com', ' OWNER@Example.com ', 'root@example.com'], alpha, 'outage'),
    ['stranger@example.com', 'root@example.com']);
  const objs = [{ id: root, email: 'root@example.com', name: 'Root' }, { id: owner, email: 'owner@example.com', name: 'Owner' }, { email: 'x@example.com' }];
  assert.deepEqual(prefs.filterRecipients(db, objs, alpha, 'outage'), [objs[0], objs[2]]);
  assert.deepEqual(prefs.filterRecipients(db, [{ email: 'Owner@EXAMPLE.com' }], alpha, 'outage'), []);
  assert.deepEqual(prefs.filterRecipients(db, [owner, root], alpha, 'outage'), [root]);
  assert.deepEqual(prefs.filterRecipients(db, ['owner@example.com'], beta, 'outage'), ['owner@example.com']);
});

// --- real senders ---

const queued = (source) => db.prepare('SELECT app_id, to_email FROM email_queue WHERE source = ? ORDER BY id').all(source)
  .map((r) => `${r.app_id}:${r.to_email}`);

test('container recovery mail skips an owner who turned outages off for that app, not for another app or another person', async () => {
  const cr = await import('../server/services/containerRecovery.js');
  db.prepare("DELETE FROM email_queue WHERE source = 'container-recovery'").run();
  prefs.setPref(db, owner, { appId: alpha, family: 'outage', enabled: false });
  const t = (appId, slug) => ({ app_id: appId, slug, env: 'production', state: 'exited', live_id: appId * 10 });
  await cr.notifyRecovery(db, t(alpha, 'alpha'), 'recovered', { deployment_id: 1 });
  await cr.notifyRecovery(db, t(beta, 'beta'), 'recovered', { deployment_id: 2 });
  assert.deepEqual(queued('container-recovery'), [
    `${alpha}:root@example.com`,
    `${beta}:owner@example.com`, `${beta}:root@example.com`,
  ]);
});

test('paused-cron mail honours a per-app outage override over an "all my apps" default', async () => {
  const guard = await import('../server/services/cronContainerGuard.js');
  guard._resetCronContainerGuardForTests();
  db.prepare("DELETE FROM email_queue WHERE source = ?").run(guard.CRON_MAIL_SOURCE);
  prefs.setPref(db, owner, { appId: null, family: 'outage', enabled: false });
  prefs.setPref(db, owner, { appId: beta, family: 'outage', enabled: true });
  guard.noteContainerDown(db, { app_id: alpha, env: 'production', name: 'nightly' }, { slug: 'alpha' }, 'the container is not running');
  guard.noteContainerDown(db, { app_id: beta, env: 'production', name: 'nightly' }, { slug: 'beta' }, 'the container is not running');
  assert.deepEqual(queued(guard.CRON_MAIL_SOURCE), [
    `${alpha}:appadmin@example.com`,
    `${beta}:owner@example.com`,
  ]);
  guard._resetCronContainerGuardForTests();
});

test('restart-loop mail skips an owner who turned outages off for that app only', async () => {
  const { notifyRestartLoop, RESTART_LOOP_MAIL_SOURCE } = await import('../server/services/emailService.js');
  db.prepare('DELETE FROM email_queue WHERE source = ?').run(RESTART_LOOP_MAIL_SOURCE);
  prefs.setPref(db, owner, { appId: alpha, family: 'outage', enabled: false });
  const args = { db, env: 'production', rule: '3 in 10 minutes', restarts: 3, lastSummary: 'exit 1', lastAt: 'now', nextRestartAt: 'later' };
  assert.deepEqual(await notifyRestartLoop({ ...args, appId: alpha, episode: 'a1' }), []);
  assert.deepEqual(await notifyRestartLoop({ ...args, appId: beta, episode: 'b1' }), ['owner@example.com']);
});

// --- route ---

const { default: router } = await import('../server/routes/alertPrefs.js');
const { errorHandler } = await import('../server/utils/errors.js');
const api = express();
api.use(express.json());
api.use('/api/me/alert-prefs', router);
api.use(errorHandler);
const server = await new Promise((r) => { const s = api.listen(0, '127.0.0.1', () => r(s)); });
after(() => { server.closeAllConnections?.(); server.close(); });
const base = `http://127.0.0.1:${server.address().port}/api/me/alert-prefs`;

async function call(who, method = 'GET', body) {
  const res = await fetch(base, {
    method, headers: { 'X-API-Key': `key-${who}`, ...(body ? { 'Content-Type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  return { status: res.status, json: await res.json().catch(() => null) };
}

test('GET/PUT /api/me/alert-prefs: own settings, saves, 403 and 400 with {error}, 401 without a key', async () => {
  const g = await call('owner');
  assert.equal(g.status, 200);
  assert.deepEqual(g.json.apps.map((a) => a.slug), ['alpha', 'beta']);
  assert.equal(g.json.server, null);

  const p = await call('owner', 'PUT', { app_id: beta, family: 'disk', enabled: false });
  assert.equal(p.status, 200);
  assert.equal(p.json.apps.find((a) => a.slug === 'beta').prefs.disk, false);
  assert.equal(prefs.wantsAlert(db, owner, beta, 'disk'), false);

  const forbidden = await call('owner', 'PUT', { app_id: gamma, family: 'disk', enabled: false });
  assert.equal(forbidden.status, 403);
  assert.match(forbidden.json.error, /apps you own or administer/);
  assert.equal((await call('owner', 'PUT', { app_id: null, family: 'jobs', enabled: false })).status, 403);
  assert.equal((await call('member', 'PUT', { app_id: alpha, family: 'outage', enabled: false })).status, 403);
  const bad = await call('owner', 'PUT', { app_id: alpha, family: 'everything', enabled: false });
  assert.equal(bad.status, 400);
  assert.ok(bad.json.error);

  const adminPut = await call('root', 'PUT', { app_id: null, family: 'jobs', enabled: false });
  assert.equal(adminPut.status, 200);
  assert.deepEqual(adminPut.json.server, { server: true, jobs: false });

  const anon = await fetch(base);
  assert.equal(anon.status, 401);
});
