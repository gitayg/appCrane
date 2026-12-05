import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, readFileSync } from 'fs';
import { tmpdir } from 'os';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';

// Dormant owners (migration 327): an app whose active owners have not acted on
// it for owner_dormant_after_days is dormant; the sweep records it once, mails
// platform admins once, and clears it when an owner acts or a new owner comes.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-owner-dormancy-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'f'.repeat(64);
process.env.LOG_LEVEL = 'error';
process.env.CRANE_DOMAIN = 'crane.test.local';

const logger = (await import('../server/utils/logger.js')).default;
for (const lvl of ['warn', 'info', 'debug']) logger[lvl] = () => {};

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
after(() => { try { rmSync(ROOT, { recursive: true, force: true }); } catch (_) {} });

const { classifyApps, ownershipSummary, ownershipReport } = await import('../server/services/ownership/report.js');
const { checkDormantOwners } = await import('../server/services/ownership/dormancy.js');
const { dormantAfterDays, DORMANT_DAYS } = await import('../server/services/ownership/state.js');
const { SPEC } = await import('../server/routes/protectedSettings.js');

const DAY = 86_400_000;
const NOW = new Date('2030-06-01T12:00:00Z');
const ago = (days, base = NOW) => new Date(base.getTime() - days * DAY).toISOString().slice(0, 19).replace('T', ' ');

let seq = 0;
function mkUser({ role = 'user', kind = 'human', active = 1, lastLogin = null } = {}) {
  const n = ++seq;
  const id = db.prepare('INSERT INTO users (name, username, email, role, active, kind, last_login_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
    .run(`Person ${n}`, `dorm${n}`, `dorm${n}@t.test`, role, active, kind, lastLogin).lastInsertRowid;
  return db.prepare('SELECT * FROM users WHERE id = ?').get(id);
}
// The app and its owner grant are old: only the activity a test adds is recent.
function mkApp(slug, owners, { created = ago(1000), granted = ago(1000) } = {}) {
  const id = db.prepare("INSERT INTO apps (name, slug, slot, source_type, created_at) VALUES (?, ?, ?, 'github', ?)")
    .run(`App ${slug}`, slug, 1000 + (++seq), created).lastInsertRowid;
  for (const u of owners) db.prepare("INSERT INTO app_user_roles (app_id, user_id, app_role) VALUES (?, ?, 'owner')").run(id, u.id);
  db.prepare('UPDATE app_access_changes SET created_at = ? WHERE app_id = ?').run(granted, id);
  return db.prepare('SELECT * FROM apps WHERE id = ?').get(id);
}
const audit = (u, app, at, kind = 'human') => db.prepare('INSERT INTO audit_log (user_id, app_id, action, detail, actor_kind, created_at) VALUES (?, ?, ?, ?, ?, ?)')
  .run(u?.id ?? null, app.id, 'test-action', '{}', kind, at);
const deploy = (u, app, at, env = 'production', status = 'live') => db.prepare('INSERT INTO deployments (app_id, env, status, deployed_by, started_at, finished_at) VALUES (?, ?, ?, ?, ?, ?)')
  .run(app.id, env, status, u?.id ?? null, at, at).lastInsertRowid;
const stateOf = (app, now = NOW) => classifyApps(db, { now }).find((c) => c.app.id === app.id).state;
const dormantMails = () => db.prepare("SELECT * FROM email_queue WHERE source = 'app-owner' AND idempotency_key LIKE 'app-owner:dormant:%' ORDER BY id").all();
const setDays = (v) => db.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run('owner_dormant_after_days', v);

const PA1 = mkUser({ role: 'platform_admin' });
const PA2 = mkUser({ role: 'platform_admin' });
mkUser({ role: 'platform_admin', kind: 'agent' }); // an agent identity is never mailed

test('the setting defaults to 90, an invalid stored value falls back, and the protected-setting spec uses the same bounds', () => {
  assert.equal(dormantAfterDays(db), 90);
  for (const bad of ['13', '731', 'abc', '30.5']) { setDays(bad); assert.equal(dormantAfterDays(db), 90, bad); }
  setDays('14'); assert.equal(dormantAfterDays(db), 14);
  setDays('730'); assert.equal(dormantAfterDays(db), 730);
  db.prepare("DELETE FROM settings WHERE key = 'owner_dormant_after_days'").run();
  const s = SPEC.owner_dormant_after_days;
  assert.deepEqual({ min: s.min, max: s.max, default: s.default }, { ...DORMANT_DAYS });
  assert.equal(s.weakens(90, 120), true, 'a longer window is weaker');
  assert.equal(s.weakens(90, 30), false);
});

test('classification at a fixed now: owned, dormant at exactly the boundary, orphaned, and each kind of activity', () => {
  const o1 = mkUser();
  const recent = mkApp('c-recent', [o1]);
  audit(o1, recent, ago(10));
  assert.equal(stateOf(recent), 'owned');

  const o2 = mkUser();
  const edge = mkApp('c-edge', [o2]);
  audit(o2, edge, ago(90));
  assert.equal(stateOf(edge), 'dormant', 'exactly 90 days is dormant');
  assert.equal(stateOf(edge, new Date(NOW.getTime() - 1000)), 'owned', 'one second earlier it is owned');

  const gone = mkUser({ active: 0 });
  const orphan = mkApp('c-orphan', [gone]);
  audit(gone, orphan, ago(1));
  assert.equal(stateOf(orphan), 'orphaned', 'a deactivated owner is no owner, whatever they did');

  const o3 = mkUser();
  const viaAgent = mkApp('c-agent', [o3]);
  audit(o3, viaAgent, ago(5), 'agent');
  assert.equal(stateOf(viaAgent), 'owned', 'an agent acting as the owner counts as the owner');

  const o4 = mkUser();
  const viaDeploy = mkApp('c-deploy', [o4]);
  deploy(o4, viaDeploy, ago(3), 'sandbox', 'failed');
  assert.equal(stateOf(viaDeploy), 'owned', 'a deploy by the owner counts');

  const o5 = mkUser({ lastLogin: ago(1) });
  const signInOnly = mkApp('c-signin', [o5]);
  audit(null, signInOnly, ago(1));
  deploy(null, signInOnly, ago(1));
  const other = mkUser();
  audit(other, signInOnly, ago(1));
  assert.equal(stateOf(signInOnly), 'dormant', 'sign-in, system actions and other people do not count');

  const o6 = mkUser();
  const young = mkApp('c-young', [o6], { created: ago(20), granted: ago(20) });
  assert.equal(stateOf(young), 'owned', 'an app younger than the window is not dormant');

  const o7 = mkUser();
  const quietOwner = mkUser();
  const two = mkApp('c-two', [o7, quietOwner]);
  audit(o7, two, ago(30));
  const row = ownershipReport(db, { now: NOW }).apps.find((a) => a.slug === 'c-two');
  assert.equal(row.state, 'owned', 'one active owner is enough');
  assert.equal(row.single_owner, false);
  assert.equal(row.active_owner_count, 2);
  assert.equal(row.owners.find((o) => o.id === quietOwner.id).last_activity_source, 'granted');
  assert.equal(row.owners.find((o) => o.id === o7.id).last_activity_source, 'audit');

  setDays('120');
  assert.equal(stateOf(edge), 'owned', 'the window follows the setting');
  db.prepare("DELETE FROM settings WHERE key = 'owner_dormant_after_days'").run();
});

test('the summary counts every state and single-owner apps', () => {
  const s = ownershipSummary(db, { now: NOW });
  const all = classifyApps(db, { now: NOW });
  assert.equal(s.apps, all.length);
  assert.equal(s.owned + s.dormant + s.orphaned, s.apps);
  assert.equal(s.dormant, all.filter((c) => c.state === 'dormant').length);
  assert.equal(s.single_owner, all.filter((c) => c.active.length === 1).length);
  assert.ok(s.owned > 0 && s.dormant > 0 && s.orphaned > 0, JSON.stringify(s));
});

test('the sweep marks a dormant app once, audits it and mails each platform admin once; a re-run sends nothing', () => {
  db.prepare('DELETE FROM app_owner_dormancy').run();
  const o = mkUser();
  const app = mkApp('n-once', [o]);
  audit(o, app, ago(100));
  const first = checkDormantOwners(db, { now: NOW });
  assert.ok(first.dormant.includes(app.id));
  const mine = () => dormantMails().filter((m) => m.subject.includes('App n-once'));
  assert.deepEqual(mine().map((m) => m.to_email).sort(), [PA1.email, PA2.email].sort());
  assert.match(mine()[0].body_text, /last activity on this app/);

  const again = checkDormantOwners(db, { now: new Date(NOW.getTime() + DAY) });
  assert.ok(!again.dormant.includes(app.id));
  assert.equal(mine().length, 2, 'no second mail while the app stays dormant');
  const rows = db.prepare('SELECT * FROM app_owner_dormancy WHERE app_id = ?').all(app.id);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].notify_note, 'mailed 2');
  const audits = db.prepare("SELECT * FROM audit_log WHERE app_id = ? AND action = 'app-owner-dormant'").all(app.id);
  assert.equal(audits.length, 1);
  assert.equal(audits[0].user_id, null, 'the system row is not owner activity');
  const report = ownershipReport(db, { now: NOW }).apps.find((a) => a.id === app.id);
  assert.equal(report.dormant_since, NOW.toISOString().replace(/\.\d+Z$/, '.000Z'));
});

test('owner activity clears it; a later dormant spell is mailed again; a new owner and an orphaning also clear it', () => {
  const o = mkUser();
  const app = mkApp('n-clear', [o]);
  audit(o, app, ago(100));
  checkDormantOwners(db, { now: NOW });
  const mails = () => dormantMails().filter((m) => m.subject.includes('App n-clear')).length;
  assert.equal(mails(), 2);

  audit(o, app, ago(1), 'agent');
  const r = checkDormantOwners(db, { now: NOW });
  assert.ok(r.resolved.includes(app.id));
  assert.equal(db.prepare('SELECT resolution FROM app_owner_dormancy WHERE app_id = ?').get(app.id).resolution, 'owner-active');

  const later = new Date(NOW.getTime() + 95 * DAY);
  checkDormantOwners(db, { now: later });
  assert.equal(mails(), 4, 'a new dormant spell is a new notice');

  const newcomer = mkUser();
  db.prepare("INSERT INTO app_user_roles (app_id, user_id, app_role) VALUES (?, ?, 'owner')").run(app.id, newcomer.id);
  db.prepare('UPDATE app_access_changes SET created_at = ? WHERE app_id = ? AND user_id = ?').run(ago(0, later), app.id, newcomer.id);
  checkDormantOwners(db, { now: later });
  assert.equal(stateOf(app, later), 'owned');
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM app_owner_dormancy WHERE app_id = ? AND resolved_at IS NULL').get(app.id).n, 0);

  const o2 = mkUser();
  const app2 = mkApp('n-orphaned', [o2]);
  checkDormantOwners(db, { now: NOW });
  db.prepare('UPDATE users SET active = 0 WHERE id = ?').run(o2.id);
  checkDormantOwners(db, { now: NOW });
  assert.equal(db.prepare('SELECT resolution FROM app_owner_dormancy WHERE app_id = ?').get(app2.id).resolution, 'orphaned');
});

test('migration 327 records apps already dormant (at the default) without mailing, matching the code rule', () => {
  const real = new Date();
  const days = (n) => ago(n, real);
  const o = mkUser();
  const quiet = mkApp('m-quiet', [o], { created: days(500), granted: days(400) });
  audit(o, quiet, days(91));
  const busy = mkApp('m-busy', [mkUser()], { created: days(500), granted: days(400) });
  deploy(db.prepare("SELECT user_id AS id FROM app_user_roles WHERE app_id = ? AND app_role = 'owner'").get(busy.id), busy, days(89));
  const fresh = mkApp('m-fresh', [mkUser()], { created: days(10), granted: days(10) });
  const viaGrant = mkApp('m-grant', [mkUser()], { created: days(500), granted: days(30) });
  mkApp('m-orphan', [mkUser({ active: 0 })], { created: days(500), granted: days(500) });

  db.prepare('DELETE FROM app_owner_dormancy').run();
  const mailsBefore = db.prepare('SELECT COUNT(*) AS n FROM email_queue').get().n;
  const here = dirname(fileURLToPath(import.meta.url));
  db.exec(readFileSync(join(here, '..', 'server', 'migrations', '327-app-owner-dormancy.sql'), 'utf8'));
  const seeded = new Set(db.prepare('SELECT app_id FROM app_owner_dormancy WHERE resolved_at IS NULL').all().map((r) => r.app_id));
  const byCode = new Set(classifyApps(db, { now: real, days: 90 }).filter((c) => c.state === 'dormant').map((c) => c.app.id));
  assert.deepEqual([...seeded].sort(), [...byCode].sort(), 'the migration and the code agree on every app');
  assert.ok(seeded.has(quiet.id));
  for (const a of [busy, fresh, viaGrant]) assert.ok(!seeded.has(a.id), a.slug);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM email_queue').get().n, mailsBefore, 'nothing mailed');
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM app_owner_dormancy WHERE notified_at IS NULL').get().n, 0);
  const r = checkDormantOwners(db, { now: real });
  assert.ok(!r.dormant.includes(quiet.id), 'a seeded app is not mailed by the next sweep');
});

test('the ownership sweep worker runs the dormant-owner check (at most hourly)', async () => {
  const { startAppOwnershipWorker, stopAppOwnershipWorker } = await import('../server/services/appOwnership.js');
  const { checkDormantOwnersThrottled } = await import('../server/services/ownership/dormancy.js');
  const real = new Date();
  const o = mkUser();
  const app = mkApp('w-quiet', [o], { created: ago(500, real), granted: ago(500, real) });
  startAppOwnershipWorker();
  stopAppOwnershipWorker();
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM app_owner_dormancy WHERE app_id = ? AND resolved_at IS NULL').get(app.id).n, 1);
  assert.equal(checkDormantOwnersThrottled(db, Date.now() + 60_000), null, 'a second run within the hour is skipped');
});
