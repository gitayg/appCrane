import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const ROOT = mkdtempSync(join(tmpdir(), 'crane-weekly-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.CRANE_DOMAIN = 'crane.test.local';
process.env.LOG_LEVEL = 'silent';
after(() => { try { rmSync(ROOT, { recursive: true, force: true }); } catch { /* temp dir */ } });

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const W = await import('../server/services/weeklySummary.js');
const { setPref } = await import('../server/services/alertPrefs.js');

const user = (name, role = 'user', active = 1, kind = 'human') => Number(db.prepare('INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES (?,?,?,?,?,?)').run(name, `${name}@t.test`, role, name, active, kind).lastInsertRowid);
const owner = user('owner'); const other = user('other'); const member = user('member'); const root = user('root', 'platform_admin'); const left = user('left', 'user', 0);
let slot = 200;
function app(slug, owners) {
  const id = Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type,created_at) VALUES (?,?,?,'managed','2020-01-01 00:00:00')").run(slug, slug, slot++).lastInsertRowid);
  for (const o of owners) db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(id, o);
  db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'user')").run(id, member);
  return id;
}
const alpha = app('alpha', [owner, left]); const beta = app('beta', [other]); app('calm', [owner]);
const monday = new Date(2026, 11, 28, 8, 5);
const at = (days) => new Date(monday.getTime() - days * 86_400_000).toISOString();
const sqlAt = (d) => at(d).slice(0, 19).replace('T', ' ');
const mails = () => db.prepare("SELECT to_email, subject, body_text, body_html FROM email_queue WHERE source = 'weekly-summary' ORDER BY id").all();
const mailTo = (n) => mails().find((m) => m.to_email === `${n}@t.test`);

beforeEach(() => {
  for (const t of ['email_queue', 'alert_prefs', 'app_errors', 'app_cron_jobs', 'deployments', 'enhancement_requests', 'env_activity_users', 'env_activity_last', 'app_access_ends']) db.prepare(`DELETE FROM ${t}`).run();
  db.prepare("DELETE FROM settings WHERE key LIKE 'weekly_summary%'").run();
});

function busyAlpha() {
  const err = db.prepare("INSERT INTO app_errors (app_id, env, fingerprint, kind, message, sample, count, first_seen, last_seen) VALUES (?, ?, ?, 'exception', 'SECRET-MESSAGE', 'SECRET-SAMPLE', 3, ?, ?)");
  err.run(alpha, 'production', 'f1', at(2), at(1));
  err.run(alpha, 'production', 'old', at(20), at(1));
  err.run(alpha, 'sandbox', 'sbx', at(1), at(1));
  db.prepare("INSERT INTO app_cron_jobs (app_id, env, name, schedule, command, enabled, failing_since) VALUES (?, 'production', 'nightly', '0 1 * * *', 'x', 1, ?)").run(alpha, at(1));
  const dep = db.prepare("INSERT INTO deployments (app_id, env, version, status, started_at) VALUES (?, ?, '1', ?, ?)");
  dep.run(alpha, 'production', 'live', sqlAt(30)); dep.run(alpha, 'production', 'live', sqlAt(3)); dep.run(alpha, 'sandbox', 'live', sqlAt(1));
  const ask = db.prepare('INSERT INTO enhancement_requests (app_slug, user_id, user_name, message, status, kind) VALUES (?, ?, ?, ?, ?, ?)');
  ask.run('alpha', member, 'member', 'Access request for app alpha\nSECRET-NOTE', 'new', 'access');
  ask.run('alpha', member, 'member', 'Add a chart SECRET-ASK', 'new', 'feature');
  ask.run('alpha', member, 'member', 'done one', 'done', 'feature');
}

test('an owner gets their own apps, in counts and links only', () => {
  busyAlpha();
  W.sendWeeklySummaries(db, { now: monday });
  const m = mailTo('owner');
  for (const re of [/alpha/, /1 person asks for access/, /1 open request\b/, /1 scheduled job is failing/, /1 new error in production/, /1 production deploy\b/, /tab=jobs/]) assert.match(m.body_text, re);
  assert.doesNotMatch(m.body_text, /calm|beta|This server/);
  assert.doesNotMatch(m.body_text + m.body_html, /SECRET/);
  assert.match(m.body_html, /My alerts/);
  for (const n of ['other', 'member', 'left']) assert.equal(mailTo(n), undefined, n);
  assert.match(mailTo('root').body_text, /This server/);
  assert.match(mailTo('root').body_text, /3 apps/);
});

test('nothing to say: no mail at all', () => {
  assert.equal(W.buildWeekly(db, { id: owner, name: 'owner' }, { now: monday.getTime() }), null);
  W.sendWeeklySummaries(db, { now: monday });
  assert.equal(mailTo('owner'), undefined);
});

test('one mail a week, and none for someone who turned it off', () => {
  busyAlpha();
  setPref(db, root, { appId: null, family: 'weekly', enabled: false });
  assert.equal(W.sendWeeklySummaries(db, { now: monday }).sent, 1);
  W.sendWeeklySummaries(db, { now: monday });
  assert.deepEqual(mails().map((m) => m.to_email), ['owner@t.test']);
});

test('an app nobody opened, only when AppCrane watched long enough', () => {
  const set = (id, last, since) => db.prepare("INSERT OR REPLACE INTO env_activity_last (app_id, env, last_request_at, tracking_since) VALUES (?, 'production', ?, ?)").run(id, last, since);
  const text = () => W.appWeek(db, db.prepare('SELECT * FROM apps WHERE id = ?').get(beta), monday.getTime()).waiting.map((l) => l.text).join();
  assert.equal(text(), '');
  set(beta, null, sqlAt(20)); assert.equal(text(), '');
  set(beta, sqlAt(10), sqlAt(200)); assert.equal(text(), '');
  set(beta, sqlAt(90), sqlAt(200)); assert.match(text(), /Do you still need it/);
});

test('due on Mondays from eight, once, unless switched off', () => {
  const put = (k, v) => db.prepare('INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)').run(k, v);
  assert.equal(W.weeklyDue(db, new Date(2026, 11, 28, 7, 59)), false);
  assert.equal(W.weeklyDue(db, monday), true);
  assert.equal(W.weeklyDue(db, new Date(2026, 11, 29, 9)), false);
  put('weekly_summary_last_run', '2026-12-28'); assert.equal(W.weeklyDue(db, monday), false);
  assert.equal(W.weeklyDue(db, new Date(2027, 0, 4, 9)), true);
  put('weekly_summary_enabled', '0'); assert.equal(W.weeklyDue(db, new Date(2027, 0, 4, 9)), false);
});
