import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const ROOT = mkdtempSync(join(tmpdir(), 'crane-need-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.CRANE_DOMAIN = 'crane.test.local';
process.env.LOG_LEVEL = 'silent';

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const N = await import('../server/services/needCheck.js');
const { collectNeedsAttention } = await import('../server/services/needsAttention.js');
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');

const user = (name, role = 'user', active = 1) => {
  const key = generateApiKey('dhk_user');
  return { id: Number(db.prepare('INSERT INTO users (name,email,role,api_key_hash,active) VALUES (?,?,?,?,?)').run(name, `${name}@t.test`, role, hashApiKey(key), active).lastInsertRowid), key, name };
};
const owner = user('owner'); const member = user('member'); const root = user('root', 'platform_admin'); const left = user('left', 'user', 0); const outsider = user('outsider');
const NOW = Date.parse('2026-12-27T09:00:00Z');
const DAY = 86_400_000;
const at = (days) => new Date(NOW - days * DAY).toISOString().slice(0, 19).replace('T', ' ');
let slot = 300;
function mkApp(slug, { created = 200, last = 100, tracked = 190, env = 'production', by = owner, deployedDays = 150, deployedBy = owner.id } = {}) {
  const id = Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type,created_at) VALUES (?,?,?,'managed',?)").run(`App ${slug}`, slug, slot++, at(created)).lastInsertRowid);
  db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(id, by.id);
  db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'user')").run(id, member.id);
  if (env) {
    db.prepare("INSERT INTO deployments (app_id, env, version, status, started_at, deployed_by) VALUES (?, ?, '1', 'live', ?, ?)").run(id, env, at(deployedDays), deployedBy);
    if (tracked !== null) db.prepare('INSERT INTO env_activity_last (app_id, env, last_request_at, tracking_since) VALUES (?, ?, ?, ?)').run(id, env, last === null ? null : at(last), at(tracked));
  }
  return db.prepare('SELECT * FROM apps WHERE id = ?').get(id);
}
const checks = (app) => db.prepare('SELECT * FROM app_need_checks WHERE app_id = ? ORDER BY id').all(app.id);
const mails = () => db.prepare("SELECT to_email, subject, body_text, body_html FROM email_queue WHERE source = 'need-check' ORDER BY id").all();
const attention = (now = NOW) => collectNeedsAttention(db, { now }).items.filter((i) => i.key.startsWith('need-check'));
const visit = (app, days, env = 'production') => db.prepare('INSERT OR REPLACE INTO env_activity_last (app_id, env, last_request_at, tracking_since) VALUES (?, ?, ?, ?)').run(app.id, env, at(days), at(190));

beforeEach(() => {
  for (const t of ['app_need_checks', 'email_queue', 'app_cron_jobs', 'app_mcp_tools', 'env_activity_last', 'deployments', 'app_user_roles', 'apps']) db.prepare(`DELETE FROM ${t}`).run();
  db.prepare("DELETE FROM settings WHERE key LIKE 'need_check%'").run();
});

test('unused means no visit, no deploy by a person, no job, no tool, and AppCrane watched for long enough', () => {
  const q = (app) => N.quietSince(db, app, 60, NOW);
  assert.equal(q(mkApp('quiet')), Date.parse(`${at(100).replace(' ', 'T')}Z`));
  assert.ok(q(mkApp('never-deployed', { env: null })));
  assert.equal(q(mkApp('new', { created: 20, env: null })), null);
  assert.equal(q(mkApp('visited', { last: 10 })), null);
  assert.equal(q(mkApp('just-watched', { last: null, tracked: 20 })), null);
  assert.equal(q(mkApp('not-watched', { tracked: null })), null);
  assert.equal(q(mkApp('deployed', { deployedDays: 5 })), null);
  assert.ok(q(mkApp('auto-patched', { deployedDays: 5, deployedBy: null })), 'a deploy AppCrane made itself is not a use');
  const sandbox = mkApp('sandbox-used');
  db.prepare("INSERT INTO deployments (app_id, env, version, status, started_at) VALUES (?, 'sandbox', '1', 'live', ?)").run(sandbox.id, at(120));
  visit(sandbox, 3, 'sandbox');
  assert.equal(q(sandbox), null);
  const job = mkApp('job');
  db.prepare("INSERT INTO app_cron_jobs (app_id, env, name, schedule, command, enabled) VALUES (?, 'production', 'n', '0 1 * * *', 'x', 1)").run(job.id);
  assert.equal(q(job), null);
  const tools = mkApp('tools');
  db.prepare("INSERT INTO app_mcp_tools (app_id, env, mode, tools_json) VALUES (?, 'production', 'tools', '[]')").run(tools.id);
  assert.equal(q(tools), null);
});

test('one mail per owner for all their apps, asked once, and nothing is stopped or deleted', () => {
  const a = mkApp('a'); mkApp('b'); mkApp('busy', { last: 1 });
  db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(a.id, left.id);
  const r = N.runNeedCheck(db, { now: NOW });
  assert.deepEqual([r.asked, r.mails], [2, 1]);
  N.runNeedCheck(db, { now: NOW + 3600_000 });
  const m = mails();
  assert.deepEqual(m.map((x) => x.to_email), ['owner@t.test']);
  assert.match(m[0].body_text, /App a, not used since 18 September 2026/);
  assert.match(m[0].body_text, /App b/);
  assert.doesNotMatch(m[0].body_text, /busy/);
  assert.match(m[0].body_text, /Nothing is stopped or deleted/);
  assert.match(m[0].body_html, /You get this because/);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM apps').get().n, 3);
  assert.equal(attention().length, 0, 'admins are not told before the owner had time');
});

test('one reminder, then the platform admins see it; an app without an active owner goes to them at once', () => {
  const a = mkApp('a');
  const lost = mkApp('lost', { by: left });
  N.runNeedCheck(db, { now: NOW });
  assert.deepEqual(attention().map((i) => i.key), ['need-check:lost']);
  assert.match(attention()[0].detail, /no active owner/);
  N.runNeedCheck(db, { now: NOW + 13 * DAY });
  assert.equal(mails().length, 1);
  N.runNeedCheck(db, { now: NOW + 14 * DAY });
  N.runNeedCheck(db, { now: NOW + 20 * DAY });
  assert.deepEqual(mails().map((m) => m.subject), ['Do you still need App a?', 'Reminder: do you still need App a?']);
  assert.deepEqual(attention(NOW + 29 * DAY).map((i) => i.key), ['need-check:a', 'need-check:lost']);
  assert.equal(checks(a).length + checks(lost).length, 2);
});

test('opening the app closes the question', () => {
  const a = mkApp('a');
  N.runNeedCheck(db, { now: NOW });
  visit(a, -1);
  assert.equal(N.runNeedCheck(db, { now: NOW + 2 * DAY }).closed, 1);
  assert.equal(checks(a)[0].status, 'used');
  assert.equal(N.needCheckView(db, a, owner), null);
  assert.throws(() => N.answerNeedCheck(db, a, owner, { answer: 'keep' }), (e) => e.status === 409 || e.statusCode === 409);
});

test('keep: quiet for six months, then asked again; no longer needed: listed for admins until changed', () => {
  const a = mkApp('a');
  N.runNeedCheck(db, { now: NOW });
  assert.equal(N.answerNeedCheck(db, a, owner, { answer: 'keep', note: ' yearly audit ' }, NOW).note, 'yearly audit');
  assert.equal(N.runNeedCheck(db, { now: NOW + 179 * DAY }).asked, 0);
  assert.equal(N.runNeedCheck(db, { now: NOW + 181 * DAY }).asked, 1);
  const later = NOW + 182 * DAY;
  N.answerNeedCheck(db, a, owner, { answer: 'not_needed' }, later);
  assert.match(attention(later)[0].title, /App a is no longer needed/);
  assert.equal(N.runNeedCheck(db, { now: later + 400 * DAY }).asked, 0);
  visit(a, -200);
  assert.match(attention(later)[0].detail, /Somebody has opened it since/);
  assert.ok(N.needCheckView(db, a, owner).opened_since);
  N.answerNeedCheck(db, a, owner, { answer: 'keep' }, later);
  assert.equal(attention(later).length, 0);
});

test('switched off, or another number of days', () => {
  mkApp('a');
  N.setNeedCheckSettings(db, { enabled: false });
  assert.deepEqual(N.runNeedCheck(db, { now: NOW }), { off: true });
  N.setNeedCheckSettings(db, { enabled: true, days: 120 });
  assert.equal(N.runNeedCheck(db, { now: NOW }).asked, 0);
  for (const days of [13, 366, 20.5, '60']) assert.throws(() => N.setNeedCheckSettings(db, { days }), /days must be/);
  assert.equal(N.needCheckSettings(db).days, 120);
});

const a = express();
a.use(express.json());
a.use('/api', (await import('../server/routes/needCheck.js')).default);
a.use((await import('../server/utils/errors.js')).errorHandler);
const server = await new Promise((r) => { const s = a.listen(0, '127.0.0.1', () => r(s)); });
after(() => { server.closeAllConnections?.(); server.close(); rmSync(ROOT, { recursive: true, force: true }); });
const call = async (who, method, path, body) => {
  const r = await fetch(`http://127.0.0.1:${server.address().port}/api${path}`, { method, headers: { 'x-api-key': who.key, 'content-type': 'application/json' }, ...(body && { body: JSON.stringify(body) }) });
  return { status: r.status, body: await r.json().catch(() => null) };
};

test('over HTTP: the owner and platform admins answer, nobody else; settings are the platform admins\'', async () => {
  mkApp('a');
  N.runNeedCheck(db, { now: NOW });
  for (const who of [member, outsider]) {
    assert.equal((await call(who, 'GET', '/apps/a/need-check')).status, 403, who.name);
    assert.equal((await call(who, 'POST', '/apps/a/need-check', { answer: 'keep' })).status, 403, who.name);
  }
  assert.equal((await call(owner, 'GET', '/apps/a/need-check')).body.check.status, 'open');
  assert.equal((await call(owner, 'POST', '/apps/a/need-check', { answer: 'delete' })).status, 400);
  assert.equal((await call(owner, 'POST', '/apps/a/need-check', { answer: 'keep', note: 'x'.repeat(301) })).status, 400);
  const r = await call(owner, 'POST', '/apps/a/need-check', { answer: 'not_needed' });
  assert.deepEqual([r.body.check.status, r.body.check.answered_by, r.body.check.can_delete], ['not_needed', 'owner', true]);
  assert.equal((await call(root, 'POST', '/apps/a/need-check', { answer: 'keep' })).body.check.status, 'kept');
  assert.equal(db.prepare("SELECT COUNT(*) n FROM audit_log WHERE action = 'need-check-answer'").get().n, 2);
  assert.equal((await call(owner, 'PUT', '/need-check/settings', { days: 30 })).status, 403);
  assert.equal((await call(root, 'PUT', '/need-check/settings', { days: 30 })).body.settings.days, 30);
});
