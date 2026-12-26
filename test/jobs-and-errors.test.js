import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'fs';
import { join } from 'path';
import { tmpdir } from 'os';
import express from 'express';

// Scheduled jobs (history, next run, failure mail) and app errors (log scan,
// grouping, mail, who may read them), through the real scheduler, scanner and
// routes with a `docker` shim on PATH.

const DATA = mkdtempSync(join(tmpdir(), 'crane-jobs-'));
process.env.DATA_DIR = DATA;
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.LOG_LEVEL = 'error';
const SHIM = join(DATA, 'bin');
const PLAN = join(DATA, 'plan.json');
mkdirSync(SHIM);
writeFileSync(join(SHIM, 'docker'), `#!${process.execPath}
const a = process.argv.slice(2);
const p = JSON.parse(require('fs').readFileSync(${JSON.stringify(PLAN)}, 'utf8'));
if (a[0] === 'inspect') { process.stdout.write('true|running\\n'); process.exit(0); }
if (a[0] === 'exec') { process.stdout.write(p.out || ''); process.exitCode = p.code; }
`, { mode: 0o755 });
process.env.PATH = `${SHIM}:${process.env.PATH}`;
const plan = (code, out = '') => writeFileSync(PLAN, JSON.stringify({ code, out }));

const { initDb, getDb } = await import('../server/db.js');
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
const { errorHandler } = await import('../server/utils/errors.js');
const { runCronJob, syncCronJobsFromManifest } = await import('../server/services/cronScheduler.js');
const runs = await import('../server/services/cronRuns.js');
const errs = await import('../server/services/appErrors/index.js');
initDb(DATA);
const db = getDb();

const person = (name, role = 'user') => {
  const key = generateApiKey('dhk_user');
  const id = Number(db.prepare('INSERT INTO users (name, email, role, api_key_hash) VALUES (?, ?, ?, ?)').run(name, `${name}@example.test`, role, hashApiKey(key)).lastInsertRowid);
  return { id, key };
};
const root = person('root', 'platform_admin');
const owner = person('owner');
const admin = person('appadmin');
const member = person('member');
const stranger = person('stranger');
const mkApp = (slug, slot) => Number(db.prepare('INSERT INTO apps (name, slug, slot) VALUES (?, ?, ?)').run(slug.toUpperCase(), slug, slot).lastInsertRowid);
const A = mkApp('shop', 1);
const B = mkApp('other', 2);
for (const [u, r] of [[owner, 'owner'], [admin, 'admin'], [member, 'user']]) db.prepare('INSERT INTO app_user_roles (app_id, user_id, app_role) VALUES (?, ?, ?)').run(A, u.id, r);
const app = { id: A, slug: 'shop', name: 'SHOP' };

const http = express();
http.use(express.json());
http.use('/api/apps', (await import('../server/routes/appHealthData.js')).default);
http.use(errorHandler);
const srv = http.listen(0);
after(() => { srv.close(); rmSync(DATA, { recursive: true, force: true }); });
const call = async (who, method, path, body) => {
  const r = await fetch(`http://127.0.0.1:${srv.address().port}/api/apps${path}`, { method, headers: { 'X-API-Key': who.key, 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
  return { status: r.status, body: await r.json().catch(() => null) };
};
const mails = (source) => db.prepare('SELECT to_email, subject, body_text AS text, body_html AS html FROM email_queue WHERE source = ? ORDER BY id').all(source);

syncCronJobsFromManifest(A, 'production', [{ name: 'nightly', schedule: '0 2 * * *', command: 'node report.js' }]);
syncCronJobsFromManifest(B, 'production', [{ name: 'theirs', schedule: '0 2 * * *', command: 'true' }]);
const job = () => db.prepare("SELECT * FROM app_cron_jobs WHERE name = 'nightly'").get();

test('every run is kept, and the first failure mails the owner once, then once more when it works again', async () => {
  plan(0, 'made the report\n'); await runCronJob(job());
  plan(3, 'token=abc123 was refused\n<b>boom</b>\n'); await runCronJob(job()); await runCronJob(job());
  let m = mails(runs.CRON_FAILURE_SOURCE);
  assert.deepEqual(m.map((x) => x.to_email), ['owner@example.test']); // not the app admin or a member: it quotes output
  assert.match(m[0].subject, /Scheduled job failed: nightly on shop/);
  assert.match(m[0].text, /exit code 3/);
  assert.match(m[0].text, /tab=jobs/);
  assert.doesNotMatch(m[0].text + m[0].html, /abc123/);
  assert.doesNotMatch(m[0].html, /<b>boom/);
  assert.ok(job().failing_since);
  plan(0); await runCronJob(job());
  m = mails(runs.CRON_FAILURE_SOURCE);
  assert.equal(m.length, 2);
  assert.match(m[1].subject, /works again/);
  assert.equal(job().failing_since, null);
  assert.deepEqual(runs.runsOf(db, job().id).map((r) => r.status), ['ok', 'failed', 'failed', 'ok']);
});

test('a job that keeps flipping is not mailed again within six hours, and a run by hand never mails', async () => {
  plan(1); await runCronJob(job());
  assert.equal(mails(runs.CRON_FAILURE_SOURCE).length, 2);
  db.prepare('UPDATE app_cron_jobs SET last_failure_mail_at = ? WHERE id = ?').run(new Date(Date.now() - 7 * 3_600_000).toISOString(), job().id);
  await runCronJob(job(), { trigger: 'manual', userId: owner.id });
  assert.equal(mails(runs.CRON_FAILURE_SOURCE).length, 2);
  await runCronJob(job());
  assert.equal(mails(runs.CRON_FAILURE_SOURCE).length, 3);
});

test('a job that prints a lot still counts by its exit code', async () => {
  plan(0, 'x'.repeat(200_000)); const r = await runCronJob(job());
  assert.equal(r.exitCode, 0);
  assert.ok(runs.runsOf(db, job().id, 1)[0].log.length <= 4096);
});

test('skips in a row for one reason are one entry; history is capped; a run cut off by a restart is closed', () => {
  const j = job();
  for (let i = 0; i < 5; i++) runs.recordSkip(db, j, 'skipped: the environment is asleep');
  assert.equal(runs.runsOf(db, j.id, 1)[0].repeats, 5);
  for (let i = 0; i < runs.KEEP_RUNS + 20; i++) runs.closeRun(db, runs.openRun(db, j), { exitCode: 0 });
  assert.equal(db.prepare('SELECT COUNT(*) n FROM app_cron_runs WHERE job_id = ?').get(j.id).n, runs.KEEP_RUNS);
  runs.openRun(db, j);
  assert.equal(runs.closeInterruptedRuns(db), 1);
  assert.match(runs.runsOf(db, j.id, 1)[0].reason, /AppCrane restarted/);
});

test('the next run and the schedule in words', () => {
  const at = Date.parse('2026-12-26T21:30:00Z');
  assert.equal(runs.nextRunAt('0 2 * * *', at), '2026-12-27T02:00:00.000Z');
  assert.equal(runs.nextRunAt('*/15 * * * *', at), '2026-12-26T21:45:00.000Z');
  assert.equal(runs.nextRunAt('0 9 * * 1', at), '2026-12-28T09:00:00.000Z');
  assert.equal(runs.nextRunAt('0 0 29 2 *', at), '2028-02-29T00:00:00.000Z');
  assert.equal(runs.nextRunAt('0 0 31 2 *', at), null);
  assert.equal(runs.nextRunAt('nonsense', at), null);
  assert.deepEqual(['* * * * *', '*/5 * * * *', '30 2 * * *', '0 9 * * 1-5', '0 9 * * 1', '0 0 1 * *', '5,10 * * * *'].map(runs.describeSchedule),
    ['Every minute', 'Every 5 minutes', 'Every day at 02:30 UTC', 'Monday to Friday at 09:00 UTC', 'Every Monday at 09:00 UTC', 'Day 1 of every month at 00:00 UTC', '5,10 * * * *']);
});

// ── errors ──

let logs = {};
errs._setDockerForTests(async (args) => {
  if (args[0] === 'ps') return { stdout: `${Object.keys(logs).join('\n')}\n`, stderr: '' };
  return { stdout: '', stderr: logs[args[args.length - 1]] || '' };
});
const line = (ms, t) => `${new Date(ms).toISOString().replace('Z', '000000Z')} ${t}`;
const crash = (ms, what = 'order 17 not found') => [`Error: ${what}`, '    at load (/app/orders.js:4:9)'].map((t) => line(ms, t)).join('\n') + '\n';
const T0 = Date.now();

test('new production errors are grouped and mailed to the owner once; the same lines are never counted twice', async () => {
  logs = { 'appcrane-shop-production': crash(T0 - 60_000) + crash(T0 - 50_000, 'order 99 not found'), 'appcrane-shop-sandbox': crash(T0 - 60_000, 'sandbox only') };
  await errs.scanAppErrors({ now: T0 });
  await errs.scanAppErrors({ now: T0 + 120_000 });
  const list = errs.listAppErrors(db, app);
  assert.deepEqual(list.map((e) => [e.env, e.count]).sort(), [['production', 2], ['sandbox', 1]]);
  const m = mails(errs.APP_ERROR_SOURCE);
  assert.deepEqual(m.map((x) => x.to_email), ['owner@example.test']);
  assert.match(m[0].subject, /New error in shop: Error: order/);
  assert.match(m[0].text, /orders\.js:4:9/);
});

test('a known error is not mailed again, a new one waits for the hour, and one marked fixed is mailed when it comes back', async () => {
  const id = errs.listAppErrors(db, app, { env: 'production' })[0].id;
  const t1 = T0 + 240_000;
  logs['appcrane-shop-production'] = crash(t1 - 30_000) + crash(t1 - 20_000, 'card service refused');
  await errs.scanAppErrors({ now: t1 });
  assert.equal(mails(errs.APP_ERROR_SOURCE).length, 1);
  assert.equal(errs.setErrorState(db, app, id, 'resolve'), true);
  assert.equal(errs.setErrorState(db, { id: B }, id, 'resolve'), false);
  const t2 = T0 + 2 * 3_600_000;
  logs['appcrane-shop-production'] = crash(t2 - 30_000);
  await errs.scanAppErrors({ now: t2 });
  const m = mails(errs.APP_ERROR_SOURCE);
  assert.equal(m.length, 2);
  assert.match(m[1].subject, /2 new errors in shop/);
  assert.match(m[1].text, /back after it was marked fixed/);
  assert.equal(errs.setErrorState(db, app, id, 'mute'), true);
  const t3 = T0 + 4 * 3_600_000;
  logs['appcrane-shop-production'] = crash(t3 - 30_000);
  await errs.scanAppErrors({ now: t3 });
  assert.equal(mails(errs.APP_ERROR_SOURCE).length, 2);
});

test('someone who turned the alert off gets none', async () => {
  const { setPref } = await import('../server/services/alertPrefs.js');
  setPref(db, owner.id, { appId: A, family: 'app_errors', enabled: false });
  const t = T0 + 6 * 3_600_000;
  logs['appcrane-shop-production'] = crash(t - 30_000, 'something else broke');
  await errs.scanAppErrors({ now: t });
  assert.equal(mails(errs.APP_ERROR_SOURCE).length, 2);
});

test('only the owner and platform admins may read or change jobs and errors, and only of this app', async () => {
  const err = errs.listAppErrors(db, app, { env: 'sandbox' })[0].id;
  const theirs = db.prepare("SELECT id FROM app_cron_jobs WHERE name = 'theirs'").get().id;
  for (const who of [admin, member, stranger]) {
    for (const [m, p, b] of [['GET', '/shop/jobs'], ['GET', '/shop/errors'], ['POST', `/shop/jobs/${job().id}/run`, {}], ['POST', `/shop/errors/${err}`, { action: 'resolve' }]]) {
      const r = await call(who, m, p, b);
      assert.ok([403, 404].includes(r.status), `${m} ${p}: ${r.status}`);
    }
  }
  for (const who of [owner, root]) {
    assert.equal((await call(who, 'GET', '/shop/jobs')).body.jobs[0].name, 'nightly');
    assert.equal((await call(who, 'GET', '/shop/errors')).status, 200);
  }
  assert.equal((await call(owner, 'POST', `/shop/jobs/${theirs}/run`, {})).status, 404);
  assert.equal((await call(owner, 'POST', `/shop/errors/${err}`, { action: 'drop' })).status, 400);
  assert.equal((await call(owner, 'POST', `/shop/errors/${err}`, { action: 'resolve' })).status, 200);
  assert.ok(!(await call(owner, 'GET', '/shop/errors')).body.errors.some((e) => e.id === err));
  assert.ok((await call(owner, 'GET', '/shop/errors?resolved=1')).body.errors.some((e) => e.id === err));
});

