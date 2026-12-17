import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, appendFileSync, renameSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// Visits on routes without forward_auth, counted from Caddy's visits log
// (services/caddyVisits.js, services/visitLogTail.js), without Docker:
// which lines count, the clock only for lines older than the process, Caddy's
// roll, no database write per request, what stays blocked (raw TCP, cron in
// production) while the log is read, and the Caddyfile lines that feed it.
// caddy-visits-live.test.js runs the same through a real caddy:2.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-caddy-visits-'));
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.CRANE_DOMAIN = 'crane.test.local';
process.env.LOG_LEVEL = 'error';
const LOG = join(process.env.DATA_DIR, 'appcrane-visits.log');
process.env.CADDY_VISITS_LOG_FILE = LOG;

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const policy = await import('../server/services/sleepPolicy.js');
const activity = await import('../server/services/envActivity.js');
const sleeper = await import('../server/services/envSleeper.js');
const tail = await import('../server/services/visitLogTail.js');
const { lastVisitOf } = await import('../server/services/lastVisit.js');
const { generateCaddyfile, setAccessLogDirCheck } = await import('../server/services/caddy.js');
setAccessLogDirCheck(() => true);

const MIN = 60_000, DAY = 24 * 60 * MIN;
const NOW = Date.now();
const sql = (ms) => new Date(ms).toISOString().slice(0, 19).replace('T', ' ');
let slot = 600;
function mkApp(slug, extra = {}) {
  const id = Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type,auth_mode) VALUES (?,?,?,'managed',?)")
    .run(slug, slug, ++slot, extra.auth_mode || 'authenticated').lastInsertRowid);
  for (const [k, v] of Object.entries(extra)) db.prepare(`UPDATE apps SET ${k} = ? WHERE id = ?`).run(v, id);
  for (const env of ['sandbox', 'production']) {
    db.prepare("INSERT INTO deployments (app_id, env, status, started_at, finished_at) VALUES (?, ?, 'live', ?, ?)")
      .run(id, env, sql(NOW - 30 * DAY), sql(NOW - 30 * DAY));
  }
  return db.prepare('SELECT * FROM apps WHERE id = ?').get(id);
}
const line = (appId, env, ms, extra = {}) => JSON.stringify({
  level: 'info', ts: ms / 1000, logger: 'http.log.access.appcrane_visits', msg: 'handled request', status: 200,
  appcrane_env: `${appId}:${env}`, ...extra,
}) + '\n';
const changes = () => db.prepare('SELECT total_changes() AS n').get().n;

const headless = mkApp('cv-headless', { auth_mode: 'headless' });
const bypass = mkApp('cv-bypass', { auth_bypass_paths: JSON.stringify(['/hook']) });
const passthrough = mkApp('cv-domain', { domain: 'cv.example.test' });
const plain = mkApp('cv-plain');

function measure() {
  writeFileSync(LOG, '');
  tail._resetVisitLogForTests({ path: LOG });
  generateCaddyfile();
  assert.equal(tail.pollVisitLog({ db, processStart: 0 }), 0);
  assert.equal(tail.visitsMeasured(), true);
}
after(() => tail._resetVisitLogForTests());

test('each tagged line counts for its app env with no user; a skip-marked line and an untagged one do not', () => {
  measure();
  activity._resetActivityForTests();
  const t = NOW - 5 * MIN;
  appendFileSync(LOG, line(headless.id, 'production', t));
  appendFileSync(LOG, line(bypass.id, 'sandbox', t + 1000));
  appendFileSync(LOG, line(passthrough.id, 'production', t + 2000, { appcrane_skip: '1', status: 307 }));
  appendFileSync(LOG, JSON.stringify({ ts: t / 1000, status: 200 }) + '\n');
  appendFileSync(LOG, 'not json\n');
  appendFileSync(LOG, line(plain.id, 'production', t, { appcrane_env: 'x:production' }));
  assert.equal(tail.pollVisitLog({ db, processStart: 0 }), 6);
  assert.equal(activity.activityOf(db, headless.id, 'production').lastRequestAt, Math.round(t));
  assert.equal(activity.activityOf(db, headless.id, 'production').lastUserId, null);
  assert.equal(activity.activityOf(db, bypass.id, 'sandbox').lastRequestAt, Math.round(t + 1000));
  assert.equal(activity.activityOf(db, passthrough.id, 'production').lastRequestAt, null, 'a request answered by the wake rewrite counted');
  assert.equal(activity.activityOf(db, plain.id, 'production').lastRequestAt, null);
});

test('no database write per request: lines go to memory and the flush writes one row per app env and day', () => {
  measure();
  activity._resetActivityForTests();
  activity.flushActivity(db);
  const t = NOW - MIN;
  let text = '';
  for (let i = 0; i < 1000; i++) text += line(headless.id, 'sandbox', t + i);
  appendFileSync(LOG, text);
  const before = changes();
  assert.equal(tail.pollVisitLog({ db, processStart: 0 }), 1000);
  assert.equal(changes(), before, '1000 lines wrote to the database before the flush');
  const daily = () => db.prepare("SELECT SUM(requests) AS n FROM env_activity_daily WHERE app_id = ? AND env = 'sandbox'").get(headless.id).n || 0;
  const was = daily();
  activity.flushActivity(db);
  assert.ok(changes() - before <= 3, `the flush wrote ${changes() - before} rows for one app env and day`);
  assert.equal(daily() - was, 1000);
});

test('lines older than this process move the clock but not the per-day counts; a partial line waits for its end', () => {
  measure();
  activity._resetActivityForTests();
  const daily = () => db.prepare("SELECT SUM(requests) AS n FROM env_activity_daily WHERE app_id = ? AND env = 'production'").get(bypass.id).n || 0;
  const was = daily();
  const old = NOW - 2 * DAY;
  const half = line(bypass.id, 'production', NOW - MIN);
  appendFileSync(LOG, line(bypass.id, 'production', old) + half.slice(0, 20));
  tail.pollVisitLog({ db, processStart: NOW - DAY });
  activity.flushActivity(db);
  const sec = (ms) => Math.floor(ms / 1000) * 1000; // stored to the second
  assert.equal(activity.activityOf(db, bypass.id, 'production').lastRequestAt, sec(old));
  assert.equal(daily(), was, 'a line from before this process was counted again');
  appendFileSync(LOG, half.slice(20));
  tail.pollVisitLog({ db, processStart: NOW - DAY });
  activity.flushActivity(db);
  assert.equal(activity.activityOf(db, bypass.id, 'production').lastRequestAt, sec(NOW - MIN));
  assert.equal(daily(), was + 1);
});

test("Caddy's roll: the old file is read to its end, then the new one from its start", () => {
  measure();
  activity._resetActivityForTests();
  const headless = mkApp('cv-roll', { auth_mode: 'headless' });
  const t = NOW - 10 * MIN;
  appendFileSync(LOG, line(headless.id, 'sandbox', t));
  assert.equal(tail.pollVisitLog({ db, processStart: 0 }), 1);
  appendFileSync(LOG, line(headless.id, 'sandbox', t + 1000));
  renameSync(LOG, LOG + '.1');
  writeFileSync(LOG, line(headless.id, 'sandbox', t + 2000));
  assert.equal(tail.pollVisitLog({ db, processStart: 0 }), 2, 'a line written before the roll, or the new file, was lost');
  assert.equal(activity.activityOf(db, headless.id, 'sandbox').lastRequestAt, Math.round(t + 2000));
});

test('while the log is read, routes without sign-in no longer block; raw TCP and production cron still do', () => {
  const tcp = mkApp('cv-tcp', { auth_mode: 'headless', ingress_type: 'tcp' });
  const cron = mkApp('cv-cron', { auth_mode: 'headless' });
  db.prepare("INSERT INTO app_cron_jobs (app_id, env, name, schedule, command, enabled) VALUES (?, 'production', 'n', '* * * * *', 'true', 1)").run(cron.id);
  tail._resetVisitLogForTests({ path: join(process.env.DATA_DIR, 'absent.log') });
  tail.pollVisitLog({ db });
  assert.equal(tail.visitsMeasured(), false);
  for (const [a, env] of [[headless, 'sandbox'], [bypass, 'production'], [passthrough, 'production']]) {
    assert.match(policy.sleepBlockers(db, a, env).join('; '), /cannot read Caddy's visits log/, `${a.slug} ${env}`);
    assert.equal(lastVisitOf(db, a, env).visits_unknown, true);
  }
  measure();
  for (const [a, env] of [[headless, 'sandbox'], [headless, 'production'], [bypass, 'production'], [passthrough, 'production'], [passthrough, 'sandbox']]) {
    assert.deepEqual(policy.sleepBlockers(db, a, env), [], `${a.slug} ${env}`);
    const v = lastVisitOf(db, a, env);
    assert.equal(v.visits_unknown, false);
    assert.deepEqual(v.visits_unknown_why, []);
  }
  assert.deepEqual(policy.sleepBlockers(db, tcp, 'sandbox'), ['the app publishes a raw TCP port that bypasses AppCrane']);
  assert.equal(lastVisitOf(db, tcp, 'production').visits_unknown, true);
  assert.deepEqual(policy.sleepBlockers(db, cron, 'production'), ['production has enabled cron jobs, which cannot run while it sleeps']);
  assert.deepEqual(policy.sleepBlockers(db, cron, 'sandbox'), []);
  assert.equal(lastVisitOf(db, cron, 'production').visits_unknown, false, 'cron hides no request');
  assert.equal(sleeper.decide(db, tcp, 'production', NOW + 400 * DAY, { processStart: 0 }).action, 'none');
  assert.equal(sleeper.decide(db, cron, 'production', NOW + 400 * DAY, { processStart: 0 }).action, 'none');
});

test('the days rule for a Caddy-counted env runs from its last visit, never from before the log was first read', () => {
  measure();
  const since = tail.visitsMeasuredSince(db);
  assert.ok(since > 0 && since <= Date.now());
  const app = mkApp('cv-upgrade', { auth_mode: 'headless' });
  activity.ensureTracking(db, app.id, 'production', NOW - 60 * DAY);
  const at = since + 7 * DAY;
  assert.equal(sleeper.decide(db, app, 'production', at - MIN, { processStart: 0 }).action, 'none', 'the unseen past before the log read as silence');
  assert.equal(sleeper.decide(db, app, 'production', at, { processStart: 0 }).action, 'sleep');
  assert.equal(sleeper.inactivityForecast(db, app, 'production').sleeps_at, at, 'the forecast reads another clock');
  activity.noteRequest(app.id, 'production', null, since + DAY);
  assert.equal(sleeper.decide(db, app, 'production', at, { processStart: 0 }).action, 'none');
  assert.equal(sleeper.decide(db, app, 'production', since + 8 * DAY, { processStart: 0 }).action, 'sleep');
  const signedIn = mkApp('cv-upgrade-signed');
  activity.ensureTracking(db, signedIn.id, 'production', NOW - 60 * DAY);
  assert.equal(sleeper.decide(db, signedIn, 'production', NOW, { processStart: 0 }).action, 'sleep', 'a forward_auth env waited for the visits log');
});

test('Caddyfile: counted routes are tagged, the rest are not, and sleep off emits none of it', () => {
  const cf = generateCaddyfile();
  const handle = (path) => {
    const i = cf.indexOf(`    handle ${path} {\n`);
    assert.ok(i >= 0, `no handle ${path}`);
    return cf.slice(i, cf.indexOf('\n    }\n', i));
  };
  assert.match(cf, /\n {4}log appcrane_visits \{\n {8}no_hostname\n {8}output file [^\n]+appcrane-visits\.log \{\n {12}mode 0644\n {12}roll_size 10MiB\n {12}roll_keep 1\n/);
  assert.match(cf, /\n {4}log appcrane_access \{/, 'the bypass access log has no name a tagged route can keep');
  assert.match(handle('/cv-headless*'), new RegExp(`log_name appcrane_access appcrane_visits\\n {8}log_append appcrane_env "${headless.id}:production"`));
  assert.match(handle('/cv-headless-sandbox*'), new RegExp(`log_append appcrane_env "${headless.id}:sandbox"`));
  assert.match(handle('/cv-bypass/hook*'), new RegExp(`log_append appcrane_env "${bypass.id}:production"`));
  assert.doesNotMatch(handle('/cv-bypass*'), /log_name|log_append/, 'a forward_auth route is counted twice');
  assert.doesNotMatch(handle('/cv-plain*'), /log_name|log_append/);
  assert.match(cf, /handle_errors \{\n {8}log_append appcrane_skip 1\n/);
  assert.ok(/\n\{\n {4}log appcrane_errors \{\n {8}include http\.log\.error\n/.test(cf), 'error lines of a logged site would reach the default logger');
  // No bypass path anywhere: no access log, only the visits logger. Measured on
  // caddy:2, a failed request's error line then reaches the default logger
  // (the journal), URI and query included, unless the error logger takes it.
  const paths = db.prepare('SELECT id, auth_bypass_paths FROM apps WHERE auth_bypass_paths IS NOT NULL').all();
  db.prepare('UPDATE apps SET auth_bypass_paths = NULL').run();
  try {
    const only = generateCaddyfile();
    assert.doesNotMatch(only, /log appcrane_access|# Access log with query strings redacted/);
    assert.match(only, /\n {4}log appcrane_visits \{/);
    assert.ok(/\n\{\n {4}log appcrane_errors \{\n {8}include http\.log\.error\n/.test(only), 'a site with only the visits logger leaves its error lines to the default logger');
  } finally {
    for (const r of paths) db.prepare('UPDATE apps SET auth_bypass_paths = ? WHERE id = ?').run(r.auth_bypass_paths, r.id);
  }

  policy.setPlatformPolicy(db, { sandbox_idle_minutes: 0, inactive_days: 0, sandbox_schedule: 'off' }, null);
  try {
    const off = generateCaddyfile();
    assert.doesNotMatch(off, /appcrane_visits|appcrane_env|appcrane_skip|appcrane_quiet|log appcrane_access/);
    tail.pollVisitLog({ db });
    assert.equal(tail.visitsMeasured(), false, 'measured although the Caddyfile has no visits logger');
  } finally {
    policy.setPlatformPolicy(db, { inactive_days: 7 }, null);
  }
  setAccessLogDirCheck(() => false);
  try {
    assert.doesNotMatch(generateCaddyfile(), /appcrane_visits/, 'a visits log in a directory that does not exist');
  } finally {
    setAccessLogDirCheck(() => true);
    generateCaddyfile();
  }
});
