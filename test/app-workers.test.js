import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'child_process';
import { mkdtempSync, readFileSync, existsSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// Background workers (services/appWorkers.js). "docker exec" is replaced by running
// the same shell commands here, so the real start and stop scripts are what is tested.
const DATA = process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-workers-'));
process.env.ENCRYPTION_KEY = 'c'.repeat(64);
const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const W = await import('../server/services/appWorkers.js');
const { sleepBlockers } = await import('../server/services/sleepPolicy.js');

const owner = Number(db.prepare("INSERT INTO users (name,email,role,active,kind) VALUES ('Olga','olga@acme.test','user',1,'human')").run().lastInsertRowid);
let slot = 0;
const mkApp = (slug) => {
  const id = Number(db.prepare("INSERT INTO apps (name,slug,slot,source_type) VALUES (?,?,?,'managed')").run(slug, slug, ++slot).lastInsertRowid);
  db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(id, owner);
  return db.prepare('SELECT * FROM apps WHERE id = ?').get(id);
};
const uniq = `t${process.pid}`;
let containers = new Map();
const d = W._dockerForTests;
const realStop = d.stop;
void realStop;
let STOP = null;
d.running = async () => containers;
d.stop = (name, worker) => new Promise((res) => { const c = spawn('sh', ['-c', STOP, 'sh', worker], { stdio: 'ignore' }); c.on('close', (code) => res({ code })); }); // nosemgrep: dangerous-spawn-shell — a fixed script from this repository
d.start = (_n, worker, command) => spawn('sh', ['-c', command], { env: { PATH: process.env.PATH, APPCRANE_WORKER: worker }, stdio: ['ignore', 'pipe', 'pipe'] });
STOP = /const STOP = `([\s\S]*?)`;/.exec(readFileSync(new URL('../server/services/appWorkers.js', import.meta.url), 'utf8'))[1].replaceAll('\\\\', '\\').replaceAll('\\$', '$');
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const until = async (fn, ms = 8000) => { const t = Date.now(); while (Date.now() - t < ms) { if (await fn()) return true; await sleep(50); } return false; };
const alive = (name) => { try { return execFileSync('sh', ['-c', `for p in /proc/[0-9]*; do tr '\\0' '\\n' 2>/dev/null < $p/environ | grep -qxF "APPCRANE_WORKER=${name}" && echo x; done; true`], { encoding: 'utf8' }).trim().split('\n').filter(Boolean).length; } catch { return -1; } };
after(async () => { db.prepare('DELETE FROM app_workers').run(); await W.tick(); await until(() => alive(`${uniq}-q`) === 0); });

test('the manifest: names, commands and environments are checked', () => {
  assert.deepEqual(W.parseWorkers([{ name: 'a', command: ' x ' }, { name: 'b', command: 'y', env: 'production' }], 'sandbox'), [{ name: 'a', command: 'x' }]);
  assert.deepEqual(W.parseWorkers(undefined, 'sandbox'), []);
  for (const bad of [{}, 'x', [{ name: 'A', command: 'x' }], [{ name: 'a' }], [{ name: 'a', command: 'x' }, { name: 'a', command: 'y' }], [{ name: 'a', command: 'x', env: 'prod' }], [{ name: 'a;b', command: 'x' }], Array.from({ length: 6 }, (_, i) => ({ name: `w${i}`, command: 'x' }))]) assert.throws(() => W.parseWorkers(bad, 'sandbox'), undefined, JSON.stringify(bad));
});

test('a worker starts with the container, is restarted on demand, and its children end with it', { skip: !existsSync('/proc/self/environ') && 'needs /proc' }, async () => {
  const app = mkApp('queue'); const name = `${uniq}-q`; const file = join(DATA, 'ran');
  W.syncWorkers(db, app.id, 'production', [{ name, command: `echo start >> ${file}; echo hello; sleep 300 & wait` }]);
  await W.tick();
  assert.equal(existsSync(file), false, 'no container, nothing started');
  containers = new Map([['appcrane-queue-production', 'c1']]);
  const dep = db.prepare("INSERT INTO deployments (app_id, env, status) VALUES (?, 'production', 'deploying')").run(app.id).lastInsertRowid;
  await W.tick(); await sleep(200);
  assert.equal(existsSync(file), false, 'not while a deploy runs');
  db.prepare("UPDATE deployments SET status = 'live' WHERE id = ?").run(dep);
  await W.tick();
  assert.ok(await until(() => W.listWorkers(db, app)[0].output?.includes('hello')));
  const [w] = W.listWorkers(db, app);
  assert.equal(w.status, 'running'); assert.equal(w.restarts, 0); assert.ok(alive(name) >= 2);
  assert.ok(sleepBlockers(db, app, 'production').some((r) => /background worker/.test(r)));
  assert.equal(sleepBlockers(db, app, 'sandbox').some((r) => /background worker/.test(r)), false);

  await W.restartWorker(db, app, w.id);
  assert.ok(await until(() => readFileSync(file, 'utf8') === 'start\nstart\n'));
  assert.ok(await until(() => alive(name) === 2), 'the old sleep is gone too');
  assert.equal(W.listWorkers(db, app)[0].restarts, 0, 'asked for, so not counted');

  // A new container: started again in it.
  containers = new Map([['appcrane-queue-production', 'c2']]);
  await W.tick(); await until(() => !W.listWorkers(db, app)[0].running_since);
  await until(async () => { await W.tick(); return readFileSync(file, 'utf8') === 'start\nstart\nstart\n'; });
  assert.equal(readFileSync(file, 'utf8'), 'start\nstart\nstart\n');

  await W.pauseWorker(db, app, w.id, true);
  assert.ok(await until(() => alive(name) === 0)); assert.equal(W.listWorkers(db, app)[0].status, 'paused');
  W.syncWorkers(db, app.id, 'production', [{ name, command: 'sleep 300' }]);
  assert.equal(W.listWorkers(db, app)[0].status, 'paused', 'a deploy keeps the pause');
  await W.pauseWorker(db, app, w.id, false);
  assert.ok(await until(() => alive(name) >= 1));
  W.syncWorkers(db, app.id, 'production', []);
  await W.tick();
  assert.ok(await until(() => alive(name) === 0), 'gone from the manifest, gone from the container');
  await assert.rejects(() => W.restartWorker(db, app, w.id), /not found/);
});

test('one that keeps ending is retried more and more slowly, and mailed about once', async () => {
  const app = mkApp('crash'); const name = `${uniq}-c`;
  W.syncWorkers(db, app.id, 'production', [{ name, command: 'echo boom >&2; exit 3' }]);
  containers = new Map([['appcrane-crash-production', 'c1']]);
  const mails = () => db.prepare("SELECT subject, body_text FROM email_queue WHERE source = 'worker-failing'").all();
  let t = Date.now();
  for (let i = 1; i <= 7; i++) {
    await W.tick(t);
    assert.ok(await until(() => W.listWorkers(db, app)[0].restarts === i), `round ${i}`);
    const { restarts } = W.listWorkers(db, app)[0];
    await W.tick(Date.now() + 1000); await sleep(30);
    assert.equal(W.listWorkers(db, app)[0].restarts, restarts, 'waits before the next try');
    t = Date.now() + 301_000;
  }
  const [w] = W.listWorkers(db, app);
  assert.equal(w.status, 'failing'); assert.equal(w.last_exit_code, 3); assert.match(w.output, /boom/); assert.ok(w.next_start_at);
  assert.equal(mails().length, 1); assert.match(mails()[0].subject, /keeps stopping/);
  assert.deepEqual([0, 1, 2, 3, 4, 9].map(W.waitMs), [2000, 5000, 15000, 60000, 300000, 300000]);
  // It stays up: over, and said once.
  W.syncWorkers(db, app.id, 'production', [{ name, command: 'sleep 300' }]);
  await W.tick(t); assert.ok(await until(() => W.listWorkers(db, app)[0].status === 'running'));
  await W.tick(Date.now() + 61_000);
  assert.equal(db.prepare('SELECT failing_since FROM app_workers WHERE id = ?').get(w.id).failing_since, null);
  assert.equal(mails().length, 2); assert.match(mails()[1].subject, /runs again/);
});
