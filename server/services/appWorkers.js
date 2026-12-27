// Background workers (v2.212.0): processes that keep running beside the app's web
// server, for queues and other work a request should not wait for.
//
//   "workers": [{ "name": "queue", "command": "node worker.js", "env": ["production"] }]
//
// A worker is a `docker exec` in the app's OWN container, held open by this process.
// So it has the app's code, variables, /data, network rules, sandbox runtime and
// limits, and shares its memory and CPU: there is no second container to guard,
// account for, wake or clean up. It ends with the container and starts again with it.
//
// AppCrane starts it again whenever it ends, also with exit code 0, waiting longer
// after each quick end. Five quick ends in a row count as failing: one mail to the
// owners, one more when it has stayed up again.
//
// Ending the docker client does not end the process in the container (docker sends no
// signal on), so every worker process carries APPCRANE_WORKER=<name>, its children
// too, and whoever starts or stops one first ends every process with that mark. That
// is also what cleans up after AppCrane itself restarted.
//
// Production with a worker never sleeps (sleepPolicy.js), like production with jobs.

import { spawn } from 'child_process';
import { getDb } from '../db.js';
import log from '../utils/logger.js';
import { AppError } from '../utils/errors.js';
import { scrubOutput } from './outputScrub.js';
import { sendAppAlert, outputBlock } from './appAlertMail.js';
import { bulletList } from './mail/brandedLayout.js';

export const WORKERS_MAX = 5;
export const TICK_MS = 5_000;
export const QUICK_MS = 60_000;     // shorter than this is a quick end
export const FAILING_AFTER = 5;
export const MAIL_EVERY_MS = 6 * 3_600_000;
export const WORKER_FAILURE_SOURCE = 'worker-failing';
const TAIL = 8192;
const NAME_RE = /^[a-z0-9][a-z0-9_-]{0,39}$/;
const ENVS = ['production', 'sandbox'];

const iso = (ms) => new Date(ms).toISOString();
const containerName = (slug, env) => `appcrane-${slug}-${env}`;
export const waitMs = (quickEnds) => [2_000, 5_000, 15_000, 60_000][quickEnds] ?? 300_000;

/** The manifest's `workers` for one env. Throws on a bad entry. */
export function parseWorkers(value, env) {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) throw new Error('"workers" must be a list');
  if (value.length > WORKERS_MAX) throw new Error(`"workers" can list ${WORKERS_MAX}`);
  const seen = new Set(); const out = [];
  for (const w of value) {
    const name = w?.name; const command = w?.command;
    if (typeof name !== 'string' || !NAME_RE.test(name)) throw new Error('each worker needs a name of lowercase letters, digits, - and _ (up to 40)');
    if (seen.has(name)) throw new Error(`two workers are called "${name}"`);
    seen.add(name);
    if (typeof command !== 'string' || !command.trim() || command.length > 1000 || command.includes('\0')) throw new Error(`worker "${name}" needs a command`);
    const envs = w.env === undefined ? ENVS : [].concat(w.env);
    if (!envs.length || envs.some((e) => !ENVS.includes(e))) throw new Error(`worker "${name}": env is "production", "sandbox" or a list of them`);
    if (envs.includes(env)) out.push({ name, command: command.trim() });
  }
  return out;
}

/** After a deploy went live: the rows become what the manifest lists. */
export function syncWorkers(db, appId, env, value) {
  const list = parseWorkers(value, env);
  db.transaction(() => {
    for (const row of db.prepare('SELECT id, name FROM app_workers WHERE app_id = ? AND env = ?').all(appId, env)) {
      if (!list.some((w) => w.name === row.name)) db.prepare('DELETE FROM app_workers WHERE id = ?').run(row.id);
    }
    for (const w of list) {
      db.prepare(`INSERT INTO app_workers (app_id, env, name, command) VALUES (?, ?, ?, ?)
        ON CONFLICT(app_id, env, name) DO UPDATE SET command = excluded.command`).run(appId, env, w.name, w.command);
    }
  })();
  return list.length;
}

// Every process in the container with the mark, except this shell: TERM, up to 10 s, KILL.
const STOP = `m="APPCRANE_WORKER=$1"; me=$$
marked() { for p in /proc/[0-9]*; do i=\${p#/proc/}; [ "$i" = "$me" ] && continue; tr '\\0' '\\n' 2>/dev/null < "$p/environ" | grep -qxF "$m" && echo "$i"; done; }
l=$(marked); [ -z "$l" ] && exit 0
kill $l 2>/dev/null; n=0
while [ $n -lt 10 ]; do l=$(marked); [ -z "$l" ] && exit 0; sleep 1; n=$((n+1)); done
kill -9 $l 2>/dev/null; exit 0`;

const run = (args, timeoutMs = 20_000) => new Promise((resolve) => {
  let out = '';
  const c = spawn('docker', args, { stdio: ['ignore', 'pipe', 'pipe'] });
  const t = setTimeout(() => c.kill('SIGKILL'), timeoutMs);
  c.stdout.setEncoding('utf8').on('data', (d) => { out += d; });
  c.stderr.resume();
  c.on('error', () => { clearTimeout(t); resolve({ code: -1, out }); });
  c.on('close', (code) => { clearTimeout(t); resolve({ code, out }); });
});

// Tests replace these.
const docker = {
  /** Map name -> container id of what runs, or null when Docker does not answer. */
  async running() {
    const r = await run(['ps', '--no-trunc', '--filter', 'label=appcrane=true', '--format', '{{.Names}}|{{.ID}}']);
    return r.code === 0 ? new Map(r.out.split('\n').filter(Boolean).map((l) => l.split('|'))) : null;
  },
  stop: (name, worker) => run(['exec', name, 'sh', '-c', STOP, 'sh', worker]),
  start: (name, worker, command) => spawn('docker', ['exec', '-e', `APPCRANE_WORKER=${worker}`, name, 'sh', '-c', command], { stdio: ['ignore', 'pipe', 'pipe'] }),
};
export const _dockerForTests = docker;

const live = new Map(); // worker id -> { child, container, command, startedAt, out, quick, nextAt, busy, upNoted }
const stateOf = (id) => { if (!live.has(id)) live.set(id, { child: null, quick: 0, nextAt: 0, busy: false }); return live.get(id); };
let timer = null; let ticking = false;

async function start(row, st, container) {
  st.busy = true;
  try {
    const name = containerName(row.slug, row.env);
    await docker.stop(name, row.name);
    const child = docker.start(name, row.name, row.command);
    Object.assign(st, { child, name, worker: row.name, container, command: row.command, startedAt: Date.now(), out: '', upNoted: false });
    const add = (d) => { st.out = (st.out + d).slice(-TAIL); };
    child.stdout.setEncoding('utf8').on('data', add);
    child.stderr.setEncoding('utf8').on('data', add);
    getDb().prepare('UPDATE app_workers SET started_at = ? WHERE id = ?').run(iso(st.startedAt), row.id);
    let over = false;
    const end = (code, error) => { if (!over) { over = true; ended(row.id, st, child, code, error); } };
    child.on('error', (e) => end(null, e.message));
    child.on('close', (code) => end(code, null));
  } finally { st.busy = false; }
}

function ended(id, st, child, code, error) {
  if (st.child !== child) return; // stopped on purpose
  st.child = null;
  const now = Date.now(); const ran = now - st.startedAt;
  st.quick = ran < QUICK_MS ? st.quick + 1 : 0;
  st.nextAt = now + waitMs(Math.max(0, st.quick - 1));
  try {
    const db = getDb();
    db.prepare('UPDATE app_workers SET last_exit_at = ?, last_exit_code = ?, last_log = ?, restarts = restarts + 1 WHERE id = ?').run(iso(now), code, scrubOutput(st.out || error || ''), id);
    if (st.quick >= FAILING_AFTER) noteFailing(db, id, { code, output: st.out, now });
  } catch (e) { log.warn(`[workers] ${st.name}/${st.worker}: ${e.message}`); }
}

const rowWithApp = (db, id) => {
  const w = db.prepare('SELECT * FROM app_workers WHERE id = ?').get(id);
  return w ? { w, app: db.prepare('SELECT id, slug, name FROM apps WHERE id = ?').get(w.app_id) } : null;
};

function noteFailing(db, id, { code, output, now }) {
  const r = rowWithApp(db, id);
  if (!r) return;
  const since = r.w.failing_since || iso(now);
  if (!r.w.failing_since) db.prepare('UPDATE app_workers SET failing_since = ? WHERE id = ?').run(since, id);
  if (r.w.mailed || (r.w.last_failure_mail_at && now - Date.parse(r.w.last_failure_mail_at) < MAIL_EVERY_MS)) return;
  db.prepare('UPDATE app_workers SET mailed = 1, last_failure_mail_at = ? WHERE id = ?').run(iso(now), id);
  const tail = scrubOutput(String(output || '')).trim().split('\n').slice(-12).join('\n').slice(-1500);
  const facts = [`Runs: ${r.w.command}`, `What happened: it ended ${FAILING_AFTER} times in a row within a minute of starting (last exit code ${code ?? 'unknown'})`, 'AppCrane keeps trying, every 5 minutes. You get one more mail when it stays up.'];
  sendAppAlert(db, {
    app: r.app, env: r.w.env, family: 'app_jobs', source: WORKER_FAILURE_SOURCE, key: `${id}:fail:${iso(now)}`, tab: 'jobs',
    subject: `[AppCrane] Background worker keeps stopping: ${r.w.name} on ${r.app.slug}`,
    intro: `The background worker ${r.w.name} of ${r.app.name || r.app.slug} (${r.w.env}) keeps stopping.`,
    plain: `${facts.map((f) => `- ${f}`).join('\n')}${tail ? `\n\nThe end of its output:\n\n${tail}` : ''}`,
    bodyHtml: bulletList(facts) + (tail ? outputBlock(tail) : ''), cta: 'See the worker',
  });
}

function noteUp(db, id) {
  const r = rowWithApp(db, id);
  if (!r?.w.failing_since) return;
  db.prepare('UPDATE app_workers SET failing_since = NULL, mailed = 0 WHERE id = ?').run(id);
  if (!r.w.mailed) return;
  const since = r.w.failing_since.slice(0, 16).replace('T', ' ');
  sendAppAlert(db, {
    app: r.app, env: r.w.env, family: 'app_jobs', source: WORKER_FAILURE_SOURCE, key: `${id}:ok:${r.w.failing_since}`, tab: 'jobs',
    subject: `[AppCrane] Background worker runs again: ${r.w.name} on ${r.app.slug}`,
    intro: `The background worker ${r.w.name} of ${r.app.name || r.app.slug} (${r.w.env}) runs again.`,
    plain: `It had been stopping since ${since} UTC.`, bodyHtml: `<p style="margin:12px 0 0;">It had been stopping since ${since} UTC.</p>`, cta: 'See the worker',
  });
}

async function stop(st, inContainer = true) {
  const child = st.child; st.child = null;
  if (!child) return;
  st.busy = true;
  try { if (inContainer) await docker.stop(st.name, st.worker); child.kill('SIGKILL'); } finally { st.busy = false; }
}

export async function tick(now = Date.now()) {
  if (ticking) return;
  ticking = true;
  try {
    const db = getDb();
    const rows = db.prepare('SELECT w.*, a.slug FROM app_workers w JOIN apps a ON a.id = w.app_id WHERE w.paused = 0').all();
    if (!rows.length && !live.size) return;
    const running = await docker.running();
    if (!running) return;
    const wanted = new Set(rows.map((r) => r.id));
    for (const [id, st] of live) {
      if (wanted.has(id) || st.busy) continue;
      live.delete(id);
      void stop(st, running.get(st.name) === st.container);
    }
    const deploying = db.prepare("SELECT 1 FROM deployments WHERE app_id = ? AND env = ? AND status IN ('pending','building','deploying') LIMIT 1");
    for (const row of rows) {
      const st = stateOf(row.id);
      if (st.busy) continue;
      const container = running.get(containerName(row.slug, row.env));
      if (!container) { st.quick = 0; st.nextAt = 0; continue; } // asleep, stopped or being replaced
      if (st.child && (st.container !== container || st.command !== row.command)) {
        void stop(st, st.container === container).then(() => { st.quick = 0; st.nextAt = 0; });
        continue;
      }
      if (st.child) {
        if (!st.upNoted && now - st.startedAt >= QUICK_MS) { st.upNoted = true; st.quick = 0; noteUp(db, row.id); }
        continue;
      }
      // A deploy that is not live yet may still replace the container and the list.
      if (now < st.nextAt || deploying.get(row.app_id, row.env)) continue;
      void start(row, st, container).catch((e) => { st.nextAt = Date.now() + 60_000; log.warn(`[workers] ${row.slug}/${row.env}/${row.name}: ${e.message}`); });
    }
  } catch (e) { log.error(`[workers] ${e.message}`); } finally { ticking = false; }
}

export function startAppWorkers() {
  if (timer) return;
  timer = setInterval(() => { void tick(); }, TICK_MS);
  timer.unref?.();
}
export function stopAppWorkers() { if (timer) clearInterval(timer); timer = null; }

/** For the Jobs tab and the MCP tool. */
export function listWorkers(db, app, { env = null } = {}) {
  return db.prepare(`SELECT * FROM app_workers WHERE app_id = ? ${env ? 'AND env = ?' : ''} ORDER BY env, name`).all(...(env ? [app.id, env] : [app.id])).map((w) => {
    const st = live.get(w.id); const up = !!st?.child;
    return {
      id: w.id, env: w.env, name: w.name, command: w.command,
      status: w.paused ? 'paused' : up ? 'running' : w.failing_since ? 'failing' : 'waiting',
      running_since: up ? iso(st.startedAt) : null, restarts: w.restarts, failing_since: w.failing_since,
      last_exit_at: w.last_exit_at, last_exit_code: w.last_exit_code,
      next_start_at: !up && !w.paused && st?.nextAt > Date.now() ? iso(st.nextAt) : null,
      output: scrubOutput((up && st.out) || w.last_log || '') || null,
    };
  });
}

const own = (db, app, id) => {
  const w = db.prepare('SELECT * FROM app_workers WHERE id = ? AND app_id = ?').get(id, app.id);
  if (!w) throw new AppError('Worker not found', 404, 'NOT_FOUND');
  return w;
};

export async function restartWorker(db, app, id) {
  const w = own(db, app, id);
  if (w.paused) throw new AppError('This worker is paused. Resume it first.', 409, 'PAUSED');
  const st = stateOf(w.id);
  if (!st.busy) await stop(st);
  st.quick = 0; st.nextAt = 0;
  await tick();
}

export async function pauseWorker(db, app, id, paused) {
  if (typeof paused !== 'boolean') throw new AppError('paused must be true or false', 400, 'VALIDATION');
  const w = own(db, app, id);
  db.prepare('UPDATE app_workers SET paused = ? WHERE id = ?').run(paused ? 1 : 0, w.id);
  if (!paused) { const st = stateOf(w.id); st.quick = 0; st.nextAt = 0; }
  await tick();
}
