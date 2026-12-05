import { test, beforeEach, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { randomBytes } from 'crypto';
import express from 'express';

// gVisor and egress without AppCrane Pro (server/pro/stubs/gvisor.js and
// egress.js, the rule for a missing package in the appcrane-pro DESIGN.md),
// through the public decision point (server/services/containerIsolation.js)
// and the real start paths: docker.startApp / restartApp against a recording
// `docker` shim on PATH, env wake, the helper sandbox, and the routes on a
// real express app with real sessions. The registry is told both features are
// absent, so this runs the same with or without the Pro overlay installed.
//
// Fail closed: an app set to run under runsc (platform setting, app override,
// plan floor) or with egress enforcement on is refused, before any container
// of it is stopped or started; never started on runc or open. Coder egress
// mode enforce refuses helper containers. Every route answers 402.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-pro-isolation-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'i'.repeat(64);
process.env.LOG_LEVEL = 'error';

const SHIM_DIR = join(ROOT, 'bin');
const ARGV_LOG = join(ROOT, 'docker-argv.log');
mkdirSync(SHIM_DIR, { recursive: true });
writeFileSync(
  join(SHIM_DIR, 'docker'),
  '#!/usr/bin/env node\n' +
  'const { appendFileSync } = require("fs");\n' +
  'const argv = process.argv.slice(2);\n' +
  'appendFileSync(process.env.CRANE_TEST_DOCKER_LOG, argv.map(a => a + "\\n").join("") + "\\0");\n' +
  'if (argv[0] === "network" && argv[1] === "inspect") { process.stdout.write("false|172.20.0.0/16\\n"); process.exit(0); }\n' +
  'if (argv[0] === "images") process.exit(0);\n' +
  'process.stdout.write("0123456789abcdef\\n");\n',
  { mode: 0o755 },
);
process.env.CRANE_TEST_DOCKER_LOG = ARGV_LOG;
process.env.PATH = `${SHIM_DIR}:${process.env.PATH}`;

const logger = (await import('../server/utils/logger.js')).default;
const warned = [];
for (const lvl of ['info', 'debug']) logger[lvl] = () => {};
logger.warn = (m) => warned.push(String(m));

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { hashApiKey } = await import('../server/services/encryption.js');
const { errorHandler } = await import('../server/utils/errors.js');
const pro = await import('../server/pro/index.js');
const gvisor = await import('../server/pro/stubs/gvisor.js');
const egress = await import('../server/pro/stubs/egress.js');
const isolation = await import('../server/services/containerIsolation.js');
const { startApp, restartApp, stopApp } = await import('../server/services/docker.js');
const { helperSandboxArgs } = await import('../server/services/builder/helperSandbox.js');
const envWake = await import('../server/services/envWake.js');

function dockerCalls() {
  if (!existsSync(ARGV_LOG)) return [];
  return readFileSync(ARGV_LOG, 'utf8').split('\0').filter((r) => r.trim() !== '').map((r) => r.split('\n').filter((l) => l !== ''));
}
const clearDockerCalls = () => { if (existsSync(ARGV_LOG)) rmSync(ARGV_LOG); };
const touchedContainer = (slug) => dockerCalls().filter((c) => ['run', 'create', 'stop', 'rm', 'start', 'restart'].includes(c[0]) && c.some((t) => t.includes(`appcrane-${slug}-`)));
const refused = (re) => (e) => e.status === 402 && e.code === 'PRO_REQUIRED' && re.test(e.message) && e.message.includes('https://appcrane.dev/contact.html');

let slot = 9400;
function mkApp(slug) {
  db.prepare('INSERT INTO apps (name, slug, slot, source_type) VALUES (?, ?, ?, ?)').run(slug, slug, ++slot, 'managed');
  return db.prepare('SELECT * FROM apps WHERE slug = ?').get(slug);
}
function mkUser(role) {
  const tag = randomBytes(4).toString('hex');
  const id = Number(db.prepare("INSERT INTO users (name, email, username, role, api_key_hash, active, kind) VALUES (?, ?, ?, ?, ?, 1, 'human')")
    .run(`u${tag}`, `u${tag}@t.test`, `u${tag}`, role, hashApiKey(randomBytes(16).toString('hex'))).lastInsertRowid);
  const token = randomBytes(24).toString('base64url');
  db.prepare("INSERT INTO identity_sessions (user_id, token_hash, expires_at) VALUES (?, ?, datetime('now', '+1 day'))").run(id, hashApiKey(token));
  return { id, token };
}
const setSetting = (key, value) => db.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(key, value);
const setOverride = (app, runtime) => db.prepare("INSERT INTO app_container_runtime (app_id, runtime, reason) VALUES (?, ?, 'test') ON CONFLICT(app_id) DO UPDATE SET runtime = excluded.runtime").run(app.id, runtime);
const setEnforced = (app, on) => db.prepare("INSERT INTO app_egress (app_id, enforced) VALUES (?, ?) ON CONFLICT(app_id) DO UPDATE SET enforced = excluded.enforced").run(app.id, on ? 1 : 0);

const ADMIN = mkUser('platform_admin');
const MEMBER = mkUser('user');
const PLAIN = mkApp('iso-plain');
const RUNSC = mkApp('iso-runsc');
const EXCEPTION = mkApp('iso-exception');
const FLOORED = mkApp('iso-floor');
const FENCED = mkApp('iso-fenced');

const api = express();
api.use(express.json());
api.use('/api/container-runtime', pro.proRouter('gvisor', 'adminRouter'));
api.use('/api/apps', pro.proRouter('gvisor', 'appRouter'));
api.use('/api/egress', pro.proRouter('egress', 'adminRouter'));
api.use('/api/apps', pro.proRouter('egress', 'appRouter'));
api.use('/api/apps', (await import('../server/routes/health.js')).default);
api.use(errorHandler);
const listener = await new Promise((r) => { const s = api.listen(0, '127.0.0.1', () => r(s)); });
const BASE = `http://127.0.0.1:${listener.address().port}`;

after(() => {
  listener.close();
  pro._setProForTests(null);
  gvisor._setPlanFloorForTests(null);
  egress._setDockerForTests(null);
  envWake._setWakeDepsForTests(null);
  rmSync(ROOT, { recursive: true, force: true });
});

beforeEach(() => {
  pro._setProForTests({ modules: { gvisor: null, egress: null } });
  gvisor._setPlanFloorForTests((_db, app) => (app?.slug === FLOORED.slug ? 'runsc' : null));
  db.prepare("DELETE FROM settings WHERE key IN ('container_runtime_default', 'egress_mode', 'egress_coder_mode')").run();
  db.prepare('DELETE FROM app_container_runtime').run();
  db.prepare('DELETE FROM app_egress').run();
  setOverride(RUNSC, 'runsc');
  setOverride(FLOORED, 'runc');
  setEnforced(FENCED, true);
  clearDockerCalls();
  warned.length = 0;
});

async function call(token, method, path, body) {
  const r = await fetch(`${BASE}${path}`, { method, headers: { 'Content-Type': 'application/json', ...(token && { Authorization: `Bearer ${token}` }) }, ...(body !== undefined && { body: JSON.stringify(body) }) });
  let json = null;
  try { json = await r.json(); } catch (_) { /* not json */ }
  return { status: r.status, body: json };
}

test('the registry hands out both stubs when the overlay is absent, each with its whole interface', () => {
  for (const [f, stub] of [['gvisor', gvisor], ['egress', egress]]) {
    assert.equal(pro.has(f), false, f);
    assert.equal(pro.getSync(f), stub, f);
    assert.equal(stub.available, false);
    for (const k of stub.PRO_INTERFACE) assert.ok(k in stub, `${f}.${k}`);
  }
});

test('gVisor: runc by default; an explicit runsc (setting, override, plan floor) is refused, never downgraded', async () => {
  assert.deepEqual(await isolation.appStartIsolation({ slug: PLAIN.slug, env: 'production' }), { egress: null, runtimeArgs: [] });
  await assert.rejects(isolation.appStartIsolation({ slug: RUNSC.slug, env: 'production' }), refused(/must run under gVisor \(runsc: app override\).*does not fall back to runc/));
  await assert.rejects(isolation.assertStartAllowed({ slug: FLOORED.slug, env: 'production' }), refused(/runsc: plan floor/), 'a plan floor outranks a runc override');
  setSetting('container_runtime_default', 'runsc');
  await assert.rejects(isolation.assertStartAllowed({ slug: PLAIN.slug, env: 'sandbox' }), refused(/runsc: platform setting/));
  await assert.rejects(isolation.assertStartAllowed({ slug: 'no-such-app', env: 'sandbox' }), refused(/platform setting/), 'an app row that cannot be found gets the platform setting');
  setOverride(EXCEPTION, 'runc');
  assert.deepEqual(await isolation.appStartIsolation({ slug: EXCEPTION.slug, env: 'production' }), { egress: null, runtimeArgs: [] }, 'a runc exception below a runsc default starts, as it does with Pro');
  setSetting('container_runtime_default', 'runc');
  await isolation.assertStartAllowed({ slug: PLAIN.slug, env: 'production' });
  assert.equal(db.prepare("SELECT value FROM settings WHERE key = 'container_runtime_default'").get().value, 'runc', 'nothing stored is changed');
});

test('egress: an app with enforcement on is refused; the platform mode refuses every app; a disabled flag is open', async () => {
  await assert.rejects(isolation.appStartIsolation({ slug: FENCED.slug, env: 'production' }), refused(/iso-fenced' \(production\) has egress enforcement on.*running container was left as it is/));
  await isolation.assertStartAllowed({ slug: PLAIN.slug, env: 'production' });
  setEnforced(FENCED, false);
  await isolation.assertStartAllowed({ slug: FENCED.slug, env: 'production' });
  setSetting('egress_mode', 'enforced');
  await assert.rejects(isolation.assertStartAllowed({ slug: PLAIN.slug, env: 'sandbox' }), refused(/egress enforcement on/));
  setSetting('egress_mode', 'open');
  await isolation.assertStartAllowed({ slug: PLAIN.slug, env: 'sandbox' });
});

const START = { env: 'production', image: 'node:20', hostPort: 4400, memoryMb: 256, cpus: 0.5, admission: false };

test('docker.startApp: a refused start touches no container of the app (no stop, rm or run)', async () => {
  for (const app of [RUNSC, FENCED, FLOORED]) {
    clearDockerCalls();
    await assert.rejects(startApp({ ...START, slug: app.slug }), (e) => e.status === 402 && e.code === 'PRO_REQUIRED', app.slug);
    assert.deepEqual(touchedContainer(app.slug), [], `${app.slug}: ${JSON.stringify(dockerCalls().map((c) => c.slice(0, 2)))}`);
  }
});

test('docker.startApp: an app with no protection set starts under runc on the app network, no egress env', async () => {
  await startApp({ ...START, slug: PLAIN.slug });
  const run = dockerCalls().find((c) => c[0] === 'run' && c.includes(`appcrane-${PLAIN.slug}-production`));
  assert.ok(run, JSON.stringify(dockerCalls().map((c) => c[0])));
  assert.ok(!run.some((t) => t.startsWith('--runtime')), run.join(' '));
  assert.equal(run[run.indexOf('--network') + 1], 'appcrane-apps');
  assert.ok(!run.some((t) => /^(HTTPS?_PROXY|APPCRANE_EGRESS)=/.test(t)), run.join(' '));
});

test('docker.restartApp: refused before `docker restart`', async () => {
  for (const app of [RUNSC, FENCED]) {
    clearDockerCalls();
    await assert.rejects(restartApp(app.slug, 'production'), (e) => e.status === 402, app.slug);
    assert.ok(!dockerCalls().some((c) => c[0] === 'restart'), JSON.stringify(dockerCalls().map((c) => c.slice(0, 2))));
  }
});

test('wake from sleep: refused before `docker start`, the env stays asleep with the reason', async () => {
  const started = [];
  envWake._setWakeDepsForTests({
    docker: async (args) => { started.push(args); return ''; },
    admit: async () => {}, verifyTrust: async () => {}, assertDisk: async () => {}, audit: () => {},
    probe: async () => ({ ok: true }), sleep: async () => {}, healthWaitMs: 10,
  });
  try {
    for (const app of [RUNSC, FENCED]) {
      db.prepare("INSERT INTO env_sleep (app_id, env, state) VALUES (?, 'production', 'sleeping') ON CONFLICT(app_id, env) DO UPDATE SET state = 'sleeping'").run(app.id);
      const r = await envWake.wakeEnv(app, 'production', { reason: 'test' });
      assert.equal(r.ok, false, app.slug);
      assert.equal(r.code, 'PRO_REQUIRED');
      assert.deepEqual(started, [], `${app.slug} was started`);
      const row = db.prepare("SELECT state, last_error FROM env_sleep WHERE app_id = ? AND env = 'production'").get(app.id);
      assert.equal(row.state, 'sleeping');
      assert.match(row.last_error, /needs AppCrane Pro/);
    }
  } finally {
    envWake._setWakeDepsForTests(null);
  }
});

test('helper containers: a runsc app is refused; coder egress enforce refuses every helper; observe and off start with no proxy', async () => {
  await assert.rejects(helperSandboxArgs({ slug: RUNSC.slug, kind: 'coder' }), refused(/runsc/));
  assert.deepEqual(await helperSandboxArgs({ slug: PLAIN.slug, kind: 'agent' }), ['--network', 'appcrane-apps']);
  assert.deepEqual(await helperSandboxArgs({ kind: 'ask' }), ['--network', 'appcrane-apps'], 'no app: no runtime, as with Pro');
  setSetting('egress_coder_mode', 'enforce');
  for (const kind of ['coder', 'agent', 'ask', 'crew', 'npm']) {
    await assert.rejects(helperSandboxArgs({ slug: PLAIN.slug, kind }), refused(new RegExp(`Coder egress is enforced.*a ${kind} container`)), kind);
  }
  await assert.rejects(helperSandboxArgs({ kind: 'agent' }), refused(/Coder egress is enforced/));
  assert.ok(!dockerCalls().some((c) => c[0] === 'run'), 'a helper anchor or probe was started');
  setSetting('egress_coder_mode', 'off');
  assert.deepEqual(await helperSandboxArgs({ slug: PLAIN.slug, kind: 'npm' }), ['--network', 'appcrane-apps']);
  assert.deepEqual(await isolation.helperRuntimeArgs(PLAIN.slug), []);
  await assert.rejects(isolation.helperRuntimeArgs(RUNSC.slug), refused(/runsc/));
  assert.deepEqual(isolation.fitHelperArgv(['run', '--add-host', 'h:1']), ['run', '--add-host', 'h:1']);
  await isolation.releaseHelperArgv(['--network', 'container:crane-egress-helper.x']);
  await isolation.releaseHelperNamed('x');
});

test('stopApp removes a leftover egress anchor only where egress was ever set up', async () => {
  const calls = [];
  egress._setDockerForTests(async (args) => { calls.push(args); return ''; });
  try {
    await stopApp(PLAIN.slug, 'production');
    assert.deepEqual(calls, [], 'a platform that never touched egress runs no extra docker call');
    await stopApp(FENCED.slug, 'sandbox');
    assert.deepEqual(calls, [['rm', '-f', `crane-egress-anchor.${FENCED.slug}.sandbox`]]);
  } finally {
    egress._setDockerForTests(null);
  }
});

test('boot: nothing to resume; a notice when something is set up to be enforced', async () => {
  db.prepare('DELETE FROM app_egress').run();
  assert.equal(await isolation.resumeIsolation(), false);
  assert.equal(warned.length, 0);
  setEnforced(FENCED, true);
  setSetting('egress_coder_mode', 'enforce');
  assert.equal(await isolation.resumeIsolation(), false);
  assert.match(warned.join('\n'), /no egress proxy; egress-enforced apps are refused at their next start and coder and helper containers are refused/);
});

test('routes: 401 without a session, 403 for a member on the admin routes, then 402 PRO_REQUIRED; nothing written', async () => {
  const admin = [['GET', '/api/container-runtime/settings'], ['PUT', '/api/container-runtime/settings', { default: 'runc' }],
    ['GET', '/api/egress/settings'], ['PUT', '/api/egress/settings', { mode: 'enforced' }], ['GET', '/api/egress/coder'],
    ['PUT', '/api/egress/coder', { mode: 'off' }], ['GET', '/api/egress/coder/log']];
  for (const [m, p, b] of admin) {
    assert.equal((await call(null, m, p, b)).status, 401, `${m} ${p}`);
    assert.equal((await call(MEMBER.token, m, p, b)).status, 403, `${m} ${p}`);
    const r = await call(ADMIN.token, m, p, b);
    assert.equal(r.status, 402, `${m} ${p}`);
    assert.equal(r.body.error.code, 'PRO_REQUIRED');
  }
  for (const [m, p, b] of [['GET', `/api/apps/${PLAIN.slug}/runtime`], ['PUT', `/api/apps/${PLAIN.slug}/runtime`, { runtime: 'runc', reason: 'testing it' }],
    ['GET', `/api/apps/${PLAIN.slug}/egress`], ['PUT', `/api/apps/${PLAIN.slug}/egress`, { enforced: true }]]) {
    assert.equal((await call(null, m, p, b)).status, 401, `${m} ${p}`);
    const r = await call(ADMIN.token, m, p, b);
    assert.equal(r.status, 402, `${m} ${p}`);
    assert.equal(r.body.error.code, 'PRO_REQUIRED');
  }
  assert.equal((await call(ADMIN.token, 'GET', '/api/apps/no-such-app/runtime')).status, 404);
  assert.equal((await call(MEMBER.token, 'PUT', `/api/apps/${PLAIN.slug}/egress`, { enforced: false })).status, 403, 'switching an app is still platform admin only');
  assert.equal(db.prepare("SELECT value FROM settings WHERE key IN ('container_runtime_default', 'egress_mode', 'egress_coder_mode')").get(), undefined);
  assert.equal(db.prepare('SELECT enforced FROM app_egress WHERE app_id = ?').get(PLAIN.id), undefined);
});

test('health and Settings > Cryptography: the runtime reported without Pro', async () => {
  const h = await call(ADMIN.token, 'GET', `/api/apps/${RUNSC.slug}/health/production`);
  assert.equal(h.status, 200);
  assert.equal(h.body.runtime.desired, 'runsc');
  assert.equal(h.body.runtime.source, 'app');
  assert.equal(h.body.runtime.pro_required, 'gvisor');
  assert.match(h.body.runtime.notice, /next start is refused/);
  const plain = await call(ADMIN.token, 'GET', `/api/apps/${PLAIN.slug}/health/production`);
  assert.equal(plain.body.runtime.desired, 'runc');
  assert.deepEqual(pro.getSync('gvisor').runscUnderFips(db), { platformDefault: 'runc', apps: [], error: null });
});
