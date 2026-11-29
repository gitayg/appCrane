import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// gVisor under APPCRANE_FIPS (services/containerRuntime.js
// assertRunscFipsAllowed). runsc has no FIPS build and hides the kernel FIPS
// flag, so require refuses every runsc start (app and AI helper containers,
// whichever way the policy reached runsc) and every policy change to runsc;
// prefer starts it and warns. Measured through docker.startApp() and
// helperSandboxArgs() against a recording `docker` shim on PATH that reports
// a host WITH runsc, so the refusal is the FIPS gate and not a missing runtime.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-fips-gvisor-'));
process.env.ENCRYPTION_KEY = 'g'.repeat(64);
process.env.LOG_LEVEL = 'error';
delete process.env.APPCRANE_FIPS;

const SHIM_DIR = join(process.env.DATA_DIR, 'bin');
const ARGV_LOG = join(process.env.DATA_DIR, 'docker-argv.log');
mkdirSync(SHIM_DIR, { recursive: true });
writeFileSync(
  join(SHIM_DIR, 'docker'),
  '#!/usr/bin/env node\n' +
  'const { appendFileSync } = require("fs");\n' +
  'const argv = process.argv.slice(2);\n' +
  'appendFileSync(process.env.CRANE_TEST_DOCKER_LOG, argv.map(a => a + "\\n").join("") + "\\0");\n' +
  'if (argv[0] === "info") { process.stdout.write(\'{"runc":{"path":"runc"},"runsc":{"path":"/usr/local/bin/runsc"}}\\n\'); process.exit(0); }\n' +
  'if (argv[0] === "network" && argv[1] === "inspect") { process.stdout.write("false|172.20.0.0/16\\n"); process.exit(0); }\n' +
  'if (argv[0] === "images") process.exit(0);\n' +
  'process.stdout.write("0123456789abcdef\\n");\n',
  { mode: 0o755 },
);
process.env.CRANE_TEST_DOCKER_LOG = ARGV_LOG;
process.env.PATH = `${SHIM_DIR}:${process.env.PATH}`;

const dockerCalls = () => (existsSync(ARGV_LOG) ? readFileSync(ARGV_LOG, 'utf8').split('\0').filter((r) => r.trim()).map((r) => r.split('\n').filter(Boolean)) : []);
const clearDockerCalls = () => { if (existsSync(ARGV_LOG)) rmSync(ARGV_LOG); };
const appRuns = () => dockerCalls().filter((c) => c[0] === 'run' && !c.includes('appcrane-roothelper=true'));

const logger = (await import('../server/utils/logger.js')).default;
const warned = [];
logger.warn = (m) => warned.push(String(m));
logger.info = () => {};
logger.debug = () => {};

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const CR = await import('../server/services/containerRuntime.js');
const { startApp } = await import('../server/services/docker.js');
const { helperSandboxArgs } = await import('../server/services/builder/helperSandbox.js');
const { cryptoStatus } = await import('../server/services/fipsMode.js');

const UPSTREAM = join(process.env.DATA_DIR, 'upstream-resolv.conf');
writeFileSync(UPSTREAM, 'nameserver 192.0.2.53\n');
CR._setResolvSourcesForTests([UPSTREAM]);

const ADMIN_ID = db.prepare("INSERT INTO users (name, email, username, role, active, kind) VALUES ('a', 'a@t.test', 'a', 'platform_admin', 1, 'human')").run().lastInsertRowid;
const ADMIN = { id: ADMIN_ID };
let slot = 800;
function mkApp(slug) {
  const id = db.prepare('INSERT INTO apps (name, slug, slot, source_type) VALUES (?, ?, ?, ?)').run(slug, slug, ++slot, 'managed').lastInsertRowid;
  for (const env of ['production', 'sandbox']) {
    db.prepare('INSERT INTO health_configs (app_id, env) VALUES (?, ?)').run(id, env);
    db.prepare('INSERT INTO health_state (app_id, env) VALUES (?, ?)').run(id, env);
  }
  return db.prepare('SELECT * FROM apps WHERE id = ?').get(id);
}
const START = { env: 'production', image: 'node:20', hostPort: 4500, memoryMb: 256, cpus: 0.5, admission: false };
const refusedForFips = (e) => e.code === 'FIPS_RUNTIME_REFUSED' && e.status === 409
  && /APPCRANE_FIPS=require/.test(e.message) && /no FIPS 140-3 validated/.test(e.message)
  && /fips_enabled/.test(e.message) && /does not fall back to runc/.test(e.message);

const GV = mkApp('fg-override');
const PLAIN = mkApp('fg-plain');
const FLOORED = mkApp('fg-floor');

beforeEach(async () => {
  delete process.env.APPCRANE_FIPS;
  CR._setPlanFloorForTests(null);
  db.prepare("DELETE FROM settings WHERE key = 'container_runtime_default'").run();
  db.prepare('DELETE FROM app_container_runtime').run();
  await CR.setAppOverride(GV, 'runsc', ADMIN, { isPlatformAdmin: true });
  warned.length = 0;
  clearDockerCalls();
});

test('require: an app whose override is runsc is refused before docker info, stop or run', async () => {
  process.env.APPCRANE_FIPS = 'require';
  await assert.rejects(startApp({ ...START, slug: GV.slug }), refusedForFips);
  assert.deepEqual(dockerCalls().filter((c) => ['info', 'run', 'stop', 'rm'].includes(c[0])), []);
});

test('require: a runsc platform default and a runsc plan floor are refused the same way; a runc app still starts', async () => {
  process.env.APPCRANE_FIPS = 'require';
  db.prepare("INSERT INTO settings (key, value) VALUES ('container_runtime_default', 'runsc')").run();
  await assert.rejects(startApp({ ...START, slug: PLAIN.slug }), refusedForFips);
  db.prepare("DELETE FROM settings WHERE key = 'container_runtime_default'").run();
  CR._setPlanFloorForTests((_db, app) => (app.slug === FLOORED.slug ? 'runsc' : null));
  await assert.rejects(startApp({ ...START, slug: FLOORED.slug }), refusedForFips);
  assert.equal(appRuns().length, 0);
  await startApp({ ...START, slug: PLAIN.slug });
  assert.equal(appRuns().length, 1);
  assert.ok(!appRuns()[0].some((t) => t.startsWith('--runtime')));
});

test('require: an AI helper container (helperSandboxArgs) for a runsc app is refused too', async () => {
  process.env.APPCRANE_FIPS = 'require';
  await assert.rejects(helperSandboxArgs({ slug: GV.slug, kind: 'ask', name: 'appcrane-ask-fg' }), refusedForFips);
  delete process.env.APPCRANE_FIPS;
  assert.ok((await helperSandboxArgs({ slug: GV.slug, kind: 'ask', name: 'appcrane-ask-fg' })).includes('--runtime=runsc'));
});

test('require: setting runsc as the platform default or an app override is refused and nothing is written', async () => {
  process.env.APPCRANE_FIPS = 'require';
  await assert.rejects(CR.setPlatformDefault('runsc', ADMIN), refusedForFips);
  assert.equal(CR.platformDefault(), 'runc');
  await assert.rejects(CR.setAppOverride(PLAIN, 'runsc', ADMIN, { isPlatformAdmin: true }), refusedForFips);
  assert.equal(CR.appOverride(PLAIN.id), null);
  assert.equal((await CR.setAppOverride(GV, 'runc', ADMIN, { isPlatformAdmin: true, reason: 'FIPS deployment' })).runtime, 'runc');
});

test('prefer: the runsc start goes ahead and warns; off adds nothing', async () => {
  process.env.APPCRANE_FIPS = 'prefer';
  await startApp({ ...START, slug: GV.slug });
  assert.ok(appRuns()[0].includes('--runtime=runsc'));
  assert.equal(warned.filter((w) => /APPCRANE_FIPS=prefer: App 'fg-override' runs under gVisor/.test(w)).length, 1, JSON.stringify(warned));
  warned.length = 0;
  delete process.env.APPCRANE_FIPS;
  await startApp({ ...START, slug: GV.slug });
  assert.deepEqual(warned.filter((w) => /gVisor/.test(w)), []);
});

test('Settings -> Cryptography lists the runsc apps and their source, and the claim is withheld', () => {
  CR._setPlanFloorForTests((_db, app) => (app.slug === FLOORED.slug ? 'runsc' : null));
  const g = CR.runscUnderFips(db);
  assert.deepEqual(g, { platformDefault: 'runc', apps: [{ slug: 'fg-floor', source: 'plan' }, { slug: 'fg-override', source: 'app' }], error: null });
  const s = cryptoStatus(db, {
    env: { APPCRANE_FIPS: 'require' }, getFips: () => 1, check: () => ({ ok: true, md5Available: false, checks: [] }),
    kernel: () => ({ state: 'enabled', detail: 'x' }), gvisor: g, scanner: { image: 'registry.example.test/trivy-fips:1', isDefault: false, error: null },
  });
  const w = s.warnings.find((x) => x.id === 'gvisor');
  assert.match(w.detail, /fg-floor, fg-override/);
  assert.match(w.detail, /those starts are refused/);
  assert.equal(s.claimable, false);
  assert.ok(s.outsideThisProcess.some((x) => x.id === 'gvisor'));
});
