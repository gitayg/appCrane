import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// gVisor under APPCRANE_FIPS (services/containerRuntime.js
// noteRunscUnderFips). AppCrane's FIPS claim covers AppCrane's own components,
// not the apps deployed on it, so require and prefer start runsc containers
// (app and AI helper containers, whichever way the policy reached runsc) and
// accept every policy change to runsc, logging one info line per process.
// Measured through docker.startApp() and helperSandboxArgs() against a
// recording `docker` shim on PATH that reports a host WITH runsc.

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
const infos = [];
logger.warn = (m) => warned.push(String(m));
logger.info = (m) => infos.push(String(m));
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
  infos.length = 0;
  CR._resetFipsNoteForTests();
  clearDockerCalls();
});

const fipsNotes = () => infos.filter((m) => /outside AppCrane's FIPS claim/.test(m));

test('require: an app whose override is runsc starts under runsc', async () => {
  process.env.APPCRANE_FIPS = 'require';
  await startApp({ ...START, slug: GV.slug });
  assert.equal(appRuns().length, 1);
  assert.ok(appRuns()[0].includes('--runtime=runsc'));
});

test('require: a runsc platform setting, the built-in runsc default and a runsc plan floor all start under runsc', async () => {
  process.env.APPCRANE_FIPS = 'require';
  db.prepare("INSERT INTO settings (key, value) VALUES ('container_runtime_default', 'runsc')").run();
  await startApp({ ...START, slug: PLAIN.slug });
  db.prepare("DELETE FROM settings WHERE key = 'container_runtime_default'").run();
  await startApp({ ...START, slug: PLAIN.slug });
  db.prepare("INSERT INTO settings (key, value) VALUES ('container_runtime_default', 'runc')").run();
  CR._setPlanFloorForTests((_db, app) => (app.slug === FLOORED.slug ? 'runsc' : null));
  await startApp({ ...START, slug: FLOORED.slug });
  await startApp({ ...START, slug: PLAIN.slug });
  const runs = appRuns();
  assert.equal(runs.length, 4);
  assert.deepEqual(runs.map((r) => r.includes('--runtime=runsc')), [true, true, true, false]);
});

test('require: an AI helper container (helperSandboxArgs) for a runsc app gets --runtime=runsc', async () => {
  process.env.APPCRANE_FIPS = 'require';
  assert.ok((await helperSandboxArgs({ slug: GV.slug, kind: 'ask', name: 'appcrane-ask-fg' })).includes('--runtime=runsc'));
});

test('require: setting runsc as the platform default or an app override is accepted', async () => {
  process.env.APPCRANE_FIPS = 'require';
  assert.equal(await CR.setPlatformDefault('runsc', ADMIN), 'runsc');
  assert.equal(CR.platformDefaultSource(), 'setting');
  db.prepare("UPDATE settings SET value = 'runc' WHERE key = 'container_runtime_default'").run();
  assert.equal((await CR.setAppOverride(PLAIN, 'runsc', ADMIN, { isPlatformAdmin: true })).runtime, 'runsc');
  assert.equal(CR.appOverride(PLAIN.id).runtime, 'runsc');
});

test('prefer and require log one info line per process, never a warning; off logs nothing', async () => {
  process.env.APPCRANE_FIPS = 'prefer';
  await startApp({ ...START, slug: GV.slug });
  process.env.APPCRANE_FIPS = 'require';
  await startApp({ ...START, slug: GV.slug });
  assert.equal(fipsNotes().length, 1, JSON.stringify(infos));
  assert.match(fipsNotes()[0], /manage their own cryptography/);
  assert.deepEqual(warned.filter((w) => /gVisor/.test(w)), []);
  CR._resetFipsNoteForTests();
  infos.length = 0;
  delete process.env.APPCRANE_FIPS;
  await startApp({ ...START, slug: GV.slug });
  assert.deepEqual(fipsNotes(), []);
  assert.ok(appRuns().every((r) => r.includes('--runtime=runsc')));
});

test('Settings -> Cryptography lists the gVisor apps for information; no warning, and the claim is not withheld', () => {
  CR._setPlanFloorForTests((_db, app) => (app.slug === FLOORED.slug ? 'runsc' : null));
  db.prepare("INSERT INTO settings (key, value) VALUES ('container_runtime_default', 'runc')").run();
  const g = CR.runscUnderFips(db);
  assert.deepEqual(g, { platformDefault: 'runc', apps: [{ slug: 'fg-floor', source: 'plan' }, { slug: 'fg-override', source: 'app' }], error: null });
  const s = cryptoStatus(db, {
    env: { APPCRANE_FIPS: 'require' }, getFips: () => 1, check: () => ({ ok: true, md5Available: false, checks: [] }),
    kernel: () => ({ state: 'enabled', detail: 'x' }), gvisor: g, scanner: { image: 'registry.example.test/trivy-fips:1', isDefault: false, error: null },
  });
  assert.deepEqual(s.warnings.filter((x) => /gvisor/.test(x.id)), []);
  assert.equal(s.claimable, true);
  assert.deepEqual(s.gvisor.apps.map((a) => a.slug), ['fg-floor', 'fg-override']);
  assert.match(s.gvisor.note, /manage their own cryptography, outside AppCrane's FIPS claim/);
  const unreadable = cryptoStatus(db, {
    env: { APPCRANE_FIPS: 'require' }, getFips: () => 1, check: () => ({ ok: true, md5Available: false, checks: [] }),
    kernel: () => ({ state: 'enabled', detail: 'x' }), gvisor: { platformDefault: null, apps: [], error: 'boom' }, scanner: { image: 'registry.example.test/trivy-fips:1', isDefault: false, error: null },
  });
  assert.equal(unreadable.claimable, true);
  assert.equal(unreadable.gvisor.error, 'boom');
});

test('the Cryptography card shows gVisor apps as information, not as a red row or a warning', () => {
  const card = readFileSync(new URL('../studio-web/src/components/crypto/CryptographyCard.tsx', import.meta.url), 'utf8');
  assert.match(card, /Apps under gVisor: they manage their own cryptography, outside AppCrane's FIPS claim/);
  assert.match(card, /row\('Apps under gVisor \(runsc\)', [^\n]*\)\}\n/);
  assert.doesNotMatch(card, /row\('Apps under gVisor \(runsc\)'[^\n]*, (false|true)\)\}/);
  assert.doesNotMatch(card, /no app runs under gVisor/);
});
