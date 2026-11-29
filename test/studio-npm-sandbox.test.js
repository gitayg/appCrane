import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// AppStudio's post-coding `npm install` runs the agent's package.json install
// scripts. It used to run on Docker's default bridge, where the managed
// database containers sit (measured: a container on docker0 reaches a DB
// container's address directly). It now gets helperSandboxArgs: the isolated
// app network and the app's gVisor runtime. Driven through studioNpm against a
// recording `docker` shim; the real run is in the report.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-studio-npm-sandbox-'));
process.env.ENCRYPTION_KEY = 's'.repeat(64);
process.env.LOG_LEVEL = 'error';

const SHIM_DIR = join(process.env.DATA_DIR, 'bin');
const ARGV_LOG = join(process.env.DATA_DIR, 'docker-argv.log');
const HOST_RUNTIMES = join(process.env.DATA_DIR, 'runtimes.json');
mkdirSync(SHIM_DIR, { recursive: true });
writeFileSync(
  join(SHIM_DIR, 'docker'),
  '#!/usr/bin/env node\n' +
  'const { appendFileSync, readFileSync } = require("fs");\n' +
  'const argv = process.argv.slice(2);\n' +
  'appendFileSync(process.env.CRANE_TEST_DOCKER_LOG, argv.map(a => a + "\\n").join("") + "\\0");\n' +
  'if (argv[0] === "info") { process.stdout.write(readFileSync(process.env.CRANE_TEST_HOST_RUNTIMES, "utf8")); process.exit(0); }\n' +
  'if (argv[0] === "network") { process.stdout.write("false|172.20.0.0/16\\n"); process.exit(0); }\n' +
  'process.exit(0);\n',
  { mode: 0o755 },
);
process.env.CRANE_TEST_DOCKER_LOG = ARGV_LOG;
process.env.CRANE_TEST_HOST_RUNTIMES = HOST_RUNTIMES;
process.env.PATH = `${SHIM_DIR}:${process.env.PATH}`;

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const CR = await import('../server/services/containerRuntime.js');
const { helperSandboxArgs } = await import('../server/services/builder/helperSandbox.js');
const { helperRunArgs } = await import('../server/services/builder/workspaceRunner.js');
const { studioNpm, studioNpmCacheDir } = await import('../server/services/appstudio/workspacePush.js');

const SLUG = 'npmsbx';
db.prepare('INSERT INTO apps (name, slug, slot, source_type) VALUES (?, ?, ?, ?)').run(SLUG, SLUG, 812, 'github');
const WS = mkdtempSync(join(process.env.DATA_DIR, 'ws-'));

function setRunscPolicy() {
  db.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
    .run('container_runtime_default', 'runsc');
  writeFileSync(HOST_RUNTIMES, '{"runc":{"path":"runc"},"runsc":{"path":"/usr/local/bin/runsc"}}\n');
  CR._setDockerForTests(null);
}
const runs = () => (existsSync(ARGV_LOG) ? readFileSync(ARGV_LOG, 'utf8') : '').split('\0')
  .filter((r) => r.trim() !== '').map((r) => r.split('\n').filter((l) => l !== '')).filter((c) => c[0] === 'run');
const valuesOf = (argv, flag) => argv.flatMap((a, i) => (a === flag ? [argv[i + 1]] : []));

beforeEach(() => { if (existsSync(ARGV_LOG)) rmSync(ARGV_LOG); setRunscPolicy(); });

test('an install through studioNpm runs on the app network under the app runtime, never the default bridge', async () => {
  const sandbox = await helperSandboxArgs({ slug: SLUG });
  await studioNpm(WS, ['install', '--prefix', 'client'], { cacheDir: studioNpmCacheDir(SLUG), sandbox });
  const [argv] = runs();
  assert.ok(argv, 'no docker run');
  assert.deepEqual(valuesOf(argv, '--network'), ['appcrane-apps'], argv.join(' '));
  assert.ok(argv.includes('--runtime=runsc'), argv.join(' '));
  assert.ok(argv.indexOf('--runtime=runsc') < argv.indexOf('--entrypoint'), 'runtime flag after the image');
  assert.ok(argv.includes('--read-only') && argv.includes('ALL'), 'helper confinement lost');
});

test('npm without a sandbox (the build) still gets no network at all', async () => {
  await studioNpm(WS, ['run', '--prefix', 'client', 'build'], { cacheDir: studioNpmCacheDir(SLUG) });
  assert.deepEqual(valuesOf(runs()[0], '--network'), ['none']);
});

test('a helper sandbox that names no network is refused rather than run on the default one', () => {
  assert.throws(() => helperRunArgs({ workspaceDir: WS, name: 'x', argv: ['true'], sandbox: ['--runtime=runsc'] }), /--network/);
});

test('worker.js gives both installs the sandbox and the build the runtime, and nothing the bridge', () => {
  const src = readFileSync(new URL('../server/services/appstudio/worker.js', import.meta.url), 'utf8');
  assert.doesNotMatch(src, /network: 'bridge'/);
  const installs = src.match(/await studioNpm\(workspaceDir, \['install'[^\n]*\n[^\n]*\n/g) || [];
  assert.equal(installs.length, 2, installs.join('\n'));
  for (const call of installs) assert.match(call, /sandbox: await helperSandboxArgs\(\{ slug: app\.slug, kind: 'npm' \}\)/, call);
  assert.match(src, /await studioNpm\(workspaceDir, \['run', '--prefix', assertTopDir\(dir\), 'build'\], \{\n\s+cacheDir: npmCache, sandbox: \[\.\.\.await runtimeRunArgs\(app\.slug\), '--network', 'none'\],/);
});
