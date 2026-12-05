import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { ROOT, overlayPaths } from './pro-overlay.js';

// Every container start goes through one public decision point,
// server/services/containerIsolation.js (egress and gVisor, AppCrane Pro;
// without Pro the stubs refuse an app set up to be protected). A start path
// that bypasses it would start such an app open or under runc, so this lists
// every public server file that starts a container (a `docker run`, `create`,
// `start` or `restart` argv) and holds each to one of two answers:
//   GATED   it reaches containerIsolation.js (directly, or through
//           builder/helperSandbox.js), checked by the pattern given;
//   EXEMPT  it starts only AppCrane's own containers, or none at all, with
//           the reason (containerRuntime.js: helper containers AppCrane runs
//           for itself are outside the runtime and egress policy).
// A new file that starts a container fails here until it is classified. The
// order checks below hold the pre-stop gates ahead of the stop they protect;
// test/pro-isolation-stubs.test.js drives the refusals themselves.
//
// The coder's own start paths (the coder container, Ask, AppStudio and Crew
// agent runs, the workspace git/npm helper) are AppCrane Pro since step 4 and
// absent from a public checkout; the overlay's test/pro-coder-overlay.test.js
// holds them to the same decision point, through builder/helperSandbox.js,
// which stays public and is checked below.

const START = /\[\s*['"](?:run|create|start|restart)['"]\s*,|^\s*['"](?:run|create)['"]\s*,\s*(?:['"]-|$)/m;

const GATED = {
  'server/services/docker.js': /isolation\.appStartIsolation\(\{ slug, env \}\)[\s\S]*assertStartAllowed\(\{ slug, env \}\)/,
  'server/services/envWake.js': /assertStartAllowed\(\{ slug: app\.slug, env \}\)/,
  'server/services/appDisk/operations.js': /assertStartAllowed\(\{ slug: app\.slug, env \}\)/,
};

const EXEMPT = {
  'server/services/managedDb.js': 'managed database servers (AppCrane\'s own images)',
  'server/services/managedDbDumpCmd.js': 'database dump helper, --network none',
  'server/services/mcpStdioBridge.js': 'AppCrane\'s GitHub MCP server image',
  'server/services/dbCerts.js': '`docker create` to copy files out, never started',
  'server/services/preflightCheck.js': '`docker create` to copy files out, never started',
  'server/services/imageServedOutput.js': '`docker create` to copy files out, never started',
  'server/services/volumeHelper.js': 'root helper with a fixed entrypoint, --network none',
  'server/services/secretsProvider/imdsProbe.js': 'AppCrane\'s IMDS probe image',
  'server/services/imageScan.js': 'the image scanner (Trivy)',
  'server/services/imageTrust/sbom.js': 'the SBOM generator',
  'server/services/fipsMongo.js': 'MongoDB image version probe, --network none',
  'server/services/autoPatch/npmBump.js': 'auto-patch npm helper on its own internal network and registry-only proxy (services/autoPatch/egress.js)',
  'server/services/autoPatch/egress.js': 'the auto-patch registry-only proxy',
  'server/services/caddyApply.js': '`systemctl start caddy`, not a container',
  'server/services/spaBuilder.js': '`npm run build:admin` on the host, not a container',
};

function walk(dir) {
  return readdirSync(dir).flatMap((e) => {
    const p = join(dir, e);
    if (e === 'node_modules' || e === 'migrations') return [];
    return statSync(p).isDirectory() ? walk(p) : (/\.(c|m)?js$/.test(e) ? [p] : []);
  });
}

const src = (rel) => readFileSync(join(ROOT, rel), 'utf8');
// Public files only: the Pro overlay's own (its egress anchors and proxy) are behind the decision point.
const OVERLAY = new Set(overlayPaths());
const starters = walk(join(ROOT, 'server')).map((f) => relative(ROOT, f)).filter((f) => !OVERLAY.has(f) && START.test(src(f))).sort();
// Code only: block and line comments removed (a line comment is taken to start at `//` after whitespace or at the line start).
const code = (rel) => src(rel).replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)\/\/.*$/gm, '$1');

test('every public file that starts a container is classified: gated through containerIsolation.js, or exempt with a reason', () => {
  const unclassified = starters.filter((f) => !(f in GATED) && !(f in EXEMPT));
  assert.deepEqual(unclassified, [], 'classify each new container start path in GATED or EXEMPT');
  const stale = [...Object.keys(GATED), ...Object.keys(EXEMPT)].filter((f) => !starters.includes(f));
  assert.deepEqual(stale, [], 'an entry that no longer starts a container');
});

test('each gated path reaches the decision point', () => {
  for (const [file, re] of Object.entries(GATED)) assert.match(src(file), re, file);
  const sandbox = src('server/services/builder/helperSandbox.js');
  assert.match(sandbox, /return helperIsolation\(\{ slug, kind, name, appNetwork: network \}\)/);
  assert.doesNotMatch(code('server/services/builder/helperSandbox.js'), /--runtime|runtimeRunArgs|egress/, 'helperSandbox.js decides nothing itself');
});

const before = (text, first, second, what) => {
  const a = text.indexOf(first);
  const b = text.indexOf(second);
  assert.ok(a >= 0, `${what}: no ${first}`);
  assert.ok(b >= 0, `${what}: no ${second}`);
  assert.ok(a < b, `${what}: ${first} comes after ${second}`);
};

test('the pre-stop gates come before the stop they protect (a refusal leaves the running version serving)', () => {
  before(src('server/services/deployer.js'), "assertStartAllowed({ slug: app.slug, env })", 'await dockerStop(app.slug, env)', 'deploy');
  before(src('server/services/containerRecreate.js'), "assertStartAllowed({ slug: app.slug, env })", 'await dockerStop(app.slug, env)', 'restart / recreate');
  const disk = src('server/services/appDisk/operations.js');
  before(disk, "assertStartAllowed({ slug: app.slug, env })", "d.run('docker', ['stop', `appcrane-${app.slug}-${env}`]", 'disk convert');
  const docker = src('server/services/docker.js');
  const run = docker.slice(docker.indexOf('async function runAppContainer('));
  before(run, 'isolation.appStartIsolation({ slug, env })', 'await stopApp(slug, env)', 'docker.startApp');
  const restart = docker.slice(docker.indexOf('export async function restartApp('));
  before(restart, 'assertStartAllowed({ slug, env })', "dockerExec(['restart', name]", 'docker.restartApp');
  const wake = src('server/services/envWake.js');
  before(wake.slice(wake.indexOf('export async function wakeEnv(')), 'await d.isolation(app, env)', "d.docker(['start', name]", 'wake');
});

test('nothing public decides egress or gVisor around the registry', () => {
  for (const f of starters) {
    const t = code(f);
    assert.doesNotMatch(t, /--runtime=runsc|getSync\('(?:egress|gvisor)'\)/, `${f} reaches egress or gVisor outside containerIsolation.js`);
  }
});
