import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, existsSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { WORKSPACE_DOCKER_PRELUDE } from './fixtures/workspaceDockerShim.js';

// The interactive coder container is placed like an app container
// (builder/helperSandbox.js): the isolated app network, not docker0 where the
// managed databases sit; the app's gVisor runtime when its policy requires
// one, refused when the host lacks it; swap pinned to memory; a read-only
// root. Driven through getOrCreate against a `docker` shim that records the
// real `docker run` argv, and through coderRunArgs with the runtime probe
// stubbed. The real container run of this argv is in the report; a real
// runsc run is not (Docker Desktop has no runsc).

const ROOT = mkdtempSync(join(tmpdir(), 'crane-coder-sandbox-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'c'.repeat(64);
process.env.LOG_LEVEL = 'error';
process.env.HOST_GATEWAY_IP = '172.17.0.1';

const BIN = join(ROOT, 'bin');
const RUN_LOG = join(ROOT, 'docker-run.log');
mkdirSync(BIN, { recursive: true });
writeFileSync(RUN_LOG, '');
writeFileSync(join(BIN, 'docker'), `#!/bin/sh
${WORKSPACE_DOCKER_PRELUDE}
case "$1" in
  run)     for a in "$@"; do printf '%s\\037' "$a"; done >> "${RUN_LOG}"; printf '\\n' >> "${RUN_LOG}"
           echo c0ffee000000c0ffee000000c0ffee000000c0ffee000000c0ffee000000c0ff ;;
  network) echo 'false|10.99.0.0/24' ;;
  image)   echo 7 ;;
  inspect) echo true ;;
esac
exit 0
`, { mode: 0o755 });
process.env.PATH = `${BIN}:${process.env.PATH}`;

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { getNextSlot } = await import('../server/services/portAllocator.js');
const runtime = await import('../server/services/containerRuntime.js');
const appContainer = await import('../server/services/builder/appContainer.js');

global.fetch = async () => ({ ok: false, status: 404, json: async () => ({}), text: async () => '' });

after(async () => {
  runtime._setDockerForTests(null);
  try { (await import('../server/services/healthChecker.js')).stopHealthChecker(); } catch (_) {}
  try { rmSync(ROOT, { recursive: true, force: true }); } catch (_) {}
});

function hostWith(runtimes) {
  runtime._setDockerForTests(async (args) => {
    if (args[0] === 'info') return JSON.stringify(Object.fromEntries(runtimes.map((r) => [r, {}])));
    throw new Error(`unexpected docker ${args.join(' ')}`);
  });
}

function addApp(slug, { requireRunsc = false } = {}) {
  const id = db.prepare("INSERT INTO apps (name, slug, slot, source_type, repo_backend, branch) VALUES (?,?,?, 'managed', 'local', 'main')")
    .run(slug, slug, getNextSlot(db)).lastInsertRowid;
  if (requireRunsc) db.prepare("INSERT INTO app_container_runtime (app_id, runtime, reason) VALUES (?, 'runsc', 'runs AI-written code')").run(id);
  return db.prepare('SELECT * FROM apps WHERE slug = ?').get(slug);
}

const flagValue = (argv, flag) => argv[argv.indexOf(flag) + 1];
const valuesOf = (argv, flag) => argv.flatMap((a, i) => (a === flag ? [argv[i + 1]] : []));
const BASE = (slug) => ({
  slug, containerName: `appcrane-app-${slug}`, workspaceDir: '/w', transcriptDir: '/t',
  credsFile: '/c.json', skillsDir: '/s',
});

test('the coder start path runs on the app network, swap pinned, read-only root', async () => {
  hostWith(['runc']);
  const slug = 'sb-start';
  const lg = await import('../server/services/localGit.js');
  await lg.createAppRepo(slug);
  await lg.pushFilesToManagedRepo(slug, [{ path: 'README.md', content: '# x\n' }], { message: 'seed' });
  const app = addApp(slug);

  await appContainer.getOrCreate(app, () => {});
  const runs = readFileSync(RUN_LOG, 'utf8').split('\n').filter(Boolean).map((l) => l.split('\x1f').slice(0, -1))
    .filter((a) => a.includes(`app.slug=${slug}`));
  assert.equal(runs.length, 1, `expected one coder docker run, saw ${runs.length}`);
  const argv = runs[0];
  assert.equal(flagValue(argv, '--network'), 'appcrane-apps', 'the coder is back on the default bridge');
  assert.ok(argv.includes('--memory=2g') && argv.includes('--memory-swap=2g'), `swap not pinned to memory: ${argv.join(' ')}`);
  assert.ok(argv.includes('--read-only'), 'root filesystem is writable');
  assert.deepEqual(valuesOf(argv, '--tmpfs'), [
    '/tmp:rw,exec,nosuid,nodev,size=512m',
    '/home/studio:rw,exec,nosuid,nodev,size=512m,uid=100,gid=101,mode=0700',
    '/home/studio/.claude:rw,exec,nosuid,nodev,size=128m,uid=100,gid=101,mode=0700',
  ]);
  const cacheDir = appContainer.coderNpmCacheDirFor(slug);
  assert.ok(valuesOf(argv, '-v').includes(`${cacheDir}:/npm-cache`), `npm cache not bound from the coder's own dir: ${argv.join(' ')}`);
  assert.ok(valuesOf(argv, '-e').includes('npm_config_cache=/npm-cache'), 'npm still caches in the home tmpfs');
  assert.ok(existsSync(cacheDir), 'the npm cache dir was not created');
  assert.equal(flagValue(argv, '--add-host'), 'host.docker.internal:172.17.0.1', 'lost the route to AppCrane');
  assert.ok(valuesOf(argv, '-v').some((v) => v.endsWith(':/workspace')), 'workspace bind missing');
  assert.ok(valuesOf(argv, '-v').some((v) => v.endsWith(`:${appContainer.CONTAINER_CLAUDE_PROJECTS_DIR}`)), 'transcript bind missing');
  assert.ok(!argv.some((a) => a.startsWith('--runtime')), 'runc app got a --runtime flag');
  writeFileSync(join(cacheDir, 'left-by-agent'), 'x');
  appContainer.evict(slug, 'test');
  assert.equal(existsSync(cacheDir), false, "the npm cache outlived the eviction, so the next holder installs from what this agent left");
});

test('tmpfs keeps ~ and ~/.claude owned by the agent and /tmp sized', () => {
  const [tmp, home, claude] = appContainer.CODER_TMPFS;
  assert.match(tmp, /^\/tmp:rw,.*size=\d+m/);
  for (const [spec, path] of [[home, '/home/studio'], [claude, '/home/studio/.claude']]) {
    assert.ok(spec.startsWith(`${path}:rw,`), spec);
    assert.match(spec, new RegExp(`uid=${appContainer.STUDIO_UID},gid=${appContainer.STUDIO_GID}`), `${path} not handed to the agent's uid`);
  }
});

test('an app that requires gVisor gets --runtime=runsc on a host that has it', async () => {
  hostWith(['runc', 'runsc']);
  addApp('sb-gvisor', { requireRunsc: true });
  const argv = await appContainer.coderRunArgs(BASE('sb-gvisor'));
  assert.ok(argv.includes('--runtime=runsc'), `no runsc flag: ${argv.join(' ')}`);
  assert.ok(argv.indexOf('--runtime=runsc') < argv.indexOf('appcrane-studio:latest'), 'runtime flag after the image is an argument to tail');
  assert.equal(flagValue(argv, '--network'), 'appcrane-apps');
});

test('an app that requires gVisor is refused on a host without it, no runc fallback', async () => {
  hostWith(['runc']);
  addApp('sb-nogvisor', { requireRunsc: true });
  await assert.rejects(appContainer.coderRunArgs(BASE('sb-nogvisor')), (e) => e.status === 409 && e.code === 'RUNTIME_UNAVAILABLE');
});

test('the start path builds its argv from coderRunArgs, no default-bridge note left', () => {
  const src = readFileSync(new URL('../server/services/builder/appContainer.js', import.meta.url), 'utf8');
  assert.match(src, /await coderRunArgs\(/);
  assert.match(src, /await startContainer\(/);
  assert.doesNotMatch(src, /Network stays default/);
});
