import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, chmodSync, readFileSync, existsSync, readdirSync, statSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// The coder's agent image is removed once no container from it has run for the
// idle window, so the next use rebuilds it with the newest Claude Code. Driven
// with a fake docker runner, then with a `docker` shell shim on PATH (the real
// execFile path, and the race with ensureStudioImage).

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-studio-reaper-'));
process.env.ENCRYPTION_KEY = 'b'.repeat(64);
process.env.LOG_LEVEL = 'error';
delete process.env.APPSTUDIO_IMAGE;

const reaper = await import('../server/services/appstudio/studioImageReaper.js');
const { withBuild } = await import('../server/services/buildGate.js');
const log = (await import('../server/utils/logger.js')).default;

const IMAGE = 'appcrane-studio:latest';
const MIN = 60_000;
const T0 = 1_000_000_000_000;
const tick = () => new Promise((r) => setTimeout(r, 10));

function fake({ running = false, exists = true, rmi = { code: 0, stdout: `Untagged: ${IMAGE}\n`, stderr: '' } } = {}) {
  const calls = [];
  const state = { running, exists };
  const run = async (args) => {
    calls.push(args.join(' '));
    if (args[0] === 'ps') return { code: 0, stdout: state.running ? 'abc123\n' : '', stderr: '' };
    if (args[0] === 'image') return state.exists ? { code: 0, stdout: 'sha256:x\n', stderr: '' } : { code: 1, stdout: '', stderr: `Error: No such image: ${IMAGE}` };
    if (args[0] === 'rmi') return typeof rmi === 'function' ? rmi() : rmi;
    return { code: 1, stdout: '', stderr: 'unexpected' };
  };
  return { calls, run, state };
}
const rmis = (f) => f.calls.filter((c) => c.startsWith('rmi'));

beforeEach(() => reaper._resetStudioImageReaperForTests({ lastInUse: T0 }));

test('removes the image once the idle window has passed, not before', async () => {
  const f = fake();
  assert.equal(await reaper.reapStudioImage({ run: f.run, now: () => T0 + 9 * MIN, idleMs: 10 * MIN }), 'recent');
  assert.deepEqual(rmis(f), []);
  assert.equal(await reaper.reapStudioImage({ run: f.run, now: () => T0 + 10 * MIN, idleMs: 10 * MIN }), 'removed');
  assert.deepEqual(rmis(f), [`rmi ${IMAGE}`], 'plain rmi, never -f');
});

test('never removes while a container from the image runs, and that use restarts the window', async () => {
  const f = fake({ running: true });
  assert.equal(await reaper.reapStudioImage({ run: f.run, now: () => T0 + 60 * MIN, idleMs: 10 * MIN }), 'in-use');
  assert.ok(f.calls.includes(`ps -q --filter ancestor=${IMAGE}`));
  f.state.running = false;
  assert.equal(await reaper.reapStudioImage({ run: f.run, now: () => T0 + 65 * MIN, idleMs: 10 * MIN }), 'recent');
  assert.deepEqual(rmis(f), []);
  assert.equal(await reaper.reapStudioImage({ run: f.run, now: () => T0 + 70 * MIN, idleMs: 10 * MIN }), 'removed');
});

test('a touch (ensureStudioImage, a helper run) restarts the window', async () => {
  const f = fake();
  reaper.touchStudioImage(T0 + 30 * MIN);
  assert.equal(await reaper.reapStudioImage({ run: f.run, now: () => T0 + 35 * MIN, idleMs: 10 * MIN }), 'recent');
  assert.deepEqual(rmis(f), []);
});

test('the removal waits for a running image build (buildGate withPrune)', async () => {
  const f = fake();
  let endBuild;
  const build = withBuild(() => new Promise((r) => { endBuild = r; }));
  const p = reaper.reapStudioImage({ run: f.run, now: () => T0 + 20 * MIN, idleMs: 10 * MIN });
  await tick(); await tick();
  assert.deepEqual(rmis(f), [], 'no rmi while a build holds the gate');
  endBuild(); await build;
  assert.equal(await p, 'removed');
  assert.deepEqual(rmis(f), [`rmi ${IMAGE}`]);
});

test('a use that lands while the removal waits for the gate keeps the image', async () => {
  const f = fake();
  let endBuild;
  const build = withBuild(() => new Promise((r) => { endBuild = r; }));
  const p = reaper.reapStudioImage({ run: f.run, now: () => Date.now() > T0 + 20 * MIN ? Date.now() : T0 + 20 * MIN, idleMs: 10 * MIN });
  await tick();
  reaper.touchStudioImage(Date.now() + 365 * 24 * 60 * MIN);
  endBuild(); await build;
  assert.equal(await p, 'recent');
  assert.deepEqual(rmis(f), []);
});

test('rmi refused because a container was created meanwhile is "in use", quietly', async () => {
  const f = fake({ rmi: { code: 1, stdout: '', stderr: `Error response from daemon: conflict: unable to remove repository reference "${IMAGE}" (must force) - container 5d2c is using its referenced image 1a2b` } });
  const warned = [];
  const orig = log.warn;
  log.warn = (m) => warned.push(m);
  try {
    assert.equal(await reaper.reapStudioImage({ run: f.run, now: () => T0 + 20 * MIN, idleMs: 10 * MIN }), 'in-use');
  } finally { log.warn = orig; }
  assert.deepEqual(warned, []);
  // ...and counts as a use: the next pass inside the window leaves it.
  assert.equal(await reaper.reapStudioImage({ run: f.run, now: () => T0 + 25 * MIN, idleMs: 10 * MIN }), 'recent');
});

test('idle window 0 never removes and never asks Docker', async () => {
  const f = fake();
  assert.equal(await reaper.reapStudioImage({ run: f.run, now: () => T0 + 1e9, idleMs: 0 }), 'disabled');
  assert.deepEqual(f.calls, []);
});

test('STUDIO_IMAGE_IDLE_MS: default 10 minutes, 0 disables, junk falls back', () => {
  assert.equal(reaper.idleWindowMs({}), 10 * MIN);
  assert.equal(reaper.idleWindowMs({ STUDIO_IMAGE_IDLE_MS: '0' }), 0);
  assert.equal(reaper.idleWindowMs({ STUDIO_IMAGE_IDLE_MS: '120000' }), 120000);
  assert.equal(reaper.idleWindowMs({ STUDIO_IMAGE_IDLE_MS: 'soon' }), 10 * MIN);
  assert.equal(reaper.idleWindowMs({ STUDIO_IMAGE_IDLE_MS: '-5' }), 10 * MIN);
});

test('no image, or Docker not answering: nothing removed', async () => {
  const gone = fake({ exists: false });
  assert.equal(await reaper.reapStudioImage({ run: gone.run, now: () => T0 + 20 * MIN, idleMs: 10 * MIN }), 'absent');
  assert.deepEqual(rmis(gone), []);
  const down = { calls: [], run: async (a) => { down.calls.push(a.join(' ')); return { code: 1, stdout: '', stderr: 'Cannot connect to the Docker daemon' }; } };
  assert.equal(await reaper.reapStudioImage({ run: down.run, now: () => T0 + 20 * MIN, idleMs: 10 * MIN }), 'unknown');
  assert.equal(down.calls.filter((c) => c.startsWith('rmi')).length, 0);
});

// ── a `docker` shim on PATH: the real execFile path, and ensureStudioImage ──

const shimDir = mkdtempSync(join(tmpdir(), 'crane-studio-shim-'));
const callLog = join(shimDir, 'calls.log');
const present = join(shimDir, 'image-present');
writeFileSync(join(shimDir, 'docker'), `#!/bin/sh
echo "$*" >> "${callLog}"
case "$1" in
  ps) exit 0 ;;
  image) if [ -f "${present}" ]; then echo 7; exit 0; fi; echo "Error: No such image: ${IMAGE}" >&2; exit 1 ;;
  rmi) sleep 0.3; rm -f "${present}"; echo "Untagged: ${IMAGE}"; exit 0 ;;
  build) touch "${present}"; echo "Successfully built"; exit 0 ;;
esac
echo "unexpected docker $*" >&2; exit 1
`);
chmodSync(join(shimDir, 'docker'), 0o755);
process.env.PATH = `${shimDir}:${process.env.PATH}`;
const calls = () => (existsSync(callLog) ? readFileSync(callLog, 'utf8').trim().split('\n') : []);

test('shim: the default runner removes with a plain `docker rmi`', async () => {
  writeFileSync(callLog, '');
  writeFileSync(present, '');
  assert.equal(await reaper.reapStudioImage({ now: () => T0 + 20 * MIN, idleMs: 10 * MIN }), 'removed');
  assert.ok(calls().includes(`rmi ${IMAGE}`), calls().join('\n'));
  assert.equal(existsSync(present), false);
});

test('shim: an ensureStudioImage that starts mid-removal waits for it, then rebuilds', async () => {
  const { ensureStudioImage } = await import('../server/services/appstudio/generator.js');
  writeFileSync(callLog, '');
  writeFileSync(present, '');
  const removal = reaper.reapStudioImage({ now: () => T0 + 20 * MIN, idleMs: 10 * MIN });
  // Wait until the rmi has started (the shim holds it for 0.3 s).
  for (let i = 0; i < 200 && !calls().some((c) => c.startsWith('rmi')); i++) await tick();
  assert.ok(calls().some((c) => c.startsWith('rmi')), 'rmi started');
  await ensureStudioImage();
  assert.equal(await removal, 'removed');
  const seq = calls().map((c) => c.split(' ')[0]);
  const rmiAt = seq.indexOf('rmi');
  assert.ok(seq.slice(rmiAt + 1).includes('build'), `ensure rebuilt after the removal: ${seq.join(',')}`);
  assert.equal(existsSync(present), true, 'the image is there when ensure returns');
  const build = calls().find((c) => c.startsWith('build'));
  assert.match(build, /--build-arg CLAUDE_CODE_FRESH=\d{13}/, 'each build busts the cached Claude Code layer');
});

// ── every container start from the studio image is preceded by ensure/touch ──

const src = (p) => readFileSync(new URL(`../server/${p}`, import.meta.url), 'utf8');

test('every file that names the studio image is one this test checks', () => {
  const found = [];
  const walk = (d) => {
    for (const n of readdirSync(new URL(`../server/${d}`, import.meta.url))) {
      const rel = d ? `${d}/${n}` : n;
      const st = statSync(new URL(`../server/${rel}`, import.meta.url));
      if (st.isDirectory()) { if (n !== 'node_modules') walk(rel); continue; }
      if (/\.js$/.test(n) && /APPSTUDIO_IMAGE|appcrane-studio:latest/.test(src(rel))) found.push(rel);
    }
  };
  walk('');
  assert.deepEqual(found.sort(), [
    'services/appstudio/contextBuilder.js',
    'services/appstudio/generator.js',
    'services/appstudio/planner.js',
    'services/appstudio/studioImageReaper.js',
    'services/askClaude.js',
    'services/builder/appContainer.js',
    'services/builder/builderSession.js',
    'services/builder/workspaceRunner.js',
    'services/crewAppCoderRunner.js',
  ]);
});

test('ensureStudioImage touches and waits out a removal before it looks for the image', () => {
  assert.match(src('services/appstudio/generator.js'),
    /export async function ensureStudioImage\(onLog\) \{[^}]*?touchStudioImage\(\);\s*await studioImageRemoval\(\);\s*try \{\s*const info = execFileSync\('docker', \['image', 'inspect'/);
});

test('each run of a studio container comes right after ensureStudioImage (or a touch, for helpers)', () => {
  assert.match(src('services/appstudio/generator.js'), /await ensureStudioImage\(onLog\);\s*const runner = runAgentNew\(\{\s*image:\s*STUDIO_IMAGE,/);
  assert.match(src('services/appstudio/planner.js'), /await ensureStudioImage\([^;]*\);\s*const \{[^}]*\} = await runAgentOneShot\(\{\s*image:\s*STUDIO_IMAGE,/);
  assert.match(src('services/appstudio/contextBuilder.js'), /await ensureStudioImage\([^;]*\);\s*const \{ text \} = await runAgentOneShot\(\{\s*image:\s*STUDIO_IMAGE,/);
  assert.match(src('services/askClaude.js'), /await ensureStudioImage\(onLog\);\s*execFileSync\('docker', dockerArgs,/);
  assert.match(src('services/builder/appContainer.js'), /await ensureStudioImage\(onLog\);\s*const release = reserveMemory\([^;]*\);\s*let started;\s*try \{\s*started = await startContainer\(/);
  // startContainer is the only `docker run` of STUDIO_IMAGE there, and getOrCreate its only caller.
  assert.equal(src('services/builder/appContainer.js').match(/startContainer\(/g).length, 2);
  // Crew: ensure, then only synchronous steps up to runAgentNew.
  const crew = src('services/crewAppCoderRunner.js');
  const between = crew.slice(crew.indexOf('await d.ensureImage();'), crew.indexOf('runner = d.runAgentNew({'));
  assert.ok(crew.includes('await d.ensureImage();') && between.length > 0);
  assert.equal((between.match(/\bawait\b/g) || []).length, 1, 'nothing awaited between ensure and run');
  assert.match(crew, /ensureImage: \(await import\('\.\/appstudio\/generator\.js'\)\)\.ensureStudioImage/);
  // Workspace helpers run synchronously: they touch (the image is then in use for as long as they run).
  const wr = src('services/builder/workspaceRunner.js');
  assert.match(wr, /touchStudioImage\(\);\s*try \{\s*return execFileSync\('docker', helperRunArgs\(/);
  assert.match(wr, /const args = helperRunArgs\([^;]*\);\s*touchStudioImage\(\);\s*return new Promise/);
  // builderSession only names the image in a status line; its containers come from appContainer.getOrCreate.
  assert.doesNotMatch(src('services/builder/builderSession.js'), /image:\s*STUDIO_IMAGE|'run',/);
});

test('the Claude Code layer is never reused from the build cache', () => {
  const df = readFileSync(new URL('../infra/studio.Dockerfile', import.meta.url), 'utf8');
  assert.match(df, /ARG CLAUDE_CODE_FRESH=\s*\nRUN npm install -g @anthropic-ai\/claude-code/);
  const gen = src('services/appstudio/generator.js');
  assert.match(gen, /'--build-arg', `CLAUDE_CODE_FRESH=\$\{Date\.now\(\)\}`/);
  assert.match(gen, /'ARG CLAUDE_CODE_FRESH=',\s*'RUN npm install -g @anthropic-ai\/claude-code',/);
});

test('the reaper starts from server startup only, and goes through the gate', () => {
  assert.match(src('index.js'), /startStudioImageReaper\(\)/);
  const r = src('services/appstudio/studioImageReaper.js');
  assert.match(r, /withPrune\('studio-image', async \(\) => \{/);
  assert.doesNotMatch(r.replace(/export async function startStudioImageReaper[\s\S]*?\n\}\n/, ''), /setInterval|setTimeout/, 'no timer at import');
});
