import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// The containers that run AI-written code or hold a Claude credential (AppStudio
// generator, planner, codebase summary, Crew app-coder through runAgentNew; Ask
// through askContainerArgs) start on the isolated app network, under the app's
// gVisor runtime when its policy requires one, with swap pinned to memory and a
// read-only root. Driven through the real code against a recording `docker`
// shim on PATH whose `docker info` answer decides whether the host has runsc;
// the real runc run is in the report, a real runsc run is not (this Mac's
// Docker Desktop has no runsc).

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-helper-sandbox-'));
process.env.ENCRYPTION_KEY = 'h'.repeat(64);
process.env.LOG_LEVEL = 'error';
delete process.env.ANTHROPIC_API_KEY;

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
  'if (argv[0] === "image") { process.stdout.write("6\\n"); process.exit(0); }\n' +
  'if (argv[0] === "ps") process.exit(0);\n' +
  'process.exit(0);\n',
  { mode: 0o755 },
);
process.env.CRANE_TEST_DOCKER_LOG = ARGV_LOG;
process.env.CRANE_TEST_HOST_RUNTIMES = HOST_RUNTIMES;
process.env.PATH = `${SHIM_DIR}:${process.env.PATH}`;

const RUNC_ONLY = '{"runc":{"path":"runc"}}';
const WITH_RUNSC = '{"runc":{"path":"runc"},"runsc":{"path":"/usr/local/bin/runsc"}}';

const logger = (await import('../server/utils/logger.js')).default;
for (const lvl of ['warn', 'info', 'debug']) logger[lvl] = () => {};

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const CR = await import('../server/services/containerRuntime.js');
const { runAgentNew, runAgentNewArgs } = await import('../server/services/llm/runAgent.js');
const { crewTurnContainerOptions } = await import('../server/services/crewAppCoderRunner.js');
const { askContainerArgs, runAskJob } = await import('../server/services/askClaude.js');
const { helperSandboxArgs } = await import('../server/services/builder/helperSandbox.js');

const SLUG = 'sbx-app';
db.prepare('INSERT INTO apps (name, slug, slot, source_type) VALUES (?, ?, ?, ?)').run(SLUG, SLUG, 811, 'github');
const WS = mkdtempSync(join(process.env.DATA_DIR, 'ws-'));

function setPolicy(runtime) {
  db.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
    .run('container_runtime_default', runtime);
}
function setHost(json) { writeFileSync(HOST_RUNTIMES, `${json}\n`); CR._setDockerForTests(null); }
function dockerCalls() {
  if (!existsSync(ARGV_LOG)) return [];
  return readFileSync(ARGV_LOG, 'utf8').split('\0').filter((r) => r.trim() !== '').map((r) => r.split('\n').filter((l) => l !== ''));
}
const runs = () => dockerCalls().filter((c) => c[0] === 'run');
const has = (argv, ...seq) => argv.some((_, i) => seq.every((s, j) => argv[i + j] === s));

beforeEach(() => { if (existsSync(ARGV_LOG)) rmSync(ARGV_LOG); setPolicy('runc'); setHost(RUNC_ONLY); });

/** Start a runAgentNew the way its callers do and resolve with the `docker run` argv it spawned, or the error it emitted. */
function startAgent(opts) {
  const agent = runAgentNew({ image: 'img', workspaceDir: WS, prompt: 'p', apiKey: '', cmd: ['true'], ...opts });
  return new Promise((resolve) => {
    agent.on('error', (err) => resolve({ err, agent }));
    agent.on('exit', (code) => resolve({ code, argv: agent.getDockerArgs(), agent }));
    agent.start();
  });
}

test('runAgentNew: an app that requires runsc on a host that has it runs under runsc on the app network', async () => {
  setPolicy('runsc');
  setHost(WITH_RUNSC);
  const { argv, err } = await startAgent({ appSlug: SLUG });
  assert.equal(err, undefined, err?.message);
  assert.ok(argv.includes('--runtime=runsc'), argv.join(' '));
  assert.ok(has(argv, '--network', 'appcrane-apps'), argv.join(' '));
  assert.deepEqual(runs().at(-1), argv, 'the argv docker was handed is the one the agent reports');
});

test('runAgentNew: an app that requires runsc on a host without it is refused, and nothing is run', async () => {
  setPolicy('runsc');
  setHost(RUNC_ONLY);
  let cleaned = 0;
  const agent = runAgentNew({ image: 'img', workspaceDir: WS, prompt: 'p', apiKey: '', cmd: ['true'], appSlug: SLUG });
  agent.registerCleanup(() => { cleaned++; });
  const err = await new Promise((resolve) => { agent.on('error', resolve); agent.on('exit', () => resolve(null)); agent.start(); });
  assert.ok(err, 'started without the runtime the policy requires');
  assert.equal(err.statusCode ?? err.status, 409, err.message);
  assert.match(err.message, /runsc/);
  assert.equal(runs().length, 0, 'a docker run was spawned anyway');
  assert.equal(cleaned, 1, 'the per-call files were not cleaned up');
});

test('runAgentNew: an app on runc gets the app network and no runtime flag', async () => {
  const { argv } = await startAgent({ appSlug: SLUG });
  assert.ok(has(argv, '--network', 'appcrane-apps'));
  assert.ok(!argv.some((a) => a.startsWith('--runtime')), argv.join(' '));
});

test('runAgentNew: a caller with no app gets the network but no runtime, even under a runsc policy', async () => {
  setPolicy('runsc');
  setHost(RUNC_ONLY);
  const { argv, err } = await startAgent({});
  assert.equal(err, undefined, err?.message);
  assert.ok(has(argv, '--network', 'appcrane-apps'));
  assert.ok(!argv.some((a) => a.startsWith('--runtime')));
});

test('runAgentNew: swap is pinned to memory unless the caller sets it', () => {
  assert.ok(runAgentNewArgs({ image: 'img', workspaceDir: WS, prompt: 'p', apiKey: '', memory: '3g' }).includes('--memory-swap=3g'));
  assert.ok(runAgentNewArgs({ image: 'img', workspaceDir: WS, prompt: 'p', apiKey: '' }).includes('--memory-swap=2g'));
  assert.ok(runAgentNewArgs({ image: 'img', workspaceDir: WS, prompt: 'p', apiKey: '', memory: '1g', memorySwap: '4g' }).includes('--memory-swap=4g'));
});

test('runAgentNew: the root is read-only with /tmp and the home dir on tmpfs by default', () => {
  const argv = runAgentNewArgs({ image: 'img', workspaceDir: WS, prompt: 'p', apiKey: '' });
  assert.ok(argv.includes('--read-only'));
  assert.ok(argv.some((a, i) => argv[i - 1] === '--tmpfs' && a.startsWith('/tmp:')), argv.join(' '));
  assert.ok(argv.some((a, i) => argv[i - 1] === '--tmpfs' && a.startsWith('/home/studio:') && a.includes('uid=100')), argv.join(' '));
  const off = runAgentNewArgs({ image: 'img', workspaceDir: WS, prompt: 'p', apiKey: '', readOnlyRoot: false });
  assert.ok(!off.includes('--read-only') && !off.includes('--tmpfs'));
});

test('Crew turn: network, runtime and the existing --add-host together', async () => {
  setPolicy('runsc');
  setHost(WITH_RUNSC);
  const home = mkdtempSync(join(process.env.DATA_DIR, 'home-'));
  const opts = crewTurnContainerOptions({ slug: SLUG, taskId: 1, workspaceDir: WS, claudeHomeDir: home, containerName: 'c1' });
  const { argv } = await startAgent(opts);
  assert.ok(argv.includes('--runtime=runsc'));
  assert.ok(has(argv, '--network', 'appcrane-apps'));
  assert.ok(argv.some((a, i) => argv[i - 1] === '--add-host' && a.startsWith('host.docker.internal:')));
  assert.ok(argv.includes('--memory-swap=2g') && argv.includes('--read-only'));
});

test('Ask: the session container argv carries the sandbox, pinned swap and a read-only root', async () => {
  setPolicy('runsc');
  setHost(WITH_RUNSC);
  const argv = askContainerArgs({ containerName: 'a1', sandbox: await helperSandboxArgs({ slug: SLUG }) });
  assert.ok(argv.includes('--runtime=runsc'));
  assert.ok(has(argv, '--network', 'appcrane-apps'));
  assert.ok(argv.includes('--memory=1g') && argv.includes('--memory-swap=1g'));
  assert.ok(argv.includes('--read-only'));
  for (const dir of ['/tmp', '/home/studio', '/workspace']) {
    assert.ok(argv.some((a, i) => argv[i - 1] === '--tmpfs' && a.startsWith(`${dir}:`)), `${dir} is not a tmpfs`);
  }
});

test('Ask: an app that requires runsc on a host without it is refused before any container starts', async () => {
  setPolicy('runsc');
  setHost(RUNC_ONLY);
  const app = { id: 1, slug: SLUG, source_type: 'github', branch: 'main', github_url: 'https://example.invalid/r.git' };
  const err = await runAskJob({ sessionId: 9001, app, question: 'q' }).then(() => null, (e) => e);
  assert.ok(err, 'the Ask session started without the runtime the policy requires');
  assert.match(err.message, /runsc/);
  assert.equal(runs().length, 0, 'a docker run was spawned anyway');
});

// Measured before this was written: Docker mounts a --tmpfs noexec unless the
// options say exec (`npx -y semver` rc=126 from ~), and npm's cache in the home
// tmpfs ran out of space on `npm install next react ... @mui/material` (256m
// generator home, 64m Crew home). So the home tmpfs is exec, and the cache is
// on the host.
const valuesOf = (argv, flag) => argv.flatMap((a, i) => (a === flag ? [argv[i + 1]] : []));

test('runAgentNew: the default tmpfs mounts are exec, ~/.claude is its own studio-owned tmpfs, and a rw run for an app binds its npm cache', () => {
  const argv = runAgentNewArgs({ image: 'img', workspaceDir: WS, prompt: 'p', apiKey: '', appSlug: SLUG });
  assert.deepEqual(valuesOf(argv, '--tmpfs'), [
    '/tmp:rw,exec,nosuid,nodev,size=512m',
    '/home/studio:rw,exec,nosuid,nodev,size=256m,uid=100,gid=101,mode=0700',
    '/home/studio/.claude:rw,exec,nosuid,nodev,size=128m,uid=100,gid=101,mode=0700',
  ]);
  assert.ok(valuesOf(argv, '-v').includes(`${process.env.DATA_DIR}/appstudio-npm-cache/${SLUG}:/npm-cache`), argv.join(' '));
  assert.ok(valuesOf(argv, '-e').includes('npm_config_cache=/npm-cache'), argv.join(' '));
});

test('runAgentNew: a read-only workspace, or no app, gets no npm cache mount', () => {
  for (const argv of [
    runAgentNewArgs({ image: 'img', workspaceDir: WS, prompt: 'p', apiKey: '', appSlug: SLUG, workspaceMode: 'ro' }),
    runAgentNewArgs({ image: 'img', workspaceDir: WS, prompt: 'p', apiKey: '' }),
  ]) {
    assert.ok(!valuesOf(argv, '-v').some((v) => v.endsWith(':/npm-cache')), argv.join(' '));
    assert.ok(!valuesOf(argv, '-e').some((v) => v.startsWith('npm_config_cache=')), argv.join(' '));
  }
});

test("Crew turn: exec home tmpfs, npm's cache in the task's own home, never the app's shared cache", () => {
  const home = mkdtempSync(join(process.env.DATA_DIR, 'home-'));
  const argv = runAgentNewArgs({ ...crewTurnContainerOptions({ slug: SLUG, taskId: 2, workspaceDir: WS, claudeHomeDir: home, containerName: 'c2' }), prompt: 'p', apiKey: '' });
  assert.deepEqual(valuesOf(argv, '--tmpfs'), [
    '/tmp:rw,exec,nosuid,nodev,size=512m',
    '/home/studio:rw,exec,nosuid,nodev,size=64m,uid=100,gid=101,mode=0700',
  ]);
  assert.ok(valuesOf(argv, '-e').includes('npm_config_cache=/home/studio/.claude/npm-cache'), argv.join(' '));
  assert.ok(valuesOf(argv, '-v').includes(`${home}:/home/studio/.claude`));
  assert.ok(!valuesOf(argv, '-v').some((v) => v.endsWith(':/npm-cache')), argv.join(' '));
});

test('Ask: the home, ~/.claude and the clone tmpfs are exec and studio-owned', () => {
  const argv = askContainerArgs({ containerName: 'a2', sandbox: ['--network', 'appcrane-apps'] });
  assert.deepEqual(valuesOf(argv, '--tmpfs'), [
    '/tmp:rw,exec,nosuid,nodev,size=128m',
    '/home/studio:rw,exec,nosuid,nodev,size=128m,uid=100,gid=101,mode=0700',
    '/home/studio/.claude:rw,exec,nosuid,nodev,size=64m,uid=100,gid=101,mode=0700',
    '/workspace:rw,exec,nosuid,nodev,size=512m,uid=100,gid=101,mode=0755',
  ]);
});
