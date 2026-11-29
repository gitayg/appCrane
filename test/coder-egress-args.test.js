import { test, beforeEach, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import net from 'net';

// How each helper container is placed for egress_coder_mode
// (services/egress/helperContainer.js via builder/helperSandbox.js), driven
// through the real code against a recording `docker` shim: off leaves the argv
// as it was, observe adds the proxy env and keeps the network, enforce starts
// an anchor and joins its namespace, drops --add-host and the runsc resolver,
// and the anchor goes when the container has. The real containers are
// test/coder-egress-live.test.js and the report.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-coder-egress-args-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'd'.repeat(64);
process.env.LOG_LEVEL = 'error';
process.env.HOST_GATEWAY_IP = '172.17.0.1';
process.env.APPCRANE_EGRESS_RELAY = '0';
process.env.APPCRANE_EGRESS_PROXY_HOST = '127.0.0.1';
const freePort = () => new Promise((r) => { const s = net.createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => r(p)); }); });
const PPORT = await freePort();
process.env.APPCRANE_EGRESS_PROXY_PORT = String(PPORT);

const BIN = join(ROOT, 'bin');
const LOG = join(ROOT, 'docker.log');
const STATE = join(ROOT, 'state.json');
mkdirSync(BIN, { recursive: true });
writeFileSync(join(BIN, 'docker'), `#!/usr/bin/env node
const fs = require('fs');
const a = process.argv.slice(2);
fs.appendFileSync(${JSON.stringify(LOG)}, JSON.stringify(a) + '\\n');
const st = JSON.parse(fs.readFileSync(${JSON.stringify(STATE)}, 'utf8'));
const out = (s) => { process.stdout.write(s + '\\n'); process.exit(0); };
if (a[0] === 'info') out(st.runtimes);
if (a[0] === 'network' && a[1] === 'inspect' && a[2] === 'appcrane-apps-egress') { if (st.egressBroken) { process.stderr.write('no such network'); process.exit(1); } out('false|false|172.29.0.1|false'); }
if (a[0] === 'network' && a[1] === 'create' && st.egressBroken) { process.stderr.write('pool exhausted'); process.exit(1); }
if (a[0] === 'network') out('false|10.99.0.0/24');
if (a[0] === 'image') out('6');
if (a[0] === 'logs') out('EGRESS_ANCHOR_READY');
if (a[0] === 'exec') out('172.29.0.0/16 dev eth0 scope link');
if (a[0] === 'ps' && a.includes('-a')) out(st.anchors || '');
if (a[0] === 'ps') out(st.running || '');
if (a[0] === 'inspect' && a.includes('{{.HostConfig.NetworkMode}}')) out(st.modes || '');
if (a[0] === 'inspect') out('true');
if (a[0] === 'run' && a.includes('nc')) process.exit(st.probeFails ? 1 : 0);
if (a[0] === 'run' && a.includes('-d')) out('c0ffee000000');
process.exit(0);
`, { mode: 0o755 });
process.env.PATH = `${BIN}:${process.env.PATH}`;
const RUNC = '{"runc":{"path":"runc"}}';
const RUNSC = '{"runc":{"path":"runc"},"runsc":{"path":"/usr/local/bin/runsc"}}';
const setState = (s) => writeFileSync(STATE, JSON.stringify({ runtimes: RUNC, ...s }));
setState({});

const logger = (await import('../server/utils/logger.js')).default;
for (const lvl of ['warn', 'info', 'debug']) logger[lvl] = () => {};
const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const CR = await import('../server/services/containerRuntime.js');
const { helperSandboxArgs, fitHelperArgv, releaseHelperSandboxFor } = await import('../server/services/builder/helperSandbox.js');
const { coderRunArgs } = await import('../server/services/builder/appContainer.js');
const { runAgentNew } = await import('../server/services/llm/runAgent.js');
const { crewTurnContainerOptions } = await import('../server/services/crewAppCoderRunner.js');
const { studioNpm } = await import('../server/services/appstudio/workspacePush.js');
const { sweepHelperAnchors, stopSweep, _resetProbesForTests, proxyProbeStatus } = await import('../server/services/egress/helperContainer.js');
const { stopEgressProxy } = await import('../server/services/egress/proxy.js');
const { resolveHelperToken } = await import('../server/services/egress/helperPolicy.js');

const SLUG = 'cegr-args';
db.prepare("INSERT INTO apps (name, slug, slot, source_type) VALUES (?, ?, 852, 'github')").run(SLUG, SLUG);
const WS = mkdtempSync(join(ROOT, 'ws-'));

after(async () => { stopSweep(); await stopEgressProxy(); rmSync(ROOT, { recursive: true, force: true }); });

const calls = () => (existsSync(LOG) ? readFileSync(LOG, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)) : []);
const anchorRuns = () => calls().filter((c) => c[0] === 'run' && c.includes('appcrane.egress-helper-anchor=1'));
const valuesOf = (argv, flag) => argv.flatMap((x, i) => (x === flag ? [argv[i + 1]] : []));
const envOf = (argv) => Object.fromEntries(valuesOf(argv, '-e').map((kv) => [kv.slice(0, kv.indexOf('=')), kv.slice(kv.indexOf('=') + 1)]));
function setMode(m) {
  if (m == null) db.prepare("DELETE FROM settings WHERE key = 'egress_coder_mode'").run();
  else db.prepare("INSERT INTO settings (key, value) VALUES ('egress_coder_mode', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(m);
}
function setRuntime(r) {
  db.prepare("INSERT INTO settings (key, value) VALUES ('container_runtime_default', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(r);
  CR._setDockerForTests(null);
}
beforeEach(() => { if (existsSync(LOG)) rmSync(LOG); setState({}); setRuntime('runc'); setMode(null); _resetProbesForTests(); });

test('off: the placement is exactly the isolated app network, nothing else and no anchor', async () => {
  setMode('off');
  assert.deepEqual(await helperSandboxArgs({ slug: SLUG, kind: 'coder', name: 'appcrane-app-x' }), ['--network', 'appcrane-apps']);
  assert.equal(anchorRuns().length, 0);
});

test('observe (the default): same network, the proxy at the egress gateway, no lowercase http_proxy, no anchor', async () => {
  const args = await helperSandboxArgs({ slug: SLUG, kind: 'ask', name: 'appcrane-ask-s1' });
  assert.deepEqual(valuesOf(args, '--network'), ['appcrane-apps']);
  const env = envOf(args);
  assert.match(env.HTTPS_PROXY, new RegExp(`^http://egress:acgh_[A-Za-z0-9_-]+@172\\.29\\.0\\.1:${PPORT}$`));
  assert.equal(env.HTTP_PROXY, env.HTTPS_PROXY);
  assert.equal(env.https_proxy, env.HTTPS_PROXY);
  assert.equal(env.http_proxy, undefined);
  assert.equal(env.NODE_USE_ENV_PROXY, '1');
  assert.equal(env.APPCRANE_EGRESS, 'observe');
  assert.match(env.NO_PROXY, /host\.docker\.internal/);
  const who = resolveHelperToken(env.HTTPS_PROXY.match(/egress:([^@]+)@/)[1]);
  assert.equal(who.kind, 'ask');
  assert.equal(who.app.slug, SLUG);
  assert.equal(anchorRuns().length, 0);
});

test('enforce: an anchor with no route out is started first, and the container joins its namespace', async () => {
  setMode('enforce');
  const args = await helperSandboxArgs({ slug: SLUG, kind: 'coder', name: 'appcrane-app-x' });
  assert.deepEqual(valuesOf(args, '--network'), ['container:crane-egress-helper.appcrane-app-x']);
  const env = envOf(args);
  assert.match(env.HTTPS_PROXY, new RegExp(`@host\\.docker\\.internal:${PPORT}$`));
  assert.equal(env.http_proxy, env.HTTPS_PROXY);
  assert.equal(env.APPCRANE_EGRESS, 'enforced');
  const [anchor] = anchorRuns();
  assert.ok(anchor, 'no anchor started');
  assert.deepEqual(valuesOf(anchor, '--name'), ['crane-egress-helper.appcrane-app-x']);
  assert.deepEqual(valuesOf(anchor, '--network'), ['appcrane-apps-egress']);
  assert.deepEqual(valuesOf(anchor, '--dns'), ['192.0.2.1']);
  assert.deepEqual(valuesOf(anchor, '--add-host'), ['host.docker.internal:172.29.0.1']);
  assert.deepEqual(valuesOf(anchor, '--cap-add'), ['NET_ADMIN']);
  assert.ok(!anchor.includes('--restart'), 'a helper anchor must not outlive its container by restart policy');
  assert.ok(anchor.includes('appcrane.egress-kind=coder'));
  assert.ok(calls().some((c) => c[0] === 'exec' && c[1] === 'crane-egress-helper.appcrane-app-x' && c.includes('route')), 'route not checked');
});

test('runsc: observe keeps the generated resolver; enforce drops it (the anchor\'s unroutable one is shared)', async () => {
  setState({ runtimes: RUNSC });
  setRuntime('runsc');
  const obs = await helperSandboxArgs({ slug: SLUG, kind: 'agent' });
  assert.ok(obs.includes('--runtime=runsc'));
  assert.ok(valuesOf(obs, '-v').some((v) => v.endsWith(':/etc/resolv.conf:ro')), obs.join(' '));
  setMode('enforce');
  const enf = await helperSandboxArgs({ slug: SLUG, kind: 'agent' });
  assert.ok(enf.includes('--runtime=runsc'));
  assert.deepEqual(valuesOf(enf, '-v'), []);
  assert.match(valuesOf(enf, '--network')[0], /^container:crane-egress-helper\.agent-[0-9a-f]{12}$/);
});

test('enforce refuses the start when the proxy cannot be set up; observe starts without it', async () => {
  setState({ egressBroken: true });
  setMode('enforce');
  await assert.rejects(() => helperSandboxArgs({ slug: SLUG, kind: 'coder', name: 'appcrane-app-x' }), /coder egress is enforced and the egress proxy cannot be set up/);
  assert.equal(anchorRuns().length, 0);
  setMode('observe');
  assert.deepEqual(await helperSandboxArgs({ slug: SLUG, kind: 'coder', name: 'appcrane-app-x' }), ['--network', 'appcrane-apps']);
});

test('the coder argv: enforce has no --add-host (Docker refuses it with container:), observe keeps it', async () => {
  const dirs = { slug: SLUG, containerName: 'appcrane-app-cegr-args', workspaceDir: WS, transcriptDir: WS };
  setMode('observe');
  const obs = await coderRunArgs(dirs);
  assert.deepEqual(valuesOf(obs, '--add-host'), ['host.docker.internal:172.17.0.1']);
  setMode('enforce');
  const enf = await coderRunArgs(dirs);
  assert.deepEqual(valuesOf(enf, '--add-host'), []);
  assert.deepEqual(valuesOf(enf, '--network'), ['container:crane-egress-helper.appcrane-app-cegr-args']);
  assert.ok(enf.includes('--read-only') && enf.includes('--cap-drop=ALL'), 'confinement kept');
});

test('fitHelperArgv touches only an argv that joins a helper anchor', () => {
  const plain = ['run', '--network', 'appcrane-apps', '--add-host', 'h:1.2.3.4', 'img'];
  assert.equal(fitHelperArgv(plain), plain);
  const appAnchor = ['run', '--network', 'container:crane-egress-anchor.a.production', '--add-host', 'h:1', 'img'];
  assert.equal(fitHelperArgv(appAnchor), appAnchor);
  assert.deepEqual(fitHelperArgv(['run', '--network', 'container:crane-egress-helper.x', '--add-host', 'h:1', '--add-host=h2:2', 'img']), ['run', '--network', 'container:crane-egress-helper.x', 'img']);
});

test('a Crew turn (runAgentNew) in enforce: logged as crew, no --add-host, and its anchor removed after the container exits', async () => {
  setMode('enforce');
  const opts = crewTurnContainerOptions({ slug: SLUG, taskId: 7, workspaceDir: WS, claudeHomeDir: WS, containerName: 'appcrane-crew-cegr-args-t7-aaaaaa' });
  const agent = runAgentNew({ ...opts, prompt: 'p', apiKey: '', cmd: ['true'] });
  const argv = await new Promise((resolve, reject) => {
    agent.on('error', reject);
    agent.on('exit', () => resolve(agent.getDockerArgs()));
    agent.start();
  });
  assert.deepEqual(valuesOf(argv, '--network'), ['container:crane-egress-helper.appcrane-crew-cegr-args-t7-aaaaaa']);
  assert.deepEqual(valuesOf(argv, '--add-host'), []);
  assert.equal(resolveHelperToken(envOf(argv).HTTPS_PROXY.match(/egress:([^@]+)@/)[1]).kind, 'crew');
  const A = 'crane-egress-helper.appcrane-crew-cegr-args-t7-aaaaaa';
  for (let i = 0; i < 100 && calls().filter((c) => c[0] === 'rm' && c.includes(A)).length < 2; i++) await new Promise((r) => setTimeout(r, 20));
  const order = calls().map((c) => (c[0] === 'run' && c.includes('appcrane.egress-helper-anchor=1') ? 'anchor-run'
    : c[0] === 'run' && c.includes('appcrane.egress-probe=1') ? 'probe' : c[0] === 'run' ? 'container' : c[0] === 'rm' && c.includes(A) ? 'anchor-rm' : null)).filter(Boolean);
  assert.deepEqual(order, ['probe', 'anchor-rm', 'anchor-run', 'container', 'anchor-rm'], 'the proxy checked, a stale anchor of that name cleared, then started, then removed after the exit');
});

test('the npm install helper in enforce: its anchor is removed once npm has finished', async () => {
  setMode('enforce');
  const sandbox = await helperSandboxArgs({ slug: SLUG, kind: 'npm' });
  const anchor = valuesOf(sandbox, '--network')[0].slice('container:'.length);
  await studioNpm(WS, ['install'], { sandbox });
  const seq = calls().map((c) => (c[0] === 'run' && c.includes('--entrypoint') ? 'npm' : c[0] === 'run' && c.includes(anchor) ? 'anchor-run' : c[0] === 'rm' && c.includes(anchor) ? 'anchor-rm' : null)).filter(Boolean);
  assert.deepEqual(seq, ['anchor-rm', 'anchor-run', 'npm', 'anchor-rm']);
});

test('releaseHelperSandboxFor removes that container\'s anchor and refuses a malformed name', async () => {
  await releaseHelperSandboxFor('appcrane-ask-s9');
  await releaseHelperSandboxFor('../bad name');
  const rms = calls().filter((c) => c[0] === 'rm');
  assert.deepEqual(rms, [['rm', '-f', 'crane-egress-helper.appcrane-ask-s9']]);
});

test('the sweep removes only anchors no running container joins, and none inside the start grace', async () => {
  const old = Date.now() - 10 * 60_000;
  setState({
    anchors: [`aaa1|crane-egress-helper.used|${old}`, `bbb2|crane-egress-helper.orphan|${old}`, `ccc3|crane-egress-helper.young|${Date.now()}`].join('\n'),
    running: 'x1\nx2',
    modes: 'container:aaa1\nbridge',
  });
  assert.deepEqual(await sweepHelperAnchors(), ['crane-egress-helper.orphan']);
  assert.deepEqual(calls().filter((c) => c[0] === 'rm'), [['rm', '-f', 'bbb2']]);
});

test('a proxy the container\'s network cannot reach (host firewall): observe goes without it, enforce refuses and names the port', async () => {
  setState({ probeFails: true });
  assert.deepEqual(await helperSandboxArgs({ slug: SLUG, kind: 'ask', name: 'appcrane-ask-s2' }), ['--network', 'appcrane-apps']);
  const probe = calls().find((c) => c[0] === 'run' && c.includes('nc'));
  assert.deepEqual(valuesOf(probe, '--network'), ['appcrane-apps']);
  assert.deepEqual(probe.slice(-3), ['3', '172.29.0.1', String(PPORT)]);
  setMode('enforce');
  await assert.rejects(() => helperSandboxArgs({ slug: SLUG, kind: 'coder', name: 'appcrane-app-y' }), new RegExp(`does not answer from the appcrane-apps-egress network; .*allow tcp/${PPORT}`));
  assert.equal(anchorRuns().length, 0);
  assert.deepEqual(proxyProbeStatus().map((p) => [p.network, p.reachable]), [['appcrane-apps', false], ['appcrane-apps-egress', false]]);
});
