import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'child_process';
import { promisify } from 'util';
import { mkdtempSync, mkdirSync, rmSync, chmodSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import http from 'http';
import net from 'net';

// LIVE: helper containers (the coder argv, a runAgentNew run) under
// egress_coder_mode observe and enforce, through the real code against a real
// Docker daemon and the studio image. Serial: it shares the egress network,
// relay and proxy port names with test/egress-live.test.js.
//
// The "internet" is a server on this host the proxy resolves named hosts to
// (resolver seam + APPCRANE_EGRESS_PRIVATE_HOSTS), so verdicts do not depend
// on the runner's network; the direct-IP checks dial a real public address,
// which without a route fails "unreachable" whatever the runner has.

const dockerFile = promisify(execFile);
const ROOT = mkdtempSync(join(tmpdir(), 'crane-coder-egress-live-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'b'.repeat(64);
process.env.LOG_LEVEL = 'error';
process.env.APPCRANE_PROC_SWAPS = '/nonexistent/proc-swaps';
process.env.APPCRANE_EGRESS_PRIVATE_HOSTS = 'granted.t.test,other.t.test';
const freePort = () => new Promise((r) => { const s = net.createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => r(p)); }); });

const IMAGE = process.env.APPSTUDIO_IMAGE || 'appcrane-studio:latest';
let skip = false;
try { execFileSync('docker', ['image', 'inspect', IMAGE], { stdio: 'pipe', timeout: 15000 }); } catch (_) { skip = `no Docker daemon or no ${IMAGE} image here`; }

const target = http.createServer((req, res) => res.end(`TARGET_OK ${req.url}`));
const crane = http.createServer((req, res) => res.end('CRANE_OK'));
let TPORT; let CPORT; let db; let P; let H; let proxyMod; let coderRunArgs; let runAgentNewResolvedArgs; let helperSandbox;
const SLUG = `cegrlive${process.pid}`;
// Own relay name per process, so this test never replaces or deletes a relay it
// did not create (the host's own, or a concurrent test's).
const RELAY = `crane-egress-relay-test-${process.pid}`;
let egressNetworkWasThere = false;

if (!skip) {
  TPORT = await freePort(); CPORT = await freePort();
  process.env.PORT = String(CPORT);
  process.env.APPCRANE_EGRESS_PROXY_PORT = String(await freePort());
  await new Promise((r) => target.listen(TPORT, '127.0.0.1', r));
  await new Promise((r) => crane.listen(CPORT, '0.0.0.0', r));
  const dbm = await import('../../server/db.js');
  dbm.initDb();
  db = dbm.getDb();
  proxyMod = await import('../../server/services/egress/proxy.js');
  proxyMod._setEgressResolverForTests(async () => [{ address: '127.0.0.1', family: 4 }]);
  P = await import('../../server/services/egress/helperPolicy.js');
  H = await import('../../server/services/egress/helperContainer.js');
  helperSandbox = await import('../../server/services/builder/helperSandbox.js');
  ({ coderRunArgs } = await import('../../server/services/builder/appContainer.js'));
  ({ runAgentNewResolvedArgs } = await import('../../server/services/llm/runAgent.js'));
  const egressContainer = await import('../../server/services/egress/container.js');
  egressContainer._setRelayNameForTests(RELAY);
  try { execFileSync('docker', ['network', 'inspect', egressContainer.EGRESS_NETWORK], { stdio: 'pipe' }); egressNetworkWasThere = true; } catch (_) {}
  const id = db.prepare("INSERT INTO apps (name, slug, slot, source_type) VALUES (?, ?, 853, 'github')").run(SLUG, SLUG).lastInsertRowid;
  db.prepare(`INSERT INTO capability_requests (app_id, capability, origin, status, requested_scope, scope, reason)
    VALUES (?, 'egress', 'request', 'approved', ?, ?, 'live test')`).run(id, JSON.stringify({ hosts: [`granted.t.test:${TPORT}`] }), JSON.stringify({ hosts: [`granted.t.test:${TPORT}`] }));
}

const CODER = `appcrane-app-${SLUG}`;
after(async () => {
  if (db) {
    await dockerFile('docker', ['rm', '-f', CODER]).catch(() => {});
    await helperSandbox.releaseHelperSandboxFor(CODER);
    H.stopSweep();
    await proxyMod.stopEgressProxy();
    await dockerFile('docker', ['rm', '-f', RELAY]).catch(() => {});
    if (!egressNetworkWasThere) await dockerFile('docker', ['network', 'rm', 'appcrane-apps-egress']).catch(() => {});
  }
  target.close(); crane.close();
  rmSync(ROOT, { recursive: true, force: true });
});

const setMode = (m) => db.prepare("INSERT INTO settings (key, value) VALUES ('egress_coder_mode', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(m);
const fetchJs = (url) => `fetch('${url}').then(r=>r.text()).then(t=>console.log('BODY',t)).catch(e=>console.log('ERR',(e.cause&&(e.cause.code||e.cause.message))||e.message))`;
const tcpJs = (host, port) => `const s=require('net').connect(${port},'${host}');s.on('connect',()=>{console.log('CONNECTED');process.exit()});s.on('error',e=>{console.log('ERR',e.code);process.exit()});setTimeout(()=>{console.log('TIMEOUT');process.exit()},6000)`;
const probe = () => [
  `node -e "${fetchJs(`http://granted.t.test:${TPORT}/granted`)}"`,
  `node -e "${fetchJs(`http://other.t.test:${TPORT}/other`)}"`,
  `node -e "${tcpJs('1.1.1.1', 443)}"`,
  `node -e "${fetchJs(`http://host.docker.internal:${CPORT}/`)}"`,
  'ip route | grep -c ^default',
].join('; ');
const run = async (args) => { try { const { stdout, stderr } = await dockerFile('docker', args, { timeout: 180000 }); return stdout + stderr; } catch (e) { return `${e.stdout || ''}${e.stderr || ''}EXIT=${e.code}`; } };
const log = () => db.prepare('SELECT kind, host, decision, mode FROM helper_egress_log ORDER BY id').all().map((r) => `${r.kind} ${r.decision} ${r.host} ${r.mode}`);

function workdirs() {
  const ws = join(ROOT, `ws-${Math.random().toString(36).slice(2)}`);
  mkdirSync(ws); chmodSync(ws, 0o777);
  return ws;
}

test('LIVE observe: the coder keeps its route; proxied requests to any host go through and are logged, direct dials are not stopped', { skip }, async () => {
  db.prepare('DELETE FROM helper_egress_log').run();
  setMode('observe');
  const ws = workdirs();
  const args = await coderRunArgs({ slug: SLUG, containerName: CODER, workspaceDir: ws, transcriptDir: ws });
  await run(['rm', '-f', CODER]);
  assert.doesNotMatch(await run(args), /EXIT=/);
  const out = await run(['exec', CODER, 'sh', '-c', probe()]);
  await run(['rm', '-f', CODER]);
  assert.match(out, /BODY TARGET_OK \/granted/);
  assert.match(out, /BODY TARGET_OK \/other/);
  assert.doesNotMatch(out, /ENETUNREACH/);
  assert.match(out, /BODY CRANE_OK/);
  assert.match(out, /^1$/m, 'one default route');
  assert.deepEqual(log(), ['coder allowed granted.t.test observe', 'coder allowed other.t.test observe']);
});

test('LIVE enforce: the coder joins an anchor with no route; only the grant is reachable, refusals logged, AppCrane still answers', { skip }, async () => {
  db.prepare('DELETE FROM helper_egress_log').run();
  setMode('enforce');
  const ws = workdirs();
  const args = await coderRunArgs({ slug: SLUG, containerName: CODER, workspaceDir: ws, transcriptDir: ws });
  await run(['rm', '-f', CODER]);
  assert.doesNotMatch(await run(args), /EXIT=/, 'Docker accepted the argv');
  const mode = (await run(['inspect', CODER, '--format', '{{.HostConfig.NetworkMode}}'])).trim();
  const anchorId = (await run(['inspect', `crane-egress-helper.${CODER}`, '--format', '{{.Id}}'])).trim();
  assert.equal(mode, `container:${anchorId}`);
  const out = await run(['exec', CODER, 'sh', '-c', probe()]);
  assert.match(out, /BODY TARGET_OK \/granted/);
  assert.doesNotMatch(out, /TARGET_OK \/other/);
  assert.match(out, /ERR Request was cancelled/, 'undici tunnels http too; the proxy answered the CONNECT with 403');
  assert.match(out, /ERR ENETUNREACH/);
  assert.match(out, /BODY CRANE_OK/);
  assert.match(out, /^0$/m, 'no default route');
  assert.deepEqual(log(), ['coder allowed granted.t.test enforce', 'coder refused other.t.test enforce']);
  assert.deepEqual(await H.sweepHelperAnchors({ now: Date.now() + 3_600_000 }), [], 'the sweep leaves an anchor its container still uses');
  await run(['rm', '-f', CODER]);
  await helperSandbox.releaseHelperSandboxFor(CODER);
  assert.match(await run(['inspect', `crane-egress-helper.${CODER}`]), /No such object|EXIT=/);
});

test('LIVE enforce: a runAgentNew run is confined the same way; its orphaned anchor is swept once nothing uses it', { skip }, async () => {
  db.prepare('DELETE FROM helper_egress_log').run();
  setMode('enforce');
  const name = `gvegr-agent-${process.pid}`;
  const args = await runAgentNewResolvedArgs({ image: IMAGE, containerName: name, workspaceDir: workdirs(), prompt: 'p', apiKey: '', appSlug: SLUG, cmd: ['sh', '-c', probe()] });
  const out = await run(args);
  assert.match(out, /BODY TARGET_OK \/granted/);
  assert.doesNotMatch(out, /TARGET_OK \/other/);
  assert.match(out, /ERR ENETUNREACH/);
  assert.deepEqual(log(), ['agent allowed granted.t.test enforce', 'agent refused other.t.test enforce']);
  assert.deepEqual(await H.sweepHelperAnchors({ now: Date.now() + 3_600_000 }), [`crane-egress-helper.${name}`]);
  assert.match(await run(['inspect', `crane-egress-helper.${name}`]), /No such object|EXIT=/);
});

test('LIVE observe: the npm install helper reaches the proxy while AppCrane waits for it (a synchronous run waited on itself)', { skip }, async () => {
  db.prepare('DELETE FROM helper_egress_log').run();
  setMode('observe');
  const { studioNpm } = await import('../../server/services/appstudio/workspacePush.js');
  const sandbox = await helperSandbox.helperSandboxArgs({ slug: SLUG, kind: 'npm' });
  const t0 = Date.now();
  await studioNpm(workdirs(), ['view', 'left-pad', '--registry', `http://other.t.test:${TPORT}/`, '--fetch-retries=0', '--fetch-timeout=15000'], { sandbox, timeout: 60000 }).catch(() => {});
  assert.ok(Date.now() - t0 < 30000, `npm took ${Date.now() - t0} ms`);
  assert.deepEqual(log(), ['npm allowed other.t.test observe']);
});
