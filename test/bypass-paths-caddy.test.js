import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { execFileSync, spawn } from 'child_process';
import http from 'http';
import net from 'net';

// auth_bypass_paths against the ways a path can be spelled, through a real
// Caddy running the Caddyfile AppCrane generates. A request reaches the app
// without sign-in only when the path the app will act on is inside the exempt
// prefix. Raw sockets, because fetch() rewrites these paths before sending.
//
// Caddy comes from CADDY_BIN, PATH or the caddy:2 image; without one the test skips.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-bypass-caddy-'));
process.env.ENCRYPTION_KEY = 'c'.repeat(64);
process.env.CRANE_DOMAIN = 'crane.test.local';
process.env.LOG_LEVEL = 'error';

const run = (cmd, args, timeout = 20000) => { try { execFileSync(cmd, args, { stdio: 'ignore', timeout }); return true; } catch { return false; } };
const bin = [process.env.CADDY_BIN, 'caddy'].filter(Boolean).find((b) => run(b, ['version']));
const image = !bin && process.platform === 'linux' && run('docker', ['info'])
  && (run('docker', ['image', 'inspect', 'caddy:2']) || (!!process.env.CI && run('docker', ['pull', 'caddy:2'], 120000)));

const freePort = () => new Promise((resolve) => {
  const s = net.createServer();
  s.listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); });
});

const seen = [];
const listen = (handler, port = 0) => new Promise((resolve, reject) => {
  const s = http.createServer(handler);
  s.on('error', reject);
  s.listen(port, '127.0.0.1', () => resolve(s));
});

let caddy, crane, app, container;
after(() => {
  caddy?.kill();
  if (container) run('docker', ['rm', '-f', container]);
  for (const s of [crane, app]) { s?.closeAllConnections?.(); s?.close(); }
});

/** Send one request with exactly this target; answers the status code. */
function raw(port, target) {
  return new Promise((resolve, reject) => {
    const s = net.connect(port, '127.0.0.1', () => s.write(`GET ${target} HTTP/1.1\r\nHost: crane.test.local\r\nConnection: close\r\n\r\n`));
    let buf = '';
    s.setTimeout(10000, () => s.destroy(new Error('timeout')));
    s.on('data', (d) => { buf += d; });
    s.on('close', () => resolve(Number(/^HTTP\/1\.1 (\d+)/.exec(buf)?.[1] || 0)));
    s.on('error', reject);
  });
}

/** What an app sees: the path, decoded and with dot segments resolved, as routers and file servers do. */
const resolved = (url) => {
  const decoded = decodeURIComponent(url.split('?')[0]);
  return new URL(`http://x${decoded.replace(/\/{2,}/g, '/')}`).pathname;
};

test('an exempt path cannot be used to reach the rest of the app without sign-in', { skip: !(bin || image) && 'no Caddy here' }, async () => {
  const { initDb, getDb } = await import('../server/db.js');
  initDb();
  const db = getDb();
  const slot = 300 + (process.pid % 300);
  const { getPortsForSlot } = await import('../server/services/portAllocator.js');
  app = await listen((req, res) => { seen.push(req.url); res.end('app'); }, getPortsForSlot(slot).prod_be);
  crane = await listen((_req, res) => { res.statusCode = 401; res.end('sign in'); });
  process.env.PORT = String(crane.address().port);

  const id = db.prepare("INSERT INTO apps (name,slug,slot,source_type,auth_bypass_paths) VALUES ('Shop','shop',?,'managed','[\"/hooks/in\"]')").run(slot).lastInsertRowid;
  db.prepare("INSERT INTO deployments (app_id, env, version, status) VALUES (?, 'production', '1', 'live')").run(id);
  const { generateCaddyfile } = await import('../server/services/caddy.js');
  const httpPort = await freePort();
  const text = generateCaddyfile()
    .replace(/^crane\.test\.local \{/m, `http://crane.test.local:${httpPort} {`)
    .replace(/^\{\n/, '{\n    admin off\n    auto_https off\n');
  // The generator writes crane's upstream from PORT. Rewriting ":5001" here instead
  // also moved the app's own upstream whenever its slot gave it that port (slot 501).
  assert.ok(text.includes(`:${process.env.PORT}`), 'crane is not where the mock listens');
  assert.match(text, /handle \/shop\/hooks\/in\*/, 'the generated Caddyfile has no exempt route');
  const file = join(process.env.DATA_DIR, 'Caddyfile');
  writeFileSync(file, text);
  if (bin) caddy = spawn(bin, ['run', '--adapter', 'caddyfile', '--config', file], { stdio: 'ignore', env: { ...process.env, HOME: process.env.DATA_DIR } });
  else {
    container = `crane-bypass-caddy-${process.pid}`;
    execFileSync('docker', ['run', '-d', '--name', container, '--network', 'host', '-v', `${file}:/etc/caddy/Caddyfile:ro`, 'caddy:2'], { stdio: 'ignore', timeout: 60000 });
  }
  for (let i = 0; i < 100; i++) {
    try { if (await raw(httpPort, '/')) break; } catch { /* starting */ }
    await new Promise((r) => setTimeout(r, 100));
  }

  seen.length = 0;
  assert.equal(await raw(httpPort, '/shop/hooks/in/github'), 200, 'the exempt path itself');
  assert.deepEqual(seen, ['/hooks/in/github']);
  assert.notEqual(await raw(httpPort, '/shop/admin'), 200, 'any other path needs sign-in');
  assert.equal(seen.length, 1);

  const spellings = [
    '/shop/hooks/in/../../admin', '/shop/hooks/in/../../../admin', '/shop/hooks/in/%2e%2e/%2e%2e/admin', '/shop/hooks/in/%2E%2E/%2E%2E/admin',
    '/shop/hooks/in/..%2f..%2fadmin', '/shop/hooks/in%2f..%2f..%2fadmin', '/shop/hooks%2fin/../../admin', '/shop/hooks/in/.%2e/.%2e/admin',
    '//shop/hooks/in/../../admin', '/shop//hooks/in/../../admin', '/shop/hooks/in//../../../admin', '/shop/./hooks/in/../../admin',
    '/SHOP/HOOKS/IN/../../admin', '/shop/hooks/in/x/../../../admin', '/shop/hooks/in/..%252f..%252fadmin', '/shop/hooks/in/../../admin?x=/hooks/in/',
    '/shop/admin/../hooks/in/x', '/shop/admin%2f..%2fhooks/in/x', '/shop/hooks/IN/x', '/shop/hooks/%69n/x', '/shop//hooks//in/x',
  ];
  for (const s of spellings) {
    seen.length = 0;
    const status = await raw(httpPort, s);
    if (!seen.length) continue;
    assert.match(resolved(seen[0]).toLowerCase(), /^\/hooks\/in/, `${s} reached the app without sign-in as ${seen[0]}`);
  }
});
