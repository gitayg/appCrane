import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import net from 'net';
import http from 'http';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// The proxy closes its side of a refused or finished CONNECT at once, and
// stopping it does not wait for tunnels a client keeps open. Measured before
// the fix: such sockets stayed open until the 10-minute idle timeout and
// stopEgressProxy waited on them that long.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-egress-teardown-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = '9'.repeat(64);
process.env.LOG_LEVEL = 'error';
process.env.APPCRANE_EGRESS_PRIVATE_HOSTS = 'granted.t.test';

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const proxyMod = await import('../server/services/egress/proxy.js');
const policy = await import('../server/services/egress/policy.js');

proxyMod._setEgressResolverForTests(async () => [{ address: '127.0.0.1', family: 4 }]);
const target = http.createServer((req, res) => res.end('T'));
await new Promise((r) => target.listen(0, '127.0.0.1', r));
const TPORT = target.address().port;
const appId = db.prepare("INSERT INTO apps (name, slug, slot, source_type) VALUES ('etd', 'etd', 863, 'github')").run().lastInsertRowid;
const scope = JSON.stringify({ hosts: [`granted.t.test:${TPORT}`] });
db.prepare(`INSERT INTO capability_requests (app_id, capability, origin, status, requested_scope, scope, reason)
  VALUES (?, 'egress', 'request', 'approved', ?, ?, 'test')`).run(appId, scope, scope);
const TOK = policy.egressToken(appId, 'production');
const basic = `Basic ${Buffer.from(`egress:${TOK}`).toString('base64')}`;

const clients = [];
after(() => { for (const c of clients) c.destroy(); target.close(); rmSync(ROOT, { recursive: true, force: true }); });

/** A client that never closes its side: CONNECT, then (when given) bytes after the 200. Resolves the status line. */
function halfOpen(port, hostPort, after200 = null) {
  return new Promise((resolve) => {
    const s = net.connect({ port, host: '127.0.0.1', allowHalfOpen: true });
    clients.push(s);
    s.on('error', () => {});
    s.on('connect', () => s.write(`CONNECT ${hostPort} HTTP/1.1\r\nProxy-Authorization: ${basic}\r\n\r\n`));
    let buf = '';
    s.on('data', (d) => { buf += d; if (after200 && buf.startsWith('HTTP/1.1 200')) { s.write(after200); after200 = null; } });
    s.on('end', () => resolve(buf.split('\r\n')[0]));
  });
}
const connections = (server) => new Promise((r) => server.getConnections((_e, n) => r(n)));
async function until(fn, ms = 2000) {
  const end = Date.now() + ms;
  while (Date.now() < end) { if (await fn()) return true; await new Promise((r) => setTimeout(r, 20)); }
  return false;
}

test('a refused and a finished tunnel are closed on the proxy side although the client keeps its side open', async () => {
  const { server } = await proxyMod.ensureEgressProxy('127.0.0.1', 0);
  const port = server.address().port;
  assert.equal(await halfOpen(port, 'example.invalid:443'), 'HTTP/1.1 403 Forbidden');
  assert.equal(await halfOpen(port, `granted.t.test:${TPORT}`, 'GET / HTTP/1.0\r\nHost: x\r\n\r\n'), 'HTTP/1.1 200 Connection Established');
  assert.ok(await until(async () => (await connections(server)) === 0), `proxy still holds ${await connections(server)} socket(s)`);
  await proxyMod.stopEgressProxy();
});

test('stopping the proxy does not wait for an open tunnel', async () => {
  const { server } = await proxyMod.ensureEgressProxy('127.0.0.1', 0);
  const port = server.address().port;
  const s = net.connect(port, '127.0.0.1', () => s.write(`CONNECT granted.t.test:${TPORT} HTTP/1.1\r\nProxy-Authorization: ${basic}\r\n\r\n`));
  clients.push(s);
  s.on('error', () => {});
  await new Promise((r) => s.once('data', r));
  const t0 = Date.now();
  const stopped = await Promise.race([proxyMod.stopEgressProxy().then(() => true), new Promise((r) => setTimeout(() => r(false), 3000))]);
  assert.ok(stopped, 'stopEgressProxy still waiting after 3 s');
  assert.ok(Date.now() - t0 < 1000, `took ${Date.now() - t0} ms`);
});
