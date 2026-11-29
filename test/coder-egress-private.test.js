import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import net from 'net';
import http from 'http';
import os from 'os';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// Observe (the default) must not break what a helper container reaches on its
// own direct route: measured before the fix, every proxied request to an
// internal server on a private address was refused. The proxy dials from the
// host, so loopback, link-local, the host's own addresses and every Docker
// network stay refused, and so does every private address when Docker cannot
// be read. A real listener on this machine's private interface address stands
// in for the internal server; the interface list given to the proxy leaves
// that address out (otherwise it is the host's own, and refused).

const ROOT = mkdtempSync(join(tmpdir(), 'crane-coder-egress-private-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'a'.repeat(64);
process.env.LOG_LEVEL = 'error';

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const proxyMod = await import('../server/services/egress/proxy.js');
const P = await import('../server/services/egress/helperPolicy.js');
const OA = await import('../server/services/egress/observeAddresses.js');

const PRIV = Object.values(os.networkInterfaces()).flat()
  .find((a) => a && a.family === 'IPv4' && !a.internal && /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(a.address))?.address;

let target = null;
let TPORT = 0;
if (PRIV) {
  target = http.createServer((req, res) => res.end(`INTERNAL_OK ${req.headers.host}`));
  await new Promise((r) => target.listen(0, PRIV, r));
  TPORT = target.address().port;
}
// Some endpoint agents answer a connection to the machine's own LAN address
// themselves (measured on a workstation: an empty reply); then there is no
// real listener to reach and these tests cannot say anything.
const reachable = PRIV && await new Promise((r) => {
  http.get({ host: PRIV, port: TPORT, path: '/', timeout: 3000 }, (res) => { let b = ''; res.on('data', (c) => { b += c; }); res.on('end', () => r(b.startsWith('INTERNAL_OK'))); })
    .on('error', () => r(false)).on('timeout', function () { this.destroy(); });
});
const skip = !PRIV ? 'no private IPv4 interface address on this machine'
  : !reachable ? `this machine cannot reach its own address ${PRIV} directly` : false;
const skipRefusals = PRIV ? false : 'no private IPv4 interface address on this machine';
const running = await proxyMod.ensureEgressProxy('127.0.0.1', 0);
const PPORT = running.server.address().port;
const NAME = 'git.internal.example.invalid';
proxyMod._setEgressResolverForTests(async (host) => {
  if (host === NAME) return [{ address: PRIV, family: 4 }];
  throw Object.assign(new Error('not found'), { code: 'ENOTFOUND' });
});

const appId = db.prepare("INSERT INTO apps (name, slug, slot, source_type) VALUES ('cepr', 'cepr', 862, 'github')").run().lastInsertRowid;
if (PRIV) {
  const scope = JSON.stringify({ hosts: [`${NAME}:${TPORT}`] });
  db.prepare(`INSERT INTO capability_requests (app_id, capability, origin, status, requested_scope, scope, reason)
    VALUES (?, 'egress', 'request', 'approved', ?, ?, 'test')`).run(appId, scope, scope);
}
const TOK = P.helperToken(appId, 'agent');

let dockerCalls = 0;
const others = () => Object.fromEntries(Object.entries(os.networkInterfaces()).map(([k, v]) => [k, v.filter((a) => a.address !== PRIV)]));
function sources({ subnets = '10.255.255.0/24 fd00:dead::/64 ', fail = false, ifaces = others } = {}) {
  OA._setObserveAddressSourcesForTests({
    interfaces: ifaces,
    docker: async (args) => {
      dockerCalls++;
      if (fail) throw new Error('Cannot connect to the Docker daemon');
      return args[1] === 'ls' ? 'n1\nn2\n' : subnets;
    },
  });
}

after(async () => {
  target?.close();
  await proxyMod.stopEgressProxy();
  OA._setObserveAddressSourcesForTests();
  rmSync(ROOT, { recursive: true, force: true });
});

const setMode = (m) => db.prepare("INSERT INTO settings (key, value) VALUES ('egress_coder_mode', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(m);
beforeEach(() => { db.prepare('DELETE FROM helper_egress_log').run(); setMode('observe'); sources(); dockerCalls = 0; });
const rows = () => db.prepare('SELECT host, decision, reason FROM helper_egress_log ORDER BY id').all().map((r) => `${r.decision} ${r.host}${r.reason ? ` (${r.reason})` : ''}`);

const basic = (t) => `Basic ${Buffer.from(`egress:${t}`).toString('base64')}`;
function connectThrough(hostPort) {
  return new Promise((resolve) => {
    const s = net.connect(PPORT, '127.0.0.1', () => s.write(`CONNECT ${hostPort} HTTP/1.1\r\nProxy-Authorization: ${basic(TOK)}\r\n\r\n`));
    let buf = '';
    let sent = false;
    s.on('data', (d) => {
      buf += d.toString();
      if (!sent && buf.startsWith('HTTP/1.1 200')) { sent = true; s.write(`GET / HTTP/1.0\r\nHost: ${hostPort}\r\n\r\n`); }
    });
    s.on('error', () => {});
    s.on('close', () => resolve(buf));
    setTimeout(() => { s.destroy(); resolve(buf); }, 3000);
  });
}
function plainThrough(url) {
  return new Promise((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port: PPORT, path: url, headers: { 'proxy-authorization': basic(TOK) } }, (res) => {
      let b = ''; res.on('data', (c) => { b += c; }); res.on('end', () => resolve({ status: res.statusCode, body: b }));
    });
    r.on('error', reject);
    r.end();
  });
}

test('observe: a private address the container could reach itself goes through, by address or by name, and is logged', { skip }, async () => {
  assert.match(await connectThrough(`${PRIV}:${TPORT}`), /^HTTP\/1\.1 200[^]*INTERNAL_OK/);
  assert.match(await connectThrough(`${NAME}:${TPORT}`), /^HTTP\/1\.1 200[^]*INTERNAL_OK/);
  assert.deepEqual(rows(), [
    `allowed ${PRIV} (not TLS: a TLS ClientHello naming the CONNECT host was expected)`,
    `allowed ${NAME} (not TLS: a TLS ClientHello naming the CONNECT host was expected)`,
  ]);
  const plain = await plainThrough(`http://${NAME}:${TPORT}/`);
  assert.deepEqual([plain.status, plain.body], [200, `INTERNAL_OK ${NAME}:${TPORT}`]);
});

test('observe: the same address is refused when it is the host\'s own, inside a Docker network, or Docker cannot be read', { skip: skipRefusals }, async () => {
  const cases = [
    ['host address', { ifaces: () => os.networkInterfaces() }],
    ['Docker subnet', { subnets: `${PRIV.split('.').slice(0, 2).join('.')}.0.0/16 ` }],
    ['Docker unreadable', { fail: true }],
  ];
  for (const [label, opts] of cases) {
    sources(opts);
    assert.match(await connectThrough(`${PRIV}:${TPORT}`), /^HTTP\/1\.1 403[^]*host, Docker network or private address/, label);
    assert.match(await connectThrough(`${NAME}:${TPORT}`), /^HTTP\/1\.1 403[^]*resolves to a private/, label);
    assert.equal((await plainThrough(`http://${NAME}:${TPORT}/`)).status, 403, label);
  }
});

test('enforce: a private address is refused, even on the app\'s own grant', { skip: skipRefusals }, async () => {
  setMode('enforce');
  assert.match(await connectThrough(`${PRIV}:${TPORT}`), /^HTTP\/1\.1 403[^]*IP address targets/);
  assert.match(await connectThrough(`${NAME}:${TPORT}`), /^HTTP\/1\.1 403[^]*resolves to a private/);
  assert.deepEqual(rows(), [`refused ${PRIV} (IP address targets are refused: name the host)`, `refused ${NAME} (resolves to a private address)`]);
});

test('observe guard: loopback, link-local, metadata, unspecified, multicast and reserved stay refused; public is not judged; Docker is read once per 30 s', async () => {
  const blocked = await OA.observeAddressGuard();
  for (const a of ['127.0.0.1', '169.254.169.254', '0.0.0.0', '224.0.0.1', '240.0.0.1', '::1', '::', 'fe80::1', 'ff02::1', '10.255.255.2', 'fd00:dead::5']) assert.equal(blocked(a), true, a);
  for (const a of ['10.1.2.3', '192.168.50.1', '172.20.0.9', '100.64.0.1', 'fd12::1']) assert.equal(blocked(a), false, a);
  for (const a of ['1.1.1.1', '2606:4700::1111']) assert.equal(blocked(a), false, a);
  await OA.observeAddressGuard();
  assert.equal(dockerCalls, 2, 'one ls and one inspect, then the cache');
});
