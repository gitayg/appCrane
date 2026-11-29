import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import net from 'net';
import http from 'http';
import tls from 'tls';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { selfSignedCert } from './fixtures/selfSignedCert.js';

// A tunnel's first bytes must be a TLS ClientHello naming the CONNECT host
// (services/egress/clientHello.js, proxy.js). Measured before the fix: an
// enforced coder sent CONNECT for an allow-listed CDN host and a ClientHello
// naming another site on that CDN, and reached it. Without Docker.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-egress-sni-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'b'.repeat(64);
process.env.LOG_LEVEL = 'error';
process.env.APPCRANE_EGRESS_PRIVATE_HOSTS = 'granted.t.test,other.t.test';

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const proxyMod = await import('../server/services/egress/proxy.js');
const P = await import('../server/services/egress/helperPolicy.js');
const policy = await import('../server/services/egress/policy.js');
const { readClientHello, helloProblem } = await import('../server/services/egress/clientHello.js');

proxyMod._setEgressResolverForTests(async () => [{ address: '127.0.0.1', family: 4 }]);

const TARGET_CERT = selfSignedCert({ cn: 't.test' });
const target = tls.createServer({ key: TARGET_CERT.keyPem, cert: TARGET_CERT.certPem },
  (s) => { s.on('error', () => {}); s.end(`TLS_OK sni=${s.servername || 'none'}\n`); });
await new Promise((r) => target.listen(0, '127.0.0.1', r));
const TPORT = target.address().port;
const running = await proxyMod.ensureEgressProxy('127.0.0.1', 0);
const PPORT = running.server.address().port;

const appId = db.prepare("INSERT INTO apps (name, slug, slot, source_type) VALUES ('sni', 'sni', 861, 'github')").run().lastInsertRowid;
const scope = JSON.stringify({ hosts: [`granted.t.test:${TPORT}`] });
db.prepare(`INSERT INTO capability_requests (app_id, capability, origin, status, requested_scope, scope, reason)
  VALUES (?, 'egress', 'request', 'approved', ?, ?, 'test')`).run(appId, scope, scope);
const HELPER = P.helperToken(appId, 'coder');
const APPTOK = policy.egressToken(appId, 'production');

after(async () => {
  target.close();
  await proxyMod.stopEgressProxy();
  rmSync(ROOT, { recursive: true, force: true });
});

const setMode = (m) => db.prepare("INSERT INTO settings (key, value) VALUES ('egress_coder_mode', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value").run(m);
beforeEach(() => { db.prepare('DELETE FROM helper_egress_log').run(); proxyMod._resetEgressNotesForTests(); proxyMod._setHelloTimeoutForTests(); });
const rows = () => db.prepare('SELECT host, decision, mode, reason FROM helper_egress_log ORDER BY id').all();

/** The bytes Node's TLS client sends first, for servername (undefined: none). */
function realHello(servername) {
  return new Promise((resolve) => {
    const srv = net.createServer((s) => s.once('data', (d) => { resolve(d); s.destroy(); srv.close(); }));
    srv.listen(0, '127.0.0.1', () => {
      const c = tls.connect({ port: srv.address().port, host: '127.0.0.1', servername, rejectUnauthorized: false });
      c.on('error', () => {});
    });
  });
}

/** A minimal ClientHello with these extensions ([type, Buffer]), cut into records of at most `record` bytes. */
function synthHello(exts, record = 16384) {
  const ext = Buffer.concat(exts.map(([t, b]) => { const h = Buffer.alloc(4); h.writeUInt16BE(t, 0); h.writeUInt16BE(b.length, 2); return Buffer.concat([h, b]); }));
  const extLen = Buffer.alloc(2); extLen.writeUInt16BE(ext.length);
  const body = Buffer.concat([Buffer.from([3, 3]), Buffer.alloc(32), Buffer.from([0]), Buffer.from([0, 2, 0x13, 0x01]), Buffer.from([1, 0]), extLen, ext]);
  const hs = Buffer.concat([Buffer.from([1, body.length >> 16, (body.length >> 8) & 255, body.length & 255]), body]);
  const out = [];
  for (let i = 0; i < hs.length; i += record) {
    const part = hs.subarray(i, i + record);
    out.push(Buffer.from([0x16, 3, 1, part.length >> 8, part.length & 255]), part);
  }
  return Buffer.concat(out);
}
const sniExt = (...names) => {
  const entries = Buffer.concat(names.map((n) => { const b = Buffer.from(n); return Buffer.concat([Buffer.from([0, b.length >> 8, b.length & 255]), b]); }));
  return [0, Buffer.concat([Buffer.from([entries.length >> 8, entries.length & 255]), entries])];
};

const basic = (t) => `Basic ${Buffer.from(`egress:${t}`).toString('base64')}`;
/** CONNECT hostPort, then a TLS handshake naming servername (null: send `raw` instead). Resolves what came back. */
function through(hostPort, token, { servername, raw = null, wait = 0 } = {}) {
  return new Promise((resolve) => {
    const s = net.connect(PPORT, '127.0.0.1', () => s.write(`CONNECT ${hostPort} HTTP/1.1\r\nProxy-Authorization: ${basic(token)}\r\n\r\n`));
    let buf = '';
    const done = (v) => { clearTimeout(t); s.destroy(); resolve(v); };
    const t = setTimeout(() => done(`TIMEOUT ${buf}`), 5000);
    s.on('error', () => {});
    const onData = (d) => {
      buf += d.toString();
      if (!buf.includes('\r\n\r\n')) return;
      s.off('data', onData);
      if (!buf.startsWith('HTTP/1.1 200')) return done(buf.split('\r\n')[0]);
      if (raw) {
        let got = '';
        s.on('data', (x) => { got += x; });
        s.on('close', () => done(`closed after ${got.length} bytes`));
        return setTimeout(() => s.write(raw), wait);
      }
      if (wait) return s.on('close', () => done('closed'));
      const c = tls.connect({ socket: s, servername, rejectUnauthorized: false });
      let got = '';
      c.on('data', (x) => { got += x; });
      c.on('error', (e) => done(`TLS ${e.code || e.message}`));
      c.on('close', () => done(got.trim() || 'closed'));
    };
    s.on('data', onData);
  });
}

test('the parser reads the name from real ClientHellos, and hellos split across records', async () => {
  assert.deepEqual(readClientHello(await realHello('granted.t.test')), { state: 'tls', sni: 'granted.t.test', ech: false });
  assert.deepEqual(readClientHello(await realHello(undefined)), { state: 'tls', sni: null, ech: false });
  const split = synthHello([sniExt('a.t.test')], 7);
  assert.deepEqual(readClientHello(split), { state: 'tls', sni: 'a.t.test', ech: false });
  assert.deepEqual(readClientHello(split.subarray(0, 20)), { state: 'more' });
  assert.deepEqual(readClientHello(Buffer.from('GET / HTTP/1.1\r\n')), { state: 'not-tls' });
});

test('the parser refuses a hidden name, a second name or a second server_name, and nonsense', () => {
  assert.equal(readClientHello(synthHello([sniExt('a.t.test'), [0xfe0d, Buffer.alloc(8)]])).ech, true);
  assert.equal(readClientHello(synthHello([sniExt('a.t.test', 'b.t.test')])).state, 'malformed');
  assert.equal(readClientHello(synthHello([sniExt('a.t.test'), sniExt('b.t.test')])).state, 'malformed');
  assert.equal(readClientHello(Buffer.from([0x16, 3, 1, 0, 4, 2, 0, 0, 0])).state, 'malformed');
  assert.equal(readClientHello(Buffer.concat([Buffer.from([0x16, 3, 1, 0x40, 0]), Buffer.alloc(16384)])).state, 'malformed', 'a hello over 16 KiB');
});

test('the name is compared without case or a trailing dot', () => {
  assert.equal(helloProblem({ state: 'tls', sni: 'Granted.T.Test.', ech: false }, 'granted.t.test'), null);
  assert.match(helloProblem({ state: 'tls', sni: 'other.t.test', ech: false }, 'granted.t.test'), /differs from the CONNECT host granted\.t\.test/);
});

test('enforce: a helper\'s tunnel reaches the CONNECT host by its own name only; a switched name, no name or ECH is refused and logged', async () => {
  setMode('enforce');
  const hp = `granted.t.test:${TPORT}`;
  const step = async (opts) => { db.prepare('DELETE FROM helper_egress_log').run(); const out = await through(hp, HELPER, opts); return [out, rows().map((r) => `${r.decision} ${r.host} ${r.reason || ''}`)]; };
  assert.deepEqual(await step({ servername: 'granted.t.test' }), ['TLS_OK sni=granted.t.test', ['allowed granted.t.test ']]);
  const [switched, l1] = await step({ servername: 'other.t.test' });
  assert.match(switched, /^(TLS [A-Z_]+|closed)$/);
  assert.deepEqual(l1, ['refused other.t.test the TLS server name differs from the CONNECT host granted.t.test']);
  const [none, l2] = await step({ servername: '' });
  assert.match(none, /^(TLS [A-Z_]+|closed)$/);
  assert.deepEqual(l2, ['refused granted.t.test the TLS ClientHello names no server']);
  const [ech, l3] = await step({ raw: synthHello([sniExt('granted.t.test'), [0xfe0d, Buffer.alloc(8)]]) });
  assert.equal(ech, 'closed after 0 bytes');
  assert.deepEqual(l3, ['refused granted.t.test the TLS ClientHello hides its server name (encrypted ClientHello)']);
});

test('enforce: a helper\'s tunnel that sends nothing in time is refused; non-TLS is refused on 443 but passes on the app\'s non-443 grant', async () => {
  setMode('enforce');
  proxyMod._setHelloTimeoutForTests(300);
  assert.equal(await through(`granted.t.test:${TPORT}`, HELPER, { wait: 1 }), 'closed');
  assert.deepEqual(rows().map((r) => `${r.decision} ${r.reason}`), ['refused no TLS ClientHello in time']);
  const who = { helper: true, mode: 'enforce' };
  assert.equal(proxyMod.tunnelCheck(who, { host: 'registry.npmjs.org', port: 443 }, { state: 'not-tls' }).refuse, true);
  assert.equal(proxyMod.tunnelCheck(who, { host: 'granted.t.test', port: 5432 }, { state: 'not-tls' }).refuse, false);
  assert.equal(proxyMod.tunnelCheck(who, { host: 'granted.t.test', port: 5432 }, { state: 'malformed' }).refuse, true);
});

test('observe: a switched name goes through and is logged under the name it went to', async () => {
  setMode('observe');
  assert.equal(await through(`granted.t.test:${TPORT}`, HELPER, { servername: 'other.t.test' }), 'TLS_OK sni=other.t.test');
  assert.deepEqual(rows(), [{ host: 'other.t.test', decision: 'allowed', mode: 'observe', reason: 'the TLS server name differs from the CONNECT host granted.t.test' }]);
});

test('an app\'s tunnel: its own name and no name pass, another name or ECH is refused and in the event store', async () => {
  const hp = `granted.t.test:${TPORT}`;
  assert.equal(await through(hp, APPTOK, { servername: 'granted.t.test' }), 'TLS_OK sni=granted.t.test');
  assert.equal(await through(hp, APPTOK, { servername: '' }), 'TLS_OK sni=none');
  assert.match(await through(hp, APPTOK, { servername: 'other.t.test' }), /^(TLS [A-Z_]+|closed)$/);
  assert.match(await through(hp, APPTOK, { raw: synthHello([sniExt('granted.t.test'), [0xfe0d, Buffer.alloc(8)]]) }), /closed after 0 bytes/);
  const ev = db.prepare("SELECT summary FROM events WHERE kind = 'egress.refused' AND app_id = ? ORDER BY id").all(appId).map((e) => e.summary);
  assert.deepEqual(ev, [
    `sni egress refused: other.t.test:${TPORT} (the TLS server name differs from the CONNECT host granted.t.test)`,
    `sni egress refused: granted.t.test:${TPORT} (the TLS ClientHello hides its server name (encrypted ClientHello))`,
  ]);
});

test('a helper\'s absolute-form request is sent with the URL\'s host as Host, not one of its own', async () => {
  setMode('observe');
  const plain = http.createServer((req, res) => res.end(`HOST ${req.headers.host}`));
  await new Promise((r) => plain.listen(0, '127.0.0.1', r));
  const port = plain.address().port;
  const body = await new Promise((resolve, reject) => {
    http.get({ host: '127.0.0.1', port: PPORT, path: `http://granted.t.test:${port}/`, headers: { host: 'fronted.example.invalid', 'proxy-authorization': basic(HELPER) } }, (res) => {
      let b = ''; res.on('data', (c) => { b += c; }); res.on('end', () => resolve(b));
    }).on('error', reject);
  });
  plain.close();
  assert.equal(body, `HOST granted.t.test:${port}`);
});
