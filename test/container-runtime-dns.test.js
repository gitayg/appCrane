import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync, statSync, existsSync, rmSync, utimesSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// The resolv.conf a runsc container gets (services/containerRuntime.js):
// built from the host's upstream file, loopback dropped, refused when nothing
// reachable is left, and left alone when the content is unchanged.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-rtdns-'));
process.env.LOG_LEVEL = 'error';
const CR = await import('../server/services/containerRuntime.js');

const SRC_A = join(process.env.DATA_DIR, 'resolved.conf');
const SRC_B = join(process.env.DATA_DIR, 'etc-resolv.conf');
const OUT = CR.runtimeResolvPath();

beforeEach(() => {
  for (const f of [SRC_A, SRC_B, OUT]) if (existsSync(f)) rmSync(f);
  CR._setResolvSourcesForTests([SRC_A, SRC_B]);
});

test('loopback, unspecified and link-local nameservers are dropped; search and options kept; comments gone', () => {
  const { content, servers } = CR.upstreamResolvConf([
    '# comment',
    'nameserver 127.0.0.53',
    'nameserver 192.0.2.10',
    'nameserver ::1',
    'nameserver 0.0.0.0',
    'nameserver fe80::1%eth0',
    'nameserver ::ffff:127.0.0.1',
    'nameserver 2001:db8::53',
    'search example.test',
    'options edns0 trust-ad',
  ].join('\n'));
  assert.equal(servers, 2);
  assert.equal(content, 'nameserver 192.0.2.10\nnameserver 2001:db8::53\nsearch example.test\noptions edns0 trust-ad\n');
});

test('the first existing source wins and the file is written 0644 under DATA_DIR/runtime', () => {
  writeFileSync(SRC_B, 'nameserver 192.0.2.99\n');
  assert.equal(CR.ensureRuntimeResolvConf(), OUT);
  assert.equal(readFileSync(OUT, 'utf8'), 'nameserver 192.0.2.99\n');
  writeFileSync(SRC_A, 'nameserver 192.0.2.1\nnameserver 127.0.0.53\n');
  CR.ensureRuntimeResolvConf();
  assert.equal(readFileSync(OUT, 'utf8'), 'nameserver 192.0.2.1\n');
  assert.equal(statSync(OUT).mode & 0o777, 0o644);
  assert.equal(OUT, join(process.env.DATA_DIR, 'runtime', 'resolv.conf'));
});

test('only loopback nameservers (or no source at all) is a 409 and no file is written', () => {
  writeFileSync(SRC_A, 'nameserver 127.0.0.53\noptions edns0\n');
  assert.throws(() => CR.ensureRuntimeResolvConf(), (e) => e.status === 409 && e.code === 'RUNTIME_UNAVAILABLE' && /does not start it without DNS/.test(e.message));
  assert.ok(!existsSync(OUT));
  rmSync(SRC_A);
  assert.throws(() => CR.ensureRuntimeResolvConf(), (e) => e.status === 409);
});

test('unchanged content is not rewritten; changed content is', () => {
  writeFileSync(SRC_A, 'nameserver 192.0.2.1\n');
  CR.ensureRuntimeResolvConf();
  const old = new Date(Date.now() - 3600_000);
  utimesSync(OUT, old, old);
  const before = statSync(OUT);
  CR.ensureRuntimeResolvConf();
  const after = statSync(OUT);
  assert.equal(after.mtimeMs, before.mtimeMs, 'same content: not rewritten');
  assert.equal(after.ino, before.ino);
  writeFileSync(SRC_A, 'nameserver 192.0.2.2\n');
  CR.ensureRuntimeResolvConf();
  assert.equal(readFileSync(OUT, 'utf8'), 'nameserver 192.0.2.2\n');
  assert.notEqual(statSync(OUT).mtimeMs, before.mtimeMs);
});
