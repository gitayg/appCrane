import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

const g = await import('../server/services/fipsGoBinaries.js');

// A Go 1.18+ buildinfo block as cmd/link writes it: 14-byte magic, pointer
// size, flags (bit 1 = inline strings), padding to 32, then the Go version and
// the module info, each an unsigned varint length + bytes; the module info is
// wrapped in 16-byte sentinels (ending in "\n" before the closing one).
const START = Buffer.from('3077af0c9274080241e1c107e6d618e6', 'hex');
const END = Buffer.from('f932433186182072008242104116d8f2', 'hex');
function uvarint(n) {
  const out = [];
  while (n >= 0x80) { out.push((n & 0x7f) | 0x80); n = Math.floor(n / 128); }
  out.push(n);
  return Buffer.from(out);
}
function block(goVersion, modinfo) {
  const head = Buffer.alloc(32);
  Buffer.from('\xff Go buildinf:', 'latin1').copy(head);
  head[14] = 8;
  head[15] = 2;
  const v = Buffer.from(goVersion);
  const m = Buffer.concat([START, Buffer.from(modinfo), END]);
  return Buffer.concat([head, uvarint(v.length), v, uvarint(m.length), m]);
}
const CADDY_MODINFO = [
  'path\tcaddy',
  'mod\tcaddy\t(devel)\t',
  'dep\tgithub.com/caddyserver/caddy/v2\tv2.11.9\th1:x=',
  'build\t-trimpath=true',
  'build\tCGO_ENABLED=0',
  'build\tGOFIPS140=v1.0.0-c2097c7c',
  'build\tDefaultGODEBUG=fips140=on',
  '',
].join('\n');

const dir = mkdtempSync(join(tmpdir(), 'crane-fips-go-'));
function binaryFile(name, buf, { at = 4096, size = at + buf.length + 4096 } = {}) {
  const f = Buffer.alloc(size, 0x90);
  buf.copy(f, at);
  const p = join(dir, name);
  writeFileSync(p, f);
  return p;
}

test('readGoBuildInfo reads the Go version and build settings from an executable', async () => {
  const p = binaryFile('caddy', block('go1.26.11', CADDY_MODINFO));
  const info = await g.readGoBuildInfo(p);
  assert.equal(info.goVersion, 'go1.26.11');
  assert.equal(info.path, 'caddy');
  assert.equal(info.deps['github.com/caddyserver/caddy/v2'], 'v2.11.9');
  assert.equal(info.settings.GOFIPS140, 'v1.0.0-c2097c7c');
  assert.equal(info.settings.DefaultGODEBUG, 'fips140=on');
});

test('a block whose magic falls just before a 1 MiB read boundary is still read whole', async () => {
  const p = binaryFile('edge', block('go1.26.11', CADDY_MODINFO), { at: (1 << 20) - 20, size: 3 << 20 });
  const info = await g.readGoBuildInfo(p);
  assert.equal(info.settings.GOFIPS140, 'v1.0.0-c2097c7c');
});

test('a file with no buildinfo magic is not a Go binary', async () => {
  const p = binaryFile('notgo', Buffer.from('#!/bin/sh\necho hi\n'));
  assert.equal(await g.readGoBuildInfo(p), null);
  assert.equal(g.fipsFromBuildInfo(null).goBinary, false);
});

test('v1.0.0 built by Go 1.26.x is the CMVP #5247 module', () => {
  const r = g.fipsFromBuildInfo({ goVersion: 'go1.26.11', settings: { GOFIPS140: 'v1.0.0-c2097c7c', DefaultGODEBUG: 'fips140=on' } });
  assert.equal(r.validated, true);
  assert.equal(r.cert, 'CMVP #5247');
  assert.equal(r.defaultMode, 'on');
});

test('v1.26.0 is CMVP #5581 only from Go 1.26.12 / 1.27.5 / 1.28', () => {
  for (const v of ['go1.26.11', 'go1.27.4']) {
    const r = g.fipsFromBuildInfo({ goVersion: v, settings: { GOFIPS140: 'v1.26.0' } });
    assert.equal(r.validated, false, v);
    assert.match(r.reason, /earlier iteration/);
  }
  for (const v of ['go1.26.12', 'go1.27.5', 'go1.28.0', 'go1.29.1']) {
    const r = g.fipsFromBuildInfo({ goVersion: v, settings: { GOFIPS140: 'v1.26.0' } });
    assert.equal(r.validated, true, v);
    assert.equal(r.cert, 'CMVP #5581');
  }
});

test('v1.0.0 needs Go 1.24.8 / 1.25.2 or later', () => {
  assert.equal(g.fipsFromBuildInfo({ goVersion: 'go1.24.7', settings: { GOFIPS140: 'v1.0.0' } }).validated, false);
  assert.equal(g.fipsFromBuildInfo({ goVersion: 'go1.25.2', settings: { GOFIPS140: 'v1.0.0' } }).validated, true);
});

test('no GOFIPS140, off, latest and inprocess are not validated', () => {
  for (const settings of [{}, { GOFIPS140: 'off' }, { GOFIPS140: 'latest' }, { GOFIPS140: 'v1.99.0' }]) {
    const r = g.fipsFromBuildInfo({ goVersion: 'go1.26.11', settings });
    assert.equal(r.validated, false, JSON.stringify(settings));
  }
  assert.equal(g.fipsFromBuildInfo({ goVersion: 'go1.26.11', settings: {} }).defaultMode, 'off');
});

test('GODEBUG in the process environment overrides the binary default, last fips140 wins', () => {
  const b = { defaultMode: 'on' };
  assert.equal(g.effectiveFipsMode(b, 'PATH=/bin\0HOME=/var/lib/caddy\0'), 'on');
  assert.equal(g.effectiveFipsMode(b, 'GODEBUG=fips140=off\0'), 'off');
  assert.equal(g.effectiveFipsMode({ defaultMode: 'off' }, 'GODEBUG=x=1,fips140=only\0'), 'only');
  assert.equal(g.effectiveFipsMode(b, 'GODEBUG=fips140=off,fips140=on\0'), 'on');
});

function deps(over = {}) {
  return {
    mainPid: async () => 4242,
    exePath: async () => '/usr/bin/caddy',
    environ: async () => 'GODEBUG=fips140=on\0',
    whichCaddy: async () => '/usr/bin/caddy',
    readBuildInfo: async () => ({ goVersion: 'go1.26.11', settings: { GOFIPS140: 'v1.0.0-c2097c7c', DefaultGODEBUG: 'fips140=on' }, main: { version: '(devel)' } }),
    ...over,
  };
}

test('caddyFipsStatus: running FIPS build is ok', async () => {
  const s = await g.caddyFipsStatus(deps());
  assert.equal(s.ok, true);
  assert.equal(s.running, true);
  assert.equal(s.fips, 'on');
  assert.equal(s.cert, 'CMVP #5247');
});

test('caddyFipsStatus: the apt build (no GOFIPS140) is not ok', async () => {
  const s = await g.caddyFipsStatus(deps({ readBuildInfo: async () => ({ goVersion: 'go1.26.0', settings: { CGO_ENABLED: '0' } }) }));
  assert.equal(s.ok, false);
  assert.match(s.detail, /without GOFIPS140/);
});

test('caddyFipsStatus: GODEBUG=fips140=off on the running process is not ok', async () => {
  const s = await g.caddyFipsStatus(deps({ environ: async () => 'GODEBUG=fips140=off\0' }));
  assert.equal(s.ok, false);
  assert.equal(s.fips, 'off');
});

test('caddyFipsStatus: not running falls back to the caddy on PATH', async () => {
  const s = await g.caddyFipsStatus(deps({ mainPid: async () => null }));
  assert.equal(s.running, false);
  assert.equal(s.binary, '/usr/bin/caddy');
  assert.equal(s.ok, true);
  assert.equal(s.fips, 'on');
});

test('caddyFipsStatus: a replaced binary under a running process reads the path without " (deleted)"', async () => {
  let read = null;
  await g.caddyFipsStatus(deps({ exePath: async () => '/usr/bin/caddy (deleted)', readBuildInfo: async (p) => { read = p; return null; } }));
  assert.equal(read, '/usr/bin/caddy');
});

test('caddyFipsStatus: no caddy anywhere never throws', async () => {
  const s = await g.caddyFipsStatus(deps({ mainPid: async () => { throw new Error('no systemd'); }, whichCaddy: async () => { throw new Error('not found'); } }));
  assert.equal(s.found, false);
  assert.equal(s.ok, false);
});

test('a Go version with an experiment suffix (Trivy: go1.26.11-X:jsonv2) still parses', () => {
  const r = g.fipsFromBuildInfo({ goVersion: 'go1.26.11-X:jsonv2', settings: { GOFIPS140: 'v1.0.0-c2097c7c' } });
  assert.equal(r.validated, true);
});

test('a from-source build reports the caddy/v2 dependency version, not (devel)', () => {
  const r = g.fipsFromBuildInfo({ goVersion: 'go1.26.11', main: { path: 'caddy', version: '(devel)' }, deps: { 'github.com/caddyserver/caddy/v2': 'v2.11.9' }, settings: {} });
  assert.equal(r.version, 'v2.11.9');
});

test('caddyFipsStatus: a stopped Caddy says so instead of blaming an unreadable environment', async () => {
  const s = await g.caddyFipsStatus(deps({ mainPid: async () => null }));
  assert.match(s.detail, /not running/);
});
