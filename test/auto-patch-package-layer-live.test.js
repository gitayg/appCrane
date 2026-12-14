import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'child_process';
import { mkdtempSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// The OS-package layer against a real Docker daemon and the real Alpine
// mirror: build on an old public image, prove the package was upgraded inside
// the built image and that the image config is byte-for-byte the base's, and
// that the fetch network reaches nothing but the mirror.
// Run with AUTO_PATCH_LIVE_DOCKER=1 (pulls alpine:3.20.0,
// nginxinc/nginx-unprivileged:1.25-alpine and the pinned node helper image).

const LIVE = process.env.AUTO_PATCH_LIVE_DOCKER === '1';
process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-pkg-layer-live-'));
process.env.LOG_LEVEL = 'error';

const docker = (...a) => execFileSync('docker', a, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 600_000 }).trim();
const L = await import('../server/services/autoPatch/packageLayer.js');

function pinned(image) {
  docker('pull', '-q', image);
  return docker('image', 'inspect', '--format', '{{index .RepoDigests 0}}', image);
}
const config = (ref) => JSON.parse(docker('image', 'inspect', '--format', '{{json .Config}}', ref));
const installed = (ref, name) => docker('run', '--rm', '--network', 'none', '--entrypoint', 'awk', ref, '-v', `n=${name}`, '/^P:/{p=substr($0,3)} /^V:/{if(p==n)print substr($0,3)}', '/lib/apk/db/installed');
const atLeast = (ref, a, b) => docker('run', '--rm', '--network', 'none', '--entrypoint', 'apk', ref, 'version', '-t', a, b);

test('alpine:3.20.0, no user: libcrypto3 and libssl3 upgraded, config unchanged', { skip: !LIVE && 'set AUTO_PATCH_LIVE_DOCKER=1' }, async () => {
  const base = pinned('alpine:3.20.0');
  const before = installed(base, 'libcrypto3');
  assert.equal(before, '3.3.0-r2', 'fixture: the image ships the old openssl');
  const packages = [{ name: 'libcrypto3', fixed: '3.3.1-r0' }, { name: 'libssl3', fixed: '3.3.1-r0' }];
  const out = await L.buildPackageLayer({ slug: 'live-alpine', baseRef: base, distro: 'alpine', packages });
  try {
    const after = installed(out.layerRef, 'libcrypto3');
    assert.notEqual(after, before);
    assert.equal(atLeast(out.layerRef, after, '3.3.1-r0'), '>', `libcrypto3 ${after}`);
    assert.deepEqual(config(out.layerRef), config(base), 'the whole Config is the base\'s');
    assert.equal(config(out.layerRef).User ?? '', '');
    const diff = docker('image', 'inspect', '--format', '{{len .RootFS.Layers}}', out.layerRef);
    assert.equal(Number(diff), Number(docker('image', 'inspect', '--format', '{{len .RootFS.Layers}}', base)) + 2, 'two layers on the base: the COPY and the upgrade');
    assert.equal(docker('run', '--rm', '--network', 'none', '--entrypoint', 'sh', out.layerRef, '-c', 'test -e /tmp/appcrane-pkglayer && echo present || echo gone'), 'gone',
      'the copied packages are removed in the RUN that installs them');
  } finally {
    try { docker('rmi', out.layerRef); } catch (_) {}
  }
});

test('nginx-unprivileged (USER 101, entrypoint, ports, stop signal, labels): restored exactly', { skip: !LIVE && 'set AUTO_PATCH_LIVE_DOCKER=1' }, async () => {
  const base = pinned('nginxinc/nginx-unprivileged:1.25-alpine');
  assert.equal(config(base).User, '101', 'fixture: a non-root user');
  const before = installed(base, 'libcrypto3');
  const out = await L.buildPackageLayer({ slug: 'live-nginx', baseRef: base, distro: 'alpine', packages: [{ name: 'libcrypto3', fixed: before }] });
  try {
    assert.deepEqual(config(out.layerRef), config(base));
    assert.equal(docker('run', '--rm', '--network', 'none', '--entrypoint', 'id', out.layerRef, '-u'), '101', 'the container still runs as 101');
    assert.match(atLeast(out.layerRef, installed(out.layerRef, 'libcrypto3'), before), /^[=>]$/);
  } finally {
    try { docker('rmi', out.layerRef); } catch (_) {}
  }
});

test('a foreign repository in the image is refused before anything is fetched', { skip: !LIVE && 'set AUTO_PATCH_LIVE_DOCKER=1' }, async () => {
  const base = pinned('alpine:3.20.0');
  const tag = 'appcrane-pkglayer-live-foreign:fixture';
  const ctx = mkdtempSync(join(tmpdir(), 'crane-foreign-'));
  execFileSync('sh', ['-c', `printf 'FROM %s\\nRUN echo https://mirror.example.test/alpine/v3.20/main >> /etc/apk/repositories\\n' "$1" > "$2/Dockerfile"`, 'sh', base, ctx]);
  docker('build', '-q', '-t', tag, ctx);
  const ref = `${tag.split(':')[0]}@${docker('image', 'inspect', '--format', '{{.Id}}', tag)}`;
  try {
    await assert.rejects(L.buildPackageLayer({ slug: 'live-foreign', baseRef: ref, distro: 'alpine', packages: [{ name: 'libcrypto3', fixed: '3.3.1-r0' }] }),
      (e) => e instanceof L.LayerRefused && /mirror\.example\.test/.test(e.message));
  } finally {
    try { docker('rmi', tag); } catch (_) {}
  }
});

test('the fetch network: no route out, and the proxy refuses any host but the mirror', { skip: !LIVE && 'set AUTO_PATCH_LIVE_DOCKER=1' }, async () => {
  const { startHelperProxy } = await import('../server/services/autoPatch/helperEgress.js');
  const p = await startHelperProxy({ tool: 'OS package', ...L.egressFor(['dl-cdn.alpinelinux.org']), scratch: process.env.DATA_DIR });
  try {
    const probe = (script) => { try { return docker('run', '--rm', '--network', p.network, '--entrypoint', 'sh', 'alpine:3.20.0', '-c', script); } catch (e) { return `FAILED ${String(e.stderr || e.message).trim()}`; } };
    assert.match(probe('wget -q -T 5 -O- http://example.com/ >/dev/null && echo REACHED'), /FAILED/, 'no direct route');
    assert.match(probe(`http_proxy=${p.url} wget -q -T 5 -O- http://example.com/ >/dev/null && echo REACHED`), /403|FAILED/);
    assert.match(probe(`http_proxy=${p.url} wget -q -T 10 -O- http://dl-cdn.alpinelinux.org/alpine/v3.20/main/ >/dev/null && echo REACHED`), /REACHED/);
  } finally {
    await p.stop();
  }
});

// The image the feature was built for (crane.glick.run, 2026-12-14): Alpine
// 3.24 with apk-tools 3, nginx's files owned by its own user. Also needs
// AUTO_PATCH_LIVE_BOOKSTACK=1 (a ~300 MB pull).
test('linuxserver/bookstack:26.12.20261208: apache2-utils, dbus-libs and nginx upgraded, config unchanged', { skip: !(LIVE && process.env.AUTO_PATCH_LIVE_BOOKSTACK === '1') && 'set AUTO_PATCH_LIVE_DOCKER=1 and AUTO_PATCH_LIVE_BOOKSTACK=1' }, async () => {
  const base = pinned('linuxserver/bookstack:26.12.20261208');
  const packages = [{ name: 'apache2-utils', fixed: '2.4.72-r0' }, { name: 'dbus-libs', fixed: '1.16.6-r0' }, { name: 'nginx', fixed: '1.30.9-r0' }];
  for (const p of packages) assert.equal(atLeast(base, installed(base, p.name), p.fixed), '<', `fixture: ${p.name} is old in the base`);
  const out = await L.buildPackageLayer({ slug: 'live-bookstack', baseRef: base, distro: 'alpine', packages });
  try {
    for (const p of packages) assert.match(atLeast(out.layerRef, installed(out.layerRef, p.name), p.fixed), /^[=>]$/, p.name);
    assert.deepEqual(config(out.layerRef), config(base));
    assert.equal(docker('run', '--rm', '--network', 'none', '--entrypoint', 'nginx', out.layerRef, '-v').trim() || 'ok', 'ok');
    const size = (r) => Number(docker('image', 'inspect', '--format', '{{.Size}}', r));
    console.log(`bookstack size: base ${size(base)} bytes, with layer ${size(out.layerRef)} bytes, delta ${size(out.layerRef) - size(base)} bytes`);
    console.log(`bookstack history: ${docker('history', '--no-trunc', '--format', '{{.Size}}\t{{.CreatedBy}}', out.layerRef).split('\n').slice(0, 2).map((l) => l.slice(0, 140)).join(' || ')}`);
  } finally {
    try { docker('rmi', out.layerRef); } catch (_) {}
  }
});
