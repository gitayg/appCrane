import { test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import http from 'node:http';
import { mkdtempSync, readdirSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// OS-package layer (services/autoPatch/packageLayer.js): the plan, the
// generated Dockerfile, the mirror check, the confined argv, the verify
// judgement, the config comparison, the build orchestration with a recording
// docker, and the proxy's plain-HTTP relay. The live build is in
// test/auto-patch-package-layer-live.test.js (AUTO_PATCH_LIVE_DOCKER=1).

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-pkg-layer-'));
process.env.LOG_LEVEL = 'error';

const L = await import('../server/services/autoPatch/packageLayer.js');
const { helperProxyArgs } = await import('../server/services/autoPatch/helperEgress.js');
const egress = await import('../server/services/autoPatch/egress.js');

const BASE = `linuxserver/bookstack@sha256:${'ab'.repeat(32)}`;
const fnd = (name, version, ids, fixed, ecosystem = 'alpine') => ({ name, version, ecosystem, ids, fixed });
// bookstack 26.12.20261208 as measured on crane.glick.run (Trivy 0.74.0).
const BOOKSTACK = [
  fnd('apache2-utils', '2.4.71-r0', ['CVE-2026-1001'], '2.4.72-r0'),
  fnd('dbus-libs', '1.16.2-r2', ['CVE-2026-1002'], '1.16.6-r0'),
  fnd('nginx', '1.30.8-r2', ['CVE-2026-1003', 'CVE-2026-1004'], '1.30.9-r0'),
  fnd('busybox', '1.37.0-r30', ['CVE-2026-1005'], null),
  fnd('laravel/framework', '11.0.0', ['CVE-2026-1006'], '11.44.1', 'composer'),
];

test('plan: the eligible OS findings with a fix, one distribution, nothing else', () => {
  const p = L.planPackageUpgrades(BOOKSTACK, new Set(['CVE-2026-1001', 'CVE-2026-1002', 'CVE-2026-1003', 'CVE-2026-1005', 'CVE-2026-1006']));
  assert.equal(p.distro, 'alpine');
  assert.equal(p.manager, 'apk');
  assert.deepEqual(p.packages.map((x) => [x.name, x.installed, x.fixed]), [
    ['apache2-utils', '2.4.71-r0', '2.4.72-r0'], ['dbus-libs', '1.16.2-r2', '1.16.6-r0'], ['nginx', '1.30.8-r2', '1.30.9-r0'],
  ], 'busybox has no fix and laravel is not an OS package');
  assert.deepEqual(p.packages.find((x) => x.name === 'nginx').ids, ['CVE-2026-1003'], 'only the eligible advisory is the target');
  assert.deepEqual(p.advisories, ['CVE-2026-1001', 'CVE-2026-1002', 'CVE-2026-1003']);

  assert.match(L.planPackageUpgrades(BOOKSTACK, ['CVE-2026-1004']).packages[0].name, /^nginx$/);
  assert.match(L.planPackageUpgrades(BOOKSTACK, ['CVE-2026-1006']).reason, /no eligible finding is in an alpine, debian or ubuntu package/);
  const mixed = [fnd('libssl3', '3.0.1', ['A'], '3.0.2', 'debian'), fnd('nginx', '1', ['B'], '2')];
  assert.match(L.planPackageUpgrades(mixed, ['A', 'B']).reason, /more than one distribution/);
  assert.match(L.planPackageUpgrades([fnd('x;rm -rf /', '1', ['A'], '2')], ['A']).reason, /will not pass to apk/);
  assert.match(L.planPackageUpgrades([fnd('x', '1', ['A'], '2 && id')], ['A']).reason, /will not pass to apk/);
  const deb = L.planPackageUpgrades([fnd('zlib1g', '1:1.2.13.dfsg-1', ['A'], '1:1.2.13.dfsg-1+deb12u1', 'debian')], ['A']);
  assert.equal(deb.manager, 'apt');
  assert.equal(deb.packages[0].fixed, '1:1.2.13.dfsg-1+deb12u1', 'an epoch is a valid version');
});

test('Dockerfile: FROM the digest, COPY, one offline exec-form RUN that removes the copy, the user restored exactly; no BuildKit syntax', () => {
  const pk = [{ name: 'nginx', fixed: '1.30.9-r0' }, { name: 'dbus-libs', fixed: '1.16.6-r0' }];
  assert.equal(L.layerDockerfile({ baseRef: BASE, manager: 'apk', packages: pk, user: '' }), [
    `FROM ${BASE}`,
    'COPY pkg /tmp/appcrane-pkglayer/',
    'RUN ["sh","-c","set -e; apk --cache-dir /tmp/appcrane-pkglayer/cache --no-network upgrade \\"$@\\"; rm -rf /tmp/appcrane-pkglayer","sh","nginx","dbus-libs"]',
    '',
  ].join('\n'), 'no USER line at all when the base has none, so Config.User stays empty');
  const withUser = L.layerDockerfile({ baseRef: BASE, manager: 'apk', packages: pk, user: '911:911' }).split('\n');
  assert.equal(withUser[1], 'USER 0');
  assert.equal(withUser[2], 'COPY pkg /tmp/appcrane-pkglayer/');
  assert.equal(withUser[4], 'USER 911:911');
  const apt = L.layerDockerfile({ baseRef: BASE, manager: 'apt', packages: [{ name: 'zlib1g' }], user: 'www-data' });
  assert.match(apt, /apt-get -o Dir::State::Lists=\/tmp\/appcrane-pkglayer\/lists .* install -y --no-download --no-remove --only-upgrade --no-install-recommends \\"\$@\\"; rm -rf \/tmp\/appcrane-pkglayer","sh","zlib1g"\]/);
  assert.match(apt, /USER www-data\n$/);
  for (const df of [apt, withUser.join('\n')]) {
    assert.doesNotMatch(df, /--mount|# syntax|<<|--chmod|--link/, 'the classic builder must be able to read it');
    const run = JSON.parse(df.split('\n').find((l) => l.startsWith('RUN ')).slice(4));
    assert.ok(Array.isArray(run), 'exec form');
  }
  assert.throws(() => L.layerDockerfile({ baseRef: 'linuxserver/bookstack:26.12', manager: 'apk', packages: pk, user: '' }), /not a digest-pinned reference/);
  assert.throws(() => L.layerDockerfile({ baseRef: BASE, manager: 'apk', packages: pk, user: 'a b' }), /cannot be restored safely/);
  assert.throws(() => L.layerDockerfile({ baseRef: BASE, manager: 'apk', packages: pk, user: 'x\nRUN id' }), /cannot be restored safely/);
});

test('mirrors: the image\'s own repository files decide, and anything but the distribution\'s mirror is refused', () => {
  const ok = { '/etc/apk/repositories': 'http://dl-cdn.alpinelinux.org/alpine/v3.24/main\nhttp://dl-cdn.alpinelinux.org/alpine/v3.24/community\n' };
  assert.deepEqual(L.assertMirrors('alpine', ok), ['dl-cdn.alpinelinux.org']);
  assert.deepEqual(L.egressFor(['dl-cdn.alpinelinux.org']), { allow: ['dl-cdn.alpinelinux.org:443'], httpAllow: ['dl-cdn.alpinelinux.org:80'] });
  const foreign = { '/etc/apk/repositories': `${ok['/etc/apk/repositories']}@php https://packages.example.test/alpine/v3.24/php\n` };
  assert.throws(() => L.assertMirrors('alpine', foreign), (e) => e instanceof L.LayerRefused && /packages\.example\.test/.test(e.message));
  assert.throws(() => L.assertMirrors('alpine', { '/etc/apk/repositories': '/var/local/repo\n' }), /\/var\/local\/repo/);
  assert.throws(() => L.assertMirrors('alpine', { '/etc/apk/repositories': 'http://dl-cdn.alpinelinux.org:8080/alpine\n' }), /port 8080/);
  assert.throws(() => L.assertMirrors('alpine', {}), /names no alpine package repository/);
  const deb822 = {
    '/etc/apt/sources.list.d/debian.sources': 'Types: deb\n# http://snapshot.debian.org/archive/debian/20230703T000000Z\nURIs: http://deb.debian.org/debian\nSuites: bookworm\n\nTypes: deb\nURIs: http://deb.debian.org/debian-security\n',
  };
  assert.deepEqual(L.assertMirrors('debian', deb822), ['deb.debian.org'], 'a commented snapshot URL is not a repository');
  const list = { '/etc/apt/sources.list': 'deb [arch=amd64 signed-by=/k.gpg] http://archive.ubuntu.com/ubuntu noble main\ndeb http://security.ubuntu.com/ubuntu noble-security main\ndeb https://download.docker.com/linux/ubuntu noble stable\n' };
  assert.throws(() => L.assertMirrors('ubuntu', list), /download\.docker\.com/);
});

test('argv: every docker run is confined and carries the OOM and CPU flags; package names are positional arguments', () => {
  const pk = [{ name: 'nginx', fixed: '1.30.9-r0' }];
  const read = L.readArgs(BASE);
  const fetch = L.fetchArgs({ baseRef: BASE, manager: 'apk', packages: pk, network: 'appcrane-auto-patch-internal', proxyUrl: 'http://appcrane-auto-patch-proxy-0a:3128', outDir: '/data/x/pkg' });
  const verify = L.verifyArgs({ image: 'appcrane-pkglayer-bookstack:k', manager: 'apk', packages: pk });
  for (const [name, a] of [['read', read], ['fetch', fetch], ['verify', verify]]) {
    assert.ok(a.includes('--oom-score-adj=500') && a.includes('--cpu-shares=128'), `${name}: ${a.join(' ')}`);
    assert.deepEqual(a.slice(a.indexOf('--cap-drop'), a.indexOf('--cap-drop') + 2), ['--cap-drop', 'ALL'], name);
    assert.ok(a.includes('no-new-privileges') && a.includes('--pids-limit'), name);
    assert.equal(a[a.indexOf('--pull') + 1], 'never', name);
  }
  assert.equal(read[read.indexOf('--network') + 1], 'none');
  assert.equal(verify[verify.indexOf('--network') + 1], 'none');
  assert.ok(read.includes('--read-only') && verify.includes('--read-only'));
  assert.equal(fetch[fetch.indexOf('--network') + 1], 'appcrane-auto-patch-internal', 'the fetch has no route out but the proxy');
  assert.deepEqual(fetch.slice(-3), ['sh', 'http://appcrane-auto-patch-proxy-0a:3128', 'nginx']);
  assert.deepEqual(verify.slice(-3), ['sh', 'nginx', '1.30.9-r0']);
  assert.ok(!fetch.some((x) => x === '-e'), 'no -e: the proxy is set inside the shell, never in the container config');
  assert.throws(() => L.fetchArgs({ baseRef: BASE, manager: 'apk', packages: pk, network: 'n', proxyUrl: 'http://evil.example:80/x', outDir: '/o' }), /refusing proxy url/);
});

test('verify: every package at or above its fix and nothing removed, judged from the distribution\'s own comparator', () => {
  const pk = [{ name: 'nginx', fixed: '1.30.9-r0' }, { name: 'dbus-libs', fixed: '1.16.6-r0' }];
  const good = 'pkg nginx 1.30.9-r0 =\npkg dbus-libs 1.16.7-r0 >\n==> installed\nnginx\ndbus-libs\nqt5-qtbase\n';
  assert.deepEqual(L.judgeVerify(good, pk, ['nginx', 'dbus-libs', 'qt5-qtbase']), { ok: true, versions: { nginx: '1.30.9-r0', 'dbus-libs': '1.16.7-r0' }, problems: [] });
  const low = L.judgeVerify('pkg nginx 1.30.8-r2 <\npkg dbus-libs 1.16.6-r0 =\n==> installed\nnginx\ndbus-libs\n', pk, []);
  assert.equal(low.ok, false);
  assert.match(low.problems[0], /nginx is 1\.30\.8-r2, below the fixed 1\.30\.9-r0/);
  assert.match(L.judgeVerify('pkg nginx - missing\npkg dbus-libs 1.16.6-r0 =\n==> installed\n', pk, []).problems[0], /nginx is not installed/);
  const removed = L.judgeVerify(`${good}`, pk, ['nginx', 'dbus-libs', 'qt5-qtbase', 'apache2-utils']);
  assert.match(removed.problems[0], /removed 1 package\(s\): apache2-utils/);
  assert.match(L.judgeVerify('pkg nginx 1.30.9-r0 =\npkg dbus-libs 1.16.6-r0 =\n', pk, []).problems[0], /did not list its installed packages/);
  const deb = L.judgeVerify('pkg zlib1g 1:1.2.13.dfsg-1+deb12u1 >=\n==> installed\nzlib1g\n', [{ name: 'zlib1g', fixed: '1:1.2.13.dfsg-1+deb12u1' }], ['zlib1g']);
  assert.equal(deb.ok, true, deb.problems.join());
});

test('config: any difference in how the container runs is caught; empty and absent are the same', () => {
  const base = { User: '', Entrypoint: ['/init'], Cmd: null, Env: ['A=1'], ExposedPorts: { '80/tcp': {} }, Labels: { a: 'b' } };
  assert.deepEqual(L.configDiff(base, { ...base, User: undefined, Cmd: [] }), []);
  assert.deepEqual(L.configDiff(base, { ...base, User: '0' }), ['User']);
  assert.deepEqual(L.configDiff(base, { ...base, Env: ['A=1', 'http_proxy=x'] }), ['Env']);
  assert.deepEqual(L.configDiff(base, { ...base, Entrypoint: ['/bin/sh'], Labels: {} }), ['Entrypoint', 'Labels']);
});

// A recording docker for buildPackageLayer.
function fakeDocker({ osId = 'alpine', repos = 'http://dl-cdn.alpinelinux.org/alpine/v3.24/main\n', builtConfig = null, verifyOut = null, failOn = null } = {}) {
  const calls = [];
  const base = { User: '911', Entrypoint: ['/init'], Env: ['PATH=/bin'], ExposedPorts: { '80/tcp': {} } };
  const fn = async (args, opts = {}) => {
    calls.push(args);
    if (args[0] === 'build') calls.buildEnv = opts.env;
    if (failOn && args[0] === failOn) throw new Error(`docker ${failOn} failed: boom`);
    if (args[0] === 'run' && String(args.at(-1)).includes('/etc/apk/repositories /etc/apt')) {
      return `==> /etc/os-release\nID=${osId}\n==> /etc/apk/repositories\n${repos}==> installed\nnginx\ndbus-libs\nqt5-qtbase\n`;
    }
    if (args[0] === 'run' && args.includes('appcrane-auto-patch-internal')) return '';
    if (args[0] === 'run') return verifyOut ?? 'pkg nginx 1.30.9-r0 =\n==> installed\nnginx\ndbus-libs\nqt5-qtbase\n';
    if (args[0] === 'image' && args.includes('{{json .Config}}')) return JSON.stringify(args.at(-1) === BASE ? base : (builtConfig || base));
    if (args[0] === 'image' && args.includes('{{.Id}}')) return 'sha256:built\n';
    return '';
  };
  return { fn, calls };
}

test('build: read, refuse or fetch through the proxy, build with no network, compare config, verify', async () => {
  const proxies = [];
  const d = fakeDocker();
  L._setPackageLayerDepsForTests({
    docker: d.fn, withBuild: (f) => f(),
    startProxy: async (a) => { proxies.push(a); return { network: 'appcrane-auto-patch-internal', url: 'http://appcrane-auto-patch-proxy-0a:3128', stop: async () => { proxies.push('stopped'); } }; },
  });
  const pk = [{ name: 'nginx', installed: '1.30.8-r2', fixed: '1.30.9-r0', ids: ['X'] }];
  const out = await L.buildPackageLayer({ slug: 'bookstack', baseRef: BASE, distro: 'alpine', packages: pk });
  assert.match(out.layerRef, /^appcrane-pkglayer-bookstack:[0-9a-f]{16}$/);
  assert.equal(out.imageId, 'sha256:built');
  assert.deepEqual(proxies[0].allow, ['dl-cdn.alpinelinux.org:443']);
  assert.deepEqual(proxies[0].httpAllow, ['dl-cdn.alpinelinux.org:80']);
  assert.equal(proxies[1], 'stopped', 'the proxy is stopped before the build');
  const build = d.calls.find((c) => c[0] === 'build');
  assert.equal(build[build.indexOf('--network') + 1], 'none');
  assert.equal(d.calls.buildEnv?.DOCKER_BUILDKIT, '0', 'the classic builder, which every host has');
  assert.ok(!build.includes('-f'), 'the Dockerfile sits in the context it is built from');
  assert.match(out.dockerfile, /USER 0\n.*\nUSER 911\n$/s);
  assert.deepEqual(readdirSync(join(process.env.DATA_DIR, 'auto-patch', 'pkg-layers')), [], 'the scratch directory is removed');
});

test('build: a foreign repository is refused before any network or build', async () => {
  const d = fakeDocker({ repos: 'https://mirror.example.test/alpine/v3.24/main\n' });
  let proxy = 0;
  L._setPackageLayerDepsForTests({ docker: d.fn, withBuild: (f) => f(), startProxy: async () => { proxy += 1; } });
  await assert.rejects(L.buildPackageLayer({ slug: 'b', baseRef: BASE, distro: 'alpine', packages: [{ name: 'nginx', fixed: '1' }] }),
    (e) => e instanceof L.LayerRefused && /mirror\.example\.test/.test(e.message));
  assert.equal(proxy, 0);
  assert.equal(d.calls.filter((c) => c[0] === 'build').length, 0);
});

test('build: the scan and the image disagree on the distribution, or there is no shell: refused', async () => {
  L._setPackageLayerDepsForTests({ docker: fakeDocker({ osId: 'debian' }).fn, withBuild: (f) => f(), startProxy: async () => { throw new Error('no'); } });
  await assert.rejects(L.buildPackageLayer({ slug: 'b', baseRef: BASE, distro: 'alpine', packages: [{ name: 'nginx', fixed: '1' }] }), /os-release says debian/);
  L._setPackageLayerDepsForTests({ docker: fakeDocker({ failOn: 'run' }).fn, withBuild: (f) => f(), startProxy: async () => { throw new Error('no'); } });
  await assert.rejects(L.buildPackageLayer({ slug: 'b', baseRef: BASE, distro: 'alpine', packages: [{ name: 'nginx', fixed: '1' }] }), (e) => e instanceof L.LayerRefused && /no shell/.test(e.message));
});

test('build: a changed config or a failed verify removes the built tag', async () => {
  const stub = { withBuild: (f) => f(), startProxy: async () => ({ network: 'appcrane-auto-patch-internal', url: 'http://p-1:3128', stop: async () => {} }) };
  const changed = fakeDocker({ builtConfig: { User: '0', Entrypoint: ['/init'], Env: ['PATH=/bin'], ExposedPorts: { '80/tcp': {} } } });
  L._setPackageLayerDepsForTests({ ...stub, docker: changed.fn });
  await assert.rejects(L.buildPackageLayer({ slug: 'b', baseRef: BASE, distro: 'alpine', packages: [{ name: 'nginx', fixed: '1.30.9-r0' }] }), /changed the image's User/);
  assert.equal(changed.calls.filter((c) => c[0] === 'rmi').length, 1);
  const old = fakeDocker({ verifyOut: 'pkg nginx 1.30.8-r2 <\n==> installed\nnginx\ndbus-libs\nqt5-qtbase\n' });
  L._setPackageLayerDepsForTests({ ...stub, docker: old.fn });
  await assert.rejects(L.buildPackageLayer({ slug: 'b', baseRef: BASE, distro: 'alpine', packages: [{ name: 'nginx', fixed: '1.30.9-r0' }] }), /below the fixed 1\.30\.9-r0/);
  assert.equal(old.calls.filter((c) => c[0] === 'rmi').length, 1);
  L._setPackageLayerDepsForTests(null);
});

test('proxy argv: the plain-HTTP list is opt-in and only for port 80', () => {
  const plain = helperProxyArgs({ name: 'p', sourceDir: '/s', allow: ['index.crates.io:443'] });
  assert.ok(!plain.some((a) => String(a).startsWith('APPCRANE_EGRESS_HTTP_ALLOW=')), 'other helpers get no plain HTTP');
  const os = helperProxyArgs({ name: 'p', sourceDir: '/s', allow: ['deb.debian.org:443'], httpAllow: ['deb.debian.org:80'] });
  const i = os.indexOf('APPCRANE_EGRESS_HTTP_ALLOW=deb.debian.org:80');
  assert.ok(i > 0 && os[i - 1] === '-e');
  assert.throws(() => helperProxyArgs({ name: 'p', sourceDir: '/s', allow: ['a.b:443'], httpAllow: ['a.b:8080'] }), /plain-HTTP allow list/);
});

test('proxy: relays a plain GET to an allowed mirror only; other hosts, methods and CONNECT targets get 403 (real sockets)', async () => {
  const { createProxy, decideHttp, httpAllowList } = egress._proxyModule;
  const allowed = httpAllowList('dl-cdn.alpinelinux.org:80');
  assert.deepEqual(decideHttp('GET', 'http://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/APKINDEX.tar.gz', allowed),
    { host: 'dl-cdn.alpinelinux.org', port: 80, path: '/alpine/v3.24/main/x86_64/APKINDEX.tar.gz' });
  for (const [m, u] of [['POST', 'http://dl-cdn.alpinelinux.org/x'], ['GET', 'http://example.com/x'], ['GET', 'http://dl-cdn.alpinelinux.org:8080/x'], ['GET', 'http://1.2.3.4/x'], ['GET', '/relative']]) {
    assert.equal(decideHttp(m, u, allowed), null, `${m} ${u}`);
  }
  assert.equal(decideHttp('GET', 'http://dl-cdn.alpinelinux.org/x', httpAllowList('')), null, 'unset: nothing relayed');

  const origin = http.createServer((req, res) => { res.writeHead(200, { 'content-type': 'text/plain' }); res.end(`origin saw ${req.method} ${req.url} host=${req.headers.host}`); });
  await new Promise((r) => origin.listen(0, '127.0.0.1', r));
  const dialed = [];
  const proxy = createProxy({
    allow: new Set(['dl-cdn.alpinelinux.org:443']), httpAllow: allowed,
    request: (opts, cb) => { dialed.push(`${opts.host}:${opts.port}`); return http.request({ ...opts, host: '127.0.0.1', port: origin.address().port }, cb); },
    connect: () => { throw new Error('no tunnel expected'); },
  });
  await new Promise((r) => proxy.listen(0, '127.0.0.1', r));
  const raw = (text) => new Promise((res) => {
    const s = net.connect(proxy.address().port, '127.0.0.1', () => s.write(text));
    let out = '';
    s.on('data', (b) => { out += b; });
    s.on('end', () => res(out));
    s.on('error', () => res(out));
  });
  try {
    const ok = await raw('GET http://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/APKINDEX.tar.gz HTTP/1.1\r\nHost: dl-cdn.alpinelinux.org\r\nConnection: close\r\n\r\n');
    assert.match(ok, /^HTTP\/1\.1 200/);
    assert.match(ok, /origin saw GET \/alpine\/v3\.24\/main\/x86_64\/APKINDEX\.tar\.gz host=dl-cdn\.alpinelinux\.org/);
    assert.deepEqual(dialed, ['dl-cdn.alpinelinux.org:80']);
    assert.match(await raw('GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n'), /^HTTP\/1\.1 403/);
    assert.match(await raw('POST http://dl-cdn.alpinelinux.org/x HTTP/1.1\r\nHost: dl-cdn.alpinelinux.org\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'), /^HTTP\/1\.1 403/);
    assert.match(await raw('CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n'), /^HTTP\/1\.1 403/);
    assert.equal(dialed.length, 1);
  } finally {
    proxy.close();
    origin.close();
  }
});
