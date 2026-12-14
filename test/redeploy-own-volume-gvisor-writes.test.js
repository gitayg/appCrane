import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import * as risk from '../server/services/redeployRisk.js';
import { OOM_APP_FLAG } from '../server/services/oomPriority.js';
import { CPU_APP_FLAG } from '../server/services/cpuPriority.js';

// Two false positives measured on crane.glick.run (bookstack, runsc), each of
// which sent every auto-patch run for the app to a person:
//   1. /config lives in AppCrane's own named volume appcrane-vols-<slug>-<env>,
//      and only binds counted as kept.
//   2. The gVisor filestore held 512 KB, all of it s6 state under /run, and the
//      size alone made the app at risk.

const app = { id: 44, slug: 'bookstack' };
const wasLive = { prepare: () => ({ get: () => ({ 1: 1 }) }) };
const assess = (state, env = 'sandbox') =>
  risk.assessRedeployRisk({ db: wasLive, app, env, inspect: async () => state });

// The real .Mounts of appcrane-bookstack-sandbox, as measured.
const bookstackMounts = (env) => [
  { Type: 'bind', Destination: '/run/appcrane/db' },
  { Type: 'volume', Name: `appcrane-vols-bookstack-${env}`, Destination: '/config' },
  { Type: 'bind', Destination: '/data' },
  { Type: 'bind', Destination: '/etc/resolv.conf' },
];

describe('AppCrane\'s own named volume', () => {
  test('the container name maps to its own volume, and nothing else does', () => {
    assert.equal(risk.ownVolumeForContainer('appcrane-bookstack-sandbox'), 'appcrane-vols-bookstack-sandbox');
    assert.equal(risk.ownVolumeForContainer('appcrane-my-app-production'), 'appcrane-vols-my-app-production');
    assert.equal(risk.ownVolumeForContainer('appcrane-bookstack-staging'), null);
    assert.equal(risk.ownVolumeForContainer('other-bookstack-sandbox'), null);
  });

  test('the own volume counts as kept; binds still do', () => {
    const own = risk.ownVolumeForContainer('appcrane-bookstack-sandbox');
    assert.deepEqual(
      risk.persistedMountDestinations(bookstackMounts('sandbox'), own).sort(),
      ['/config', '/data', '/etc/resolv.conf', '/run/appcrane/db'],
    );
  });

  test('another env\'s volume, a foreign named volume and an anonymous one do not', () => {
    const own = risk.ownVolumeForContainer('appcrane-bookstack-sandbox');
    const mounts = [
      { Type: 'volume', Name: 'appcrane-vols-bookstack-production', Destination: '/a' },
      { Type: 'volume', Name: 'someone-elses', Destination: '/b' },
      { Type: 'volume', Name: 'd'.repeat(64), Destination: '/c' },
    ];
    assert.deepEqual(risk.persistedMountDestinations(mounts, own), []);
    assert.deepEqual(risk.persistedMountDestinations(bookstackMounts('sandbox'), null).sort(), ['/data', '/etc/resolv.conf', '/run/appcrane/db']);
  });

  test('bookstack: /config in its own volume is not at risk', async () => {
    const own = risk.ownVolumeForContainer('appcrane-bookstack-sandbox');
    const v = await assess({
      present: true,
      imageVolumes: ['/config'],
      bindDestinations: risk.persistedMountDestinations(bookstackMounts('sandbox'), own),
      mountDestinations: bookstackMounts('sandbox').map((m) => m.Destination),
      diff: [],
      gvisorBytes: 0,
    });
    assert.equal(v.at_risk, false, v.summary);
    assert.deepEqual(v.persisted_paths, ['/config']);
    assert.doesNotMatch(v.summary, /bind-mounted/);
    assert.match(v.summary, /own named volume/);
  });
});

// Injected docker: answers inspect (.Created .Image), the find in the container
// and the image check, recording argv.
const CREATED = '2026-12-13T04:57:57.613000000Z';
const IMAGE = `sha256:${'e'.repeat(64)}`;
const AFTER = '1797137900.0000000000'; // 2026-12-13T04:58:20Z, after CREATED
const BEFORE = '1784812600.0000000000'; // 2026-07-23, image content
const rec = (t, p) => `${t}\t${p}\0`;
function fakeExec({ created = CREATED, image = IMAGE, findOut = '', findErr = null, imageOut = '', imageErr = null } = {}) {
  const calls = [];
  const exec = async (args) => {
    calls.push(args);
    if (args[0] === 'inspect') return `${created} ${image}\n`;
    if (args[0] === 'exec') { if (findErr) throw findErr; return findOut; }
    if (args[0] === 'run') { if (imageErr) throw imageErr; return imageOut; }
    throw new Error(`unexpected ${args.join(' ')}`);
  };
  return { exec, calls };
}

const S6 = [
  '/run/s6-rc:s6-rc-init:ifgbGH/servicedirs/svc-nginx/run',
  '/run/s6/container_environment/APP_URL',
  '/run/service/svc-php-fpm',
  '/run/nginx.pid',
  '/run/crond.pid',
  '/.dockerenv',
].map((p) => rec(AFTER, p)).join('');
const NGINX = rec(BEFORE, '/var/lib/nginx/html/index.html') + rec(BEFORE, '/var/lib/nginx/html/50x.html');

describe('naming gVisor writes', () => {
  test('timestamps compare in nanoseconds', () => {
    assert.equal(risk.timestampNs('2026-12-13T04:57:57.613Z'), 1797137877613000000n);
    assert.equal(risk.timestampNs('2026-12-13T04:57:57.646141511Z'), 1797137877646141511n);
    assert.equal(risk.timestampNs('2026-12-13T06:57:57+02:00'), 1797137877000000000n);
    assert.equal(risk.timestampNs('-exec rm {} ;'), null);
  });

  test('find runs as an argv array with -newerct at .Created and prints mtimes', async () => {
    const f = fakeExec({ findOut: S6 });
    const r = await risk.listGvisorWrites('appcrane-bookstack-sandbox', { exec: f.exec });
    assert.deepEqual(f.calls[1], ['exec', 'appcrane-bookstack-sandbox', 'find', '/', '-xdev', '(', '-type', 'f', '-o', '-type', 'l', ')', '-newerct', CREATED, '-printf', '%T@\\t%p\\0']);
    assert.equal(r.entries.length, 5, 'docker\'s own /.dockerenv is dropped');
    assert.ok(!r.entries.some((e) => e.path === '/.dockerenv'));
    assert.equal(f.calls.length, 2, 'no image check when every mtime is new');
  });

  test('bookstack: image files only re-chowned (old mtime, present in the image) are dropped', async () => {
    const f = fakeExec({ findOut: S6 + NGINX, imageOut: '/var/lib/nginx/html/index.html\n/var/lib/nginx/html/50x.html\n' });
    const r = await risk.listGvisorWrites('appcrane-bookstack-sandbox', { exec: f.exec });
    assert.deepEqual(f.calls[2], ['run', '--rm', OOM_APP_FLAG, CPU_APP_FLAG, '--pull', 'never', '--runtime', 'runsc', '--network', 'none', '--read-only',
      '--user', '0:0', '--cap-drop', 'ALL', '--cap-add', 'DAC_READ_SEARCH', '--security-opt', 'no-new-privileges',
      '--pids-limit', '64', '--memory', '64m', '--label', 'appcrane.image-file-probe=1',
      '--entrypoint', 'find', IMAGE, '/var/lib/nginx/html/index.html', '/var/lib/nginx/html/50x.html', '-maxdepth', '0']);
    assert.equal(r.metadataOnly, 2);
    assert.ok(r.entries.every((e) => e.path.startsWith('/run/')), JSON.stringify(r.entries));
  });

  test('an old-mtime file the image does not have (cp -p) stays written', async () => {
    const e = Object.assign(new Error('Command failed'), { code: 1, stdout: '/var/lib/nginx/html/index.html\n' });
    const f = fakeExec({ findOut: NGINX + rec(BEFORE, '/srv/preserved'), imageErr: e });
    const r = await risk.listGvisorWrites('appcrane-x-sandbox', { exec: f.exec });
    assert.deepEqual(r.entries.map((x) => x.path).sort(), ['/srv/preserved', '/var/lib/nginx/html/50x.html']);
  });

  test('an image check that fails any other way keeps every old-mtime path written', async () => {
    for (const err of [Object.assign(new Error('no such image'), { code: 125, stdout: '' }), Object.assign(new Error('timeout'), { killed: true, signal: 'SIGTERM', stdout: '/var/lib/nginx/html/index.html\n' })]) {
      const r = await risk.listGvisorWrites('appcrane-x-sandbox', { exec: fakeExec({ findOut: NGINX, imageErr: err }).exec });
      assert.equal(r.entries.length, 2);
      assert.equal(r.metadataOnly, 0);
    }
  });

  test('an image id that is not a digest is never run; the paths stay written', async () => {
    const f = fakeExec({ findOut: NGINX, image: 'bookstack:latest' });
    const r = await risk.listGvisorWrites('appcrane-x-sandbox', { exec: f.exec });
    assert.equal(f.calls.length, 2);
    assert.equal(r.entries.length, 2);
  });

  test('a creation time that is not a timestamp is refused, not passed to find', async () => {
    const f = fakeExec({ created: '-exec' });
    const r = await risk.listGvisorWrites('appcrane-x-sandbox', { exec: f.exec });
    assert.ok(r.error);
    assert.equal(f.calls.length, 1);
  });

  test('busybox, a missing find, or a permission error is an error, never an empty list', async () => {
    for (const msg of ['find: unrecognized: -newerct', 'executable file not found in $PATH', 'find: \'/root\': Permission denied']) {
      const e = Object.assign(new Error('Command failed'), { stderr: msg });
      const r = await risk.listGvisorWrites('appcrane-x-sandbox', { exec: fakeExec({ findErr: e }).exec });
      assert.ok(r.error, msg);
      assert.equal(r.entries, undefined);
    }
  });

  const base = { present: true, imageVolumes: [], bindDestinations: ['/data'], mountDestinations: ['/data'], diff: [] };
  const entries = (text) => text.split('\0').filter(Boolean).map((r) => ({ kind: 'A', path: r.slice(r.indexOf('\t') + 1) }));

  test('bookstack: 512 KB that is all /run is not at risk', async () => {
    const v = await assess({ ...base, gvisorBytes: 512 * 1024, gvisorWrites: entries(S6.replace(rec(AFTER, '/.dockerenv'), '')) });
    assert.equal(v.at_risk, false, v.summary);
    assert.equal(v.gvisor_written_bytes, 512 * 1024);
    assert.match(v.summary, /gVisor/);
  });

  test('a named write outside scratch is at risk and named', async () => {
    const v = await assess({ ...base, gvisorBytes: 512 * 1024, gvisorWrites: entries(S6.replace(rec(AFTER, '/.dockerenv'), '') + rec(AFTER, '/srv/app/db.sqlite')) });
    assert.equal(v.at_risk, true);
    assert.deepEqual(v.written_paths, ['/srv/app']);
    assert.doesNotMatch(v.summary, /does not show which paths/);
  });

  test('writes that could not be named stay at risk on size, with the reason', async () => {
    const v = await assess({ ...base, gvisorBytes: 512 * 1024, gvisorWritesError: 'listing them inside the container failed (find: unrecognized: -newerct)' });
    assert.equal(v.at_risk, true);
    assert.equal(v.gvisor_written_bytes, 512 * 1024);
    assert.match(v.summary, /does not show which paths/);
    assert.match(v.summary, /unrecognized: -newerct/);
  });
});
