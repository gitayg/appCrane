import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import * as risk from '../server/services/redeployRisk.js';

// gVisor (runsc) keeps a container's root-filesystem writes in one host file,
// so `docker diff` shows `A /.gvisor.filestore.<key>` and nothing else. The
// guard used to report that file as a path to mount on every runsc app; it now
// reports the file's allocated size instead, and stays quiet when it is 0.

const KEY = '0cda45b6b95f873538382374fb1ffe106c20e1d43f4ad54e3a024f1b82c13fee';
const DIFF = `A /.gvisor.filestore.${KEY}\nA /data\n`;
const app = { id: 1, slug: 'relay' };
const wasLive = { prepare: () => ({ get: () => ({ 1: 1 }) }) };
const assess = (state) => risk.assessRedeployRisk({ db: wasLive, app, env: 'production', inspect: async () => state });

function stateFor(gvisorBytes, extra = {}) {
  const { diff } = risk.splitGvisorFilestores(risk.parseDockerDiff(DIFF));
  return { present: true, imageVolumes: [], bindDestinations: ['/data'], mountDestinations: ['/data'], diff, gvisorBytes, ...extra };
}

describe('gVisor filestore', () => {
  test('the filestore entry is taken out of the diff, nothing else is', () => {
    const { diff, filestores } = risk.splitGvisorFilestores(risk.parseDockerDiff(`${DIFF}A /srv/db.sqlite\nA /.gvisor.filestore.not-hex\n`));
    assert.deepEqual(filestores, [{ path: `/.gvisor.filestore.${KEY}`, key: KEY }]);
    assert.deepEqual(diff.map((e) => e.path), ['/data', '/srv/db.sqlite', '/.gvisor.filestore.not-hex']);
  });

  test('host paths: overlay2 upper dir and the containerd snapshot dir', () => {
    assert.deepEqual(
      risk.gvisorFilestoreCandidates({ key: KEY, upperDir: '/u/diff', dockerRoot: '/var/lib/docker' }),
      [`/u/diff/.gvisor.filestore.${KEY}`, `/var/lib/docker/rootfs/overlayfs/${KEY}/.gvisor.filestore.${KEY}`],
    );
  });

  test('an empty filestore (0 allocated bytes) is not at risk', async () => {
    const v = await assess(stateFor(0));
    assert.equal(v.at_risk, false, v.summary);
    assert.equal(v.reason, 'all-declared');
    assert.doesNotMatch(v.summary, /gvisor\.filestore/);
  });

  test('a filestore holding writes is at risk, in words, without naming the file', async () => {
    const v = await assess(stateFor(5 * 1024 * 1024));
    assert.equal(v.at_risk, true);
    assert.equal(v.reason, 'writable-layer');
    assert.equal(v.gvisor_written_bytes, 5 * 1024 * 1024);
    assert.match(v.summary, /gVisor/);
    assert.match(v.summary, /5\.0 MB/);
    assert.deepEqual(v.written_paths, []);
  });

  test('a filestore whose size cannot be read is unknown, never clean', async () => {
    const v = await assess(stateFor(undefined, { diffError: 'gVisor keeps this container\'s root-filesystem writes in one file, and AppCrane could not read its size (EACCES)' }));
    assert.equal(v.at_risk, true);
    assert.equal(v.writable_layer_unknown, true);
  });

  test('the raw filestore entry, if it reached the classifier, would still be reported (no silent ignore rule)', () => {
    const { written } = risk.classifyWrittenPaths({ diff: risk.parseDockerDiff(DIFF), mountDestinations: ['/data'] });
    assert.equal(written.length, 1);
  });

  // A server running as a non-root docker-group user (systemd User=ubuntu)
  // cannot lstat under /var/lib/docker: EACCES. It measures through Docker.
  function fakeDocker({ runtime = 'runsc', upper = '', root = '/var/lib/docker', helperOut = `8 512 regular file\n`, helperThrows = null } = {}) {
    const calls = [];
    const exec = async (args) => {
      calls.push(args);
      if (args[0] === 'inspect' && args[3] === '{{.HostConfig.Runtime}}') return `${runtime}\n`;
      if (args[0] === 'inspect') return `${upper || '<no value>'}\n`;
      if (args[0] === 'info') return `${root}\n`;
      if (args[0] === 'run') { if (helperThrows) throw helperThrows; return helperOut; }
      throw new Error(`unexpected docker ${args.join(' ')}`);
    };
    return { exec, calls, runs: () => calls.filter((a) => a[0] === 'run') };
  }
  const denied = async () => { const e = new Error('EACCES: permission denied'); e.code = 'EACCES'; throw e; };
  const ensureImage = async () => {};

  test('EACCES on the direct read is measured through a read-only helper container', async () => {
    const d = fakeDocker();
    const m = await risk.measureFilestore('appcrane-relay-production', KEY, { exec: d.exec, lstatFn: denied, ensureImage });
    assert.deepEqual(m, { bytes: 8 * 512 });
    const [args] = d.runs();
    assert.ok(args, 'a helper ran');
    const dir = `/var/lib/docker/rootfs/overlayfs/${KEY}`;
    assert.ok(args.includes(`${dir}:/m:ro`), args.join(' '));
    for (const f of ['--rm', '--read-only', '--network', 'none', '--cap-drop', '--oom-score-adj=500', '--cpu-shares=128', '--pull']) assert.ok(args.includes(f), f);
    assert.equal(args.at(-1), `/m/.gvisor.filestore.${KEY}`);
    assert.equal(args[args.indexOf('--entrypoint') + 1], 'stat');
  });

  test('a helper reporting 0 blocks is an empty filestore, not an error', async () => {
    const d = fakeDocker({ helperOut: '0 512 regular file\n' });
    assert.deepEqual(await risk.measureFilestore('c', KEY, { exec: d.exec, lstatFn: denied, ensureImage }), { bytes: 0 });
  });

  test('a readable host path never starts a helper (root hosts keep the direct read)', async () => {
    const d = fakeDocker();
    const m = await risk.measureFilestore('c', KEY, { exec: d.exec, lstatFn: async () => ({ isFile: () => true, blocks: 16 }), ensureImage });
    assert.deepEqual(m, { bytes: 16 * 512 });
    assert.equal(d.runs().length, 0);
  });

  test('a missing file (ENOENT) is not retried through Docker', async () => {
    const d = fakeDocker();
    const enoent = async () => { const e = new Error('nope'); e.code = 'ENOENT'; throw e; };
    const m = await risk.measureFilestore('c', KEY, { exec: d.exec, lstatFn: enoent, ensureImage });
    assert.match(m.error, /ENOENT/);
    assert.equal(d.runs().length, 0);
  });

  test('when the helper also fails, the at-risk error stays and carries its reason', async () => {
    const d = fakeDocker({ helperThrows: Object.assign(new Error('x'), { stderr: 'docker: Error response from daemon: boom\n' }) });
    const m = await risk.measureFilestore('c', KEY, { exec: d.exec, lstatFn: denied, ensureImage });
    assert.match(m.error, /could not read its size \(EACCES; reading it through Docker also failed: docker: Error response from daemon: boom\)/);
  });

  test('a helper image that cannot be had is reported, no helper runs', async () => {
    const d = fakeDocker();
    const m = await risk.measureFilestore('c', KEY, { exec: d.exec, lstatFn: denied, ensureImage: async () => { throw new Error('pull refused'); } });
    assert.match(m.error, /helper image is not available \(pull refused\)/);
    assert.equal(d.runs().length, 0);
  });

  test('a key that is not exactly 64 hex never reaches a helper argument', async () => {
    const short = 'ab'.repeat(10); // GVISOR_FILESTORE_RE accepts it, the helper does not
    const d = fakeDocker();
    const m = await risk.measureFilestore('c', short, { exec: d.exec, lstatFn: denied, ensureImage });
    assert.match(m.error, /not one AppCrane will mount/);
    assert.equal(d.runs().length, 0);
    for (const bad of [`${KEY.slice(0, 62)}/..`, `../../../etc${'0'.repeat(52)}`, KEY.toUpperCase(), `${KEY}0`]) {
      assert.equal(risk.gvisorFilestoreHelperArgs({ dir: '/var/lib/docker/rootfs/overlayfs/x', key: bad }), null, bad);
    }
  });

  test('a mount directory that could split -v or climb is refused', () => {
    for (const dir of ['relative/dir', '/a/../etc', '/a:/b', '/a,b', '/', '/a/./b', '/a/']) {
      assert.equal(risk.gvisorFilestoreHelperArgs({ dir, key: KEY }), null, dir);
    }
    assert.ok(risk.gvisorFilestoreHelperArgs({ dir: '/var/lib/docker/rootfs/overlayfs/k', key: KEY }));
  });

  test('stat output that is not a regular file is not read as a size', () => {
    assert.deepEqual(risk.parseFilestoreStat('8 512 regular file\n'), { bytes: 4096 });
    assert.match(risk.parseFilestoreStat('0 512 symbolic link').error, /regular/);
    assert.match(risk.parseFilestoreStat('garbage').error, /unexpected/);
  });

  test('a non-runsc container never reaches the host path or a helper', async () => {
    const d = fakeDocker({ runtime: 'runc' });
    const m = await risk.measureFilestore('c', KEY, { exec: d.exec, lstatFn: denied, ensureImage });
    assert.deepEqual(m, { notGvisor: true });
    assert.equal(d.runs().length, 0);
  });
});
