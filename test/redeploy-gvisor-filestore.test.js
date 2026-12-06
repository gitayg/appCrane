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
});
