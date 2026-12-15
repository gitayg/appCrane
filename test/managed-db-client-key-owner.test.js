import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, statSync, readFileSync, readdirSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// A non-root AppCrane hands a managed database client key to the app image's
// uid through a confined helper container (services/clientKeyOwner.js), because
// libpq (psycopg, Ruby pg, PHP pgsql) refuses a 0444 key ("has group or world
// access"). These tests pin the helper's confinement and the fallback.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-keyowner-'));
process.env.ENCRYPTION_KEY = 'c'.repeat(64);
process.env.LOG_LEVEL = 'error';

const { initDb } = await import('../server/db.js');
const certs = await import('../server/services/dbCerts.js');
const ko = await import('../server/services/clientKeyOwner.js');
const { HELPER_IMAGE, HELPER_LABEL } = await import('../server/services/volumeHelper.js');

before(() => initDb(process.env.DATA_DIR));
after(() => { try { rmSync(process.env.DATA_DIR, { recursive: true, force: true }); } catch (_) {} });

const DIR = '/data/managed-db/_tls/client/crane_a1_u';
const OWNER = { uid: 10001, gid: 10001 };
const FILES = ['client.key.tmp-12-0123456789ab', 'client.pem.tmp-12-0123456789ab'];
const flagValues = (argv, flag) => argv.flatMap((a, i) => (a === flag ? [argv[i + 1]] : []));
const notRoot = (fn) => async () => {
  const real = process.getuid;
  process.getuid = () => 502;
  try { await fn(); } finally { process.getuid = real; }
};

test('chown helper: pinned image, no network, CHOWN+FOWNER only, read-only rootfs, only the client dir, numeric owner', () => {
  const argv = ko.clientKeyHelperArgs({ dir: DIR, owner: OWNER, files: FILES });
  assert.equal(argv[0], 'run');
  assert.ok(argv.includes('--rm'));
  assert.deepEqual(flagValues(argv, '--network'), ['none']);
  assert.deepEqual(flagValues(argv, '--user'), ['0:0']);
  assert.deepEqual(flagValues(argv, '--cap-drop'), ['ALL']);
  assert.deepEqual(flagValues(argv, '--cap-add'), ['CHOWN', 'FOWNER']);
  assert.deepEqual(flagValues(argv, '--security-opt'), ['no-new-privileges']);
  assert.deepEqual(flagValues(argv, '--pull'), ['never']);
  assert.deepEqual(flagValues(argv, '--label'), [HELPER_LABEL]);
  assert.ok(argv.includes('--read-only'));
  assert.ok(!argv.includes('--privileged'));
  assert.deepEqual(flagValues(argv, '-v'), [`${DIR}:/keys`], 'one mount: the login\'s own directory');
  assert.ok(!argv.includes('--mount') && !argv.includes('--volumes-from'));
  assert.deepEqual(flagValues(argv, '--entrypoint'), ['sh']);
  const img = argv.indexOf(HELPER_IMAGE);
  assert.ok(img > 0, 'HELPER_IMAGE, never the app image');
  assert.deepEqual(argv.slice(img + 1), ['-c', ko.CLIENT_KEY_SCRIPT, 'appcrane-client-key', '10001:10001', ...FILES]);
  // The script is a constant: nothing caller-supplied is spliced into it.
  assert.ok(!ko.CLIENT_KEY_SCRIPT.includes('10001') && !ko.CLIENT_KEY_SCRIPT.includes('crane_a1_u'));
});

test('check helper: runs as the image uid:gid, no capabilities, the directory mounted read-only', () => {
  const argv = ko.clientKeyVerifyArgs({ dir: DIR, owner: OWNER, files: FILES });
  assert.deepEqual(flagValues(argv, '--user'), ['10001:10001']);
  assert.deepEqual(flagValues(argv, '--cap-drop'), ['ALL']);
  assert.deepEqual(flagValues(argv, '--cap-add'), []);
  assert.deepEqual(flagValues(argv, '--network'), ['none']);
  assert.deepEqual(flagValues(argv, '-v'), [`${DIR}:/keys:ro`]);
  assert.ok(argv.includes('--read-only'));
  const img = argv.indexOf(HELPER_IMAGE);
  assert.deepEqual(argv.slice(img + 1), ['-c', ko.CLIENT_KEY_VERIFY_SCRIPT, 'appcrane-client-key-check', ...FILES]);
});

test('helper inputs are validated before any docker call', () => {
  const ok = { dir: DIR, owner: OWNER, files: FILES };
  for (const bad of [
    { ...ok, owner: { uid: '10001', gid: 10001 } },
    { ...ok, owner: { uid: -1, gid: 0 } },
    { ...ok, owner: null },
    { ...ok, dir: 'relative/dir' },
    { ...ok, dir: '/a:/etc' },
    { ...ok, files: ['../client.key.tmp-1-0123456789ab'] },
    { ...ok, files: ['client.key'] },
    { ...ok, files: ['client.key.tmp-1-0123456789ab; rm -rf /'] },
    { ...ok, files: [] },
  ]) {
    assert.throws(() => ko.clientKeyHelperArgs(bad));
    assert.throws(() => ko.clientKeyVerifyArgs(bad));
  }
});

function fakeDocker({ inspect = true, chown = true, seen = '10001:400 1' } = {}) {
  const calls = [];
  const exec = async (cmd, args) => {
    calls.push(args);
    if (args[0] === 'image') { if (!inspect) throw Object.assign(new Error('x'), { stderr: 'No such image' }); return { stdout: 'sha256:1\n' }; }
    if (args[0] === 'pull') return { stdout: '' };
    if (args.includes('0:0')) { if (!chown) throw Object.assign(new Error('x'), { stderr: 'chmod: ./f: Permission denied\n' }); return { stdout: '' }; }
    return { stdout: FILES.map((f) => `seen ${f} ${seen}`).join('\n') + '\n' };
  };
  return { exec, calls };
}

test('handOverClientKeys: chown run then check run; pulls the pinned image only when absent', async () => {
  const d = fakeDocker();
  assert.deepEqual(await ko.handOverClientKeys({ dir: DIR, owner: OWNER, files: FILES }, { exec: d.exec }), { chownError: null });
  assert.deepEqual(d.calls.map((c) => c[0] === 'run' ? c[c.indexOf('--user') + 1] : c[0]), ['image', '0:0', '10001:10001']);

  const p = fakeDocker({ inspect: false });
  await ko.handOverClientKeys({ dir: DIR, owner: OWNER, files: FILES }, { exec: p.exec });
  assert.deepEqual(p.calls[1], ['pull', HELPER_IMAGE]);
});

test('handOverClientKeys: a refused chown is fine when the image uid sees its own 0400 key (Docker Desktop)', async () => {
  const d = fakeDocker({ chown: false });
  const out = await ko.handOverClientKeys({ dir: DIR, owner: OWNER, files: FILES }, { exec: d.exec });
  assert.match(out.chownError, /Permission denied/);
});

test('handOverClientKeys: throws when the image uid does not own, cannot read, or sees group/world bits', async () => {
  for (const seen of ['1000:400 0', '10001:444 1', '10001:400 0', '0:400 1']) {
    const d = fakeDocker({ chown: false, seen });
    await assert.rejects(ko.handOverClientKeys({ dir: DIR, owner: OWNER, files: FILES }, { exec: d.exec }), /not owned, 0400 and readable/);
  }
});

test('writeClientFilesForOwner (not root): staged key handed over, renamed into place, 0400; crt files stay 0444', notRoot(async () => {
  const cert = certs.ensureClientCert('crane_k1_u');
  const handed = [];
  const out = await certs.writeClientFilesForOwner('crane_k1_u', cert, OWNER, {}, {
    handOver: async (a) => { handed.push(a); return { chownError: null }; },
  });
  assert.equal(handed.length, 1, 'the helper ran');
  assert.equal(handed[0].dir, out.hostDir);
  assert.deepEqual(handed[0].owner, OWNER);
  assert.equal(handed[0].files.length, 2);
  for (const f of handed[0].files) assert.match(f, ko.STAGED_KEY_NAME);
  assert.equal(out.keyMode, 0o400);
  assert.equal(out.via, 'helper');
  assert.equal(out.warning, undefined);
  assert.equal(statSync(join(out.hostDir, 'client.key')).mode & 0o777, 0o400);
  assert.equal(statSync(join(out.hostDir, 'client.pem')).mode & 0o777, 0o400);
  assert.equal(statSync(join(out.hostDir, 'client.crt')).mode & 0o777, 0o444);
  assert.equal(statSync(join(out.hostDir, 'ca.crt')).mode & 0o777, 0o444);
  assert.equal(readFileSync(join(out.hostDir, 'client.key'), 'utf8'), cert.keyPem);
  assert.deepEqual(readdirSync(out.hostDir).sort(), ['ca.crt', 'client.crt', 'client.key', 'client.pem'], 'no staged file left');
  assert.ok(certs.clientFilesCurrent('crane_k1_u'));

  // Renewal goes through the same path and replaces the files.
  const again = await certs.writeClientFilesForOwner('crane_k1_u', cert, OWNER, {}, { handOver: async () => ({ chownError: null }) });
  assert.equal(again.keyMode, 0o400);
  certs.dropClientCert('crane_k1_u');
  assert.deepEqual(readdirSync(join(process.env.DATA_DIR, 'managed-db', '_tls', 'client')).filter((n) => n === 'crane_k1_u'), []);
}));

test('writeClientFilesForOwner (not root): helper failure falls back to 0444 with a libpq warning, never throws', notRoot(async () => {
  const cert = certs.ensureClientCert('crane_k2_u');
  const out = await certs.writeClientFilesForOwner('crane_k2_u', cert, OWNER, {}, {
    handOver: async () => { throw new Error('helper image unavailable: no network'); },
  });
  assert.equal(out.keyMode, 0o444);
  assert.equal(out.via, 'fallback');
  assert.match(out.warning, /uid 10001:10001/);
  assert.match(out.warning, /helper image unavailable/);
  assert.match(out.warning, /libpq/);
  assert.equal(statSync(join(out.hostDir, 'client.key')).mode & 0o777, 0o444);
  assert.equal(readFileSync(join(out.hostDir, 'client.key'), 'utf8'), cert.keyPem);
  assert.deepEqual(readdirSync(out.hostDir).sort(), ['ca.crt', 'client.crt', 'client.key', 'client.pem'], 'staged files removed');
}));

test('writeClientFilesForOwner: no owner keeps 0444 and runs no helper; Redis prefix and the peer copy take the same path', notRoot(async () => {
  const cert = certs.ensureClientCert('crane_k3_u');
  let ran = 0;
  const handOver = async (a) => { ran++; return { chownError: null, a }; };
  const none = await certs.writeClientFilesForOwner('crane_k3_u', cert, null, {}, { handOver });
  assert.equal(ran, 0);
  assert.equal(none.keyMode, 0o444);

  const seen = [];
  const rec = async (a) => { seen.push(a.files); return { chownError: null }; };
  const redis = await certs.writeClientFilesForOwner('crane_k3_u', cert, OWNER, { prefix: certs.REDIS_CLIENT_PREFIX }, { handOver: rec });
  assert.equal(statSync(join(redis.hostDir, 'redis-client.key')).mode & 0o777, 0o400);
  assert.ok(seen[0].every((f) => f.startsWith('redis-client.')));
  const peer = await certs.writeClientFilesForOwner('crane_k3_u', cert, OWNER, { peer: true, mountPath: certs.SANDBOX_PEER_MOUNT_PATH }, { handOver: rec });
  assert.match(peer.hostDir, /_tls\/peer\/crane_k3_u$/);
  assert.equal(statSync(join(peer.hostDir, 'client.key')).mode & 0o777, 0o400);
  assert.equal(seen.length, 2);
}));

test('writeClientFilesForOwner as root chowns directly and runs no helper', async () => {
  const cert = certs.ensureClientCert('crane_k4_u');
  const real = process.getuid;
  const owner = { uid: real.call(process), gid: process.getgid() };
  process.getuid = () => 0;
  try {
    let ran = 0;
    const out = await certs.writeClientFilesForOwner('crane_k4_u', cert, owner, {}, { handOver: async () => { ran++; } });
    assert.equal(ran, 0);
    assert.equal(out.chowned, true);
    assert.equal(out.keyMode, 0o400);
  } finally {
    process.getuid = real;
  }
});

test('deploys use writeClientFilesForOwner for every login file set', () => {
  const src = readFileSync(new URL('../server/services/managedDb.js', import.meta.url), 'utf8');
  assert.equal((src.match(/certs\.writeClientFilesForOwner\(/g) || []).length, 3);
  assert.doesNotMatch(src, /certs\.writeClientFiles\(/);
});
