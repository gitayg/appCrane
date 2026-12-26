import { fileURLToPath } from 'url';
import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readdirSync, rmSync, existsSync, statfsSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { execFileSync } from 'child_process';
import { register } from 'node:module';
import { pathToFileURL } from 'url';
import { randomBytes } from 'crypto';
import express from 'express';

// A write into an app env's /data that runs out of space is a 507 DISK_FULL
// that says which disk filled: the env's own image (name its hard limit) or the
// server's disk. Covered: writeAppData (appcrane_cp) on both its paths, the
// per-app restore and copy-data routes. Platform archives never carry the disk
// images or the pre-conversion copies.
//
// The ENOSPC is real where it can be made without root: on macOS a 2 MB
// volume (hdiutil) is mounted where the env's shared/ is, the way the disk
// image is mounted on a Linux host. Elsewhere those cases are skipped and say
// so. The docker cp path uses a shim that answers the daemon's error text.
// appDisk is a recording fake (loader hook) that reports the env's state.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-diskfull-'));
process.env.DATA_DIR = join(ROOT, 'data');
process.env.ENCRYPTION_KEY = 'f'.repeat(64);
process.env.LOG_LEVEL = 'error';
mkdirSync(process.env.DATA_DIR, { recursive: true });

const FAKE = join(ROOT, 'fake-app-disk.mjs');
writeFileSync(FAKE, `
const s = globalThis.__appDiskFake ??= { calls: [], impl: {} };
const rec = (name, args) => { s.calls.push({ name, args }); const f = s.impl[name]; return f ? f(...args) : undefined; };
export function getDiskLimits(...a) { return rec('getDiskLimits', a) ?? { soft_mb: 2048, hard_mb: 5120, layer_soft_mb: 2048, layer_hard_mb: 8192, source: 'fake' }; }
export async function diskState(...a) { return (await rec('diskState', a)) ?? { enforced: false, reason: 'fake', state: 'none', mounted: null, size_bytes: null, used_bytes: null, avail_bytes: null, layer_bytes: null, old_copy: null }; }
export async function assertDiskReadyForStart(...a) { await rec('assertDiskReadyForStart', a); }
export async function ensureDiskForFirstDeploy(...a) { await rec('ensureDiskForFirstDeploy', a); }
export async function beforeAppRename(...a) { await rec('beforeAppRename', a); }
export async function onAppRenamed(...a) { return (await rec('onAppRenamed', a)) ?? { renamed: [], failed: [] }; }
export async function onAppDeleted(...a) { await rec('onAppDeleted', a); }
export async function runDiskSweep(...a) { await rec('runDiskSweep', a); }
`);
const LOADER = join(ROOT, 'loader.mjs');
writeFileSync(LOADER, `
export async function resolve(specifier, context, next) {
  const r = await next(specifier, context);
  if (r.url.endsWith('/server/services/appDisk/index.js')) return { ...r, url: ${JSON.stringify(pathToFileURL(FAKE).href)}, shortCircuit: true };
  return r;
}
`);
register(pathToFileURL(LOADER).href);
const fake = globalThis.__appDiskFake ??= { calls: [], impl: {} };
const ACTIVE = { enforced: true, reason: null, state: 'active', mounted: true, size_bytes: 2 * 1024 * 1024, used_bytes: 2 * 1024 * 1024, avail_bytes: 0, layer_bytes: null, old_copy: null };

// docker: `inspect` says running only while the flag file exists, otherwise
// "no such object" (the host-path write); `cp` reads the archive and answers
// the daemon's out-of-space error; anything else succeeds.
const EXTRACT_SHIM = fileURLToPath(new URL('./fixtures/extractShim.cjs', import.meta.url));
const SHIM_DIR = join(ROOT, 'bin');
const RUNNING = join(ROOT, 'running');
mkdirSync(SHIM_DIR, { recursive: true });
writeFileSync(join(SHIM_DIR, 'docker'), `#!/usr/bin/env node
const fs = require('fs');
const a = process.argv.slice(2);
const unpacked = require(${JSON.stringify(EXTRACT_SHIM)})(a);
if (unpacked !== null) process.exit(unpacked);
if (a[0] === 'inspect') {
  if (fs.existsSync(${JSON.stringify(RUNNING)})) { process.stdout.write('true\\n'); process.exit(0); }
  process.stderr.write('Error: No such object: ' + a[a.length - 1] + '\\n'); process.exit(1);
}
if (a[0] === 'cp') {
  try { fs.readFileSync(0); } catch (_) {}
  process.stderr.write('Error response from daemon: failed to copy files: copy file: write /data/big.bin: no space left on device\\n');
  process.exit(1);
}
process.exit(0);
`, { mode: 0o755 });
const REAL_PATH = process.env.PATH;
process.env.PATH = `${SHIM_DIR}:${REAL_PATH}`;

const mounts = [];
let volN = 0;
const canMountSmallVolume = process.platform === 'darwin';
const NO_VOLUME = 'needs a small real filesystem: made with hdiutil on macOS only (no root); not run here';
function mountSmallVolume(at, mb = 2) {
  const img = join(ROOT, `vol${volN++}.dmg`);
  execFileSync('hdiutil', ['create', '-quiet', '-size', `${mb}m`, '-fs', 'HFS+', '-volname', 'appdisk', '-layout', 'NONE', img], { stdio: 'pipe' });
  mkdirSync(at, { recursive: true });
  execFileSync('hdiutil', ['attach', '-quiet', img, '-mountpoint', at, '-nobrowse'], { stdio: 'pipe' });
  mounts.push(at);
}

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
const { errorHandler } = await import('../server/utils/errors.js');
const { writeAppData, isDiskFull, diskFullError } = await import('../server/services/appDataWrite.js');
const { exportDataArchive } = await import('../server/services/configBackup.js');
const backupRoutes = (await import('../server/routes/backups.js')).default;

const KEY = generateApiKey('dhk_user');
const uid = db.prepare("INSERT INTO users (name,email,role,active,api_key_hash) VALUES ('P','p@t.test','platform_admin',1,?)").run(hashApiKey(KEY)).lastInsertRowid;
const mkApp = (slug, slot) => {
  const id = Number(db.prepare("INSERT INTO apps (name, slug, slot, source_type, branch) VALUES (?, ?, ?, 'managed', 'main')").run(slug, slug, slot).lastInsertRowid);
  db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(id, uid);
  return id;
};
const shared = (slug, env) => join(process.env.DATA_DIR, 'apps', slug, env, 'shared');

const server = await new Promise((r) => {
  const a = express();
  a.use(express.json());
  a.use('/api/apps', backupRoutes);
  a.use(errorHandler);
  const s = a.listen(0, '127.0.0.1', () => r(s));
});
const base = `http://127.0.0.1:${server.address().port}`;
const post = async (path, body) => {
  const r = await fetch(base + path, { method: 'POST', headers: { 'x-api-key': KEY, 'content-type': 'application/json' }, body: JSON.stringify(body || {}) });
  return { status: r.status, body: await r.json().catch(() => null) };
};

after(() => {
  server.closeAllConnections?.();
  server.close();
  for (const m of mounts.reverse()) { try { execFileSync('hdiutil', ['detach', '-quiet', '-force', m], { stdio: 'pipe' }); } catch (_) {} }
  process.env.PATH = REAL_PATH;
  rmSync(ROOT, { recursive: true, force: true });
});
beforeEach(() => { fake.calls.length = 0; fake.impl = {}; rmSync(RUNNING, { force: true }); });

test('isDiskFull: ENOSPC by code, by the libc text in a tool\'s stderr, and nothing else', () => {
  assert.equal(isDiskFull(Object.assign(new Error('x'), { code: 'ENOSPC' })), true);
  assert.equal(isDiskFull(new Error('Command failed: tar -xzf a.tgz\nbig: Write failed: No space left on device')), true);
  assert.equal(isDiskFull({ message: 'Command failed', stderr: 'tar: x: Cannot write: No space left on device' }), true);
  assert.equal(isDiskFull(new Error('docker cp failed: no space left on device')), true);
  assert.equal(isDiskFull(Object.assign(new Error('x'), { code: 'EACCES' })), false);
  assert.equal(isDiskFull(new Error('Command failed: tar: Unrecognized archive format')), false);
  assert.equal(isDiskFull(undefined), false);
});

const diskApp = mkApp('df-a', 51);

test('diskFullError: an env with its own disk image names that image\'s hard limit', async () => {
  fake.impl.diskState = () => ACTIVE;
  fake.impl.getDiskLimits = () => ({ soft_mb: 1, hard_mb: 2, layer_soft_mb: 2048, layer_hard_mb: 8192, source: 'app' });
  const e = await diskFullError({ slug: 'df-a', env: 'production', what: 'Restore' });
  assert.equal(e.status, 507);
  assert.equal(e.code, 'DISK_FULL');
  assert.equal(e.message, 'Restore failed: disk full: df-a production reached its hard limit of 2 MB. Free space in its /data, or raise the hard limit (app Resources > Disk, platform admin).');
  assert.deepEqual(fake.calls.map((c) => [c.name, c.args[1]]), [['diskState', 'production'], ['getDiskLimits', 'production']]);
  assert.equal(fake.calls[0].args[0].id, diskApp);
});

test('diskFullError: without a disk image it is the server\'s disk, and raising a limit is not offered as the fix', async () => {
  const e = await diskFullError({ slug: 'df-a', env: 'sandbox' });
  assert.equal(e.status, 507);
  assert.equal(e.code, 'DISK_FULL');
  assert.match(e.message, /^The write failed: disk full: the server's disk holding df-a sandbox's \/data has no space left/);
  assert.doesNotMatch(e.message, /raise the hard limit \(/);
});

test('appcrane_cp into a running container: the daemon\'s out-of-space error becomes DISK_FULL with the hard limit', async () => {
  writeFileSync(RUNNING, '');
  fake.impl.diskState = () => ACTIVE;
  fake.impl.getDiskLimits = () => ({ soft_mb: 1, hard_mb: 2, layer_soft_mb: 2048, layer_hard_mb: 8192, source: 'app' });
  await assert.rejects(
    writeAppData({ dataDir: process.env.DATA_DIR, slug: 'df-a', env: 'production', rel: 'big.bin', buf: Buffer.alloc(1024) }),
    (e) => e.status === 507 && e.code === 'DISK_FULL' && /hard limit of 2 MB/.test(e.message),
  );
});

test('appcrane_cp, a write that fails for another reason is not called disk full', async () => {
  writeFileSync(RUNNING, '');
  await assert.rejects(
    writeAppData({ dataDir: process.env.DATA_DIR, slug: 'df-a', env: 'production', rel: '-x', buf: Buffer.alloc(1) }),
    (e) => e.code !== 'DISK_FULL',
  );
});

test('appcrane_cp onto a full disk image with no container: real ENOSPC, DISK_FULL, and the partial file is removed', { skip: !canMountSmallVolume && NO_VOLUME }, async () => {
  mkApp('df-b', 52);
  mountSmallVolume(shared('df-b', 'production'));
  mkdirSync(join(shared('df-b', 'production'), 'data'), { recursive: true });
  const freeBefore = statfsSync(shared('df-b', 'production')).bavail;
  fake.impl.diskState = () => ACTIVE;
  fake.impl.getDiskLimits = () => ({ soft_mb: 1, hard_mb: 2, layer_soft_mb: 2048, layer_hard_mb: 8192, source: 'app' });
  await assert.rejects(
    writeAppData({ dataDir: process.env.DATA_DIR, slug: 'df-b', env: 'production', rel: 'sub/big.bin', buf: Buffer.alloc(4 * 1024 * 1024, 1) }),
    (e) => {
      assert.equal(e.code, 'DISK_FULL', e.message);
      assert.equal(e.status, 507);
      assert.match(e.message, /^The write failed: disk full: df-b production reached its hard limit of 2 MB/);
      return true;
    },
  );
  const left = readdirSync(join(shared('df-b', 'production'), 'data', 'sub')).filter((f) => f.startsWith('.appcrane-tmp-'));
  assert.deepEqual(left, [], 'the partial temp file was left holding the space');
  assert.ok(statfsSync(shared('df-b', 'production')).bavail >= freeBefore - 8, 'the space the failed write took was not given back');
});

test('per-app restore larger than the disk image: real ENOSPC from tar, 507 DISK_FULL "disk full: raise the hard limit"', { skip: !canMountSmallVolume && NO_VOLUME }, async () => {
  const id = mkApp('df-c', 53);
  const src = join(ROOT, 'restore-src');
  mkdirSync(src, { recursive: true });
  writeFileSync(join(src, 'big.bin'), randomBytes(4 * 1024 * 1024));
  const bdir = join(process.env.DATA_DIR, 'backups', 'df-c');
  mkdirSync(bdir, { recursive: true });
  const tarFile = join(bdir, 'production-x.tar.gz');
  execFileSync('tar', ['-czf', tarFile, '-C', src, '.']);
  const bid = db.prepare('INSERT INTO backups (app_id, env, size_bytes, file_path) VALUES (?,?,?,?)').run(id, 'production', 1, tarFile).lastInsertRowid;
  mountSmallVolume(shared('df-c', 'production'));
  fake.impl.diskState = () => ACTIVE;
  fake.impl.getDiskLimits = () => ({ soft_mb: 1, hard_mb: 2, layer_soft_mb: 2048, layer_hard_mb: 8192, source: 'app' });
  const r = await post(`/api/apps/df-c/restore/${bid}`, { keep_running: true });
  assert.equal(r.status, 507, JSON.stringify(r.body));
  assert.equal(r.body.error.code, 'DISK_FULL');
  assert.match(r.body.error.message, /^Restore failed: disk full: df-c production reached its hard limit of 2 MB\. .*raise the hard limit/);
});

test('copy production data to sandbox onto a full sandbox disk image: real ENOSPC, 507 DISK_FULL', { skip: !canMountSmallVolume && NO_VOLUME }, async () => {
  mkApp('df-d', 54);
  const prod = join(shared('df-d', 'production'), 'data');
  mkdirSync(prod, { recursive: true });
  writeFileSync(join(prod, 'big.bin'), randomBytes(4 * 1024 * 1024));
  mountSmallVolume(shared('df-d', 'sandbox'));
  fake.impl.diskState = () => ACTIVE;
  fake.impl.getDiskLimits = () => ({ soft_mb: 1, hard_mb: 2, layer_soft_mb: 2048, layer_hard_mb: 8192, source: 'app' });
  const r = await post('/api/apps/df-d/copy-data');
  assert.equal(r.status, 507, JSON.stringify(r.body));
  assert.equal(r.body.error.code, 'DISK_FULL');
  assert.match(r.body.error.message, /^Copy failed: disk full: df-d sandbox reached its hard limit of 2 MB/);
});

test('a platform data archive carries shared/data and shared/volumes, never DATA_DIR/disks or a shared.pre-disk-* copy', async () => {
  const env = join(process.env.DATA_DIR, 'apps', 'df-e', 'production');
  mkdirSync(join(env, 'shared', 'data'), { recursive: true });
  mkdirSync(join(env, 'shared', 'volumes', 'config'), { recursive: true });
  writeFileSync(join(env, 'shared', 'data', 'keep.txt'), 'live');
  writeFileSync(join(env, 'shared', 'volumes', 'config', 'app.conf'), 'live');
  mkdirSync(join(env, 'shared', 'lost+found'), { recursive: true });
  mkdirSync(join(env, 'shared.pre-disk-20261127T000000', 'data'), { recursive: true });
  writeFileSync(join(env, 'shared.pre-disk-20261127T000000', 'data', 'keep.txt'), 'old copy');
  mkdirSync(join(process.env.DATA_DIR, 'disks', 'df-e'), { recursive: true });
  writeFileSync(join(process.env.DATA_DIR, 'disks', 'df-e', 'production.img'), Buffer.alloc(64 * 1024));
  const { path } = await exportDataArchive({ version: 'test', managedDb: false });
  const members = execFileSync('tar', ['-tzf', path], { encoding: 'utf8' }).split('\n').filter(Boolean).map((m) => m.replace(/^\.\//, ''));
  assert.ok(members.some((m) => m.startsWith('apps/df-e/production/shared/data/keep.txt')), members.join('\n'));
  assert.ok(members.some((m) => m.startsWith('apps/df-e/production/shared/volumes/config/app.conf')), members.join('\n'));
  assert.deepEqual(members.filter((m) => /^disks(\/|$)|shared\.pre-disk-|lost\+found/.test(m)), []);
  assert.equal(existsSync(path), true);
});

test('appcrane_cp over MCP: an MCP error carries only its message, so it starts with DISK_FULL', async () => {
  writeFileSync(RUNNING, '');
  fake.impl.diskState = () => ACTIVE;
  fake.impl.getDiskLimits = () => ({ soft_mb: 1, hard_mb: 2, layer_soft_mb: 2048, layer_hard_mb: 8192, source: 'app' });
  const { callTool } = await import('../server/services/mcpTools.js');
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(uid);
  await assert.rejects(
    callTool(user, 'appcrane_cp', { slug: 'df-a', env: 'production', path: 'big.bin', content: 'x' }),
    (e) => {
      assert.match(e.message, /^DISK_FULL: The write failed: disk full: df-a production reached its hard limit of 2 MB\./);
      return true;
    },
  );
});
