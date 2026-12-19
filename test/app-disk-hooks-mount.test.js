import { test, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync, existsSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { register } from 'node:module';
import { pathToFileURL } from 'url';
import express from 'express';

// Every other way into an env's shared/ besides deploy and Restart: waking a
// slept env, the health checker's and the post-restore `docker restart`, the
// per-app backup / restore / copy-data, a host-side /data write and
// appcrane_push_staged_file. With the env on a disk image that is not mounted
// each is refused 409 DISK_NOT_MOUNTED before docker or the filesystem is
// touched. appDisk is a recording fake (loader hook); docker is a shim that
// logs its argv.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-diskmount-'));
process.env.DATA_DIR = join(ROOT, 'data');
process.env.ENCRYPTION_KEY = 'a'.repeat(64);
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

// docker: `inspect` answers "running"; `cp` answers the daemon's out-of-space
// error; everything is logged.
const SHIM_DIR = join(ROOT, 'bin');
const DOCKER_LOG = join(ROOT, 'docker.log');
mkdirSync(SHIM_DIR, { recursive: true });
writeFileSync(join(SHIM_DIR, 'docker'), `#!/usr/bin/env node
const fs = require('fs');
const a = process.argv.slice(2);
fs.appendFileSync(${JSON.stringify(DOCKER_LOG)}, a.join(' ') + '\\n');
if (a[0] === 'inspect') { process.stdout.write('true\\n'); process.exit(0); }
if (a[0] === 'cp') { process.stderr.write('Error response from daemon: copy file: write /data/x.bin: no space left on device\\n'); process.exit(1); }
process.exit(0);
`, { mode: 0o755 });
const REAL_PATH = process.env.PATH;
process.env.PATH = `${SHIM_DIR}:${REAL_PATH}`;
const dockerLog = () => (existsSync(DOCKER_LOG) ? readFileSync(DOCKER_LOG, 'utf8').trim().split('\n').filter(Boolean) : []);

const { initDb, getDb } = await import('../server/db.js');
initDb();
// Backups need a licence (v2.187.0); these tests take backups, so the server is licensed.
(await import('../server/pro/index.js'))._setLicensedForTests(true);
const db = getDb();
const { AppError, errorHandler } = await import('../server/utils/errors.js');
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
const { writeAppData } = await import('../server/services/appDataWrite.js');
const { restartApp } = await import('../server/services/docker.js');
const wake = await import('../server/services/envWake.js');
const { setSleepState, sleepRow } = await import('../server/services/envSleepState.js');
const backupRoutes = (await import('../server/routes/backups.js')).default;

const KEY = generateApiKey('dhk_user');
const uid = Number(db.prepare("INSERT INTO users (name,email,role,active,api_key_hash) VALUES ('P','p@t.test','platform_admin',1,?)").run(hashApiKey(KEY)).lastInsertRowid);
const user = db.prepare('SELECT * FROM users WHERE id = ?').get(uid);
const mkApp = (slug, slot) => {
  const id = Number(db.prepare("INSERT INTO apps (name, slug, slot, source_type, branch) VALUES (?, ?, ?, 'managed', 'main')").run(slug, slug, slot).lastInsertRowid);
  db.prepare("INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,'owner')").run(id, uid);
  return db.prepare('SELECT * FROM apps WHERE id = ?').get(id);
};
const shared = (slug, env) => join(process.env.DATA_DIR, 'apps', slug, env, 'shared');
const UNMOUNTED = { enforced: false, reason: 'the disk image is not mounted', state: 'active', mounted: false, size_bytes: null, used_bytes: null, avail_bytes: null, layer_bytes: null, old_copy: null };
const MOUNTED = { ...UNMOUNTED, enforced: true, reason: null, mounted: true };
const notMounted = () => { throw new AppError('The disk image of this env is not mounted', 409, 'DISK_NOT_MOUNTED'); };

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
  wake._setWakeDepsForTests(null);
  process.env.PATH = REAL_PATH;
  rmSync(ROOT, { recursive: true, force: true });
});
beforeEach(() => { fake.calls.length = 0; fake.impl = {}; rmSync(DOCKER_LOG, { force: true }); });

const app = mkApp('mt-a', 61);

test('wake: a slept env whose disk image will not mount stays asleep, says why, and docker start never runs', async () => {
  setSleepState(db, app.id, 'sandbox', { state: 'sleeping', reason: 'idle' });
  const started = [];
  wake._setWakeDepsForTests({
    admit: async () => {}, verifyTrust: async () => {}, audit: async () => {}, invalidate: async () => {},
    docker: async (args) => { started.push(args); return ''; }, probe: async () => true,
  });
  fake.impl.assertDiskReadyForStart = notMounted;
  const r = await wake.wakeEnv(app, 'sandbox');
  assert.equal(r.ok, false);
  assert.equal(r.code, 'DISK_NOT_MOUNTED');
  assert.deepEqual(started, [], 'docker start ran');
  assert.deepEqual(fake.calls.map((c) => [c.name, c.args[0].id, c.args[1]]), [['assertDiskReadyForStart', app.id, 'sandbox']]);
  assert.equal(sleepRow(db, app.id, 'sandbox').state, 'sleeping');
  assert.match(sleepRow(db, app.id, 'sandbox').last_error, /not mounted/);
});

test('wake: with the disk ready the env is started', async () => {
  setSleepState(db, app.id, 'sandbox', { state: 'sleeping', reason: 'idle' });
  const started = [];
  wake._setWakeDepsForTests({
    admit: async () => {}, verifyTrust: async () => {}, audit: async () => {}, invalidate: async () => {},
    docker: async (args) => { started.push(args); return ''; }, probe: async () => true,
  });
  const r = await wake.wakeEnv(app, 'sandbox');
  assert.equal(r.ok, true);
  // The stopped container is given its guarantee (memoryGuarantee.js; no history: half of 512) before the start.
  assert.deepEqual(started, [['update', '--memory-reservation=256m', 'appcrane-mt-a-sandbox'], ['start', 'appcrane-mt-a-sandbox']]);
});

test('docker restart (health checker, after a database restore): refused before any docker call while the image is not mounted', async () => {
  fake.impl.assertDiskReadyForStart = notMounted;
  await assert.rejects(restartApp('mt-a', 'production'), (e) => e.code === 'DISK_NOT_MOUNTED');
  assert.deepEqual(dockerLog(), []);
  assert.deepEqual(fake.calls.map((c) => [c.name, c.args[0].id, c.args[1]]), [['assertDiskReadyForStart', app.id, 'production']]);
});

test('docker restart with the disk ready restarts the container', async () => {
  await restartApp('mt-a', 'production');
  assert.ok(dockerLog().includes('restart appcrane-mt-a-production'), dockerLog().join('\n'));
});

test('per-app backup of an env whose image is not mounted: 409, no archive written', async () => {
  mkdirSync(join(shared('mt-a', 'production'), 'data'), { recursive: true });
  fake.impl.diskState = () => UNMOUNTED;
  const r = await post('/api/apps/mt-a/backup/production');
  assert.equal(r.status, 409, JSON.stringify(r.body));
  assert.equal(r.body.error.code, 'DISK_NOT_MOUNTED');
  const dir = join(process.env.DATA_DIR, 'backups', 'mt-a');
  assert.deepEqual(existsSync(dir) ? readdirSync(dir).filter((f) => f.endsWith('.tar.gz')) : [], []);
});

test('per-app backup with the image mounted goes ahead', async () => {
  fake.impl.diskState = () => MOUNTED;
  const r = await post('/api/apps/mt-a/backup/production');
  assert.equal(r.status, 200, JSON.stringify(r.body));
});

test('restore into an env whose image is not mounted: 409, nothing extracted, the data dir not even created', async () => {
  const b = mkApp('mt-b', 62);
  const tarFile = join(ROOT, 'b.tar.gz');
  const src = join(ROOT, 'src');
  mkdirSync(src, { recursive: true });
  writeFileSync(join(src, 'f.txt'), 'x');
  const { execFileSync } = await import('child_process');
  execFileSync('tar', ['-czf', tarFile, '-C', src, '.']);
  const bid = db.prepare('INSERT INTO backups (app_id, env, size_bytes, file_path) VALUES (?,?,?,?)').run(b.id, 'production', 1, tarFile).lastInsertRowid;
  fake.impl.diskState = () => UNMOUNTED;
  const r = await post(`/api/apps/mt-b/restore/${bid}`, { keep_running: true });
  assert.equal(r.status, 409, JSON.stringify(r.body));
  assert.equal(r.body.error.code, 'DISK_NOT_MOUNTED');
  assert.equal(existsSync(join(shared('mt-b', 'production'), 'data')), false);
});

for (const env of ['production', 'sandbox']) {
  test(`copy-data with the ${env} image not mounted: 409, nothing copied`, async () => {
    const c = mkApp(`mt-c-${env}`, env === 'production' ? 63 : 64);
    mkdirSync(join(shared(c.slug, 'production'), 'data'), { recursive: true });
    writeFileSync(join(shared(c.slug, 'production'), 'data', 'f.txt'), 'x');
    fake.impl.diskState = (_a, e) => (e === env ? UNMOUNTED : MOUNTED);
    const r = await post(`/api/apps/${c.slug}/copy-data`);
    assert.equal(r.status, 409, JSON.stringify(r.body));
    assert.equal(r.body.error.code, 'DISK_NOT_MOUNTED');
    assert.equal(existsSync(join(shared(c.slug, 'sandbox'), 'data')), false);
  });
}

test('a /data write (appDataWrite, both paths) onto an unmounted image: 409 before docker or the host dir is touched', async () => {
  const d = mkApp('mt-d', 65);
  fake.impl.diskState = () => UNMOUNTED;
  await assert.rejects(
    writeAppData({ dataDir: process.env.DATA_DIR, slug: d.slug, env: 'production', rel: 'x.txt', buf: Buffer.from('x'), app: d }),
    (e) => e.status === 409 && e.code === 'DISK_NOT_MOUNTED',
  );
  assert.equal(existsSync(shared('mt-d', 'production')), false);
  assert.deepEqual(dockerLog(), [], 'it looked at the container before checking the mount');
});

test('ENOSPC on an active image that is not enforced does not claim a hard limit', async () => {
  const { diskFullError } = await import('../server/services/appDataWrite.js');
  fake.impl.diskState = () => UNMOUNTED;
  const e = await diskFullError({ slug: 'mt-a', env: 'production' });
  assert.equal(e.code, 'DISK_FULL');
  assert.doesNotMatch(e.message, /reached its hard limit/);
  fake.impl.diskState = () => MOUNTED;
  assert.match((await diskFullError({ slug: 'mt-a', env: 'production' })).message, /reached its hard limit of 5120 MB/);
});

const { callTool } = await import('../server/services/mcpTools.js');
let tok = 0;
const stage = () => {
  const dir = mkdtempSync(join(ROOT, 'stage-'));
  const file = join(dir, 'x.bin');
  writeFileSync(file, 'x');
  const token = `tok${tok++}`;
  db.prepare("INSERT INTO staged_files (token,user_id,filename,size_bytes,sha256,scratch_path,expires_at) VALUES (?,?,'x.bin',1,'x',?,datetime('now','+1 hour'))").run(token, uid, file);
  return token;
};

test('appcrane_push_staged_file into /data with the image not mounted: DISK_NOT_MOUNTED, no docker cp', async () => {
  fake.impl.diskState = () => UNMOUNTED;
  await assert.rejects(
    callTool(user, 'appcrane_push_staged_file', { slug: 'mt-a', env: 'production', token: stage(), dest: '/data/x.bin' }),
    (e) => { assert.match(e.message, /^DISK_NOT_MOUNTED: /); return true; },
  );
  assert.deepEqual(dockerLog().filter((l) => l.startsWith('cp ')), []);
});

test('appcrane_push_staged_file into /app is not about the disk image', async () => {
  fake.impl.diskState = () => UNMOUNTED;
  await assert.rejects(
    callTool(user, 'appcrane_push_staged_file', { slug: 'mt-a', env: 'production', token: stage(), dest: '/app/x.bin' }),
    (e) => { assert.doesNotMatch(e.message, /DISK_/); return true; },
  );
  assert.equal(dockerLog().filter((l) => l.startsWith('cp ')).length, 1);
});

test('appcrane_push_staged_file onto a full image: DISK_FULL naming the hard limit', async () => {
  fake.impl.diskState = () => MOUNTED;
  await assert.rejects(
    callTool(user, 'appcrane_push_staged_file', { slug: 'mt-a', env: 'production', token: stage(), dest: '/data/x.bin' }),
    (e) => { assert.match(e.message, /^DISK_FULL: The write failed: disk full: mt-a production reached its hard limit of 5120 MB/); return true; },
  );
});

test('appcrane_cp onto an unmounted image: the MCP message starts with DISK_NOT_MOUNTED', async () => {
  fake.impl.diskState = () => UNMOUNTED;
  await assert.rejects(
    callTool(user, 'appcrane_cp', { slug: 'mt-a', env: 'production', path: 'y.txt', content: 'x' }),
    (e) => { assert.match(e.message, /^DISK_NOT_MOUNTED: /); return true; },
  );
});
