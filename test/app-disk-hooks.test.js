import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { register } from 'node:module';
import { pathToFileURL } from 'url';

// Lifecycle hooks of the per-app disk image: the deploy, rename and delete
// paths call services/appDisk/index.js at the points where the image's mount
// matters. appDisk is replaced by a recording fake through a loader hook, so
// what is asserted is WHEN each path calls it and what it does when it throws,
// not what appDisk itself does (test/app-disk-*.test.js of the appDisk work).

const ROOT = mkdtempSync(join(tmpdir(), 'crane-diskhooks-'));
process.env.DATA_DIR = join(ROOT, 'data');
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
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

const SHIM_DIR = join(ROOT, 'bin');
const DOCKER_CALLS = join(ROOT, 'docker-calls.log');
mkdirSync(SHIM_DIR, { recursive: true });
writeFileSync(join(SHIM_DIR, 'docker'), `#!/usr/bin/env node
require('fs').appendFileSync(process.env.CRANE_DOCKER_CALLS, process.argv.slice(2).join(' ') + '\\n');
process.exit(1);
`, { mode: 0o755 });
process.env.PATH = `${SHIM_DIR}:${process.env.PATH}`;
process.env.CRANE_DOCKER_CALLS = DOCKER_CALLS;
const dockerCalls = () => (existsSync(DOCKER_CALLS) ? readFileSync(DOCKER_CALLS, 'utf8').trim().split('\n').filter(Boolean) : []);

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
db.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('memory_admission_mode', 'off')").run();
const { AppError } = await import('../server/utils/errors.js');
const { deployApp } = await import('../server/services/deployer.js');
const { renameApp } = await import('../server/services/appRename.js');
const { deleteApp } = await import('../server/services/appDelete.js');

const adminId = db.prepare("INSERT INTO users (name,email,role,active,kind) VALUES ('A','a@t.test','platform_admin',1,'human')").run().lastInsertRowid;
const admin = db.prepare('SELECT * FROM users WHERE id = ?').get(adminId);
const notMounted = () => { throw new AppError('The disk image of this env is not mounted', 409, 'DISK_NOT_MOUNTED'); };
const names = () => fake.calls.map((c) => c.name);

beforeEach(() => { fake.calls.length = 0; fake.impl = {}; });

db.prepare("INSERT INTO apps (name, slug, slot, source_type, image_ref, container_port) VALUES ('Hook App', 'hookapp', 44, 'image', 'nginx:1', 80)").run();
const hookApp = db.prepare("SELECT * FROM apps WHERE slug = 'hookapp'").get();
const newDeploy = () => db.prepare("INSERT INTO deployments (app_id, env, status) VALUES (?, 'sandbox', 'pending')").run(hookApp.id).lastInsertRowid;

test('deploy: a disk image that will not mount refuses the deploy before any image, stop or start, and the row says why', async () => {
  fake.impl.assertDiskReadyForStart = notMounted;
  const id = newDeploy();
  const before = dockerCalls().length;
  await assert.rejects(deployApp(id, hookApp, 'sandbox', { sand_be: 1, prod_be: 2 }), (e) => e.code === 'DISK_NOT_MOUNTED');
  assert.deepEqual(names(), ['ensureDiskForFirstDeploy', 'assertDiskReadyForStart'], 'the first-deploy image is created before the mount is checked');
  for (const c of fake.calls) assert.deepEqual([c.args[0].id, c.args[1]], [hookApp.id, 'sandbox']);
  const touched = dockerCalls().slice(before).filter((l) => /^(pull|run|stop|rm|create|start|build) /.test(l));
  assert.deepEqual(touched, [], 'no container or image was touched');
  const row = db.prepare('SELECT status, failure_reason FROM deployments WHERE id = ?').get(id);
  assert.equal(row.status, 'failed');
  assert.match(row.failure_reason, /not mounted/);
});

test('deploy: with the disk ready the deploy goes on past the gate (and fails later on the docker shim, not on the disk)', async () => {
  const id = newDeploy();
  let err = null;
  try { await deployApp(id, hookApp, 'sandbox', { sand_be: 1, prod_be: 2 }); } catch (e) { err = e; }
  assert.notEqual(err?.code, 'DISK_NOT_MOUNTED');
  assert.ok(dockerCalls().some((l) => l.startsWith('pull ')), 'the deploy reached the image pull');
  assert.deepEqual(names().slice(0, 2), ['ensureDiskForFirstDeploy', 'assertDiskReadyForStart']);
});

test('deploy: the mount is checked again before the running container is stopped, and before the revert start', () => {
  const src = readFileSync(new URL('../server/services/deployer.js', import.meta.url), 'utf8');
  const fn = src.slice(src.indexOf('export async function deployApp('));
  const tryAt = fn.indexOf('  try {\n');
  const first = fn.indexOf('await appDisk.ensureDiskForFirstDeploy(app, env);');
  assert.ok(first > tryAt && tryAt > 0, 'the first-deploy image is created inside the failure-handling try');
  const stopAt = fn.indexOf('await dockerStop(app.slug, env).catch(() => {});');
  const lateGate = fn.lastIndexOf('await appDisk.assertDiskReadyForStart(app, env);', stopAt);
  assert.ok(lateGate > first && stopAt - lateGate < 120, 'no mount check right before the running container is stopped');
  const revertAt = fn.indexOf('dockerStart({ slug: app.slug, env, image: prevImage');
  const revertGate = fn.lastIndexOf('appDisk.assertDiskReadyForStart(app, env)', revertAt);
  assert.ok(revertGate > stopAt && revertAt - revertGate < 120, 'the revert to the previous image starts without a mount check');
});

function mkApp(slug, slot) {
  const id = db.prepare("INSERT INTO apps (name, slug, slot, source_type, branch) VALUES (?, ?, ?, 'managed', 'main')").run(slug, slug, slot).lastInsertRowid;
  const dataDir = join(process.env.DATA_DIR, 'apps', slug, 'production', 'shared', 'data');
  mkdirSync(dataDir, { recursive: true });
  writeFileSync(join(dataDir, 'keep.txt'), 'x');
  return db.prepare('SELECT * FROM apps WHERE id = ?').get(id);
}

test('rename: the images are unmounted after the containers stop and before the move, re-pointed after it and before any redeploy', async () => {
  const app = mkApp('rn-a', 45);
  db.prepare("INSERT INTO deployments (app_id, env, status) VALUES (?, 'production', 'live')").run(app.id);
  const seen = {};
  const before = dockerCalls().length;
  fake.impl.beforeAppRename = () => {
    seen.stoppedFirst = dockerCalls().slice(before).some((l) => l.startsWith('stop appcrane-rn-a-production'));
    seen.beforeOld = existsSync(join(process.env.DATA_DIR, 'apps', 'rn-a', 'production', 'shared', 'data', 'keep.txt'));
    seen.beforeNew = existsSync(join(process.env.DATA_DIR, 'apps', 'rn-b'));
  };
  fake.impl.onAppRenamed = () => {
    seen.newDir = existsSync(join(process.env.DATA_DIR, 'apps', 'rn-b', 'production', 'shared', 'data', 'keep.txt'));
    seen.oldDir = existsSync(join(process.env.DATA_DIR, 'apps', 'rn-a'));
    seen.pending = db.prepare("SELECT COUNT(*) n FROM deployments WHERE app_id = ? AND status = 'pending'").get(app.id).n;
    return { renamed: ['production'], failed: [] };
  };
  const r = await renameApp({ app, newSlug: 'rn-b', user: admin });
  assert.deepEqual(r.redeploying, ['production']);
  assert.equal(r.disk_errors, undefined);
  const b = names().indexOf('beforeAppRename');
  const i = names().indexOf('onAppRenamed');
  assert.ok(b >= 0 && i > b, `order: ${names().join(', ')}`);
  assert.deepEqual(fake.calls[b].args, ['rn-a', app.id]);
  assert.deepEqual(fake.calls[i].args, ['rn-a', 'rn-b', app.id]);
  assert.deepEqual(seen, { stoppedFirst: true, beforeOld: true, beforeNew: false, newDir: true, oldDir: false, pending: 0 });
  const firstStartGate = fake.calls.findIndex((c) => c.name === 'ensureDiskForFirstDeploy' || c.name === 'assertDiskReadyForStart');
  assert.ok(firstStartGate === -1 || firstStartGate > i, 'a redeploy reached its disk gate before the images were re-pointed');
});

test('rename: an image that will not unmount stops the rename with nothing moved and the slug unchanged', async () => {
  const app = mkApp('rn-e', 49);
  fake.impl.beforeAppRename = () => { throw new AppError('rn-e production: the disk image is in use', 409, 'DISK_BUSY'); };
  await assert.rejects(renameApp({ app, newSlug: 'rn-f', user: admin }), (e) => e.status === 409 && e.code === 'DISK_BUSY' && /before anything moved/.test(e.message));
  assert.equal(db.prepare('SELECT slug, slug_aliases FROM apps WHERE id = ?').get(app.id).slug, 'rn-e');
  assert.equal(db.prepare('SELECT COUNT(*) n FROM app_slug_renames WHERE app_id = ?').get(app.id).n, 0);
  assert.equal(existsSync(join(process.env.DATA_DIR, 'apps', 'rn-e', 'production', 'shared', 'data', 'keep.txt')), true);
  assert.equal(existsSync(join(process.env.DATA_DIR, 'apps', 'rn-f')), false);
  assert.equal(names().includes('onAppRenamed'), false);
});

test('rename: an env whose image was not re-pointed is in the response as disk_errors and in an audit row; the rename stands', async () => {
  const app = mkApp('rn-c', 46);
  fake.impl.onAppRenamed = () => ({ renamed: [], failed: ['production'] });
  const r = await renameApp({ app, newSlug: 'rn-d', user: admin });
  assert.equal(r.new_slug, 'rn-d');
  assert.deepEqual(r.disk_errors, ['production']);
  assert.equal(db.prepare('SELECT slug FROM apps WHERE id = ?').get(app.id).slug, 'rn-d');
  const row = db.prepare("SELECT user_id, detail FROM audit_log WHERE app_id = ? AND action = 'app-disk-rename-failed'").get(app.id);
  assert.ok(row, 'no audit row');
  assert.equal(row.user_id, admin.id);
  assert.deepEqual(JSON.parse(row.detail), { old_slug: 'rn-c', new_slug: 'rn-d', envs: ['production'] });
});

test('delete: the images are released after the containers stop and before images, rows or the directory go', async () => {
  const app = mkApp('dl-a', 47);
  const seen = {};
  const before = dockerCalls().length;
  fake.impl.onAppDeleted = (a) => {
    const calls = dockerCalls().slice(before);
    seen.id = a.id;
    seen.stopped = calls.some((l) => l.startsWith('stop appcrane-dl-a-production')) && calls.some((l) => l.startsWith('stop appcrane-dl-a-sandbox'));
    seen.imagesKept = !calls.some((l) => /^(rmi|image rm|volume rm) /.test(l));
    seen.row = !!db.prepare('SELECT 1 FROM apps WHERE id = ?').get(app.id);
    seen.dir = existsSync(join(process.env.DATA_DIR, 'apps', 'dl-a', 'production', 'shared', 'data', 'keep.txt'));
  };
  const r = await deleteApp(app);
  assert.deepEqual(seen, { id: app.id, stopped: true, imagesKept: true, row: true, dir: true });
  assert.equal(existsSync(join(process.env.DATA_DIR, 'apps', 'dl-a')), false, 'the directory was moved to the trash afterwards');
  assert.ok(r.moved_to_trash.some((t) => t.kind === 'app_dir'));
});

test('delete: a failed release stops the delete with the row and the data in place', async () => {
  const app = mkApp('dl-b', 48);
  fake.impl.onAppDeleted = () => { throw new AppError('dl-b production: copying the data off the image failed', 409, 'DISK_RELEASE_FAILED'); };
  await assert.rejects(deleteApp(app), (e) => e.status === 409 && e.code === 'DISK_RELEASE_FAILED' && /not deleted/.test(e.message));
  assert.ok(db.prepare('SELECT 1 FROM apps WHERE id = ?').get(app.id), 'the app row was deleted');
  assert.equal(existsSync(join(process.env.DATA_DIR, 'apps', 'dl-b', 'production', 'shared', 'data', 'keep.txt')), true);
});

test('deploy: a revert the disk refuses does not say "Previous version restored."', () => {
  const src = readFileSync(new URL('../server/services/deployer.js', import.meta.url), 'utf8');
  const fn = src.slice(src.indexOf('export async function deployApp('));
  const revertAt = fn.indexOf('dockerStart({ slug: app.slug, env, image: prevImage');
  const block = fn.slice(revertAt, fn.indexOf('throw new Error(', revertAt));
  assert.match(block, /\.catch\(\(e\) => \{ if \(\/\^DISK_\/\.test\(e\?\.code \|\| ''\)\) revertRefused = e; \}\)/);
  assert.match(block, /const restoreNote = revertRefused\s*\? `The previous version was NOT restored: \$\{revertRefused\.message\}`\s*: prevImage\s*\? 'Previous version restored\.'/);
});
