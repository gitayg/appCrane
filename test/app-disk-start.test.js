import { test, beforeEach, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// services/appDisk lifecycle exports, against a fake root helper: a start onto
// an unmounted image is refused (after one mount attempt), a brand-new env is
// put on an image before its first deploy and an env that has had one never
// is, rename unmounts before the move and re-points + mounts after, delete
// copies the data out (release) and refuses the delete when that fails, and
// one disk operation runs at a time per env.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-disk-start-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'a'.repeat(64);
process.env.LOG_LEVEL = 'error';

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const disk = await import('../server/services/appDisk/index.js');
const { _setDiskDepsForTests } = await import('../server/services/appDisk/deps.js');
const { DISK_HELPER } = await import('../server/services/appDisk/helper.js');
const cache = await import('../server/services/appDisk/cache.js');
after(() => { _setDiskDepsForTests(null); rmSync(ROOT, { recursive: true, force: true }); });

let calls = [];
let status = {};
let fail = {};
let oldCopyFiles = false;
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '', missing: false, error: null });
function fake(platform = 'linux') {
  _setDiskDepsForTests({
    platform, uid: 0, exists: (p) => p === DISK_HELPER,
    run: async (cmd, args) => {
      if (cmd !== DISK_HELPER) return { code: 1, stdout: '', stderr: 'unexpected', missing: false, error: null };
      calls.push(args.join(' '));
      const [op, slug, env] = args;
      if (fail[op]) return { code: fail[op].code ?? 1, stdout: '', stderr: fail[op].msg, missing: false, error: null };
      if (op === 'status') return ok(JSON.stringify(status[`${slug}-${env}`] || { image: false, mounted: false, image_bytes: null, fs_bytes: null, used_bytes: null, avail_bytes: null, unit: false, attached: false }));
      if (op === 'mount') { status[`${slug}-${env}`] = { ...status[`${slug}-${env}`], mounted: true }; return ok(); }
      if (op === 'convert') {
        const old = `${ROOT}/apps/${slug}/${env}/shared.pre-disk-20261127T000000`;
        mkdirSync(join(old, 'data', 'empty-dir'), { recursive: true });
        if (oldCopyFiles) writeFileSync(join(old, 'data', 'app.db'), 'x');
        return ok(JSON.stringify({ old_copy: old }));
      }
      return ok();
    },
  });
}

let slot = 600;
const mkApp = (slug) => ({ id: Number(db.prepare('INSERT INTO apps (name, slug, slot, source_type, image_ref) VALUES (?, ?, ?, ?, ?)').run(slug, slug, slot++, 'image', 'nginx:1').lastInsertRowid), slug, name: slug });
const row = (app, env) => db.prepare('SELECT * FROM app_disk_limits WHERE app_id = ? AND env = ?').get(app.id, env);
const setRow = (app, env, state) => db.prepare("INSERT OR REPLACE INTO app_disk_limits (app_id, env, state, image_mb) VALUES (?, ?, ?, 1024)").run(app.id, env, state);

beforeEach(() => { calls = []; status = {}; fail = {}; oldCopyFiles = false; cache._resetCacheForTests(); fake(); db.prepare("DELETE FROM settings WHERE key = 'app_disk_auto_new'").run(); });

test('a start on an env with no image is a no-op and never calls the helper', async () => {
  const app = mkApp('st-none');
  await disk.assertDiskReadyForStart(app, 'production');
  assert.deepEqual(calls, []);
});

test('an active image that is mounted lets the start through; one that is not is mounted once first', async () => {
  const app = mkApp('st-active');
  setRow(app, 'production', 'active');
  status['st-active-production'] = { image: true, mounted: true, unit: true, image_bytes: 1, fs_bytes: 1, used_bytes: 0, avail_bytes: 1 };
  await disk.assertDiskReadyForStart(app, 'production');
  assert.deepEqual(calls, ['status st-active production']);

  calls = [];
  status['st-active-production'].mounted = false;
  await disk.assertDiskReadyForStart(app, 'production');
  assert.deepEqual(calls, ['status st-active production', 'mount st-active production', 'status st-active production']);
});

test('an active image that will not mount refuses the start with 409 DISK_NOT_MOUNTED', async () => {
  const app = mkApp('st-nomount');
  setRow(app, 'sandbox', 'active');
  status['st-nomount-sandbox'] = { image: true, mounted: false, unit: true };
  fail.mount = { msg: 'mount: wrong fs type' };
  await assert.rejects(disk.assertDiskReadyForStart(app, 'sandbox'), (e) => e.status === 409 && e.code === 'DISK_NOT_MOUNTED' && /wrong fs type/.test(e.message));
  assert.deepEqual(calls, ['status st-nomount sandbox', 'mount st-nomount sandbox', 'status st-nomount sandbox']);
});

test('an active image on a host without the helper refuses the start; a converting env refuses too', async () => {
  const app = mkApp('st-nohelper');
  setRow(app, 'production', 'active');
  fake('darwin');
  await assert.rejects(disk.assertDiskReadyForStart(app, 'production'), (e) => e.code === 'DISK_NOT_MOUNTED');
  fake();
  setRow(app, 'production', 'converting');
  cache.takeLock(app.id, 'production', 'convert');
  await assert.rejects(disk.assertDiskReadyForStart(app, 'production'), (e) => e.status === 409 && e.code === 'DISK_CONVERTING');
  assert.deepEqual(calls, []);
});

test('a convert interrupted by a restart is settled from the helper status, at a start and at boot', async () => {
  const app = mkApp('st-stale');
  setRow(app, 'production', 'converting');
  status['st-stale-production'] = { image: true, mounted: true, unit: true, image_bytes: 2048 * 1024 * 1024, fs_bytes: 2000 * 1024 * 1024 };
  await disk.assertDiskReadyForStart(app, 'production');
  assert.deepEqual([row(app, 'production').state, row(app, 'production').image_mb, row(app, 'production').hard_mb], ['active', 2048, 2048]);
  setRow(app, 'sandbox', 'converting');
  await disk.assertDiskReadyForStart(app, 'sandbox');
  assert.equal(row(app, 'sandbox').state, 'failed');

  const boot = mkApp('st-boot');
  setRow(boot, 'production', 'converting');
  setRow(boot, 'sandbox', 'converting');
  cache.takeLock(boot.id, 'sandbox', 'convert');
  status['st-boot-production'] = { image: true, mounted: true, unit: true, image_bytes: 1024 * 1024 * 1024 };
  await disk.settleStaleConverts();
  assert.equal(row(boot, 'production').state, 'active');
  assert.equal(row(boot, 'sandbox').state, 'converting', 'a convert running in this process was settled under it');
});

test('a brand-new env is put on an image of the hard default before its first deploy, and the empty old copy dropped', async () => {
  const app = mkApp('st-new');
  db.prepare("INSERT INTO deployments (app_id, env, status) VALUES (?, 'sandbox', 'building')").run(app.id);
  db.prepare("INSERT INTO deployments (app_id, env, status) VALUES (?, 'sandbox', 'failed')").run(app.id);
  await disk.ensureDiskForFirstDeploy(app, 'sandbox');
  assert.deepEqual(calls, ['convert st-new sandbox 5120', 'drop-old-copy st-new sandbox']);
  const r = row(app, 'sandbox');
  assert.deepEqual([r.state, r.image_mb, r.hard_mb, r.old_copy], ['active', 5120, 5120, null]);
});

test('a first-deploy convert keeps a pre-disk copy that holds files, and records it', async () => {
  const app = mkApp('st-keep');
  oldCopyFiles = true;
  await disk.ensureDiskForFirstDeploy(app, 'production');
  assert.deepEqual(calls, ['convert st-keep production 5120']);
  assert.match(row(app, 'production').old_copy, /shared\.pre-disk-/);
});

test('an env that has had a deployment is never converted automatically; nor with the setting off or no helper', async () => {
  const had = mkApp('st-had');
  db.prepare("INSERT INTO deployments (app_id, env, status) VALUES (?, 'production', 'rolled_back')").run(had.id);
  await disk.ensureDiskForFirstDeploy(had, 'production');
  const off = mkApp('st-off');
  db.prepare("INSERT INTO settings (key, value) VALUES ('app_disk_auto_new', '0')").run();
  await disk.ensureDiskForFirstDeploy(off, 'production');
  db.prepare("DELETE FROM settings WHERE key = 'app_disk_auto_new'").run();
  fake('darwin');
  await disk.ensureDiskForFirstDeploy(off, 'production');
  assert.deepEqual(calls, []);
  assert.equal(row(had, 'production'), undefined);
});

test('a failed automatic convert never fails the deploy: it is logged and the row says failed', async () => {
  const app = mkApp('st-fail');
  fail.convert = { msg: 'mkfs.ext4: no space' };
  await disk.ensureDiskForFirstDeploy(app, 'production');
  assert.equal(row(app, 'production').state, 'failed');
  assert.match(row(app, 'production').last_error, /no space/);
});

test('rename: unmount before the move, re-point and mount after, only for envs on an image; a failed unmount throws', async () => {
  const app = mkApp('st-ren');
  setRow(app, 'production', 'active');
  setRow(app, 'sandbox', 'none');
  await disk.beforeAppRename('st-ren', app.id);
  assert.deepEqual(calls, ['umount st-ren production']);
  calls = [];
  const r = await disk.onAppRenamed('st-ren', 'st-ren2', app.id);
  assert.deepEqual(r, { renamed: ['production'], failed: [] });
  assert.deepEqual(calls, ['rename st-ren st-ren2 production', 'mount st-ren2 production']);

  calls = [];
  fail.mount = { msg: 'mount: no such file' };
  assert.deepEqual((await disk.onAppRenamed('st-ren', 'st-ren2', app.id)).failed, ['production']);
  assert.match(row(app, 'production').last_error, /not mounted/);

  const two = mkApp('st-ren-two');
  setRow(two, 'production', 'active');
  setRow(two, 'sandbox', 'active');
  fail = {};
  let n = 0;
  const realRun = (await import('../server/services/appDisk/deps.js')).deps().run;
  _setDiskDepsForTests({ platform: 'linux', uid: 0, exists: (p) => p === DISK_HELPER,
    run: async (cmd, args) => (args[0] === 'umount' && ++n === 2 ? { code: 3, stdout: '', stderr: 'in use by another mount namespace', missing: false, error: null } : realRun(cmd, args)) });
  calls = [];
  await assert.rejects(disk.beforeAppRename('st-ren-two', two.id), (e) => e.status === 409 && e.code === 'DISK_UMOUNT_FAILED' && /another mount namespace/.test(e.message));
  assert.deepEqual(calls, ['umount st-ren-two production', 'mount st-ren-two production'], 'the env already unmounted was not mounted again');
  assert.equal(cache.lockOf(two.id, 'production'), null, 'the rename lock was not released');
});

test('delete: release copies each image back; a failed release throws 409 DISK_RELEASE_FAILED and keeps the rows', async () => {
  const app = mkApp('st-del');
  setRow(app, 'production', 'active');
  setRow(app, 'sandbox', 'active');
  fail.release = { msg: 'verify failed: 3 files missing' };
  await assert.rejects(disk.onAppDeleted(app), (e) => e.status === 409 && e.code === 'DISK_RELEASE_FAILED' && /3 files missing/.test(e.message));
  assert.deepEqual(calls, ['release st-del production']);
  assert.equal(row(app, 'production').state, 'active');
  fail = {};
  calls = [];
  await disk.onAppDeleted(app);
  assert.deepEqual(calls, ['release st-del production', 'release st-del sandbox']);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM app_disk_limits WHERE app_id = ?').get(app.id).n, 0);

  const nohelper = mkApp('st-del-nh');
  setRow(nohelper, 'production', 'active');
  fake('darwin');
  await assert.rejects(disk.onAppDeleted(nohelper), (e) => e.code === 'DISK_RELEASE_FAILED');
  fake();
  fail.release = { code: 4, msg: 'busy' };
  await assert.rejects(disk.onAppDeleted(nohelper), (e) => e.code === 'DISK_BUSY');
});

test('one disk operation at a time: a held lock refuses delete, rename and a first-deploy convert', async () => {
  const app = mkApp('st-lock');
  setRow(app, 'production', 'active');
  const release = cache.takeLock(app.id, 'production', 'convert');
  await assert.rejects(disk.onAppDeleted(app), (e) => e.status === 409 && e.code === 'DISK_BUSY');
  await assert.rejects(disk.beforeAppRename('st-lock', app.id), (e) => e.code === 'DISK_BUSY');
  const fresh = mkApp('st-lock2');
  cache.takeLock(fresh.id, 'sandbox', 'old-copy');
  await disk.ensureDiskForFirstDeploy(fresh, 'sandbox');
  assert.deepEqual(calls, []);
  release();
  assert.equal(cache.lockOf(app.id, 'sandbox'), null, 'a refused delete left the other env locked');
});

test('settle: a status that errors leaves the row converting and the start refused; no image means failed; an image means active', async () => {
  const app = mkApp('st-settle');
  setRow(app, 'production', 'converting');
  fail.status = { msg: 'sudo: a password is required' };
  await assert.rejects(disk.assertDiskReadyForStart(app, 'production'), (e) => e.status === 409 && e.code === 'DISK_NOT_MOUNTED');
  assert.equal(row(app, 'production').state, 'converting', 'a status error settled the row');
  await disk.settleStaleConverts();
  assert.equal(row(app, 'production').state, 'converting', 'the boot settle marked a row it could not check');
  await assert.rejects(disk.onAppDeleted(app), (e) => e.code === 'DISK_RELEASE_FAILED');
  await assert.rejects(disk.beforeAppRename('st-settle', app.id), (e) => e.code === 'DISK_STATUS_FAILED');
  assert.ok(!calls.some((c) => /^(release|umount|mount) /.test(c)), calls.join(','));
  fail = {};
  status['st-settle-production'] = { image: true, mounted: false, unit: false, image_bytes: 1024 * 1024 * 1024 };
  calls = [];
  await disk.assertDiskReadyForStart(app, 'production');
  assert.deepEqual([row(app, 'production').state, row(app, 'production').image_mb], ['active', 1024], 'an image without its unit was not made active');
  assert.ok(calls.includes('mount st-settle production'), 'the settled image was not mounted before the start');
});

test('a failed row whose image the helper still reports is gated as active: mounted before the start, refused if it will not mount', async () => {
  const app = mkApp('st-failimg');
  setRow(app, 'production', 'failed');
  status['st-failimg-production'] = { image: true, mounted: false, unit: true, image_bytes: 2048 * 1024 * 1024 };
  fail.mount = { msg: 'mount: wrong fs type' };
  await assert.rejects(disk.assertDiskReadyForStart(app, 'production'), (e) => e.status === 409 && e.code === 'DISK_NOT_MOUNTED');
  assert.ok(calls.includes('mount st-failimg production'), calls.join(','));
  assert.deepEqual([row(app, 'production').state, row(app, 'production').image_mb], ['active', 2048]);
  const plain = mkApp('st-failplain');
  setRow(plain, 'production', 'failed');
  calls = [];
  await disk.assertDiskReadyForStart(plain, 'production');
  assert.deepEqual(calls, ['status st-failplain production']);
  assert.equal(row(plain, 'production').state, 'failed');
});

test('a start while a rename or a release holds the env is refused 409 DISK_BUSY without touching the helper; a convert lock lets its own recreate through', async () => {
  const app = mkApp('st-held');
  setRow(app, 'production', 'active');
  status['st-held-production'] = { image: true, mounted: true, unit: true };
  for (const op of ['rename', 'release']) {
    const release = cache.takeLock(app.id, 'production', op);
    await assert.rejects(disk.assertDiskReadyForStart(app, 'production'), (e) => e.status === 409 && e.code === 'DISK_BUSY' && e.message.includes(op));
    release();
  }
  assert.deepEqual(calls, []);
  const release = cache.takeLock(app.id, 'production', 'convert');
  await disk.assertDiskReadyForStart(app, 'production');
  release();
  assert.deepEqual(calls, ['status st-held production']);
});

test('delete of an env whose image was lost: the helper reports lost, the delete goes on, audited disk-image-lost, returned as lost', async () => {
  const app = mkApp('st-lost');
  setRow(app, 'production', 'active');
  setRow(app, 'sandbox', 'active');
  const realRun = (await import('../server/services/appDisk/deps.js')).deps().run;
  _setDiskDepsForTests({ platform: 'linux', uid: 0, exists: (p) => p === DISK_HELPER,
    run: async (cmd, args) => (args[0] === 'release' && args[2] === 'production' ? (calls.push(args.join(' ')), ok('{"lost":true}\n')) : realRun(cmd, args)) });
  const out = await disk.onAppDeleted(app);
  assert.deepEqual(out, { released: ['sandbox'], lost: ['production'] });
  assert.deepEqual(calls, ['release st-lost production', 'release st-lost sandbox']);
  const audits = db.prepare("SELECT id, detail FROM audit_log WHERE app_id = ? AND action = 'disk-image-lost'").all(app.id);
  assert.equal(audits.length, 1);
  assert.equal(JSON.parse(audits[0].detail).env, 'production');
  assert.equal(db.prepare('SELECT COUNT(*) n FROM app_disk_limits WHERE app_id = ?').get(app.id).n, 0);
  const ev = db.prepare("SELECT severity FROM events WHERE ref_table = 'audit_log' AND ref_id = ?").get(audits[0].id);
  assert.equal(ev?.severity, 'warning', 'a lost image is not a warning in the event feed');
});

test('rename: a move that fails after the unmount is undone by cancelAppRename (mount at the old path); onAppRenamed with an unchanged slug only mounts', async () => {
  const app = mkApp('st-cancel');
  setRow(app, 'production', 'active');
  setRow(app, 'sandbox', 'none');
  assert.deepEqual(await disk.beforeAppRename('st-cancel', app.id), { unmounted: ['production'] });
  calls = [];
  assert.deepEqual(await disk.cancelAppRename('st-cancel', app.id), { mounted: ['production'], failed: [] });
  assert.deepEqual(calls, ['mount st-cancel production']);
  calls = [];
  fail.mount = { msg: 'mount: busy' };
  assert.deepEqual((await disk.cancelAppRename('st-cancel', app.id)).failed, ['production']);
  assert.match(row(app, 'production').last_error, /failed rename/);
  fail = {};
  calls = [];
  assert.deepEqual(await disk.onAppRenamed('st-cancel', 'st-cancel', app.id), { renamed: ['production'], failed: [] });
  assert.deepEqual(calls, ['mount st-cancel production']);
  assert.equal(cache.lockOf(app.id, 'production'), null);
});
