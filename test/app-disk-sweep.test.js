import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// The 5-minute disk sweep (services/appDisk/sweep.js) against a fake helper,
// du and docker: soft limit and nearly-full image warn (audit + mail, once a
// day), a writable layer over its soft limit warns, one over its hard limit is
// stopped by container id unless the env is busy, only app containers count,
// an image that is not mounted alerts, a layer over its hard limit on a busy
// env alerts and is left for the next sweep, and the health checker does not
// restart an env the sweep stopped.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-disk-sweep-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'b'.repeat(64);
process.env.LOG_LEVEL = 'error';

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const disk = await import('../server/services/appDisk/index.js');
const sweep = await import('../server/services/appDisk/sweep.js');
const { _setDiskDepsForTests } = await import('../server/services/appDisk/deps.js');
const { DISK_HELPER } = await import('../server/services/appDisk/helper.js');
const hc = await import('../server/services/healthChecker.js');
after(() => { hc.stopHealthChecker(); _setDiskDepsForTests(null); rmSync(ROOT, { recursive: true, force: true }); });

const MiB = 1024 * 1024;
const GB = 1e9;
let slot = 700;
const mkApp = (slug) => {
  const id = Number(db.prepare('INSERT INTO apps (name, slug, slot, source_type, image_ref) VALUES (?, ?, ?, ?, ?)').run(slug, slug, slot++, 'image', 'nginx:1').lastInsertRowid);
  for (const env of ['production', 'sandbox']) mkdirSync(join(ROOT, 'apps', slug, env, 'shared', 'data'), { recursive: true });
  return { id, slug, name: slug };
};

const img = mkApp('sw-img');
const plain = mkApp('sw-plain');
const lsoft = mkApp('sw-lsoft');
const lhard = mkApp('sw-lhard');
const lbusy = mkApp('sw-lbusy');
const small = mkApp('sw-small');
const unmounted = mkApp('sw-unmounted');
db.prepare("INSERT INTO app_disk_limits (app_id, env, state, image_mb, soft_mb, hard_mb) VALUES (?, 'production', 'active', 1000, 500, 1000)").run(img.id);
db.prepare("INSERT INTO app_disk_limits (app_id, env, state, image_mb, soft_mb, hard_mb) VALUES (?, 'production', 'active', 64, 60, 64)").run(small.id);
db.prepare("INSERT INTO app_disk_limits (app_id, env, state, image_mb) VALUES (?, 'sandbox', 'active', 1000)").run(unmounted.id);
// ext4 overhead: a 64 MB image file holds a 56 MB filesystem, so its used bytes
// never reach 95% of the file size; 95% of used + avail is the line.
const STATUS = {
  'sw-img': { image: true, mounted: true, unit: true, image_bytes: 1000 * MiB, fs_bytes: 1000 * MiB, used_bytes: 960 * MiB, avail_bytes: 40 * MiB },
  'sw-small': { image: true, mounted: true, unit: true, image_bytes: 64 * MiB, fs_bytes: 56 * MiB, used_bytes: 54 * MiB, avail_bytes: 2 * MiB },
  'sw-unmounted': { image: true, mounted: false, unit: true, image_bytes: 1000 * MiB, fs_bytes: null, used_bytes: null, avail_bytes: null },
};

const du = { [join(ROOT, 'apps', 'sw-plain', 'production', 'shared')]: 3000 * 1024 };
const ps = [
  ['aaa111', 'appcrane-sw-lsoft-production', '2.5GB (virtual 3GB)'],
  ['bbb222', 'appcrane-sw-lhard-sandbox', '9.1GB (virtual 9.5GB)'],
  ['ccc333', 'appcrane-sw-lbusy-production', '9.1GB (virtual 9.5GB)'],
  ['ddd444', 'appcrane-postgres', '50GB (virtual 51GB)'],
  ['eee555', 'appcrane-sw-ghost-production', '50GB (virtual 51GB)'],
  ['fff666', 'appcrane-sw-img-production', '0B (virtual 200MB)'],
];
let calls = [];
let notes = [];
let containerId = 'bbb222fullid';
_setDiskDepsForTests({
  platform: 'linux', uid: 0, exists: (p) => p === DISK_HELPER,
  busy: async (_db, app) => (app.slug === 'sw-lbusy' ? 'a deploy is in progress' : null),
  recreating: async () => false,
  notify: async (app, env, kind, d) => { notes.push({ slug: app.slug, env, kind, d }); },
  run: async (cmd, args) => {
    calls.push(`${cmd === DISK_HELPER ? 'helper' : cmd} ${args.join(' ')}`);
    const ok = (stdout = '') => ({ code: 0, stdout, stderr: '', missing: false, error: null });
    if (cmd === 'du') return ok(`${du[args[1]] ?? 4}\t${args[1]}\n`);
    if (cmd === DISK_HELPER) return ok(JSON.stringify(STATUS[args[1]]));
    if (cmd === 'docker' && args[0] === 'ps') return ok(ps.map((r) => r.join('\t')).join('\n') + '\n');
    if (cmd === 'docker' && args[0] === 'stop') return ok(args[1]);
    if (cmd === 'docker' && args[0] === 'inspect') return ok(`${containerId}\n`);
    return { code: 1, stdout: '', stderr: 'unexpected', missing: false, error: null };
  },
});

const audits = () => db.prepare("SELECT a.action, x.slug, a.detail FROM audit_log a JOIN apps x ON x.id = a.app_id WHERE a.action LIKE 'disk-%' ORDER BY a.id").all()
  .map((r) => [r.action, r.slug, JSON.parse(r.detail).env]);

test('docker sizes parse in decimal units; only rows with a size count', () => {
  assert.equal(sweep.parseDockerSize('2.19GB (virtual 3.1GB)'), 2.19 * GB);
  assert.equal(sweep.parseDockerSize('12.3kB'), 12300);
  assert.equal(sweep.parseDockerSize('0B (virtual 1GB)'), 0);
  assert.equal(sweep.parseDockerSize('n/a'), null);
  assert.deepEqual([...sweep.parsePsSizes('a1\tn1\t1MB\nbad\n')], [['n1', { id: 'a1', bytes: 1e6 }]]);
});

test('one sweep: soft limit, nearly-full image (by filesystem size), not mounted, layer soft warn; layer hard stops by id; a busy env is warned, not stopped; non-app containers are left alone', async () => {
  await disk.runDiskSweep();
  assert.deepEqual(audits(), [
    ['disk-soft-limit', 'sw-img', 'production'],
    ['disk-hard-limit-near', 'sw-img', 'production'],
    ['disk-soft-limit', 'sw-plain', 'production'],
    ['disk-layer-soft-limit', 'sw-lsoft', 'production'],
    ['disk-layer-hard-limit-stop', 'sw-lhard', 'sandbox'],
    ['disk-layer-hard-limit', 'sw-lbusy', 'production'],
    ['disk-hard-limit-near', 'sw-small', 'production'],
    ['disk-not-mounted', 'sw-unmounted', 'sandbox'],
  ]);
  const busy = notes.find((n) => n.slug === 'sw-lbusy');
  assert.deepEqual([busy.kind, busy.d.stopped, busy.d.not_stopped_because], ['disk-layer-hard-limit', false, 'a deploy is in progress']);
  const near = notes.find((n) => n.slug === 'sw-small');
  assert.deepEqual([near.d.used_bytes, near.d.fs_bytes, near.d.avail_bytes], [54 * MiB, 56 * MiB, 2 * MiB]);
  assert.deepEqual(calls.filter((c) => c.startsWith('docker stop')), ['docker stop bbb222'], 'stopped the wrong containers');
  assert.equal(calls.filter((c) => c.startsWith('docker ps')).length, 1, 'one docker ps per sweep');
  assert.ok(!calls.some((c) => c === `du -sk ${join(ROOT, 'apps', 'sw-img', 'production', 'shared')}`), 'an env on an image was walked with du');
  assert.ok(calls.includes('helper status sw-img production'));

  const soft = notes.find((n) => n.slug === 'sw-plain');
  assert.deepEqual([soft.d.used_bytes, soft.d.soft_bytes, soft.d.enforced], [3000 * 1024 * 1024, 2048 * MiB, false]);
  assert.equal(notes.find((n) => n.slug === 'sw-img' && n.kind === 'disk-soft-limit').d.enforced, true);
  assert.equal(notes.length, 8);
  const sev = db.prepare("SELECT DISTINCT e.severity FROM events e JOIN audit_log a ON e.ref_table = 'audit_log' AND e.ref_id = a.id WHERE a.action LIKE 'disk-%'").all().map((r) => r.severity);
  assert.deepEqual(sev, ['warning'], 'the disk alerts are not warnings in the event feed');
  const state = await disk.diskState(lsoft, 'production');
  assert.equal(state.layer_bytes, 2.5 * GB);
});

test('a second sweep inside the cooldown re-alerts nothing', async () => {
  notes = [];
  const before = audits().length;
  ps.splice(1, 1);
  await disk.runDiskSweep();
  assert.equal(audits().length, before);
  assert.deepEqual(notes, []);
});

test('the health checker does not restart an env the sweep stopped, until a new container replaces it', async () => {
  const config = { app_id: lhard.id, env: 'sandbox', slug: 'sw-lhard' };
  const held = await hc.autoRestart(config, { newFails: 3 });
  assert.equal(held.outcome, 'held');
  assert.match(held.reason, /writable-layer hard limit/);
  containerId = 'zzz999';
  assert.equal(await disk.restartHoldReason(lhard.id, 'sandbox', 'sw-lhard'), null, 'a recreated container is still held');
});

test('an image that is not mounted while a disk operation holds the env (a release, a rename) is not alerted; once the lock is gone it is', async () => {
  const held = mkApp('sw-held');
  db.prepare("INSERT INTO app_disk_limits (app_id, env, state, image_mb) VALUES (?, 'production', 'active', 1000)").run(held.id);
  STATUS['sw-held'] = { image: true, mounted: false, unit: true, image_bytes: 1000 * MiB, fs_bytes: null, used_bytes: null, avail_bytes: null };
  const cache = await import('../server/services/appDisk/cache.js');
  notes = [];
  const release = cache.takeLock(held.id, 'production', 'release');
  await disk.runDiskSweep();
  release();
  assert.deepEqual(notes.filter((n) => n.slug === 'sw-held'), [], 'alerted during a release');
  await disk.runDiskSweep();
  assert.deepEqual(notes.filter((n) => n.slug === 'sw-held').map((n) => n.kind), ['disk-not-mounted']);
});

test('the 24 h peak: kept when a later reading is lower, in the soft-limit mail, read back by a fresh process, replaced once 24 h old', async () => {
  const pk = mkApp('sw-peak');
  const dir = join(ROOT, 'apps', 'sw-peak', 'production', 'shared');
  const peakRow = () => db.prepare("SELECT * FROM app_disk_peaks WHERE app_id = ? AND env = 'production'").get(pk.id);
  du[dir] = 3000 * 1024;
  notes = [];
  await disk.runDiskSweep();
  const first = peakRow();
  assert.equal(first.peak_used_bytes, 3000 * MiB);
  const mail = notes.find((n) => n.slug === 'sw-peak' && n.kind === 'disk-soft-limit');
  assert.deepEqual([mail.d.peak_used_bytes, mail.d.peak_used_at], [3000 * MiB, new Date(first.peak_used_at).toISOString()]);

  du[dir] = 12;
  await new Promise((r) => setTimeout(r, 5));
  await disk.runDiskSweep();
  const second = peakRow();
  assert.deepEqual([second.peak_used_bytes, second.peak_used_at], [3000 * MiB, first.peak_used_at], 'a lower reading replaced the peak');
  assert.ok(second.measured_at > first.measured_at, 'measured_at did not move');
  const st = await disk.diskState(pk, 'production');
  assert.deepEqual([st.used_bytes, st.peak_used_bytes, st.measured_at], [12 * 1024, 3000 * MiB, new Date(second.measured_at).toISOString()]);

  // A restart: a new process, fresh module state, the same database.
  const { execFileSync } = await import('node:child_process');
  const out = execFileSync(process.execPath, ['--input-type=module', '-e', `
    const { initDb } = await import(${JSON.stringify(new URL('../server/db.js', import.meta.url).href)});
    initDb();
    const { diskState } = await import(${JSON.stringify(new URL('../server/services/appDisk/index.js', import.meta.url).href)});
    const s = await diskState({ id: ${pk.id}, slug: 'sw-peak', name: 'sw-peak' }, 'production');
    process.stdout.write(JSON.stringify([s.used_bytes, s.peak_used_bytes, s.peak_used_at]));
  `], { env: { ...process.env }, stdio: ['ignore', 'pipe', 'inherit'] }).toString();
  assert.deepEqual(JSON.parse(out), [null, 3000 * MiB, new Date(first.peak_used_at).toISOString()]);

  db.prepare("UPDATE app_disk_peaks SET peak_used_at = ? WHERE app_id = ? AND env = 'production'").run(Date.now() - 24 * 3600_000 - 1000, pk.id);
  await disk.runDiskSweep();
  const third = peakRow();
  assert.deepEqual([third.peak_used_bytes, third.peak_used_at], [12 * 1024, third.measured_at], 'a peak older than 24 h was kept');
});

test('an image larger than recorded (AppCrane stopped between a grow and its database write) raises the hard limit to the image; a half-failed grow does not', async () => {
  const grown = mkApp('sw-grown');
  const half = mkApp('sw-half');
  for (const a of [grown, half]) db.prepare("INSERT INTO app_disk_limits (app_id, env, state, image_mb) VALUES (?, 'production', 'active', 5120)").run(a.id);
  STATUS['sw-grown'] = { image: true, mounted: true, unit: true, image_bytes: 8000 * MiB, fs_bytes: 7600 * MiB, used_bytes: 5900 * MiB, avail_bytes: 1700 * MiB };
  STATUS['sw-half'] = { image: true, mounted: true, unit: true, image_bytes: 8000 * MiB, fs_bytes: 4900 * MiB, used_bytes: 100 * MiB, avail_bytes: 4800 * MiB };
  notes = [];
  await disk.runDiskSweep();
  const row = (a) => Object.values(db.prepare("SELECT image_mb, hard_mb FROM app_disk_limits WHERE app_id = ? AND env = 'production'").get(a.id));
  assert.deepEqual(row(grown), [8000, 8000]);
  assert.deepEqual(row(half), [5120, null], 'a longer file around an unchanged filesystem is not a larger limit');
  assert.equal(notes.find((n) => n.slug === 'sw-grown' && n.kind === 'disk-soft-limit').d.hard_bytes, 8000 * MiB, 'the mail names the real limit');
});
