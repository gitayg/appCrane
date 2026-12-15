import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { randomBytes } from 'crypto';
import express from 'express';

// getDiskLimits: platform defaults (app_disk_soft_mb, falling back to the old
// app_disk_quota_mb), per-app overrides column by column; the five default
// keys are protected settings (generic writer refuses them, raising a limit
// needs a step-up); the alert mails say the numbers, the limit and what to do.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-disk-limits-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.LOG_LEVEL = 'error';

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { getDiskLimits } = await import('../server/services/appDisk/index.js');
const { diskLimitMail } = await import('../server/services/emailService.js');
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');

const set = (k, v) => db.prepare('INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)').run(k, String(v));
const unset = (k) => db.prepare('DELETE FROM settings WHERE key = ?').run(k);
const APP = Number(db.prepare('INSERT INTO apps (name, slug, slot, source_type, image_ref) VALUES (?, ?, ?, ?, ?)').run('dl', 'dl', 910, 'image', 'nginx:1').lastInsertRowid);

const adminKey = generateApiKey('dhk_t');
const ADMIN = Number(db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES ('dla','dla@t.test','platform_admin',?,1,'human')").run(hashApiKey(adminKey)).lastInsertRowid);
const STALE = randomBytes(24).toString('base64url');
db.prepare(`INSERT INTO identity_sessions (user_id, token_hash, expires_at, created_at) VALUES (?, ?, datetime('now','+1 day'), datetime('now','-60 minutes'))`).run(ADMIN, hashApiKey(STALE));
const api = express();
api.use(express.json());
api.use('/api/settings/protected', (await import('../server/routes/protectedSettings.js')).default);
api.use('/api/settings', (await import('../server/routes/settings.js')).default);
api.use((await import('../server/utils/errors.js')).errorHandler);
const server = await new Promise((res) => { const s = api.listen(0, '127.0.0.1', () => res(s)); });
after(() => { server.closeAllConnections?.(); server.close(); rmSync(ROOT, { recursive: true, force: true }); });
const BASE = `http://127.0.0.1:${server.address().port}`;
const put = async (path, body) => {
  const r = await fetch(`${BASE}${path}`, { method: 'PUT', headers: { Authorization: `Bearer ${STALE}`, 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  return { status: r.status, body: await r.json() };
};

test('defaults: 2048 / 5120 / 2048 / 8192 from the platform', () => {
  assert.deepEqual(getDiskLimits(APP, 'production'), { soft_mb: 2048, hard_mb: 5120, layer_soft_mb: 2048, layer_hard_mb: 8192, source: 'platform' });
});

test('the soft default falls back to app_disk_quota_mb; app_disk_soft_mb wins over it; garbage is ignored', () => {
  set('app_disk_quota_mb', 700);
  assert.equal(getDiskLimits(APP, 'production').soft_mb, 700);
  set('app_disk_soft_mb', 900);
  assert.equal(getDiskLimits(APP, 'production').soft_mb, 900);
  set('app_disk_hard_mb', 'lots');
  assert.equal(getDiskLimits(APP, 'production').hard_mb, 5120);
  for (const k of ['app_disk_quota_mb', 'app_disk_soft_mb', 'app_disk_hard_mb']) unset(k);
});

test('a soft default not below the hard default gives way to 80% of the hard default', () => {
  set('app_disk_quota_mb', 10000);
  assert.deepEqual([getDiskLimits(APP, 'production').soft_mb, getDiskLimits(APP, 'production').hard_mb], [4096, 5120], 'the old quota above the hard default became the soft limit');
  set('app_disk_hard_mb', 20000);
  assert.equal(getDiskLimits(APP, 'production').soft_mb, 10000, 'the old quota below the hard default was not used');
  unset('app_disk_quota_mb');
  set('app_disk_hard_mb', 1000);
  assert.equal(getDiskLimits(APP, 'production').soft_mb, 800);
  unset('app_disk_hard_mb');
  set('app_layer_soft_mb', 9000);
  set('app_layer_hard_mb', 5000);
  assert.deepEqual([getDiskLimits(APP, 'production').layer_soft_mb, getDiskLimits(APP, 'production').layer_hard_mb], [4000, 5000], 'an imported layer soft default above the hard one was used');
  unset('app_layer_soft_mb');
  unset('app_layer_hard_mb');
});

test('a row overrides column by column; NULL means the platform default; the other env is untouched', () => {
  db.prepare("INSERT INTO app_disk_limits (app_id, env, soft_mb, layer_hard_mb) VALUES (?, 'sandbox', 100, 300)").run(APP);
  assert.deepEqual(getDiskLimits(APP, 'sandbox'), { soft_mb: 100, hard_mb: 5120, layer_soft_mb: 2048, layer_hard_mb: 300, source: 'mixed' });
  db.prepare("UPDATE app_disk_limits SET hard_mb = 200, layer_soft_mb = 250 WHERE app_id = ? AND env = 'sandbox'").run(APP);
  assert.equal(getDiskLimits(APP, 'sandbox').source, 'app');
  assert.equal(getDiskLimits(APP, 'production').source, 'platform');
});

test('the default keys are protected: the generic writer refuses them, raising one needs a step-up', async () => {
  for (const k of ['app_disk_soft_mb', 'app_disk_hard_mb', 'app_layer_soft_mb', 'app_layer_hard_mb', 'app_disk_auto_new']) {
    const g = await put(`/api/settings/${k}`, { value: '1' });
    assert.equal(g.status, 409, k);
    assert.equal(g.body.error.route, `PUT /api/settings/protected/${k}`, k);
  }
  const raise = await put('/api/settings/protected/app_disk_hard_mb', { value: 9000 });
  assert.equal(raise.status, 401);
  assert.equal(raise.body.error.code, 'STEP_UP_REQUIRED');
  const lower = await put('/api/settings/protected/app_disk_hard_mb', { value: 4000 });
  assert.equal(lower.status, 200);
  assert.equal(getDiskLimits(APP, 'production').hard_mb, 4000);
  assert.equal((await put('/api/settings/protected/app_disk_auto_new', { value: false })).status, 401, 'turning automatic images off did not ask for a step-up');
  assert.equal((await put('/api/settings/protected/app_disk_hard_mb', { value: 10 })).status, 400, 'an image below 64 MB was accepted');
  unset('app_disk_hard_mb');
});

test('a soft default at or above its hard default is refused 400, checked against the other key', async () => {
  const soft = await put('/api/settings/protected/app_disk_soft_mb', { value: 5120 });
  assert.equal(soft.status, 400, JSON.stringify(soft.body));
  assert.match(soft.body.error.message, /below its hard default \(5120 MB\)/);
  assert.equal((await put('/api/settings/protected/app_disk_soft_mb', { value: 1000 })).status, 200);
  const hard = await put('/api/settings/protected/app_disk_hard_mb', { value: 1000 });
  assert.equal(hard.status, 400, 'a hard default equal to the set soft default was accepted');
  assert.equal((await put('/api/settings/protected/app_disk_hard_mb', { value: 1500 })).status, 200);
  assert.equal((await put('/api/settings/protected/app_layer_hard_mb', { value: 2048 })).status, 400, 'a layer hard default equal to the layer soft default was accepted');
  assert.equal((await put('/api/settings/protected/app_layer_soft_mb', { value: 8192 })).status, 400);
  assert.equal((await put('/api/settings/protected/app_layer_soft_mb', { value: 1024 })).status, 200);
  for (const k of ['app_disk_soft_mb', 'app_disk_hard_mb', 'app_layer_soft_mb']) unset(k);
});

test('the mails name the numbers, the limit and what to do; an unenforced soft limit says so', () => {
  const app = { name: 'Dl', slug: 'dl' };
  const MiB = 1024 * 1024;
  const soft = diskLimitMail(app, 'production', 'disk-soft-limit', { used_bytes: 3000 * MiB, soft_bytes: 2048 * MiB, hard_bytes: 5120 * MiB, enforced: false });
  assert.match(soft.subject, /DISK SOFT LIMIT - dl production \(3000\.0 MB of 2048\.0 MB\)/);
  assert.match(soft.text, /Hard limit: 5120\.0 MB/);
  assert.match(soft.text, /NOT enforced/);
  assert.match(soft.text, /Convert to a disk image/);
  const enf = diskLimitMail(app, 'production', 'disk-soft-limit', { used_bytes: 3000 * MiB, soft_bytes: 2048 * MiB, hard_bytes: 5120 * MiB, enforced: true });
  assert.match(enf.text, /The hard limit is enforced/);
  assert.doesNotMatch(enf.text, /NOT enforced/);
  const near = diskLimitMail(app, 'sandbox', 'disk-hard-limit-near', { used_bytes: 980 * MiB, fs_bytes: 1000 * MiB, avail_bytes: 20 * MiB, hard_bytes: 1000 * MiB });
  assert.match(near.subject, /DISK NEARLY FULL - dl sandbox \(980\.0 MB of 1000\.0 MB\)/);
  assert.match(near.text, /Free: 20\.0 MB/);
  const nm = diskLimitMail(app, 'sandbox', 'disk-not-mounted', { image: true, unit: false, hard_bytes: 1000 * MiB });
  assert.match(nm.subject, /DISK IMAGE NOT MOUNTED - dl sandbox/);
  assert.match(nm.text, /Mount unit present: no/);
  assert.match(nm.text, /refuses to start/);
  const lh = diskLimitMail(app, 'sandbox', 'disk-layer-hard-limit', { layer_bytes: 9e9, layer_soft_bytes: 2048 * MiB, layer_hard_bytes: 8192 * MiB, not_stopped_because: 'a deploy is in progress' });
  assert.match(lh.subject, /CONTAINER LAYER HARD LIMIT - dl sandbox/);
  assert.match(lh.text, /Not stopped because: a deploy is in progress/);
  assert.match(near.text, /no space left on device/);
  const stop = diskLimitMail(app, 'sandbox', 'disk-layer-hard-limit-stop', { layer_bytes: 9e9, layer_soft_bytes: 2048 * MiB, layer_hard_bytes: 8192 * MiB });
  assert.match(stop.subject, /CONTAINER STOPPED \(LAYER HARD LIMIT\) - dl sandbox/);
  assert.match(stop.text, /Restart/);
  const lsoft = diskLimitMail(app, 'sandbox', 'disk-layer-soft-limit', { layer_bytes: 3e9, layer_soft_bytes: 2048 * MiB, layer_hard_bytes: 8192 * MiB });
  assert.match(lsoft.text, /At the hard limit AppCrane stops the container/);
});

test('the soft-limit mail names the 24 h peak and says usage is measured periodically; the subject is unchanged', () => {
  const app = { name: 'Dl', slug: 'dl' };
  const MiB = 1024 * 1024;
  const d = { used_bytes: 3000 * MiB, soft_bytes: 2048 * MiB, hard_bytes: 5120 * MiB, enforced: false, peak_used_bytes: 3649 * MiB, peak_used_at: '2026-12-14T20:27:00.000Z' };
  const m = diskLimitMail(app, 'production', 'disk-soft-limit', d);
  assert.match(m.text, /^Peak in the last 24 h: 3649\.0 MB at 2026-12-14T20:27:00\.000Z$/m);
  assert.match(m.text, /measured every 5 minutes, so a short-lived burst shows in this mail and in the\n24 h peak/);
  assert.equal(m.subject, '[AppCrane] DISK SOFT LIMIT - dl production (3000.0 MB of 2048.0 MB)');
  const none = diskLimitMail(app, 'production', 'disk-soft-limit', { ...d, peak_used_bytes: null, peak_used_at: null });
  assert.doesNotMatch(none.text, /Peak in the last 24 h/);
});
