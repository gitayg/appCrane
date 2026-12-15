import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { randomBytes } from 'crypto';
import express from 'express';

// /api/apps/:slug/disk and /api/platform/app-disks over a real socket, against
// a fake helper and docker: who may read, who may change limits, the limit
// checks (soft below hard, no shrink, not below used, grow when raised), and
// convert / old-copy delete needing a dashboard session, confirm and a step-up,
// audited before and after, stopping and recreating the env around the convert.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-disk-routes-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = 'c'.repeat(64);
process.env.LOG_LEVEL = 'error';

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
const { _setDiskDepsForTests } = await import('../server/services/appDisk/deps.js');
const { DISK_HELPER } = await import('../server/services/appDisk/helper.js');
const routes = await import('../server/routes/appDisk.js');

const MiB = 1024 * 1024;
const user = (name, role) => {
  const key = generateApiKey('dhk_t');
  const id = Number(db.prepare("INSERT INTO users (name,email,role,api_key_hash,active,kind) VALUES (?,?,?,?,1,'human')").run(name, `${name}@t.test`, role, hashApiKey(key)).lastInsertRowid);
  return { id, key };
};
const session = (userId, ageMinutes) => {
  const tok = randomBytes(24).toString('base64url');
  db.prepare(`INSERT INTO identity_sessions (user_id, token_hash, expires_at, created_at)
    VALUES (?, ?, datetime('now','+1 day'), datetime('now', ?))`).run(userId, hashApiKey(tok), `-${ageMinutes} minutes`);
  return tok;
};
const ADMIN = user('dpa', 'platform_admin');
const OWNER = user('downer', 'user');
const MEMBER = user('dmember', 'user');
const OUTSIDER = user('dout', 'user');
const FRESH = session(ADMIN.id, 0);
const STALE = session(ADMIN.id, 60);
const APP = Number(db.prepare('INSERT INTO apps (name, slug, slot, source_type, image_ref) VALUES (?, ?, ?, ?, ?)').run('dr', 'dr', 900, 'image', 'nginx:1').lastInsertRowid);
db.prepare('INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,?)').run(APP, OWNER.id, 'owner');
db.prepare('INSERT INTO app_user_roles (app_id,user_id,app_role) VALUES (?,?,?)').run(APP, MEMBER.id, 'user');

let calls = [];
let used = 100 * MiB;
let running = true;
let convertFails = null;
let recreated = [];
let stopDelay = 0;
let helperExit = {};
_setDiskDepsForTests({
  platform: 'linux', uid: 0, exists: (p) => p === DISK_HELPER,
  busy: async () => null,
  recreating: async () => false,
  recreate: async (opts) => { recreated.push([opts.app.slug, opts.env, opts.actor.id, opts.reason]); },
  run: async (cmd, args) => {
    calls.push(`${cmd === DISK_HELPER ? 'helper' : cmd} ${args.join(' ')}`);
    const ok = (stdout = '') => ({ code: 0, stdout, stderr: '', missing: false, error: null });
    if (cmd === DISK_HELPER) {
      if (helperExit[args[0]]) return { code: helperExit[args[0]], stdout: '', stderr: `${args[0]} refused`, missing: false, error: null };
      if (args[0] === 'status') return ok(JSON.stringify({ image: true, mounted: true, unit: true, attached: true, image_bytes: 5000 * MiB, fs_bytes: used + MiB, used_bytes: used, avail_bytes: MiB }));
      if (args[0] === 'convert') return convertFails ? { code: 3, stdout: '', stderr: convertFails, missing: false, error: null } : ok(JSON.stringify({ old_copy: '/x/shared.pre-disk-1' }));
      return ok();
    }
    if (cmd === 'docker' && args[0] === 'inspect') return ok(running ? 'true\n' : 'false\n');
    if (cmd === 'docker' && args[0] === 'stop') { await new Promise((r) => setTimeout(r, stopDelay)); return ok(); }
    if (cmd === 'docker') return ok();
    return { code: 1, stdout: '', stderr: 'unexpected', missing: false, error: null };
  },
});

const api = express();
api.use(express.json());
api.use('/api/apps', routes.appRouter);
api.use('/api/platform', routes.platformRouter);
api.use((await import('../server/utils/errors.js')).errorHandler);
const server = await new Promise((res) => { const s = api.listen(0, '127.0.0.1', () => res(s)); });
after(() => { _setDiskDepsForTests(null); server.closeAllConnections?.(); server.close(); rmSync(ROOT, { recursive: true, force: true }); });
const BASE = `http://127.0.0.1:${server.address().port}`;

const key = (u) => ({ 'X-API-Key': u.key });
const bearer = (t) => ({ Authorization: `Bearer ${t}` });
const call = async (method, path, headers, body) => {
  const r = await fetch(`${BASE}${path}`, { method, headers: { ...headers, 'Content-Type': 'application/json' }, ...(body !== undefined && { body: JSON.stringify(body) }) });
  return { status: r.status, body: await r.json() };
};
const row = (env) => db.prepare("SELECT * FROM app_disk_limits WHERE app_id = ? AND env = ?").get(APP, env);
const audits = (prefix) => db.prepare('SELECT action, user_id, detail FROM audit_log WHERE action LIKE ? ORDER BY id').all(`${prefix}%`).map((r) => ({ action: r.action, user_id: r.user_id, ...JSON.parse(r.detail) }));

const ENV_VIEW_KEYS = ['limits', 'overrides', 'state', 'enforced', 'reason', 'mounted', 'image_mb', 'fs_bytes', 'used_bytes', 'avail_bytes', 'layer_bytes',
  'measured_at', 'peak_used_bytes', 'peak_used_at', 'peak_layer_bytes', 'peak_layer_at', 'old_copy', 'last_error'];

test('GET /disk: owner and platform admin read both envs in the EnvView shape; a plain member and an outsider are refused', async () => {
  const o = await call('GET', '/api/apps/dr/disk', key(OWNER));
  assert.equal(o.status, 200, JSON.stringify(o.body));
  assert.deepEqual(Object.keys(o.body), ['slug', 'helper_installed', 'defaults', 'envs']);
  assert.deepEqual(o.body.defaults, { soft_mb: 2048, hard_mb: 5120, layer_soft_mb: 2048, layer_hard_mb: 8192, auto_new: true });
  assert.deepEqual(Object.keys(o.body.envs), ['production', 'sandbox']);
  assert.deepEqual(Object.keys(o.body.envs.production), ENV_VIEW_KEYS);
  assert.deepEqual(o.body.envs.production.limits, { soft_mb: 2048, hard_mb: 5120, layer_soft_mb: 2048, layer_hard_mb: 8192 });
  assert.deepEqual(o.body.envs.production.overrides, { soft_mb: null, hard_mb: null, layer_soft_mb: null, layer_hard_mb: null });
  assert.equal(o.body.envs.production.state, 'none');
  assert.equal(o.body.envs.production.enforced, false);
  assert.equal((await call('GET', '/api/apps/dr/disk', key(ADMIN))).status, 200);
  assert.equal((await call('GET', '/api/apps/dr/disk', key(MEMBER))).status, 403);
  assert.equal((await call('GET', '/api/apps/dr/disk', key(OUTSIDER))).status, 403);
});

test('PUT limits: platform admin only; soft must stay below hard; audited with old and new limits', async () => {
  assert.equal((await call('PUT', '/api/apps/dr/disk/production', key(OWNER), { soft_mb: 100 })).status, 403);
  const bad = await call('PUT', '/api/apps/dr/disk/production', key(ADMIN), { soft_mb: 6000 });
  assert.equal(bad.status, 400);
  assert.match(bad.body.error.message, /below the hard limit/);
  assert.equal((await call('PUT', '/api/apps/dr/disk/production', key(ADMIN), { hard_mb: 10 })).status, 400, 'an image below 64 MB was accepted');
  assert.equal((await call('PUT', '/api/apps/dr/disk/production', key(ADMIN), { bogus: 1 })).status, 400);
  assert.equal((await call('PUT', '/api/apps/dr/disk/staging', key(ADMIN), { soft_mb: 1 })).status, 400);
  const okr = await call('PUT', '/api/apps/dr/disk/production', key(ADMIN), { soft_mb: 1000, layer_hard_mb: 4096 });
  assert.equal(okr.status, 200, JSON.stringify(okr.body));
  assert.deepEqual(okr.body.overrides, { soft_mb: 1000, hard_mb: null, layer_soft_mb: null, layer_hard_mb: 4096 });
  assert.deepEqual(okr.body.limits, { soft_mb: 1000, hard_mb: 5120, layer_soft_mb: 2048, layer_hard_mb: 4096 });
  const cleared = await call('PUT', '/api/apps/dr/disk/production', key(ADMIN), { layer_hard_mb: null });
  assert.equal(cleared.body.limits.layer_hard_mb, 8192, 'null did not clear the override');
  assert.equal((await call('PUT', '/api/apps/dr/disk/production', key(ADMIN), { layer_hard_mb: 4096 })).status, 200);
  assert.deepEqual([row('production').soft_mb, row('production').hard_mb, row('production').layer_hard_mb], [1000, null, 4096]);
  const a = audits('app-disk-limits')[0];
  assert.equal(a.user_id, ADMIN.id);
  assert.deepEqual([a.from.soft_mb, a.to.soft_mb, a.to.layer_hard_mb], [2048, 1000, 4096]);
  assert.deepEqual(calls, [], 'a limit change on an env with no image ran the helper');
});

test('convert: API key and stale session refused, confirm required; a fresh session stops, converts, recreates, audits before and after', async () => {
  const P = '/api/apps/dr/disk/sandbox/convert';
  assert.equal((await call('POST', P, key(ADMIN), { confirm: true })).body.error.code, 'SESSION_REQUIRED');
  assert.equal((await call('POST', P, bearer(FRESH), {})).body.error.code, 'CONFIRM_REQUIRED');
  const st = await call('POST', P, bearer(STALE), { confirm: true });
  assert.equal(st.status, 401);
  assert.equal(st.body.error.code, 'STEP_UP_REQUIRED');
  assert.deepEqual(calls, []);

  const r = await call('POST', P, bearer(FRESH), { confirm: true });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.deepEqual(calls, [
    'docker inspect --format {{.State.Running}} appcrane-dr-sandbox',
    'docker stop appcrane-dr-sandbox',
    'helper convert dr sandbox 5120',
    'helper status dr sandbox',
  ]);
  assert.deepEqual(recreated, [['dr', 'sandbox', ADMIN.id, 'disk-convert']]);
  assert.deepEqual([row('sandbox').state, row('sandbox').image_mb, row('sandbox').hard_mb, row('sandbox').old_copy], ['active', 5120, 5120, '/x/shared.pre-disk-1']);
  assert.equal(r.body.limits.hard_mb, 5120);
  assert.equal(r.body.enforced, true);
  assert.deepEqual(audits('app-disk-convert').map((x) => [x.action, x.ok ?? null]), [['app-disk-convert-start', null], ['app-disk-convert', true]]);
  assert.equal((await call('POST', P, bearer(FRESH), { confirm: true })).body.error.code, 'DISK_ALREADY_ACTIVE');
  const own = await call('GET', '/api/apps/dr/disk', key(OWNER));
  assert.equal(own.body.envs.sandbox.old_copy, null, 'an app owner was shown the old copy path');
  const adm = await call('GET', '/api/apps/dr/disk', key(ADMIN));
  assert.equal(adm.body.envs.sandbox.old_copy, '/x/shared.pre-disk-1');
});

test('a hard default raised after the convert does not change the hard limit of an env on an image', async () => {
  db.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('app_disk_hard_mb', '9000')").run();
  const r = await call('GET', '/api/apps/dr/disk', key(ADMIN));
  db.prepare("DELETE FROM settings WHERE key = 'app_disk_hard_mb'").run();
  assert.equal(r.body.envs.sandbox.limits.hard_mb, 5120, 'the shown hard limit followed the default, not the image');
  assert.equal(r.body.envs.production.limits.hard_mb, 9000);
});

test('two converts of one env at once: one runs, the other gets 409 DISK_BUSY and touches nothing', async () => {
  const S = Number(db.prepare('INSERT INTO apps (name, slug, slot, source_type, image_ref) VALUES (?, ?, ?, ?, ?)').run('dz', 'dz', 901, 'image', 'nginx:1').lastInsertRowid);
  calls = [];
  recreated = [];
  stopDelay = 200;
  const P = '/api/apps/dz/disk/production/convert';
  const [a, b] = await Promise.all([call('POST', P, bearer(FRESH), { confirm: true }), call('POST', P, bearer(FRESH), { confirm: true })]);
  stopDelay = 0;
  const codes = [a, b].map((x) => x.status).sort();
  assert.deepEqual(codes, [200, 409], JSON.stringify([a.body, b.body]));
  assert.equal([a, b].find((x) => x.status === 409).body.error.code, 'DISK_BUSY');
  assert.equal(calls.filter((c) => c.startsWith('helper convert')).length, 1, calls.join('\n'));
  assert.equal(calls.filter((c) => c.startsWith('docker stop')).length, 1);
  assert.equal(db.prepare("SELECT state FROM app_disk_limits WHERE app_id = ? AND env = 'production'").get(S).state, 'active');
});

test('a convert of a stopped container leaves it stopped; a busy helper (exit 4) is 409 DISK_BUSY', async () => {
  db.prepare('INSERT INTO apps (name, slug, slot, source_type, image_ref) VALUES (?, ?, ?, ?, ?)').run('dy', 'dy', 902, 'image', 'nginx:1');
  calls = [];
  recreated = [];
  running = false;
  const r = await call('POST', '/api/apps/dy/disk/production/convert', bearer(FRESH), { confirm: true });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.ok(!calls.some((c) => /^docker (stop|start)/.test(c)), calls.join('\n'));
  assert.deepEqual(recreated, [], 'a container that was not running was recreated');
  running = true;
  helperExit.convert = 4;
  const busy = await call('POST', '/api/apps/dy/disk/sandbox/convert', bearer(FRESH), { confirm: true });
  helperExit = {};
  assert.equal(busy.status, 409);
  assert.equal(busy.body.error.code, 'DISK_BUSY');
});

test('a convert the helper refuses restarts the old container and leaves the row failed', async () => {
  calls = [];
  convertFails = 'image smaller than usage plus 10%';
  const r = await call('POST', '/api/apps/dr/disk/production/convert', bearer(FRESH), { confirm: true });
  convertFails = null;
  assert.equal(r.status, 409);
  assert.equal(r.body.error.code, 'DISK_CONVERT_FAILED');
  assert.ok(calls.includes('docker start appcrane-dr-production'), calls.join('\n'));
  assert.equal(row('production').state, 'failed');
  assert.equal(audits('app-disk-convert').pop().ok, false);
});

test('hard limit on an active image: shrink 409, clearing it 400 whatever the default (never a grow), raise grows the image', async () => {
  calls = [];
  const shrink = await call('PUT', '/api/apps/dr/disk/sandbox', key(ADMIN), { soft_mb: 100, hard_mb: 3000 });
  assert.equal(shrink.status, 409);
  assert.equal(shrink.body.error.code, 'DISK_SHRINK_UNSUPPORTED');
  for (const def of ['4000', '9000', null]) {
    if (def) db.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('app_disk_hard_mb', ?)").run(def);
    const cleared = await call('PUT', '/api/apps/dr/disk/sandbox', key(ADMIN), { hard_mb: null });
    db.prepare("DELETE FROM settings WHERE key = 'app_disk_hard_mb'").run();
    assert.equal(cleared.status, 400, `default ${def}: ${JSON.stringify(cleared.body)}`);
    assert.equal(cleared.body.error?.code, 'VALIDATION');
    assert.match(cleared.body.error?.message, /keeps its own hard limit; send a larger number to grow it/);
  }
  assert.ok(!calls.some((c) => c.startsWith('helper grow')), 'clearing the hard limit grew the image');
  assert.deepEqual([row('sandbox').hard_mb, row('sandbox').soft_mb, row('sandbox').image_mb], [5120, null, 5120], 'a refused change was saved');
  helperExit.grow = 4;
  const busy = await call('PUT', '/api/apps/dr/disk/sandbox', key(ADMIN), { hard_mb: 8000 });
  helperExit = {};
  assert.equal(busy.body.error?.code, 'DISK_BUSY');
  assert.equal(row('sandbox').image_mb, 5120);
  const grow = await call('PUT', '/api/apps/dr/disk/sandbox', key(ADMIN), { hard_mb: 8000 });
  assert.equal(grow.status, 200, JSON.stringify(grow.body));
  assert.ok(calls.includes('helper grow dr sandbox 8000'));
  assert.deepEqual([row('sandbox').image_mb, row('sandbox').hard_mb, grow.body.grew_to_mb], [8000, 8000, 8000]);
});

test('old copy delete: session + confirm + step-up, audited, clears the row', async () => {
  const P = '/api/apps/dr/disk/sandbox/old-copy';
  assert.equal((await call('DELETE', P, key(ADMIN), { confirm: true })).status, 403);
  assert.equal((await call('DELETE', P, bearer(STALE), { confirm: true })).status, 401);
  calls = [];
  const r = await call('DELETE', P, bearer(FRESH), { confirm: true });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(calls[0], 'helper drop-old-copy dr sandbox');
  assert.equal(row('sandbox').old_copy, null);
  assert.deepEqual(audits('app-disk-old-copy').map((x) => [x.ok, x.old_copy]), [[true, '/x/shared.pre-disk-1']]);
  assert.equal((await call('DELETE', P, bearer(FRESH), { confirm: true })).status, 404);
});

test('GET /api/platform/app-disks: platform admin only; every env, defaults, committed image bytes and host space', async () => {
  assert.equal((await call('GET', '/api/platform/app-disks', key(OWNER))).status, 403);
  const r = await call('GET', '/api/platform/app-disks', key(ADMIN));
  assert.equal(r.status, 200);
  assert.deepEqual(Object.keys(r.body), ['helper_installed', 'defaults', 'rows', 'host', 'hard_committed_bytes']);
  assert.equal(r.body.helper_installed, true);
  assert.deepEqual(r.body.defaults, { soft_mb: 2048, hard_mb: 5120, layer_soft_mb: 2048, layer_hard_mb: 8192, auto_new: true });
  const dr = r.body.rows.filter((e) => e.slug === 'dr');
  assert.deepEqual(dr.map((e) => [e.env, e.state]), [['production', 'failed'], ['sandbox', 'active']]);
  assert.deepEqual(Object.keys(dr[0]), ['slug', 'name', 'env', 'state', 'limits', 'overrides', 'image_mb', 'used_bytes', 'layer_bytes', 'measured_at', 'last_error', 'old_copy']);
  assert.equal(r.body.hard_committed_bytes, (8000 + 5120 + 5120) * MiB);
  assert.deepEqual(Object.keys(r.body.host), ['free_bytes', 'total_bytes']);
  assert.ok(r.body.host.free_bytes > 0);
});

test('an old soft override at or above a lowered hard default: a PUT of the layer limits goes through, the view reports it in last_error, a PUT of the disk pair is still checked', async () => {
  const id = Number(db.prepare('INSERT INTO apps (name, slug, slot, source_type, image_ref) VALUES (?, ?, ?, ?, ?)').run('dr-inc', 'dr-inc', 957, 'image', 'nginx:1').lastInsertRowid);
  db.prepare("INSERT INTO app_disk_limits (app_id, env, soft_mb) VALUES (?, 'production', 4000)").run(id);
  db.prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('app_disk_hard_mb', '3000')").run();
  try {
    const layer = await call('PUT', '/api/apps/dr-inc/disk/production', key(ADMIN), { layer_soft_mb: 1000 });
    assert.equal(layer.status, 200, JSON.stringify(layer.body));
    assert.match(layer.body.last_error, /the soft limit \(4000 MB\) is not below the hard limit \(3000 MB\)/);
    const view = await call('GET', '/api/apps/dr-inc/disk', key(ADMIN));
    assert.match(view.body.envs.production.last_error, /4000 MB/);
    assert.equal(view.body.envs.sandbox.last_error, null);
    const plat = await call('GET', '/api/platform/app-disks', key(ADMIN));
    assert.match(plat.body.rows.find((r) => r.slug === 'dr-inc' && r.env === 'production').last_error, /4000 MB/);
    const pair = await call('PUT', '/api/apps/dr-inc/disk/production', key(ADMIN), { hard_mb: 3500 });
    assert.equal(pair.status, 400);
    assert.match(pair.body.error.message, /must be below the hard limit/);
    const fixed = await call('PUT', '/api/apps/dr-inc/disk/production', key(ADMIN), { soft_mb: 2000 });
    assert.equal(fixed.status, 200);
    assert.equal(fixed.body.last_error, null);
  } finally {
    db.prepare("DELETE FROM settings WHERE key = 'app_disk_hard_mb'").run();
  }
});

test('an env on an image reports image_mb, and enforced only while the helper says mounted', async () => {
  const v = await call('GET', '/api/apps/dr/disk', key(ADMIN));
  assert.deepEqual([v.body.envs.sandbox.state, v.body.envs.sandbox.image_mb, v.body.envs.sandbox.enforced, v.body.envs.sandbox.mounted], ['active', 8000, true, true]);
  const { diskState } = await import('../server/services/appDisk/index.js');
  assert.equal((await diskState({ id: APP, slug: 'dr' }, 'sandbox')).image_mb, 8000);
  _setDiskDepsForTests({
    platform: 'linux', uid: 0, exists: (p) => p === DISK_HELPER,
    run: async () => ({ code: 0, stdout: JSON.stringify({ image: true, mounted: false, unit: true, attached: false, image_bytes: 8000 * MiB, fs_bytes: 7900 * MiB, used_bytes: null, avail_bytes: null }), stderr: '', missing: false, error: null }),
  });
  const st = await diskState({ id: APP, slug: 'dr' }, 'sandbox');
  assert.deepEqual([st.enforced, st.mounted, st.reason], [false, false, 'the disk image is not mounted']);
});

test('GET /disk returns the 24 h peaks the sweep recorded, null when none or older than 24 h', async () => {
  const { recordMeasurement } = await import('../server/services/appDisk/peaks.js');
  const before = await call('GET', '/api/apps/dr/disk', key(OWNER));
  assert.deepEqual([before.body.envs.production.measured_at, before.body.envs.production.peak_used_bytes, before.body.envs.production.peak_layer_at], [null, null, null]);
  const t0 = Date.now() - 10 * 60_000;
  recordMeasurement(db, APP, 'production', { used_bytes: 3649e6, layer_bytes: 5e6 }, t0);
  recordMeasurement(db, APP, 'production', { used_bytes: 12e3, layer_bytes: 4e6 }, t0 + 5 * 60_000);
  const p = (await call('GET', '/api/apps/dr/disk', key(OWNER))).body.envs.production;
  assert.deepEqual(
    [p.measured_at, p.peak_used_bytes, p.peak_used_at, p.peak_layer_bytes, p.peak_layer_at],
    [new Date(t0 + 5 * 60_000).toISOString(), 3649e6, new Date(t0).toISOString(), 5e6, new Date(t0).toISOString()]);
  db.prepare("UPDATE app_disk_peaks SET peak_used_at = ? WHERE app_id = ? AND env = 'production'").run(Date.now() - 25 * 3600_000, APP);
  const old = (await call('GET', '/api/apps/dr/disk', key(OWNER))).body.envs.production;
  assert.deepEqual([old.peak_used_bytes, old.peak_used_at, old.peak_layer_bytes], [null, null, 5e6], 'a peak older than 24 h was shown');
  db.prepare('DELETE FROM app_disk_peaks WHERE app_id = ?').run(APP);
});
