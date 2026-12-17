import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// Usage-based guaranteed memory (services/memoryGuarantee.js, memoryGuaranteePass.js):
// the p95 of an env's 7 days of samples x 1.25, clamped to [64 MB, half its max], once it
// has 3 days of samples; half its max otherwise; managed databases half their cap. The
// number admission counts is the number the container is started with and updated to.
// Docker is a recording PATH shim (the memory-admission.test.js pattern).

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-mem-guarantee-'));
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.LOG_LEVEL = 'error';

const SHIM_DIR = join(process.env.DATA_DIR, 'bin');
const ARGV_LOG = join(process.env.DATA_DIR, 'docker-argv.log');
const RULES = join(process.env.DATA_DIR, 'docker-rules.json');
mkdirSync(SHIM_DIR, { recursive: true });
writeFileSync(
  join(SHIM_DIR, 'docker'),
  '#!/usr/bin/env node\n' +
  'const { appendFileSync, readFileSync, existsSync } = require("fs");\n' +
  'const argv = process.argv.slice(2);\n' +
  'appendFileSync(process.env.CRANE_TEST_DOCKER_LOG, argv.map(a => a + "\\n").join("") + "\\0");\n' +
  'const rf = process.env.CRANE_TEST_DOCKER_RULES;\n' +
  'const rules = rf && existsSync(rf) ? JSON.parse(readFileSync(rf, "utf8")) : [];\n' +
  'for (const r of rules) {\n' +
  '  if (r.match.every(tok => argv.includes(tok))) {\n' +
  '    process.stdout.write(r.stdout || "");\n' +
  '    process.exit(r.code || 0);\n' +
  '  }\n' +
  '}\n' +
  'process.stdout.write("0123456789abcdef\\n");\n',
  { mode: 0o755 },
);
process.env.CRANE_TEST_DOCKER_LOG = ARGV_LOG;
process.env.CRANE_TEST_DOCKER_RULES = RULES;
process.env.PATH = `${SHIM_DIR}:${process.env.PATH}`;

const MiB = 1024 * 1024;
const DAY = 86_400_000;

const { initDb, getDb } = await import('../server/db.js');
initDb();
const db = getDb();
db.prepare("INSERT INTO settings (key, value) VALUES ('container_runtime_default', 'runc')").run();
const g = await import('../server/services/memoryGuarantee.js');
const pass = await import('../server/services/memoryGuaranteePass.js');
const adm = await import('../server/services/memoryAdmission.js');
const snap = await import('../server/services/dockerSnapshot.js');
const docker = await import('../server/services/docker.js');
const { readFileSync: rf } = await import('fs');

function host({ totalMb = 4096, containers = [] }) {
  const ids = containers.map((_, i) => `id${i}`);
  writeFileSync(RULES, JSON.stringify([
    { match: ['network', 'inspect'], stdout: 'false|172.20.0.0/16\n' },
    { match: ['info', '--format', snap.INFO_FORMAT], stdout: `2\t${totalMb * MiB}\t/var/lib/docker\n` },
    { match: ['ps', '-q'], stdout: ids.join('\n') + (ids.length ? '\n' : '') },
    { match: ['inspect', snap.SNAPSHOT_INSPECT_FORMAT], stdout: containers.map(c => [`/${c.name}`, 'running', 1, '', 0, c.mb * MiB, (c.resMb || 0) * MiB, 0, 0, 0, 0, JSON.stringify(c.labels || {}), ''].join('\t')).join('\n') + '\n' },
    { match: ['stats', '--no-stream'], stdout: '\n' },
  ]));
}
function calls() {
  if (!existsSync(ARGV_LOG)) return [];
  return readFileSync(ARGV_LOG, 'utf8').split('\0').filter(r => r.trim()).map(r => r.split('\n').filter(Boolean));
}
function setSetting(key, value) {
  db.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(key, value);
}

let slot = 600;
function makeApp(slug, ramMb = 1024) {
  const id = db.prepare('INSERT INTO apps (name, slug, slot, source_type, image_ref, resource_limits) VALUES (?, ?, ?, ?, ?, ?)')
    .run(slug, slug, slot++, 'image', 'nginx:1', JSON.stringify({ max_ram_mb: ramMb, max_cpu_percent: 50 })).lastInsertRowid;
  return db.prepare('SELECT * FROM apps WHERE id = ?').get(id);
}
const sqlTime = (ms) => new Date(ms).toISOString().slice(0, 19).replace('T', ' ');
/** 20 samples on each of `days` distinct UTC days (yesterday and back), value from fn(i). */
function samples(appId, env, days, fn) {
  const ins = db.prepare('INSERT INTO metrics_history (app_id, env, cpu_percent, mem_mb, recorded_at) VALUES (?, ?, 0, ?, ?)');
  const midnight = Math.floor(Date.now() / DAY) * DAY;
  let i = 0;
  for (let d = 1; d <= days; d++) for (let h = 0; h < 20; h++) ins.run(appId, env, fn(i++), sqlTime(midnight - d * DAY + h * 3600_000));
}

beforeEach(() => {
  adm._resetMemoryAdmissionForTests();
  if (existsSync(ARGV_LOG)) rmSync(ARGV_LOG);
  setSetting(adm.MODE_KEY, 'refuse');
  setSetting(adm.RESERVE_KEY, '0');
  db.prepare("DELETE FROM settings WHERE key = ?").run(g.USAGE_GUARANTEE_KEY);
});

// ---------------------------------------------------------------- the rule

test('p95 is the nearest-rank 95th percentile', () => {
  assert.equal(g.p95(Array.from({ length: 100 }, (_, i) => i + 1)), 95);
  assert.equal(g.p95([10, 500, 20]), 500, 'three values: the top one');
  assert.equal(g.p95([7]), 7);
  assert.equal(g.p95([]), null);
});

test('clamp: p95 x 1.25 rounded up, at least 64 MB, at most half the max', () => {
  assert.equal(g.clampGuarantee(100, 1024), 125);
  assert.equal(g.clampGuarantee(100.1, 1024), 126, 'rounded up');
  assert.equal(g.clampGuarantee(10, 1024), 64, 'floor');
  assert.equal(g.clampGuarantee(1000, 1024), 512, 'never above half the max');
  assert.equal(g.clampGuarantee(10, 100), 50, 'half the max wins when it is below the floor');
});

test('fewer than 3 days of samples keeps half the max; 3 days uses the usage', () => {
  const two = [{ mb: 100, day: '2026-12-14' }, { mb: 100, day: '2026-12-15' }];
  assert.deepEqual(g.guaranteeFromSamples(two, 1024), { mb: 512, source: 'half', p95Mb: 100, sampleDays: 2 });
  const three = [...two, { mb: 100, day: '2026-12-16' }];
  assert.deepEqual(g.guaranteeFromSamples(three, 1024), { mb: 125, source: 'usage', p95Mb: 100, sampleDays: 3 });
  assert.deepEqual(g.guaranteeFromSamples([], 1024), { mb: 512, source: 'half', p95Mb: null, sampleDays: 0 });
});

test('production and sandbox follow the same rule from their own samples; samples older than 7 days do not count', () => {
  const a = makeApp('gsame', 1024);
  samples(a.id, 'production', 4, (i) => (i % 10 === 0 ? 300 : 200));
  samples(a.id, 'sandbox', 4, (i) => (i % 10 === 0 ? 300 : 200));
  const prod = g.appGuarantee(db, { appId: a.id, env: 'production', maxMb: 1024 });
  const sand = g.appGuarantee(db, { appId: a.id, env: 'sandbox', maxMb: 1024 });
  assert.deepEqual(prod, sand, 'same samples, same rule, same answer');
  assert.equal(prod.source, 'usage');
  assert.equal(prod.p95Mb, 300);
  assert.equal(prod.mb, 375);

  const old = makeApp('gold', 1024);
  const ins = db.prepare("INSERT INTO metrics_history (app_id, env, mem_mb, recorded_at) VALUES (?, 'sandbox', 100, ?)");
  for (const d of [8, 9, 10]) ins.run(old.id, sqlTime(Date.now() - d * DAY));
  ins.run(old.id, sqlTime(Date.now() - 60_000));
  assert.equal(g.appGuarantee(db, { appId: old.id, env: 'sandbox', maxMb: 1024 }).source, 'half', '3 days only counting samples older than 7 days');
});

test('the setting off keeps half the max', () => {
  const a = makeApp('goff', 1024);
  samples(a.id, 'production', 4, () => 100);
  assert.equal(g.appGuarantee(db, { appId: a.id, env: 'production', maxMb: 1024 }).mb, 125);
  setSetting(g.USAGE_GUARANTEE_KEY, 'off');
  assert.equal(g.appGuarantee(db, { appId: a.id, env: 'production', maxMb: 1024 }).mb, 512);
  assert.equal(adm.getAdmissionSettings(db).usageGuarantee, false);
});

// ---------------------------------------------------------------- start and admission

test('admission counts the computed guarantee, and startApp runs the container with that same figure', async () => {
  const a = makeApp('gstart', 1024);
  samples(a.id, 'sandbox', 5, () => 160);
  // 4096 capacity, 3800 committed: 296 free. Half the max (512) would not fit; the 200 MB guarantee does.
  host({ containers: [{ name: 'appcrane-other-production', labels: { slug: 'other', env: 'production' }, mb: 3800 }] });
  const r = await adm.admitContainer({ name: 'appcrane-gstart-sandbox', memoryMb: 1024, kind: 'app', slug: 'gstart', env: 'sandbox', appId: a.id, notify: async () => {} });
  assert.equal(r.verdict.newBytes, 200 * MiB);
  assert.equal(r.verdict.fits, true);

  await docker.startApp({ slug: 'gstart', env: 'sandbox', image: 'nginx:1', hostPort: 39301, memoryMb: 1024, cpus: 0.5 });
  const run = calls().find(c => c[0] === 'run');
  assert.ok(run, 'started');
  assert.ok(run.includes('--memory-reservation=200m'), run.join(' '));
  assert.ok(run.includes('--memory=1024m'), 'the max is unchanged');
});

test('with no history a start counts and runs at half its max', async () => {
  makeApp('gnew', 1024);
  host({ containers: [] });
  const r = await adm.admitContainer({ name: 'appcrane-gnew-production', memoryMb: 1024, kind: 'app', slug: 'gnew', env: 'production', notify: async () => {} });
  assert.equal(r.verdict.newBytes, 512 * MiB);
  await docker.startApp({ slug: 'gnew', env: 'production', image: 'nginx:1', hostPort: 39302, memoryMb: 1024, cpus: 0.5 });
  assert.ok(calls().find(c => c[0] === 'run').includes('--memory-reservation=512m'));
});

test('swap allowance follows the guarantee: max + (max - guarantee) with host swap, max without', async () => {
  const { appMemorySwapMb } = await import('../server/services/hostSwap.js');
  assert.equal(appMemorySwapMb(1024, 2048, 200), 1848);
  assert.equal(appMemorySwapMb(1024, 2048), 1536, 'half when no guarantee is given');
  assert.equal(appMemorySwapMb(1024, 0, 200), 1024);
});

// ---------------------------------------------------------------- managed databases

test('managed database: half its cap, counted at it, and both server builders pass it to docker run', async () => {
  assert.deepEqual(g.dbGuarantee(1024), { mb: 512, source: 'half', p95Mb: null, sampleDays: 0 });
  assert.equal(g.startGuaranteeMb({ kind: 'db', memoryMb: 768 }), 384);
  for (const kind of ['coder', 'crew-coder', 'auto-patch', 'helper']) assert.equal(g.startGuaranteeMb({ kind, memoryMb: 768 }), null, kind);
  host({ containers: [] });
  const r = await adm.admitContainer({ name: 'appcrane-db-mariadb', memoryMb: 1024, kind: 'db', notify: async () => {} });
  assert.equal(r.verdict.newBytes, 512 * MiB);
  const coder = await adm.admitContainer({ name: 'appcrane-coder-x', memoryMb: 1024, kind: 'coder', notify: async () => {} });
  assert.equal(coder.verdict.newBytes, 1024 * MiB, 'a kind without a reservation still counts at its cap');

  const src = rf(new URL('../server/services/managedDb.js', import.meta.url), 'utf8');
  const shared = /'--label', `appcrane-db=\$\{engine\}`,[\s\S]*?\];/.exec(src)?.[0] || '';
  const redis = /'--label', 'appcrane-db=redis',[\s\S]*?\];/.exec(src)?.[0] || '';
  assert.match(shared, /`--memory-reservation=\$\{dbGuarantee\(cfg\.memoryMb\)\.mb\}m`/);
  assert.match(redis, /`--memory-reservation=\$\{dbGuarantee\(memoryMb\)\.mb\}m`/);
  assert.match(shared, /`--memory-swap=\$\{cfg\.memoryMb\}m`/, 'databases keep no swap');
});

// ---------------------------------------------------------------- the daily pass

function fakeDocker(inspectLines, { failOn = null } = {}) {
  const log = [];
  const fn = async (args) => {
    log.push(args.join(' '));
    if (args[0] === 'ps') return args.includes('label=appcrane-db') ? 'dbid' : 'id1\nid2\nid3';
    if (args[0] === 'inspect') return inspectLines.join('\n');
    if (args[0] === 'update' && args.at(-1) === failOn) throw new Error('boom');
    return '';
  };
  fn.log = log;
  return fn;
}
const line = (name, memMb, resMb, swapMb, labels) => [`/${name}`, memMb * MiB, resMb * MiB, swapMb * MiB, JSON.stringify(labels)].join('\t');

test('daily pass: production and sandbox get the usage guarantee live, databases half their cap, the max is never touched, changes are audited', async () => {
  const a = makeApp('gpass', 1024);
  samples(a.id, 'production', 4, () => 80);
  samples(a.id, 'sandbox', 4, () => 80);
  const audits = [];
  const d = fakeDocker([
    line('appcrane-gpass-production', 1024, 512, 1536, { slug: 'gpass', env: 'production' }),
    line('appcrane-gpass-sandbox', 1024, 512, 1024, { slug: 'gpass', env: 'sandbox' }),
    line('appcrane-db-postgres', 1024, 0, 1024, { 'appcrane-db': 'postgres', appcrane: 'true' }),
    line('appcrane-nosuchapp-production', 1024, 512, 1024, { slug: 'nosuchapp', env: 'production' }),
  ]);
  const r = await pass.applyGuarantees({ db, docker: d, swapMb: 2048, audit: async (appId, detail) => audits.push({ appId, detail }) });
  const updates = d.log.filter(l => l.startsWith('update'));
  assert.deepEqual(updates, [
    'update --memory-reservation=100m --memory-swap=1948m appcrane-gpass-production',
    'update --memory-reservation=100m --memory-swap=1948m appcrane-gpass-sandbox',
    'update --memory-reservation=512m appcrane-db-postgres',
  ]);
  assert.ok(updates.every(u => !/--memory=/.test(u)), 'never --memory');
  assert.equal(r.updated.length, 3);
  assert.deepEqual(audits.map(x => [x.appId, x.detail.container, x.detail.old_mb, x.detail.new_mb, x.detail.p95_mb, x.detail.sample_days, x.detail.source]), [
    [a.id, 'appcrane-gpass-production', 512, 100, 80, 4, 'usage'],
    [a.id, 'appcrane-gpass-sandbox', 512, 100, 80, 4, 'usage'],
    [null, 'appcrane-db-postgres', 0, 512, null, 0, 'half-cap'],
  ]);

  // Second pass with the values now in place: nothing to do.
  const d2 = fakeDocker([
    line('appcrane-gpass-production', 1024, 100, 1948, { slug: 'gpass', env: 'production' }),
    line('appcrane-db-postgres', 1024, 512, 1024, { 'appcrane-db': 'postgres' }),
  ]);
  const audits2 = [];
  await pass.applyGuarantees({ db, docker: d2, swapMb: 2048, audit: async (id, det) => audits2.push(det) });
  assert.deepEqual(d2.log.filter(l => l.startsWith('update')), []);
  assert.deepEqual(audits2, []);
});

test('daily pass writes a real audit row with old -> new, p95 and sample days', async () => {
  const a = makeApp('gaudit', 512);
  samples(a.id, 'sandbox', 3, () => 120);
  const d = fakeDocker([line('appcrane-gaudit-sandbox', 512, 256, 512, { slug: 'gaudit', env: 'sandbox' })]);
  await pass.applyGuarantees({ db, docker: d, swapMb: 0 });
  const row = db.prepare("SELECT app_id, detail FROM audit_log WHERE action = 'memory.guarantee.changed' AND app_id = ?").get(a.id);
  assert.ok(row, 'audit row written');
  const det = JSON.parse(row.detail);
  assert.equal(det.old_mb, 256);
  assert.equal(det.new_mb, 150);
  assert.equal(det.p95_mb, 120);
  assert.equal(det.sample_days, 3);
});

test('settings API: usage_guarantee is a boolean next to reserve_mb', async () => {
  const express = (await import('express')).default;
  const { generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
  const { errorHandler } = await import('../server/utils/errors.js');
  const key = generateApiKey('dhk_user');
  db.prepare("INSERT INTO users (name,email,role,active,api_key_hash) VALUES ('gadm','gadm@acme.test','platform_admin',1,?)").run(hashApiKey(key));
  const appx = express();
  appx.use(express.json());
  appx.use('/api/settings', (await import('../server/routes/jobHealth.js')).default);
  appx.use(errorHandler);
  const srv = await new Promise((r) => { const x = appx.listen(0, '127.0.0.1', () => r(x)); });
  try {
    const base = `http://127.0.0.1:${srv.address().port}/api/settings/server-capacity`;
    const put = (body) => fetch(base, { method: 'PUT', headers: { 'x-api-key': key, 'content-type': 'application/json' }, body: JSON.stringify(body) });
    const bad = await put({ usage_guarantee: 'no' });
    assert.equal(bad.status, 400);
    const off = await put({ usage_guarantee: false });
    const j = await off.json();
    assert.equal(off.status, 200, JSON.stringify(j));
    assert.equal(j.settings.usageGuarantee, false);
    assert.equal(db.prepare('SELECT value FROM settings WHERE key = ?').get(g.USAGE_GUARANTEE_KEY).value, 'off');
    const on = await (await put({ usage_guarantee: true })).json();
    assert.equal(on.settings.usageGuarantee, true);
  } finally {
    srv.close();
  }
});

test('a wake admits and updates the stopped container to the same computed guarantee before docker start', async () => {
  const wake = await import('../server/services/envWake.js');
  const a = makeApp('gwake', 1024);
  samples(a.id, 'production', 3, () => 240);
  db.prepare("INSERT INTO env_sleep (app_id, env, state, reason) VALUES (?, 'production', 'sleeping', 'memory')").run(a.id);
  const seen = [];
  wake._setWakeDepsForTests({
    verifyTrust: async () => {}, assertDisk: async () => {}, probe: async () => true, invalidate: async () => {},
    recoverSoon: async () => {}, audit: async () => {}, sleep: async () => {},
    admit: async (_app, _env, reservationMb) => { seen.push(`admit ${reservationMb}`); },
    docker: async (args) => { seen.push(args.join(' ')); return ''; },
  });
  try {
    const r = await wake.wakeEnv(a, 'production', { reason: 'request' });
    assert.equal(r.ok, true);
  } finally {
    wake._setWakeDepsForTests(null);
  }
  assert.deepEqual(seen, ['admit 300', 'update --memory-reservation=300m appcrane-gwake-production', 'start appcrane-gwake-production']);
});
