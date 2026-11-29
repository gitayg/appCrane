import { test, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// The managed-database image under APPCRANE_FIPS (services/fipsImages.js):
// off keeps the upstream defaults; prefer/require pick AppCrane's FIPS images
// when MANAGED_DB_<ENGINE>_IMAGE is unset; require refuses a non-FIPS override
// with FIPS_IMAGE_REFUSED and prefer warns; an existing server recorded with a
// non-FIPS image keeps it. The wiring half drives managedDb.ensureServer() and
// provision('redis') against a `docker` shim on PATH that records argv and
// fails `run`, so the image a container would be created from is read off the
// real argv.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-fips-images-'));
process.env.ENCRYPTION_KEY = 'a'.repeat(64);
process.env.LOG_LEVEL = 'error';
process.env.MANAGED_DB_CONTAINER_PREFIX = 'appcrane-fipsimgtest';
process.env.MANAGED_DB_BIND = '127.0.0.1';
process.env.APPCRANE_FIPS_IMAGE_REGISTRY = 'registry.test:5000/team';
for (const k of ['APPCRANE_FIPS', 'MANAGED_DB_POSTGRES_IMAGE', 'MANAGED_DB_MARIADB_IMAGE', 'MANAGED_DB_REDIS_IMAGE', 'APPCRANE_TDE_KDF']) delete process.env[k];

const SHIM_DIR = join(process.env.DATA_DIR, 'bin');
const ARGV_LOG = join(process.env.DATA_DIR, 'docker-argv.log');
mkdirSync(SHIM_DIR, { recursive: true });
writeFileSync(
  join(SHIM_DIR, 'docker'),
  '#!/usr/bin/env node\n' +
  'const { appendFileSync } = require("fs");\n' +
  'const argv = process.argv.slice(2);\n' +
  'appendFileSync(process.env.CRANE_TEST_DOCKER_LOG, argv.map(a => a + "\\n").join("") + "\\0");\n' +
  'if (argv[0] === "run") { process.stderr.write("shim: run stopped here\\n"); process.exit(1); }\n' +
  'if (argv[0] === "inspect") { process.stderr.write("Error: No such object\\n"); process.exit(1); }\n' +
  'if (argv[0] === "image" && argv[1] === "inspect") { process.stdout.write("[]\\n"); process.exit(0); }\n' +
  'process.exit(0);\n',
  { mode: 0o755 },
);
process.env.CRANE_TEST_DOCKER_LOG = ARGV_LOG;
process.env.PATH = `${SHIM_DIR}:${process.env.PATH}`;

const runs = () => (existsSync(ARGV_LOG) ? readFileSync(ARGV_LOG, 'utf8').split('\0').filter((r) => r.trim()).map((r) => r.split('\n').filter(Boolean)) : [])
  .filter((c) => c[0] === 'run' && c.some((a) => a.startsWith('appcrane-db=')));
const clearRuns = () => { if (existsSync(ARGV_LOG)) rmSync(ARGV_LOG); };

const fi = await import('../server/services/fipsImages.js');
const tde = await import('../server/services/managedDbEncryption.js');
const { initDb, getDb } = await import('../server/db.js');
const mdb = await import('../server/services/managedDb.js');
const mrds = await import('../server/services/managedRedis.js');

const REG = 'registry.test:5000/team';
const repo = (engine) => `${REG}/appcrane-${engine}-fips`;
const env = (o) => ({ APPCRANE_FIPS_IMAGE_REGISTRY: REG, ...o });

before(() => {
  initDb(process.env.DATA_DIR);
  getDb().prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('memory_admission_mode', 'off')").run();
  getDb().prepare("INSERT INTO apps (name, slug, slot) VALUES ('Fips App', 'fips-app', 1)").run();
});
after(() => rmSync(process.env.DATA_DIR, { recursive: true, force: true }));
beforeEach(() => {
  for (const k of ['APPCRANE_FIPS', 'MANAGED_DB_POSTGRES_IMAGE', 'MANAGED_DB_MARIADB_IMAGE', 'MANAGED_DB_REDIS_IMAGE']) delete process.env[k];
  clearRuns();
});

test('off: the upstream defaults and any override, FIPS or not, are used as they are', () => {
  assert.equal(fi.describeImage('postgres', env({})).image, 'postgres:16-alpine');
  assert.equal(fi.describeImage('mariadb', env({ APPCRANE_FIPS: 'off' })).image, 'mariadb:11.4');
  assert.equal(fi.describeImage('redis', env({})).image, 'redis:8.10-alpine');
  const d = fi.describeImage('postgres', env({ MANAGED_DB_POSTGRES_IMAGE: 'postgres:17' }));
  assert.deepEqual([d.image, d.source, d.fips, d.refusal, d.warning], ['postgres:17', 'override', false, null, null]);
});

test('prefer and require: no override gives the AppCrane FIPS image for each engine', () => {
  for (const mode of ['prefer', 'require']) {
    for (const engine of fi.FIPS_IMAGE_ENGINES) {
      const d = fi.describeImage(engine, env({ APPCRANE_FIPS: mode }));
      assert.equal(d.image, `${repo(engine)}:${fi.FIPS_IMAGE_TAGS[engine]}`);
      assert.equal(d.fips, true);
      assert.equal(d.refusal, null);
      assert.equal(fi.resolveImage(engine, env({ APPCRANE_FIPS: mode })), d.image);
    }
  }
  assert.equal(fi.fipsImageRef('redis', {}), `${fi.DEFAULT_FIPS_IMAGE_REGISTRY}/appcrane-redis-fips:${fi.FIPS_IMAGE_TAGS.redis}`);
});

test('require: a non-FIPS override is refused with FIPS_IMAGE_REFUSED naming the variable', () => {
  const e = env({ APPCRANE_FIPS: 'require', MANAGED_DB_MARIADB_IMAGE: 'mariadb:11.4' });
  assert.throws(() => fi.resolveImage('mariadb', e), (err) => {
    assert.equal(err.code, 'FIPS_IMAGE_REFUSED');
    assert.equal(err.status, 409);
    assert.match(err.message, /MANAGED_DB_MARIADB_IMAGE=mariadb:11\.4 is not an AppCrane FIPS image/);
    return true;
  });
  assert.match(fi.describeImage('mariadb', e).refusal, /not an AppCrane FIPS image/);
});

test('prefer: a non-FIPS override is used and carries a warning', () => {
  const e = env({ APPCRANE_FIPS: 'prefer', MANAGED_DB_REDIS_IMAGE: 'redis:8.10-alpine' });
  assert.equal(fi.resolveImage('redis', e), 'redis:8.10-alpine');
  const d = fi.describeImage('redis', e);
  assert.equal(d.refusal, null);
  assert.match(d.warning, /not an AppCrane FIPS image/);
});

test('an override is a FIPS image by repository: any tag or digest, registry port kept, lookalikes refused', () => {
  const e = env({ APPCRANE_FIPS: 'require' });
  for (const ok of [`${repo('postgres')}:17.12-openssl3.5.9`, `${repo('postgres')}@sha256:${'a'.repeat(64)}`, `${repo('postgres')}:16@sha256:${'b'.repeat(64)}`, repo('postgres')]) {
    assert.equal(fi.resolveImage('postgres', { ...e, MANAGED_DB_POSTGRES_IMAGE: ok }), ok, ok);
  }
  for (const bad of [`${repo('postgres')}-evil:16`, `${repo('mariadb')}:11.4.14-openssl3.5.9`, `evil.test/${repo('postgres')}:16`, `${repo('postgres')}/x:1`, `${REG}2/appcrane-postgres-fips:16`, 'postgres:16-alpine']) {
    assert.throws(() => fi.resolveImage('postgres', { ...e, MANAGED_DB_POSTGRES_IMAGE: bad }), { code: 'FIPS_IMAGE_REFUSED' }, bad);
  }
});

test('an existing server recorded with a non-FIPS image keeps it; FIPS-to-FIPS and new servers take the resolved image', () => {
  const e = env({ APPCRANE_FIPS: 'require' });
  const fipsRef = fi.fipsImageRef('postgres', e);
  assert.deepEqual(fi.serverImageFor('postgres', 'postgres:16-alpine', e), { image: 'postgres:16-alpine', kept: true });
  assert.deepEqual(fi.serverImageFor('postgres', null, e), { image: fipsRef, kept: false });
  assert.deepEqual(fi.serverImageFor('postgres', `${repo('postgres')}:16.15-openssl3.5.9`, e), { image: fipsRef, kept: false });
  assert.deepEqual(fi.serverImageFor('postgres', 'postgres:16.4-alpine', env({})), { image: 'postgres:16-alpine', kept: false });
});

test('the report lists each engine and each server, FIPS or not', () => {
  const r = fi.fipsImageReport([
    { engine: 'postgres', name: 'pg', image: 'postgres:16-alpine' },
    { engine: 'redis', name: 'r1', image: `${repo('redis')}:8.10.3-openssl3.5.9` },
    { engine: 'mongo', name: 'm', image: 'mongo:8.0' },
  ], env({ APPCRANE_FIPS: 'prefer' }));
  assert.equal(r.mode, 'prefer');
  assert.deepEqual(r.engines.map((x) => [x.engine, x.fips]), [['postgres', true], ['mariadb', true], ['redis', true]]);
  assert.deepEqual(r.servers.map((x) => [x.name, x.fips]), [['pg', false], ['r1', true]]);
});

test('the MariaDB PBKDF2 key-file check reads the resolved image: the 11.4 FIPS image is refused, a 12.x one is not', () => {
  process.env.APPCRANE_FIPS = 'prefer';
  const PBKDF2 = { name: 'pbkdf2-sha256', iterations: 600000 };
  assert.match(tde.kdfImageRefusal(PBKDF2), /needs MariaDB 12.*appcrane-mariadb-fips:11\.4\.14/);
  process.env.MANAGED_DB_MARIADB_IMAGE = `${repo('mariadb')}:12.3.4-openssl3.5.9`;
  assert.equal(tde.kdfImageRefusal(PBKDF2), null);
});

test('managedRedis.redisImage() follows the setting: upstream under off, the FIPS image under prefer', () => {
  assert.equal(mrds.redisImage(), 'redis:8.10-alpine');
  process.env.APPCRANE_FIPS = 'prefer';
  assert.equal(mrds.redisImage(), fi.fipsImageRef('redis'));
});

test('wiring: a new Postgres server under prefer is created from the FIPS image', async () => {
  process.env.APPCRANE_FIPS = 'prefer';
  getDb().prepare("DELETE FROM managed_db_servers WHERE engine = 'postgres'").run();
  await assert.rejects(mdb.ensureServer('postgres'), /shim: run stopped here/);
  const r = runs();
  assert.equal(r.length, 1, 'one docker run');
  assert.ok(r[0].includes(fi.fipsImageRef('postgres')), r[0].join(' '));
});

test('wiring: an existing Postgres server recorded as postgres:16-alpine is recreated on that image, not switched', async () => {
  process.env.APPCRANE_FIPS = 'require';
  getDb().prepare("UPDATE managed_db_servers SET image = 'postgres:16-alpine' WHERE engine = 'postgres'").run();
  await assert.rejects(mdb.ensureServer('postgres'), /shim: run stopped here/);
  const r = runs();
  assert.equal(r.length, 1);
  assert.ok(r[0].includes('postgres:16-alpine'), r[0].join(' '));
  assert.ok(!r[0].includes(fi.fipsImageRef('postgres')));
});

test('wiring: require with a non-FIPS MariaDB override is refused before any docker run', async () => {
  process.env.APPCRANE_FIPS = 'require';
  process.env.MANAGED_DB_MARIADB_IMAGE = 'mariadb:11.4';
  await assert.rejects(mdb.ensureServer('mariadb'), { code: 'FIPS_IMAGE_REFUSED' });
  assert.equal(runs().length, 0);
  assert.equal(getDb().prepare("SELECT COUNT(*) AS n FROM managed_db_servers WHERE engine = 'mariadb'").get().n, 0,
    'no server row recorded with the refused image');
});

test('wiring: a new Redis instance under require is created from the FIPS image; a non-FIPS override is refused', async () => {
  process.env.APPCRANE_FIPS = 'require';
  const appId = getDb().prepare("SELECT id FROM apps WHERE slug = 'fips-app'").get().id;
  await assert.rejects(mdb.provision({ appId, env: 'production' }, 'redis'), /shim: run stopped here/);
  const r = runs();
  assert.equal(r.length, 1);
  assert.ok(r[0].includes(fi.fipsImageRef('redis')), r[0].join(' '));
  clearRuns();
  process.env.MANAGED_DB_REDIS_IMAGE = 'redis:8.10-alpine';
  await assert.rejects(mdb.provision({ appId, env: 'production' }, 'redis'), { code: 'FIPS_IMAGE_REFUSED' });
  assert.equal(runs().length, 0);
});
