import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { execFileSync } from 'child_process';
import crypto from 'crypto';

// A database moved to another server (services/moveApp) against the REAL engines:
// app A is dumped and loaded into app B under B's name and login. B stands in for
// the app on the other server, and A's login for a stranger's of the same name.

const ID = crypto.randomBytes(4).toString('hex');
process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-move-real-'));
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.LOG_LEVEL = 'error';
process.env.MANAGED_DB_CONTAINER_PREFIX = `crane-movetest-${ID}`;
const at = parseInt(ID, 16) % 300;
process.env.MANAGED_DB_POSTGRES_PORT = String(49100 + at);
process.env.MANAGED_DB_MARIADB_PORT = String(49500 + at);
process.env.MANAGED_DB_MONGO_PORT = String(49900 + at);
process.env.MANAGED_DB_REDIS_PORT_MIN = String(50300 + at);

let dockerOk = false;
try { execFileSync('docker', ['version', '--format', '{{.Server.Version}}'], { timeout: 10000, stdio: 'pipe' }); dockerOk = true; } catch (_) { /* left false */ }
const skip = dockerOk ? false : 'no reachable Docker daemon on this host';
const mongo = dockerOk ? await (await import('../server/services/kernelCompat.js')).dockerHostMongoCompat() : null;

const { initDb, getDb } = await import('../server/db.js');
const mdb = await import('../server/services/managedDb.js');
const redis = await import('../server/services/managedRedis.js');
const { dumpDatabase, restoreDatabase } = await import('../server/services/managedDbBackup.js');
const { runAdminSql, runAdminMongo, rowFor } = mdb.backupAccess;

let A; let B;
before(() => {
  initDb(process.env.DATA_DIR);
  getDb().prepare("INSERT OR REPLACE INTO settings (key, value) VALUES ('memory_admission_mode', 'off')").run();
  const ins = getDb().prepare('INSERT INTO apps (name, slug, slot) VALUES (?, ?, ?)');
  A = Number(ins.run('A', 'move-a', 1).lastInsertRowid);
  B = Number(ins.run('B', 'move-b', 2).lastInsertRowid);
});
after(async () => {
  if (dockerOk) {
    for (const id of [A, B]) await mdb.deprovision({ appId: id }, 'redis').catch(() => {});
    for (const e of ['postgres', 'mariadb', 'mongo']) await mdb.stopServer(e).catch(() => {});
  }
  // The database containers leave files of their own users, which only root can delete.
  try { rmSync(process.env.DATA_DIR, { recursive: true, force: true }); } catch (_) {}
});

async function move(engine, fill) {
  for (const id of [A, B]) await mdb.provision({ appId: id }, engine);
  const a = rowFor({ appId: A, tenant: '' }, engine); const b = rowFor({ appId: B, tenant: '' }, engine);
  await fill(a, b);
  const file = join(process.env.DATA_DIR, `${engine}.dump`);
  await dumpDatabase(a, file);
  await restoreDatabase({ appId: B, tenant: '', engine, expectDbName: b.db_name, from: a.db_name }, file);
  return { a, b };
}
const text = (r) => String(r?.stdout ?? r ?? '').trim();

test('postgres: the rows come along, the other login\'s grants do not', { skip, timeout: 240000 }, async () => {
  const { a, b } = await move('postgres', (x) => runAdminSql('postgres', `SET ROLE "${x.db_user}"; CREATE TABLE t (id serial PRIMARY KEY, v text); INSERT INTO t (v) VALUES ('one'), ('two'); RESET ROLE; GRANT SELECT ON t TO "${x.db_user}";`, { database: x.db_name }));
  assert.match(text(await runAdminSql('postgres', `SELECT 'n=' || count(*) || ' own=' || (SELECT tableowner FROM pg_tables WHERE tablename = 't') || ' old=' || has_table_privilege('${a.db_user}', 't', 'SELECT') FROM t;`, { database: b.db_name })), new RegExp(`n=2 own=${b.db_user} old=f`));
});

test('mariadb: a view and a trigger made by the other login still work', { skip, timeout: 240000 }, async () => {
  const { a, b } = await move('mariadb', (x) => runAdminSql('mariadb', `USE \`${x.db_name}\`; CREATE TABLE t (id int PRIMARY KEY, v varchar(100)); INSERT INTO t VALUES (1, 'DEFINER=\`${x.db_user}\`@\`%\`');
CREATE DEFINER=\`${x.db_user}\`@\`%\` VIEW w AS SELECT count(*) AS n FROM t;
CREATE DEFINER=\`${x.db_user}\`@\`%\` TRIGGER g BEFORE INSERT ON t FOR EACH ROW SET NEW.v = 'set';`));
  const q = async (sql) => text(await runAdminSql('mariadb', sql));
  assert.match(await q(`SELECT CONCAT('n=', n) FROM \`${b.db_name}\`.w;`), /n=1/);
  assert.match(await q(`SELECT v FROM \`${b.db_name}\`.t;`), new RegExp(`DEFINER=.${a.db_user}`), 'data that looks like a definition is left alone');
  const who = await q(`SELECT CONCAT('who=', DEFINER) FROM information_schema.VIEWS WHERE TABLE_SCHEMA = '${b.db_name}' UNION ALL SELECT CONCAT('who=', DEFINER) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = '${b.db_name}';`);
  assert.deepEqual([...who.matchAll(/who=([^@\s]+)@/g)].map((m) => m[1]), [b.db_user, b.db_user]);
});

test('mongo: the collections arrive under the new name', { skip: skip || (mongo?.status === 'incompatible' && mongo.message), timeout: 240000 }, async () => {
  const { b } = await move('mongo', (x) => runAdminMongo(`db.getSiblingDB(${JSON.stringify(x.db_name)}).notes.insertMany([{ v: 1 }, { v: 2 }]); db.getSiblingDB(${JSON.stringify(x.db_name)}).notes.createIndex({ v: 1 });`));
  assert.match(text(await runAdminMongo(`const d = db.getSiblingDB(${JSON.stringify(b.db_name)}); print('n=' + d.notes.countDocuments({}) + ' i=' + d.notes.getIndexes().length);`)), /n=2 i=2/);
});

test('redis: the keys arrive', { skip, timeout: 240000 }, async () => {
  const { b } = await move('redis', (x) => execFileSync('docker', [...redis.cliArgs(x.container_name, { tls: x.client_cert_required === 1 }), 'SET', 'k', 'moved'], { stdio: 'pipe' }));
  const now = rowFor({ appId: B, tenant: '' }, 'redis');
  assert.equal(b.db_name, now.db_name);
  assert.match(execFileSync('docker', [...redis.cliArgs(now.container_name, { tls: now.client_cert_required === 1 }), 'GET', 'k'], { encoding: 'utf8' }), /moved/);
});
