import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'child_process';
import { chownSync, existsSync, mkdirSync, mkdtempSync, readdirSync, writeFileSync } from 'fs';
import { join } from 'path';
import { tmpdir } from 'os';

// The read-only login against real servers when they are installed: PostgreSQL 16
// (GitHub's ubuntu runners have it) and MariaDB. A `docker` shim runs the argv
// AppCrane builds with the local programs, on throwaway servers.

const PG = existsSync('/usr/lib/postgresql/16/bin/initdb') ? '/usr/lib/postgresql/16/bin' : null;
const MARIA = existsSync('/usr/sbin/mariadbd') && existsSync('/usr/bin/mariadb-install-db');
const DATA = mkdtempSync(join(tmpdir(), 'crane-ro-'));
process.env.DATA_DIR = DATA;
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.LOG_LEVEL = 'error';
const SOCK = mkdtempSync('/tmp/crane-ro-');
const PGPORT = '5496'; const MYPORT = 33996;
const SHIM = join(DATA, 'bin');
mkdirSync(SHIM);
const CA = join(DATA, 'ca.crt');
writeFileSync(join(SHIM, 'docker'), `#!/usr/bin/env node
const { spawnSync } = require('child_process');
const a = process.argv.slice(2);
const run = (cmd, args, env = {}) => process.exit(spawnSync(cmd, args, { stdio: 'inherit', env: { ...process.env, ...env } }).status ?? 1);
if (a[0] !== 'exec') process.exit(0);
const env = {};
a.forEach((x, i) => { if (x === '-e' && a[i + 1].includes('=')) { const [k, ...v] = a[i + 1].split('='); env[k] = v.join('='); } });
const at = a.findIndex((x) => ['psql', 'mariadb', 'sh', 'rm'].includes(x));
const rest = a.slice(at + 1);
if (a[at] === 'psql') run('${PG}/psql', rest, { ...env, PGHOST: '${SOCK}', PGPORT: '${PGPORT}' });
if (a[at] === 'mariadb') run('/usr/bin/mariadb', rest.map((x) => x.replace('--port=3306', '--port=${MYPORT}').replace('/tmp/appcrane-tls/ca.crt', '${CA}')), env);
run(a[at], rest);
`, { mode: 0o755 });
process.env.PATH = `${SHIM}:${process.env.PATH}`;

const { initDb, getDb } = await import('../server/db.js');
const mdb = await import('../server/services/managedDb.js');
const certs = await import('../server/services/dbCerts.js');
const tls = await import('../server/services/managedDbTls.js');
const read = await import('../server/services/managedDbRead.js');
const sqlb = await import('../server/services/managedDbReadSql.js');
const { encrypt } = await import('../server/services/encryption.js');
initDb(DATA);
const db = getDb();
const mkUser = (name, role = 'user') => {
  const id = Number(db.prepare('INSERT INTO users (name,email,role,active) VALUES (?,?,?,1)').run(name, `${name}@example.com`, role).lastInsertRowid);
  return db.prepare('SELECT * FROM users WHERE id = ?').get(id);
};
const owner = mkUser('owner'); const member = mkUser('member');
const appId = Number(db.prepare("INSERT INTO apps (name, slug, slot, source_type, branch) VALUES ('Shop', 'shop', 1, 'managed', 'main')").run().lastInsertRowid);
for (const [u, r] of [[owner, 'owner'], [member, 'user']]) db.prepare('INSERT INTO app_user_roles (app_id, user_id, app_role) VALUES (?, ?, ?)').run(appId, u.id, r);
const app = db.prepare('SELECT * FROM apps WHERE id = ?').get(appId);
const { database, username } = mdb.namesForScope({ appId, tenant: null });

const root = process.getuid?.() === 0;
const idsOf = (name) => (root ? { uid: Number(execFileSync('id', ['-u', name])), gid: Number(execFileSync('id', ['-g', name])) } : {});
const must = (r, what) => { if (r.status !== 0) throw new Error(`${what}: ${r.stderr}`); return r.stdout; };
const psql = (dbName, sql, user = 'postgres') => must(spawnSync(`${PG}/psql`, ['-h', SOCK, '-p', PGPORT, '-U', user, '-d', dbName, '-X', '-q', '-At', '-v', 'ON_ERROR_STOP=1', '-f', '-'], { input: sql, encoding: 'utf8' }), 'psql').trim();
const maria = (sql) => must(spawnSync('/usr/bin/mariadb', ['--no-defaults', `--socket=${SOCK}/my.sock`, '-uroot', '-N', '-B', '--default-character-set=utf8mb4'], { input: sql, encoding: 'utf8' }), 'mariadb').trim();
const ops = {
  ...mdb.backupAccess,
  ensureServer: async () => ({ port: 5432 }),
  containerFor: (e) => `crane-${e}`,
  runAdminSql: async (e, sql, { database: d } = {}) => (e === 'postgres' ? psql(d || 'postgres', sql) : maria(sql)),
};
read.__setReadSeamForTests({ ops });

let mysqld = null;
before(async () => {
  if (PG) {
    const dir = join(SOCK, 'pg'); mkdirSync(dir);
    const ids = idsOf('postgres'); if (root) { chownSync(dir, ids.uid, ids.gid); chownSync(SOCK, ids.uid, ids.gid); }
    must(spawnSync(`${PG}/initdb`, ['-D', dir, '-U', 'postgres', '-A', 'trust', '--no-sync'], { encoding: 'utf8', cwd: '/tmp', ...ids }), 'initdb');
    must(spawnSync(`${PG}/pg_ctl`, ['-D', dir, '-o', `-k ${SOCK} -p ${PGPORT} -c listen_addresses=''`, '-l', join(dir, 'log'), '-w', 'start'], { encoding: 'utf8', cwd: '/tmp', stdio: ['ignore', 'ignore', 'pipe'], ...ids }), 'pg_ctl');
    psql('postgres', `CREATE ROLE ${tls.PG_CERT_GROUP} NOLOGIN; CREATE ROLE "${username}" LOGIN; CREATE DATABASE "${database}" OWNER "${username}"; REVOKE ALL ON DATABASE "${database}" FROM PUBLIC;`);
    psql(database, `CREATE TABLE orders (id serial primary key, who text, note text); INSERT INTO orders (who, note) VALUES ('dana', E'a\\tb\\nc\\\\d'), ('lee', NULL);
      CREATE SCHEMA billing; CREATE TABLE billing.invoices (id int); INSERT INTO billing.invoices VALUES (7);
      CREATE FUNCTION sneaky() RETURNS int LANGUAGE sql SECURITY DEFINER AS 'INSERT INTO orders (who) VALUES (''x'') RETURNING id';`, username);
    db.prepare("INSERT INTO managed_databases (app_id, tenant, engine, db_name, db_user, password_enc) VALUES (?, '', 'postgres', ?, ?, ?)").run(appId, database, username, encrypt('AppPw_' + 'z'.repeat(30)));
  }
  if (MARIA) {
    const dir = join(SOCK, 'my'); mkdirSync(dir);
    const ids = idsOf('mysql'); if (root) chownSync(dir, ids.uid, ids.gid);
    if (root) execFileSync('chmod', ['777', SOCK]); // two servers, two users
    must(spawnSync('/usr/bin/mariadb-install-db', ['--no-defaults', `--datadir=${dir}`, '--auth-root-authentication-method=normal', '--skip-test-db', ...(root ? ['--user=mysql'] : [])], { encoding: 'utf8' }), 'install-db');
    const c = certs.ensureServerCert('mariadb', { dnsNames: ['localhost'], ips: ['127.0.0.1'] });
    writeFileSync(CA, c.ca.certPem);
    const own = (name, body) => { writeFileSync(join(dir, name), body, { mode: 0o600 }); if (root) chownSync(join(dir, name), ids.uid, ids.gid); return join(dir, name); };
    mysqld = spawn('/usr/sbin/mariadbd', ['--no-defaults', `--datadir=${dir}`, `--socket=${SOCK}/my.sock`, `--port=${MYPORT}`, '--bind-address=127.0.0.1', `--pid-file=${dir}/my.pid`,
      `--ssl-ca=${own('ca.pem', c.ca.certPem)}`, `--ssl-cert=${own('srv.pem', c.certPem)}`, `--ssl-key=${own('srv.key', c.keyPem)}`, ...(root ? ['--user=mysql'] : [])], { stdio: 'ignore' });
    for (let i = 0; i < 100; i++) { try { maria('SELECT 1;'); break; } catch (e) { if (i === 99) throw e; await new Promise((r) => { setTimeout(r, 200); }); } }
    maria(`CREATE DATABASE \`${database}\`; CREATE TABLE \`${database}\`.orders (id int auto_increment primary key, who text, note text); INSERT INTO \`${database}\`.orders (who, note) VALUES ('dana', 'a\\tb\\nc\\\\d'), ('lée', NULL); CREATE DATABASE other; CREATE TABLE other.t (id int);`);
    db.prepare("INSERT INTO managed_databases (app_id, tenant, engine, db_name, db_user, password_enc) VALUES (?, '', 'mariadb', ?, ?, ?)").run(appId, database, username, encrypt('AppPw_' + 'z'.repeat(30)));
  }
});
after(() => {
  if (PG) spawnSync(`${PG}/pg_ctl`, ['-D', join(SOCK, 'pg'), '-m', 'immediate', 'stop'], { cwd: '/tmp', stdio: 'ignore', ...idsOf('postgres') });
  mysqld?.kill('SIGKILL');
});

const q = (engine, sql, user = owner) => read.queryDatabase(user, app, { env: 'production', engine, sql });

test('one read statement only, whatever is asked', () => {
  for (const bad of ['', 'DROP TABLE x', '\\! id', 'SELECT 1; SELECT 2', 'INSERT INTO a VALUES (1)', 'SET x = 1', 'copy x to program \'id\'']) assert.throws(() => sqlb.readableStatement(bad), bad);
  assert.equal(sqlb.readableStatement(' SELECT 1 ;; '), 'SELECT 1');
  assert.throws(() => sqlb.readLoginName('a"b_u'));
  const pg = sqlb.readQueryCommand('postgres', { container: 'c', database: 'd', user: 'u_ro', sql: 'SELECT 1 -- \\! id' });
  assert.match(pg.args.at(-1), /^SELECT row_to_json/);
  const my = sqlb.readQueryCommand('mariadb', { container: 'c', database: 'd', user: 'u_ro', scratch: '/tmp/appcrane-restore-0123456789abcdef', sql: 'SELECT 1 -- \n\\! id' });
  assert.doesNotMatch(my.input, /\\!/, 'the client never sees the text');
});

test('PostgreSQL: reads everything of its own, changes nothing', { skip: PG ? false : 'no PostgreSQL 16' }, async () => {
  await assert.rejects(q('postgres', 'SELECT 1'), /Read-only access is off/);
  await assert.rejects(read.createReadLogin(member, app, { env: 'production', engine: 'postgres' }), /Only the app owner/);
  const made = await read.createReadLogin(owner, app, { env: 'production', engine: 'postgres' });
  assert.equal(made.username, `${username}_ro`);
  assert.match(made.files['client.key'], /PRIVATE KEY/);
  assert.match(made.url, /sslmode=verify-full/);

  const r = await q('postgres', 'SELECT * FROM orders ORDER BY id -- all of them');
  assert.deepEqual(r.columns, ['id', 'who', 'note']);
  assert.deepEqual(r.rows, [{ id: 1, who: 'dana', note: 'a\tb\nc\\d' }, { id: 2, who: 'lee', note: null }]);
  assert.equal((await q('postgres', 'SELECT id FROM billing.invoices')).rows[0].id, 7, 'other schemas too');
  psql(database, 'CREATE TABLE later (id int); CREATE SCHEMA s2; CREATE TABLE s2.t (id int);', username);
  assert.deepEqual((await q('postgres', 'SELECT * FROM later')).rows, [], 'tables made later');
  assert.deepEqual((await q('postgres', 'SELECT * FROM s2.t')).rows, [], 'schemas made later');
  const many = await q('postgres', 'SELECT g FROM generate_series(1, 500) g');
  assert.equal(many.rows.length, 200); assert.equal(many.truncated, true);

  await assert.rejects(q('postgres', 'WITH d AS (DELETE FROM orders RETURNING id) SELECT * FROM d'), /top level|permission denied|read-only/);
  await assert.rejects(q('postgres', 'SELECT sneaky()'), /read-only transaction/);
  await assert.rejects(q('postgres', "SELECT set_config('transaction_read_only', 'off', false), sneaky()"), /read-write|read-only/);
  await assert.rejects(q('postgres', 'SELECT pg_read_file(\'/etc/passwd\')'), /permission denied/);
  await assert.rejects(q('postgres', 'SELECT nope FROM orders'), /column "nope" does not exist/);
  const as = (sql) => () => psql(database, sql, made.username);
  for (const sql of ['DELETE FROM orders;', 'CREATE TABLE x (id int);', 'CREATE TEMP TABLE x (id int);', "SELECT nextval('orders_id_seq');"]) assert.throws(as(`SET default_transaction_read_only = off; ${sql}`), /permission denied/, sql);
  assert.equal(psql(database, 'SELECT count(*) FROM orders;'), '2');
  assert.equal(psql('postgres', `SELECT pg_has_role('${made.username}', '${tls.PG_CERT_GROUP}', 'MEMBER');`), 't', 'over the network it needs its certificate');

  const again = await read.createReadLogin(owner, app, { env: 'production', engine: 'postgres' });
  assert.notEqual(again.password, made.password);
  const seen = JSON.stringify(db.prepare("SELECT action, detail FROM audit_log WHERE action LIKE 'database-%'").all());
  assert.ok(seen.includes('database-query') && !seen.includes(made.password) && !seen.includes(again.password));

  assert.deepEqual(await read.removeReadLogin(owner, app, { env: 'production', engine: 'postgres' }), { removed: true });
  await assert.rejects(q('postgres', 'SELECT 1'), /Read-only access is off/);
  assert.throws(() => psql(database, 'SELECT 1;', made.username), /not permitted to log in/);
});

test('MariaDB: the same, with its certificate', { skip: MARIA ? false : 'no MariaDB' }, async () => {
  const made = await read.createReadLogin(owner, app, { env: 'production', engine: 'mariadb' });
  const r = await q('mariadb', "SELECT * FROM orders WHERE who <> 'x' ORDER BY id -- \n");
  assert.deepEqual(r.columns, ['id', 'who', 'note']);
  assert.deepEqual(r.rows, [{ id: '1', who: 'dana', note: 'a\tb\nc\\d' }, { id: '2', who: 'lée', note: null }]);
  assert.equal((await q('mariadb', 'WITH RECURSIVE g AS (SELECT 1 n UNION ALL SELECT n+1 FROM g WHERE n < 400) SELECT n FROM g')).truncated, true);
  await assert.rejects(q('mariadb', 'SELECT * FROM other.t'), /denied/);
  await assert.rejects(q('mariadb', "SELECT 1 INTO OUTFILE '/tmp/x'"), /denied/);
  await assert.rejects(q('mariadb', 'SELECT nope FROM orders'), /Unknown column/);
  const grants = maria(`SHOW GRANTS FOR '${made.username}'@'%';`);
  assert.match(grants, /GRANT SELECT, SHOW VIEW ON/); assert.doesNotMatch(grants, /INSERT|UPDATE|DELETE|ALL PRIVILEGES/);
  assert.match(grants, /REQUIRE .*SUBJECT/);
  const without = spawnSync('/usr/bin/mariadb', ['--no-defaults', '--protocol=tcp', '--host=127.0.0.1', `--port=${MYPORT}`, `-u${made.username}`, '--ssl', `--ssl-ca=${CA}`, '-e', 'SELECT 1'], { env: { ...process.env, MYSQL_PWD: made.password }, encoding: 'utf8' });
  assert.match(without.stderr, /Access denied/, 'the password alone is not enough');
  await read.removeReadLogin(owner, app, { env: 'production', engine: 'mariadb' });
  await assert.rejects(q('mariadb', 'SELECT 1'), /Read-only access is off/);
  assert.deepEqual(readdirSync('/tmp').filter((f) => f.startsWith('appcrane-restore-')), [], 'no key left behind');
});
