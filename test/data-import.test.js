import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'child_process';
import { chmodSync, chownSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'fs';
import { gzipSync } from 'zlib';
import { join } from 'path';
import { tmpdir } from 'os';
import { fileURLToPath } from 'url';
import AdmZip from 'adm-zip';
import express from 'express';

// The data import against a REAL Postgres 16 when one is installed (GitHub's
// ubuntu runners and Debian/Ubuntu's postgresql-16): a `docker` shim runs
// `docker exec ... psql|pg_dump|pg_restore` with the local binaries on a
// throwaway cluster. The source database is shaped like a Lovable project.

const PG = ['/usr/lib/postgresql/16/bin', '/opt/homebrew/opt/postgresql@16/bin'].find((d) => existsSync(join(d, 'initdb')));
const skip = PG ? false : 'no local PostgreSQL 16 binaries';

const DATA = mkdtempSync(join(tmpdir(), 'crane-dimp-'));
process.env.DATA_DIR = DATA;
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.LOG_LEVEL = 'error';
const SOCK = mkdtempSync('/tmp/dimp-');
const LOG = join(DATA, 'docker.log');
const SHIM = join(DATA, 'bin');
mkdirSync(SHIM);
writeFileSync(join(SHIM, 'docker'), `#!/usr/bin/env node
const { spawnSync } = require('child_process');
const a = process.argv.slice(2);
require('fs').appendFileSync(${JSON.stringify(LOG)}, JSON.stringify(a) + '\\n');
if (a[0] === 'inspect') { process.stdout.write('false\\n'); process.exit(0); }
const tool = a.findIndex((x) => ['psql', 'pg_dump', 'pg_restore'].includes(x));
if (tool < 0) process.exit(0);
const env = { ...process.env, PGHOST: ${JSON.stringify(SOCK)}, PGPORT: '5497' };
let args = a.slice(tool + 1);
a.slice(0, tool).forEach((x, i) => { if (x === '-e' && a[i + 1].includes('=')) { const [k, ...v] = a[i + 1].split('='); env[k] = v.join('='); } });
if (a[0] === 'run') args = a.slice(a.indexOf('postgres:16-alpine') + 1);
const r = spawnSync(${JSON.stringify(PG)} + '/' + a[tool], args, { stdio: 'inherit', env });
process.exit(r.status ?? 1);
`, { mode: 0o755 });
process.env.PATH = `${SHIM}:${process.env.PATH}`;

const { initDb, getDb } = await import('../server/db.js');
const mdb = await import('../server/services/managedDb.js');
const { encrypt, generateApiKey, hashApiKey } = await import('../server/services/encryption.js');
const { errorHandler } = await import('../server/utils/errors.js');
const imp = await import('../server/services/dataImport/index.js');
const { readSql } = await import('../server/services/dataImport/sqlReader.js');
const { classify, parseCopy } = await import('../server/services/dataImport/classify.js');
const { archiveReaderArgs, archiveReaderImage, inspectUpload } = await import('../server/services/dataImport/source.js');

initDb(DATA);
const db = getDb();
const root = process.getuid?.() === 0;
const asPg = (cmd, args, o = {}) => {
  const ids = root ? { uid: Number(execFileSync('id', ['-u', 'postgres'])), gid: Number(execFileSync('id', ['-g', 'postgres'])) } : {};
  const r = spawnSync('/usr/bin/env', [`${PG}/${cmd}`, ...args], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, cwd: '/tmp', ...ids, ...o });
  if (r.status !== 0) throw new Error(`${cmd}: ${r.stderr}`);
  return r.stdout;
};
const psql = (database, sql, user = 'postgres') => asPg('psql', ['-h', SOCK, '-p', '5497', '-U', user, '-d', database, '-X', '-q', '-At', '-v', 'ON_ERROR_STOP=1', '-f', '-'], { input: sql }).trim();
const dump = (database, ...extra) => asPg('pg_dump', ['-h', SOCK, '-p', '5497', '-U', 'postgres', ...extra, database], { encoding: 'buffer' });

const mkUser = (name, email, role = 'user') => {
  const key = generateApiKey('dhk_user');
  const id = Number(db.prepare('INSERT INTO users (name,email,role,active,api_key_hash) VALUES (?,?,?,1,?)').run(name, email, role, hashApiKey(key)).lastInsertRowid);
  return { id, key, row: db.prepare('SELECT * FROM users WHERE id = ?').get(id) };
};
const owner = mkUser('Owner', 'owner@example.com');
const member = mkUser('Member', 'member@example.com');
const dana = mkUser('Dana', 'dana@example.com');

let slot = 0;
function mkApp(slug) {
  const id = Number(db.prepare("INSERT INTO apps (name, slug, slot, source_type, branch) VALUES (?, ?, ?, 'managed', 'main')").run(slug, slug, ++slot).lastInsertRowid);
  for (const [u, r] of [[owner, 'owner'], [member, 'user']]) db.prepare('INSERT INTO app_user_roles (app_id, user_id, app_role) VALUES (?, ?, ?)').run(id, u.id, r);
  return db.prepare('SELECT * FROM apps WHERE id = ?').get(id);
}

const sqlOps = {
  ...mdb.backupAccess,
  ensureServer: async () => {},
  containerFor: () => 'crane-postgres',
  runAdminSql: async (_e, sql, { database } = {}) => psql(database || 'postgres', sql),
};
async function provision(scope) {
  const { database, username } = mdb.namesForScope(scope);
  db.prepare("INSERT INTO managed_databases (app_id, tenant, engine, db_name, db_user, password_enc) VALUES (?, ?, 'postgres', ?, ?, ?)")
    .run(scope.appId, scope.tenant || '', database, username, encrypt('AppPw_' + 'z'.repeat(30)));
  psql('postgres', `CREATE ROLE "${username}" LOGIN NOSUPERUSER; CREATE DATABASE "${database}" OWNER "${username}";`);
}
const extracted = [];
imp.__setDataImportSeamForTests({
  ops: sqlOps, provision,
  extract: async ({ archive, to }) => { execFileSync('tar', ['-xzf', archive, '-C', to, '--no-same-owner']); extracted.push(to); },
});

function stage(user, filename, buf) {
  const token = `tok${Math.random().toString(36).slice(2)}`;
  const dir = join(DATA, 'staged', token);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, filename), buf);
  db.prepare("INSERT INTO staged_files (token, user_id, filename, size_bytes, sha256, scratch_path, expires_at) VALUES (?, ?, ?, ?, 'x', ?, datetime('now', '+10 minutes'))").run(token, user.id, filename, buf.length, join(dir, filename));
  return token;
}
async function read(app, filename, buf, opts = {}) {
  const s = imp.startImport(owner.row, app, { token: stage(owner, filename, buf), ...opts });
  await s.done;
  return imp.getImport(owner.row, app, s.id);
}
async function go(app, id, opts = {}) {
  const r = await imp.runImport(owner.row, app, id, opts);
  await r.done;
  return imp.getImport(owner.row, app, id);
}

let supaPlain; let supaArchive;
before(() => {
  if (skip) return;
  if (root) { chownSync(SOCK, Number(execFileSync('id', ['-u', 'postgres'])), 0); }
  chmodSync(SOCK, 0o777);
  asPg('initdb', ['-D', join(SOCK, 'data'), '-A', 'trust', '-U', 'postgres', '-E', 'UTF8', '--locale=C.UTF-8', '-N']);
  asPg('pg_ctl', ['-D', join(SOCK, 'data'), '-w', '-l', join(SOCK, 'log'), '-o', `-k ${SOCK} -h "" -p 5497 -F`, 'start'], { stdio: 'ignore' });
  psql('postgres', 'CREATE ROLE anon; CREATE ROLE supabase_admin SUPERUSER; CREATE DATABASE supa OWNER supabase_admin;');
  psql('supa', readFileSync(fileURLToPath(new URL('./fixtures/supabase-like.sql', import.meta.url)), 'utf8'));
  psql('supa', 'GRANT SELECT ON ALL TABLES IN SCHEMA public TO anon;');
  supaPlain = dump('supa');
  supaArchive = dump('supa', '-Fc');
});
after(() => {
  if (!skip) try { asPg('pg_ctl', ['-D', join(SOCK, 'data'), '-m', 'immediate', 'stop']); } catch (_) {}
  rmSync(SOCK, { recursive: true, force: true });
  rmSync(DATA, { recursive: true, force: true });
});

const items = async (sql, size = 7) => {
  const buf = Buffer.from(sql);
  const chunks = [];
  for (let i = 0; i < buf.length; i += size) chunks.push(buf.subarray(i, i + size));
  const out = [];
  for await (const it of readSql(async function* () { yield* chunks; }())) {
    if (it.type === 'copy') { const rows = []; for await (const r of it.rows) rows.push(r); out.push({ text: it.text, rows }); } else out.push(it.text);
  }
  return out;
};

test('the reader splits on real statement ends only, whatever the chunk size', async () => {
  const sql = `-- c; c\nSELECT 'a;''b' /* ; /* nested; */ */ ; SELECT E'x\\';y'; SELECT "we;ird""q";\nCREATE FUNCTION f() RETURNS int AS $body$ select ';$x$'; $body$ LANGUAGE sql;\n`
    + `\\connect evil\n\\! touch /tmp/x\nCOPY public.t (a, "B") FROM stdin;\n1\t;'\n\\! rm\n\\\\.\n\\.\nSELECT a$b$c; CREATE FUNCTION g() RETURNS int BEGIN ATOMIC SELECT CASE WHEN true THEN 1 END; SELECT 2; END; SELECT 3;`;
  for (const size of [1, 7, 64, 4096]) {
    const out = await items(sql, size);
    assert.deepEqual(out, [
      "SELECT 'a;''b'", "SELECT E'x\\';y'", 'SELECT "we;ird""q"', "CREATE FUNCTION f() RETURNS int AS $body$ select ';$x$'; $body$ LANGUAGE sql",
      { text: 'COPY public.t (a, "B") FROM stdin', rows: ["1\t;'", '\\! rm', '\\\\.'] },
      'SELECT a$b$c', 'CREATE FUNCTION g() RETURNS int BEGIN ATOMIC SELECT CASE WHEN true THEN 1 END; SELECT 2; END', 'SELECT 3',
    ], `chunk ${size}`);
  }
  await assert.rejects(items("SELECT 'never ends"), /never ends/);
  await assert.rejects(items('COPY t FROM stdin;\n1\n'), /middle of a table/);
  await assert.rejects(items('SELECT 1'), /middle of a statement/);
});

test('white space and escapes are normalised without changing a string', async () => {
  assert.deepEqual(await items("SELECT   'a  b'  \t \n  'c'--x\nFROM/**/t; SELECT E'it''s \\'; x' , \"a  b\";"), ["SELECT 'a  b'\n'c'\nFROM t", "SELECT E'it''s \\'; x' , \"a  b\""]);
  // A megabyte of padding must not stall the server: this was quadratic.
  const t = Date.now();
  for (const head of ['ALTER', 'COPY a', 'CREATE TABLE a', 'COMMENT ON']) for (const s of await items(`${head}${' '.repeat(1024 * 1024)}x;`, 65536)) classify(s);
  assert.ok(Date.now() - t < 5000, `${Date.now() - t} ms`);
});

test('what is kept, and what is not', () => {
  const act = (s) => { const c = classify(s); return c.action === 'keep' ? c.kind : c.why || c.action; };
  assert.equal(act('CREATE TABLE public.a (id int)'), 'table');
  assert.equal(act('CREATE TABLE auth.sessions (id int)'), 'platform');
  assert.equal(act('CREATE TABLE auth.users (id int)'), 'table');
  assert.equal(act('CREATE TABLE neon_auth.users_sync (id int)'), 'platform');
  assert.equal(act('ALTER TABLE public.a OWNER TO postgres'), 'permissions');
  assert.equal(act('ALTER FUNCTION public.f() OWNER TO postgres'), 'permissions');
  assert.equal(act('GRANT ALL ON SCHEMA public TO anon'), 'permissions');
  assert.equal(act('CREATE ROLE x SUPERUSER'), 'permissions');
  assert.equal(act('ALTER TABLE ONLY public.a ADD CONSTRAINT p PRIMARY KEY (id)'), 'constraint');
  assert.equal(act('CREATE EXTENSION vector WITH SCHEMA extensions'), 'extension');
  assert.equal(act('CREATE EXTENSION IF NOT EXISTS citext WITH SCHEMA public'), 'extension', 'kept kind');
  assert.equal(classify('CREATE EXTENSION citext').action, 'keep');
  assert.equal(act('DO $$ begin end $$'), 'other');
  assert.equal(act("SELECT pg_read_file('/etc/passwd')"), 'other');
  assert.equal(act("SELECT pg_catalog.setval('public.a_id_seq', 5, true)"), 'sequence');
  assert.equal(act("SELECT pg_catalog.setval('public.a', (SELECT 1), true)"), 'other');
  assert.equal(act("SET standard_conforming_strings = off"), 'refuse');
  assert.equal(act("SET client_encoding = 'LATIN1'"), 'refuse');
  assert.equal(act("SET client_encoding = 'UTF8'"), 'settings');
  assert.match(classify('CREATE TABLE public.d (id int, e extensions.vector(1536), v vector(3))').text, /e text, v text\)/);
  assert.equal(parseCopy("COPY public.t FROM '/etc/passwd'"), null);
  assert.equal(parseCopy('COPY public.t FROM stdin WITH CSV'), null);
  assert.deepEqual(parseCopy('COPY "S".t (a, "b,c") FROM stdin'), { object: { schema: 'S', name: 't' }, columns: ['a', 'b,c'] });
});

test('the archive reader has no network, no rights and nothing mounted, and picks an image by format', () => {
  const a = archiveReaderArgs('img').join(' ');
  assert.match(a, /--network none .*--read-only --user 65534:65534 .*--cap-drop ALL/);
  assert.doesNotMatch(a, /-v |--mount/);
  const head = (minor) => Buffer.from([...Buffer.from('PGDMP'), 1, minor, 0]);
  assert.equal(archiveReaderImage(head(15)), 'postgres:16-alpine');
  assert.equal(archiveReaderImage(head(16)), 'postgres:18-alpine');
  assert.throws(() => archiveReaderImage(head(17)), /newer Postgres/);
});

test('a Lovable backup: tables, people and rules are read, loaded and counted', { skip }, async () => {
  const app = mkApp('from-lovable');
  const r = await read(app, 'project.backup', supaArchive);
  assert.equal(r.status, 'ready', r.error);
  assert.equal(r.report.source, 'supabase');
  assert.deepEqual(r.report.tables.map((t) => [t.name, t.rows]).sort(), [['billing.invoices', 2], ['notes', 2500], ['profiles', 2]]);
  assert.deepEqual(r.report.users, { table: 'auth.users', count: 2 });
  assert.equal(r.report.policies.count, 1);
  assert.match(r.report.policies.text, /Own notes only/);
  assert.deepEqual(r.report.storage, [{ name: 'avatars', files: 2 }, { name: 'docs', files: 1 }]);
  assert.deepEqual(r.report.old_links, [{ host: 'abcdefghijklmnopqrst.supabase.co', count: 1 }]);
  assert.equal(r.report.target.has_data, false);
  assert.deepEqual(r.report.target.envs, ['production', 'sandbox']);
  assert.ok(!JSON.stringify(r).includes('live-token') && !('plan' in r.report));

  const d = await go(app, r.id);
  assert.equal(d.status, 'done', d.error);
  assert.deepEqual(d.result.skipped, []);
  const { database, username } = mdb.namesForScope({ appId: app.id });
  const q = (s) => psql(database, s, username);
  assert.equal(q('SELECT count(*) FROM notes'), '2500');
  assert.equal(q("SELECT count(*) FROM notes WHERE title LIKE '%!'"), '0', 'triggers did not run while loading');
  assert.equal(q(`SELECT bio FROM profiles WHERE role = 'admin'`), 'line one\nline; two\n\\.\n\\! touch /tmp/pwned');
  assert.equal(q(`SELECT "displayName" FROM profiles WHERE role = 'admin'`), 'Dána \\ tab\there');
  assert.equal(q(`SELECT bio FROM profiles WHERE role = 'member'`), `$tag$ ' " -- /*`);
  assert.equal(q("SELECT string_agg(attname, ',' ORDER BY attnum) FROM pg_attribute WHERE attrelid = 'auth.users'::regclass AND attnum > 0"),
    'id,aud,role,email,email_confirmed_at,last_sign_in_at,raw_app_meta_data,raw_user_meta_data,created_at,updated_at,phone,is_anonymous');
  assert.equal(q("SELECT count(*) FROM pg_constraint WHERE contype = 'f'"), '2', 'foreign keys, the one to auth.users included');
  assert.equal(q('SELECT count(*) FROM owners()'), '2500', 'a function over a later view');
  assert.equal(q('SELECT count(*) FROM pg_policy'), '0');
  assert.equal(q("INSERT INTO notes (title) VALUES ('new') RETURNING title || n || (owner IS NULL)"), 'new!2501true');
  assert.equal(q("SELECT count(*) FROM pg_namespace WHERE nspname IN ('storage', 'realtime')"), '0');
  assert.equal(q("SELECT count(*) FROM pg_class c JOIN pg_roles r ON r.oid = c.relowner WHERE c.relnamespace = 'public'::regnamespace AND r.rolname <> current_user"), '0');
  assert.deepEqual(readdirSync(join(DATA, 'data-imports')).filter((n) => n === r.id), [], 'the upload is gone');

  const p = imp.importedPeople(owner.row, app, r.id);
  assert.deepEqual(p, { total: 2, with_access: 0, can_grant: ['dana@example.com'], no_account: ['sam@example.com'] });
  const g = await imp.grantImported(owner.row, app, r.id);
  assert.equal(g.granted, 1);
  assert.ok(db.prepare('SELECT 1 FROM app_users WHERE app_id = ? AND user_id = ?').get(app.id, dana.id));
  const audit = db.prepare("SELECT detail FROM audit_log WHERE action LIKE 'data-import%'").all().map((x) => x.detail).join(' ');
  assert.doesNotMatch(audit, /@example\.com/);
});

test('a second import needs the app name, keeps the old data, and can be undone', { skip }, async () => {
  const app = db.prepare("SELECT * FROM apps WHERE slug = 'from-lovable'").get();
  const { database, username } = mdb.namesForScope({ appId: app.id });
  const r = await read(app, 'x.sql', Buffer.from('CREATE TABLE only_one (id int, t text);\nINSERT INTO only_one VALUES (1, \'a;b\'), (2, NULL);\n'));
  assert.equal(r.report.target.has_data, true);
  await assert.rejects(imp.runImport(owner.row, app, r.id), (e) => e.code === 'CONFIRM_REQUIRED');
  const d = await go(app, r.id, { confirm: app.slug });
  assert.equal(d.status, 'done', d.error);
  assert.deepEqual(d.result.tables, [{ name: 'only_one', rows: 2 }]);
  assert.equal(psql(database, "SELECT to_regclass('public.notes') IS NULL", username), 't');
  await assert.rejects(imp.undoImport(owner.row, app, r.id), (e) => e.code === 'CONFIRM_REQUIRED');
  const u = await imp.undoImport(owner.row, app, r.id, { confirm: app.slug });
  assert.equal(u.status, 'undone');
  assert.equal(psql(database, 'SELECT count(*) FROM notes', username), '2501');
});

test('a dump that cannot be loaded changes nothing and says why', { skip }, async () => {
  const app = db.prepare("SELECT * FROM apps WHERE slug = 'from-lovable'").get();
  const { database, username } = mdb.namesForScope({ appId: app.id });
  const r = await read(app, 'bad.sql', Buffer.from("CREATE TABLE a (id int);\nCOPY a (id) FROM stdin;\n1\nnot-a-number\n\\.\n"));
  const d = await go(app, r.id, { confirm: app.slug });
  assert.equal(d.status, 'failed');
  assert.match(d.error, /nothing was changed: invalid input syntax for type integer/);
  assert.equal(psql(database, 'SELECT count(*) FROM notes', username), '2501');
  assert.equal(psql('postgres', `SELECT count(*) FROM pg_database WHERE datname = '${database}_r'`), '0');
});

test('a hostile dump runs as the app and nothing else', { skip }, async () => {
  const app = mkApp('hostile');
  const mark = join(SOCK, 'pwned');
  const r = await read(app, 'evil.sql', Buffer.from(`
\\! touch ${mark}
\\connect - postgres
CREATE TABLE t (id int DEFAULT 1);
CREATE FUNCTION f() RETURNS int LANGUAGE plpgsql AS $$ BEGIN EXECUTE 'COPY t TO PROGRAM ''touch ${mark}'''; RETURN 1; END $$;
CREATE TABLE u (id int); INSERT INTO u VALUES (1);
CREATE VIEW v AS SELECT f() AS x;
CREATE MATERIALIZED VIEW mv AS SELECT f() AS x;
CREATE FUNCTION g() RETURNS name LANGUAGE sql AS 'SELECT session_user';
CREATE TABLE who (n name DEFAULT g()); INSERT INTO who DEFAULT VALUES;
COPY t (id) FROM stdin;
2
\\.
\\! touch ${mark}
`));
  assert.equal(r.status, 'ready', r.error);
  const d = await go(app, r.id);
  assert.equal(d.status, 'done', d.error);
  assert.deepEqual(d.result.skipped.map((s) => s.name), ['mv']);
  assert.match(d.result.skipped[0].reason, /permission denied/);
  assert.equal(existsSync(mark), false);
  const { database, username } = mdb.namesForScope({ appId: app.id });
  assert.equal(psql(database, 'SELECT n FROM who', username), username, 'the session is the app login');
});

test('data only, inserts, gzip, and keeping passwords', { skip }, async () => {
  const app = mkApp('trio');
  const zip = new AdmZip();
  zip.addFile('roles.sql', Buffer.from('CREATE ROLE anon;\n'));
  zip.addFile('schema.sql', dump('supa', '--schema-only', '-n', 'public', '-n', 'billing'));
  zip.addFile('data.sql', dump('supa', '--data-only', '--column-inserts'));
  const r = await read(app, 'supabase.zip', zip.toBuffer());
  assert.equal(r.status, 'ready', r.error);
  assert.equal(r.report.database_file, 'schema.sql + data.sql');
  const d = await go(app, r.id, { keep_passwords: true });
  assert.equal(d.status, 'done', d.error);
  assert.equal(d.result.people.length, 2);
  const { database, username } = mdb.namesForScope({ appId: app.id });
  assert.equal(psql(database, "SELECT count(*) FROM auth.users WHERE encrypted_password LIKE '$2a$%'", username), '2');
  assert.equal(psql(database, "SELECT count(*) FROM pg_attribute WHERE attrelid = 'auth.users'::regclass AND attname LIKE '%token%'", username), '0');
  assert.equal(psql(database, 'SELECT count(*) FROM notes', username), '2500');

  const gz = await read(mkApp('gz'), 'plain.sql.gz', gzipSync(supaPlain));
  assert.equal(gz.status, 'ready', gz.error);
  assert.equal(gz.report.tables.length, 3);
});

test('an Anything export: the production database, its people, its files, and never its secrets', { skip }, async () => {
  psql('postgres', 'CREATE DATABASE anyt;');
  psql('anyt', `CREATE TABLE auth_users (id serial PRIMARY KEY, name text, email text, image text);
    CREATE TABLE auth_accounts (id serial PRIMARY KEY, "userId" int REFERENCES auth_users(id), provider text, password text);
    CREATE TABLE leads (id serial PRIMARY KEY, photo text);
    INSERT INTO auth_users (name, email) VALUES ('Dana', 'dana@example.com'); INSERT INTO auth_accounts ("userId", provider, password) VALUES (1, 'credentials', 'hash');
    INSERT INTO leads (photo) VALUES ('https://ucarecdn.com/abc/'), ('https://ucarecdn.com/def/');`);
  const zip = new AdmZip();
  zip.addFile('my-app/web/package.json', Buffer.from('{}'));
  zip.addFile('my-app/web/src/index.js', Buffer.from('x'));
  zip.addFile('my-app/web/.env.production', Buffer.from('SECRET=1'));
  zip.addFile('my-app/database/production.sql', dump('anyt'));
  zip.addFile('my-app/database/development.sql', Buffer.from('CREATE TABLE dev_only (id int);\n'));
  zip.addFile('my-app/assets/logo.png', Buffer.from('PNG'));
  const app = mkApp('from-anything');
  db.prepare('INSERT INTO app_settings (app_id, separate_sandbox_db) VALUES (?, 1) ON CONFLICT(app_id) DO UPDATE SET separate_sandbox_db = 1').run(app.id);
  const dev = await read(app, 'export.zip', zip.toBuffer(), { database: 'development' });
  assert.deepEqual(dev.report.tables.map((t) => t.name), ['dev_only']);
  const r = await read(app, 'export.zip', zip.toBuffer());
  assert.equal(r.report.source, 'anything');
  assert.equal(r.report.database_file, 'my-app/database/production.sql');
  assert.deepEqual(r.report.other_databases, ['my-app/database/development.sql']);
  assert.deepEqual(r.report.env_files, ['my-app/web/.env.production']);
  assert.deepEqual(r.report.files.sample, ['my-app/assets/logo.png']);
  assert.deepEqual(r.report.old_links, [{ host: 'ucarecdn.com', count: 2 }]);
  assert.deepEqual(r.report.target.envs, ['sandbox']);
  const d = await go(app, r.id);
  assert.equal(d.status, 'done', d.error);
  assert.deepEqual(d.result.people, ['dana@example.com']);
  assert.equal(d.result.database.env, 'sandbox');
  assert.match(d.result.database.db_name, /_sandbox$/);
  assert.equal(readFileSync(join(DATA, 'apps/from-anything/sandbox/shared/data/imported/my-app/assets/logo.png'), 'utf8'), 'PNG');
  assert.equal(existsSync(join(DATA, 'apps/from-anything/production/shared/data')), false);
});

test('a zip of files alone, and files AppCrane refuses', async () => {
  const zip = new AdmZip();
  zip.addFile('avatars/a.png', Buffer.from('A'));
  zip.addFile('avatars/.env', Buffer.from('X=1'));
  const app = mkApp('files-only');
  const r = await read(app, 'avatars.zip', zip.toBuffer());
  assert.equal(r.report.source, 'files');
  const d = await go(app, r.id);
  assert.equal(d.status, 'done', d.error);
  assert.deepEqual(d.result.files, { count: 1, bytes: 1, path: '/data/imported' });

  for (const [name, buf, why] of [
    ['a.png', Buffer.from([0x89, 0x50, 0, 0, 1, 2, 3, 4, 5]), /not a database export/],
    ['a.sql', Buffer.from('SELECT 1;\n'), /No tables were found/],
    ['b.sql', Buffer.from('COPY public.t (a) FROM stdin;\n1\n\\.\n'), /rows for "t" but not the table/],
  ]) assert.match((await read(app, name, buf)).error, why);
  const slip = join(DATA, 'slip.zip');
  const z = new AdmZip(); z.addFile('aa/x.txt', Buffer.from('x')); writeFileSync(slip, Buffer.from(z.toBuffer().toString('latin1').replaceAll('aa/x.txt', '../x.txt'), 'latin1'));
  await assert.rejects(inspectUpload(slip), /unsafe file name/);
});

test('only the owner or a platform admin, and only their own upload', async () => {
  const app = db.prepare("SELECT * FROM apps WHERE slug = 'files-only'").get();
  const http = express();
  http.use(express.json());
  http.use('/api/apps', (await import('../server/routes/dataImport.js')).default);
  http.use(errorHandler);
  const srv = http.listen(0);
  await new Promise((ok) => srv.once('listening', ok));
  const call = async (u, method, path, body) => {
    const r = await fetch(`http://127.0.0.1:${srv.address().port}/api/apps/${app.slug}/data-imports${path}`, { method, headers: { 'x-api-key': u.key, 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
    return { status: r.status, body: r.status === 204 ? null : await r.json() };
  };
  try {
    const zip = new AdmZip(); zip.addFile('a.txt', Buffer.from('A'));
    assert.equal((await call(member, 'GET', '')).status, 403);
    assert.equal((await call(member, 'POST', '', { staged_token: stage(member, 'a.zip', zip.toBuffer()) })).status, 403);
    assert.equal((await call(owner, 'POST', '', { staged_token: stage(member, 'a.zip', zip.toBuffer()) })).status, 404, "someone else's upload");
    const s = await call(owner, 'POST', '', { staged_token: stage(owner, 'a.zip', zip.toBuffer()) });
    assert.equal(s.status, 202);
    assert.equal('done' in s.body, false);
    for (const [m, p] of [['GET', ''], ['POST', '/run'], ['POST', '/undo'], ['GET', '/people'], ['POST', '/people/grant'], ['DELETE', '']]) {
      assert.equal((await call(member, m, `/${s.body.id}${p}`, m === 'POST' ? {} : undefined)).status, 403, `${m} ${p}`);
    }
    for (let i = 0; i < 50 && (await call(owner, 'GET', `/${s.body.id}`)).body.status === 'reading'; i++) await new Promise((r) => setTimeout(r, 20));
    const other = mkApp('other-app');
    assert.throws(() => imp.getImport(owner.row, other, s.body.id), /No such import/);
    assert.equal((await call(owner, 'DELETE', `/${s.body.id}`)).status, 204);
    assert.equal(existsSync(join(DATA, 'data-imports', s.body.id)), false);
  } finally { srv.close(); }
});

test('expired imports and stray folders are removed', () => {
  db.prepare("UPDATE data_imports SET expires_at = datetime('now', '-1 minute')").run();
  mkdirSync(join(DATA, 'data-imports', 'stray'), { recursive: true });
  imp.sweepDataImports();
  assert.equal(db.prepare('SELECT count(*) n FROM data_imports').get().n, 0);
  assert.deepEqual(readdirSync(join(DATA, 'data-imports')), []);
});
