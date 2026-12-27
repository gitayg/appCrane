import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'child_process';
import { chownSync, existsSync, mkdtempSync, readdirSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { asPerson, asSystem, ownRowsSql, signIdentity, signIdentityV2 } from '../packages/tenant/index.js';
import { ROW_PROTECTION_SQL, classifyTable, rowProtection } from '../server/services/rowProtection.js';

// "Only my rows": ownRowsSql / asPerson / asSystem of packages/tenant, and AppCrane's
// check of which tables have it, against a real Postgres when one is installed
// (ubuntu-latest and the cloud container both ship it).

const root = '/usr/lib/postgresql';
const bin = existsSync(root) ? readdirSync(root).map((v) => join(root, v, 'bin')).filter((d) => existsSync(join(d, 'initdb'))).pop() : null;
const SECRET = 's'.repeat(43);

const req = (id, email, { admin = false } = {}) => {
  const h = { 'x-appcrane-user-id': String(id), 'x-appcrane-user-email': email, 'x-appcrane-is-admin': admin ? '1' : '0' };
  const ts = Math.floor(Date.now() / 1000); const get = (n) => h[n.toLowerCase()];
  return { headers: { ...h, 'x-appcrane-identity-ts': String(ts), 'x-appcrane-identity-sig': signIdentity(SECRET, ts, get), 'x-appcrane-identity-sig-v2': signIdentityV2(SECRET, ts, get) } };
};
const opts = { secret: SECRET };

test('ownRowsSql refuses anything that is not a plain name', () => {
  for (const [t, o] of [['a; DROP TABLE x', { column: 'c' }], ['a.b.c', { column: 'c' }], ['a', { column: 'c"' }], ['a', {}], ['a', { column: 'c', by: 'name' }], ['a', { column: 'c', type: 'int); --' }]]) {
    assert.throws(() => ownRowsSql(t, o), /appcrane-tenant/);
  }
});

test('asPerson refuses a forged identity before it takes a connection', async () => {
  let taken = 0;
  const pool = { connect: async () => { taken++; } };
  const r = req(1, 'a@x.test'); r.headers['x-appcrane-user-id'] = '2';
  await assert.rejects(asPerson(pool, r, () => {}, opts), /signature/);
  assert.equal(taken, 0);
});

test('classifyTable', () => {
  const t = (o) => classifyTable({ on: true, forced: true, rules: [{ open: false }], ...o });
  assert.deepEqual([t({}), t({ on: false }), t({ rules: [] }), t({ rules: [{ open: true }] }), t({ forced: false })], ['protected', 'none', 'locked', 'open', 'owner_free']);
});

const real = { skip: bin ? false : 'no Postgres server is installed here' };
let dir; let server;
const asPg = process.getuid?.() === 0 && bin ? { uid: Number(execFileSync('id', ['-u', 'postgres'])), gid: Number(execFileSync('id', ['-g', 'postgres'])) } : {};
const args = (user, db) => ['-h', dir, '-U', user, '-d', db, '-X', '-q', '-A', '-t', '-v', 'ON_ERROR_STOP=1'];
const psql = (user, db, sql) => execFileSync(join(bin, 'psql'), [...args(user, db), '-f', '-'], { input: sql, encoding: 'utf8', ...asPg }).trim();

/** One psql session behind node-postgres's connect/query/release, enough for the helper. */
function poolFor(user) {
  const child = spawn(join(bin, 'psql'), args(user, 'app').map((a) => (a === 'ON_ERROR_STOP=1' ? 'ON_ERROR_STOP=0' : a)), { ...asPg });
  let out = ''; let wake = () => {};
  child.stdout.on('data', (d) => { out += d; wake(); }); child.stderr.on('data', (d) => { out += `ERR ${d}`; });
  const query = async (text, params = []) => {
    out = '';
    child.stdin.write(`${text.replace(/\$(\d)/g, (_, n) => `'${String(params[n - 1]).replace(/'/g, "''")}'`)};\n\\warn\n\\echo <<end>>\n`);
    while (!out.includes('<<end>>')) await new Promise((r) => { wake = r; });
    await new Promise((r) => setTimeout(r, 15));
    const e = /ERROR: .*/.exec(out); if (e) throw new Error(e[0]);
    return out.split('\n').filter((l) => l && !l.startsWith('ERR') && l !== '<<end>>');
  };
  return { connect: async () => ({ query, release() {} }), query, end: () => child.stdin.end() };
}

before(() => {
  if (!bin) return;
  dir = mkdtempSync(join(tmpdir(), 'pgrows-'));
  if (asPg.uid) chownSync(dir, asPg.uid, asPg.gid);
  execFileSync(join(bin, 'initdb'), ['-D', join(dir, 'd'), '-U', 'postgres', '-A', 'trust', '--no-sync', '-E', 'UTF8', '--locale=C'], { stdio: 'ignore', ...asPg });
  server = spawn(join(bin, 'postgres'), ['-D', join(dir, 'd'), '-k', dir, '-c', 'listen_addresses=', '-c', 'fsync=off'], { stdio: 'ignore', ...asPg });
  for (let i = 0; ; i++) { try { psql('postgres', 'postgres', 'SELECT 1'); break; } catch (e) { if (i > 60) throw e; execFileSync('sleep', ['0.1']); } }
  psql('postgres', 'postgres', 'CREATE ROLE app LOGIN; CREATE DATABASE app OWNER app;');
  psql('app', 'app', `CREATE TABLE expenses (id serial PRIMARY KEY, user_id bigint NOT NULL, amount int);
    CREATE TABLE notes (id serial PRIMARY KEY, owner_email text NOT NULL, body text);
    CREATE TABLE claims (id serial PRIMARY KEY, user_id text); CREATE TABLE cities (name text); CREATE TABLE openly (user_id bigint);
    INSERT INTO expenses (user_id, amount) VALUES (1,10),(1,11),(2,20); INSERT INTO notes (owner_email, body) VALUES ('Ann@x.test','a'),('bob@x.test','b');
    ${ownRowsSql('expenses', { column: 'user_id', adminsSeeAll: true })}
    ${ownRowsSql('public.notes', { column: 'owner_email', by: 'email' })}
    ${ownRowsSql('public.notes', { column: 'owner_email', by: 'email' })}
    ALTER TABLE openly ENABLE ROW LEVEL SECURITY; ALTER TABLE openly FORCE ROW LEVEL SECURITY; CREATE POLICY everybody ON openly USING (true);`);
});
after(() => { server?.kill('SIGINT'); if (dir) setTimeout(() => rmSync(dir, { recursive: true, force: true }), 300); });

test('a person gets, changes and adds only their own rows', real, async () => {
  const pool = poolFor('app');
  const amounts = (r) => asPerson(pool, r, (c) => c.query('SELECT amount FROM expenses ORDER BY 1'), opts);
  assert.deepEqual(await amounts(req(1, 'ann@x.test')), ['10', '11']);
  assert.deepEqual(await amounts(req(2, 'bob@x.test')), ['20']);
  assert.deepEqual(await amounts(req(3, 'eve@x.test')), []);
  assert.deepEqual(await amounts(req(3, 'eve@x.test', { admin: true })), ['10', '11', '20']);
  assert.deepEqual(await asPerson(pool, req(1, 'ann@x.test'), (c) => c.query('SELECT body FROM notes'), opts), ['a'], 'e-mail in another case');
  assert.deepEqual(await asPerson(pool, req(1, 'ann@x.test'), (c) => c.query('UPDATE expenses SET amount = 0 WHERE user_id = 2 RETURNING id'), opts), []);
  await assert.rejects(asPerson(pool, req(1, 'ann@x.test'), (c) => c.query('INSERT INTO expenses (user_id, amount) VALUES (2, 5)'), opts), /row-level security/);
  // Nobody outside, also right after a person used the same connection.
  assert.deepEqual(await pool.query('SELECT amount FROM expenses'), []);
  assert.deepEqual(await asSystem(pool, (c) => c.query('SELECT amount FROM expenses ORDER BY 1')), ['10', '11', '20']);
  assert.deepEqual(await pool.query('SELECT amount FROM expenses'), []);
  pool.end();
});

test("AppCrane's check names the tables without it", real, async () => {
  const db = { prepare: () => ({ get: () => ({ id: 1, db_name: 'app', tenant: '' }) }) };
  const r = await rowProtection(db, { id: 1 }, 'production', { run: async (name, sql) => { assert.equal(name, 'app'); assert.equal(sql, ROW_PROTECTION_SQL); return psql('postgres', 'app', sql); } });
  assert.deepEqual(Object.fromEntries(r.tables.map((t) => [t.table, t.status])), { cities: 'none', claims: 'none', expenses: 'protected', notes: 'protected', openly: 'open' });
  assert.deepEqual(r.unprotected, ['claims', 'openly']);
});
