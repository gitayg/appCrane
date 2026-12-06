import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readdirSync } from 'fs';
import { tmpdir } from 'os';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';

// On 2026-12-04 a server tree copied with macOS tar carried AppleDouble files
// (`._326-production-dual-approval.sql`), and initDb applied and recorded them
// as migrations. Only a file named like a real migration may run.

const ROOT = mkdtempSync(join(tmpdir(), 'crane-migname-'));
process.env.DATA_DIR = join(ROOT, 'default-data');

const db = await import('../server/db.js');
const { default: log } = await import('../server/utils/logger.js');

const warnings = [];
const realWarn = log.warn;
log.warn = (msg, meta) => { warnings.push(msg); realWarn(msg, meta); };

const MIG = join(ROOT, 'migrations');
mkdirSync(MIG);
// AppleDouble header (magic 00 05 16 07, version 00 02 00 00) then "Mac OS X" filler.
const appleDouble = Buffer.concat([
  Buffer.from([0x00, 0x05, 0x16, 0x07, 0x00, 0x02, 0x00, 0x00]),
  Buffer.from('Mac OS X        '),
  Buffer.alloc(64, 0),
  Buffer.from('CREATE TABLE apple_double_ran (x);'),
]);
writeFileSync(join(MIG, '001-x.sql'), 'CREATE TABLE real_one (x);');
writeFileSync(join(MIG, '._001-x.sql'), appleDouble);
writeFileSync(join(MIG, '.hidden.sql'), 'CREATE TABLE hidden_ran (x);');
writeFileSync(join(MIG, '001-x.sql.bak'), 'CREATE TABLE bak_ran (x);');
writeFileSync(join(MIG, 'README.md'), '# notes');
writeFileSync(join(MIG, 'notes.sql'), 'CREATE TABLE notes_ran (x);');
db._setMigrationsDirForTests(MIG);

const tables = (h) => h.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").all().map(r => r.name);
const applied = (h) => h.prepare('SELECT name FROM _migrations ORDER BY id').all().map(r => r.name);

test('only a real migration file is applied and recorded', () => {
  const h = db.initDb(join(ROOT, 'data-a'));
  console.log('applied:', JSON.stringify(applied(h)), 'tables:', JSON.stringify(tables(h)));
  assert.deepEqual(applied(h), ['001-x.sql']);
  assert.deepEqual(tables(h), ['_migrations', 'real_one']);
  assert.deepEqual(db.pendingMigrationNames(), []);
});

test('each skipped .sql name is warned about once', () => {
  db.initDb(join(ROOT, 'data-a'));
  for (const name of ['._001-x.sql', '.hidden.sql', 'notes.sql']) {
    assert.equal(warnings.filter(w => w.includes(name)).length, 1, `${name} warned once: ${JSON.stringify(warnings)}`);
  }
});

test('a bogus name already recorded in _migrations does not disturb pending detection', async () => {
  const dir = join(ROOT, 'data-b');
  const h = db.openDb(dir);
  h.exec("CREATE TABLE _migrations (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL, applied_at TEXT NOT NULL DEFAULT (datetime('now')))");
  h.prepare('INSERT INTO _migrations (name) VALUES (?)').run('._001-x.sql');
  assert.deepEqual(db.pendingMigrationNames(), ['001-x.sql']);

  const { listSnapshots } = await import('../server/services/updateSnapshot.js');
  process.env.DATA_DIR = dir;
  const before = listSnapshots().length;
  db.initDb(dir);
  const snaps = listSnapshots();
  assert.equal(snaps.length, before + 1, 'pending real migration still snapshots');
  assert.deepEqual(snaps[0].pending_migrations, ['001-x.sql']);
  assert.deepEqual(applied(db.getDb()), ['._001-x.sql', '001-x.sql'], 'history row left untouched');
  assert.deepEqual(db.pendingMigrationNames(), []);
  db.initDb(dir);
  assert.equal(listSnapshots().length, before + 1, 'nothing pending, no new snapshot');
});

test('every shipped migration matches the accepted name pattern', () => {
  const here = join(dirname(fileURLToPath(import.meta.url)), '..', 'server', 'migrations');
  const bad = readdirSync(here).filter(f => !db.MIGRATION_NAME_RE.test(f));
  assert.deepEqual(bad, [], 'a misnamed migration would be skipped at boot');
});
