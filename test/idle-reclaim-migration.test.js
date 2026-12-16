import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync, copyFileSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';

// Migration 342 (idle reclaim on by default), run by the real migration runner
// on databases that stopped at 341: the untouched platform value 0 becomes 7,
// a value a platform admin saved (updated_by set) is kept, 0 included.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-idle-mig-default-'));
process.env.ENCRYPTION_KEY = 'e'.repeat(64);
process.env.LOG_LEVEL = 'error';

const here = dirname(fileURLToPath(import.meta.url));
const real = join(here, '..', 'server', 'migrations');
const MIG = '342-idle-reclaim.sql';
const before = mkdtempSync(join(tmpdir(), 'crane-mig341-'));
for (const f of readdirSync(real)) if (/^\d{3}-[a-z0-9-]+\.sql$/.test(f) && f < MIG) copyFileSync(join(real, f), join(before, f));

const dbmod = await import('../server/db.js');
after(() => { dbmod._setMigrationsDirForTests(null); rmSync(before, { recursive: true, force: true }); });

/** A database at 341 with the platform row set by `seed`, then upgraded with the real migrations. */
function upgrade(seed) {
  const dir = mkdtempSync(join(tmpdir(), 'crane-idle-mig-'));
  dbmod._setMigrationsDirForTests(before);
  const db = dbmod.initDb(dir);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM _migrations WHERE name = ?').get(MIG).n, 0);
  seed(db);
  db.close();
  dbmod._setMigrationsDirForTests(null);
  const up = dbmod.initDb(dir);
  assert.equal(up.prepare('SELECT COUNT(*) AS n FROM _migrations WHERE name = ?').get(MIG).n, 1);
  return up;
}

test('an untouched install (0, updated_by NULL) is upgraded to 7 days', () => {
  const db = upgrade(() => {});
  assert.equal(db.prepare('SELECT inactive_days FROM sleep_platform WHERE id = 1').get().inactive_days, 7);
  db.close();
});

test('a value a platform admin saved is kept: 0 stays off, 30 stays 30', () => {
  const off = upgrade(db => db.prepare("UPDATE sleep_platform SET inactive_days = 0, updated_by = 1, updated_at = datetime('now') WHERE id = 1").run());
  assert.equal(off.prepare('SELECT inactive_days FROM sleep_platform WHERE id = 1').get().inactive_days, 0, 'an admin\'s deliberate off was turned on');
  off.close();
  const thirty = upgrade(db => db.prepare("UPDATE sleep_platform SET inactive_days = 30, updated_by = 1 WHERE id = 1").run());
  assert.equal(thirty.prepare('SELECT inactive_days FROM sleep_platform WHERE id = 1').get().inactive_days, 30);
  thirty.close();
});

test('the new columns exist: env_activity_last.last_user_id and env_sleep.inactive_days', () => {
  const db = upgrade(() => {});
  const cols = (t) => db.prepare(`PRAGMA table_info(${t})`).all().map(c => c.name);
  assert.ok(cols('env_activity_last').includes('last_user_id'));
  assert.ok(cols('env_sleep').includes('inactive_days'));
  db.close();
});
