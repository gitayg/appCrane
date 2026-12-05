import Database from 'better-sqlite3';
import { readFileSync, readdirSync, existsSync, mkdirSync, chmodSync, statSync } from 'fs';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';
import log from './utils/logger.js';
// Cyclic by construction: updateSnapshot.js imports getDb from here. Safe
// because `getDb` is a hoisted function declaration and is only ever called at
// runtime — and the pre-migration path passes its live handle in explicitly,
// so it never reaches the not-yet-published singleton at all.
import { createPreUpdateSnapshot } from './services/updateSnapshot.js';

const __dirname = dirname(fileURLToPath(import.meta.url));

let db;

export function getDb() {
  if (!db) throw new Error('Database not initialized. Call initDb() first.');
  return db;
}

/**
 * Open the database and publish the handle, applying NOTHING.
 *
 * initDb() was the only way to get a handle, so every caller that wanted to
 * read one row also migrated the schema as a side effect — including
 * `crane regenerate-key` and `crane reconcile`, two commands whose names
 * promise nothing of the sort. Normally harmless (a booted server has already
 * migrated, so there is nothing pending), it bites in one window: code on disk
 * newer than the running process, where the CLI would migrate the schema under
 * an older server still serving requests.
 *
 * A caller that opens this way is responsible for deciding what to do about a
 * schema behind its code — see pendingMigrationNames().
 */
export function openDb(dataDir) {
  const envDir = process.env.DATA_DIR;
  if (envDir === 'undefined' || envDir === 'null') throw new Error(`DATA_DIR is the string "${envDir}"; a caller assigned an unset value to process.env.DATA_DIR`);
  const dbDir = dataDir || envDir || join(__dirname, '..', 'data');
  if (!existsSync(dbDir)) mkdirSync(dbDir, { recursive: true });

  const dbPath = join(dbDir, 'deployhub.db');
  log.info(`Opening database at ${dbPath}`);

  db = new Database(dbPath);
  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');
  restrictDataFiles(dbDir, dbPath);
  cacheStatements(db);
  return db;
}

// The database holds every user, role and audit row, so only the account
// AppCrane runs as may read it. SQLite gives -wal and -shm the main file's mode.
// A sticky directory (/tmp) is shared by design and is left alone.
export function restrictDataFiles(dbDir, dbPath) {
  if (!(statSync(dbDir).mode & 0o1000)) chmodSync(dbDir, 0o700);
  for (const f of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`]) {
    if (existsSync(f)) chmodSync(f, 0o600);
  }
}

export const STATEMENT_CACHE_MAX = 500;
const STATEFUL_METHODS = ['pluck', 'raw', 'expand', 'safeIntegers', 'bind', 'iterate'];

/**
 * db.prepare(sql) returns one shared Statement per SQL text (LRU, bounded).
 * Compiling was a fifth of a /verify request's CPU, for the same few strings.
 *
 * A shared Statement must never carry one caller's state to the next. The
 * methods that would — the result-mode switches, bind(), and iterate(), which
 * keeps the statement busy until the iterator ends — run on a fresh, uncached
 * Statement instead and return that one, so chained use behaves exactly as
 * before and the cached copy is left untouched.
 */
function cacheStatements(handle) {
  const compile = handle.prepare.bind(handle);
  const cache = new Map();
  handle.prepare = (sql) => {
    let stmt = cache.get(sql);
    if (stmt) {
      cache.delete(sql);
      cache.set(sql, stmt);
      return stmt;
    }
    stmt = compile(sql);
    for (const m of STATEFUL_METHODS) stmt[m] = (...args) => compile(sql)[m](...args);
    cache.set(sql, stmt);
    if (cache.size > STATEMENT_CACHE_MAX) cache.delete(cache.keys().next().value);
    return stmt;
  };
}

/**
 * Migration files this database has not applied, newest-last. Reads only: an
 * absent _migrations table means an empty database, so every file is pending,
 * and the table is NOT created here — a question about the schema must not
 * write to it.
 */
export function pendingMigrationNames() {
  const table = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = '_migrations'").get();
  if (!table) return migrationFiles();
  const applied = new Set(db.prepare('SELECT name FROM _migrations').all().map(r => r.name));
  return migrationFiles().filter(f => !applied.has(f));
}

/** Open the database AND bring the schema up to this code. */
export function initDb(dataDir) {
  openDb(dataDir);
  snapshotBeforeMigrations();
  runMigrations();
  return db;
}

/**
 * Snapshot the database + .env when migrations are about to run (v2.30.0).
 *
 * This is the point where an upgrade can actually damage data. `git reset
 * --hard` doesn't: `data/` and `.env` are gitignored, so the pull leaves them
 * untouched. What mutates the database is the migrations applied on first boot
 * of the new code — ALTER TABLE, UPDATE, occasionally a table rebuild.
 *
 * Snapshotting here rather than only in /api/self-update matters for a reason
 * that isn't obvious: the self-update handler runs the code that is ALREADY
 * running, so a box on an older build pulls the new one without ever executing
 * the new snapshot logic — the first upgrade after shipping that feature is
 * exactly the one it can't protect. Migrations run in the NEW code, so a
 * snapshot taken here covers the upgrade that delivered it, and also covers
 * paths that skip /api/self-update entirely: a manual `git pull`, a container
 * rebuild, a restore onto a newer build.
 *
 * Gated on there being pending migrations, so ordinary restarts don't
 * accumulate snapshots. Best-effort: a failure is logged, never fatal — a
 * missing restore point must not stop the server from booting.
 */
function snapshotBeforeMigrations() {
  try {
    ensureMigrationsTable();
    const pending = pendingMigrations();
    if (pending.length === 0) return;

    log.info(`[snapshot] ${pending.length} migration(s) pending — snapshotting before applying: ${pending.join(', ')}`);
    // `db` (the live handle) is passed explicitly: the module singleton isn't
    // published until initDb returns, so getDb() would throw here.
    createPreUpdateSnapshot(join(__dirname, '..'), { reason: 'pre-migration', pending }, db);
  } catch (e) {
    log.warn(`[snapshot] pre-migration snapshot skipped: ${e.message}`);
  }
}

function ensureMigrationsTable() {
  db.exec(`CREATE TABLE IF NOT EXISTS _migrations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    applied_at TEXT NOT NULL DEFAULT (datetime('now'))
  )`);
}

let migrationsDirOverride = null;

export function _setMigrationsDirForTests(dir) {
  migrationsDirOverride = dir;
}

function migrationsPath() {
  return migrationsDirOverride || join(__dirname, 'migrations');
}

// Only `NNN-lowercase-name.sql` is a migration. A tree copied with macOS tar or
// zip carries AppleDouble files (`._326-*.sql`) that ended in .sql and were
// applied and recorded on 2026-12-04; dotfiles, backups and notes are skipped too.
export const MIGRATION_NAME_RE = /^\d{3}-[a-z0-9-]+\.sql$/;
const warnedSkipped = new Set();

function migrationFiles() {
  const migrationsDir = migrationsPath();
  if (!existsSync(migrationsDir)) return [];
  const files = [];
  for (const f of readdirSync(migrationsDir)) {
    if (MIGRATION_NAME_RE.test(f)) files.push(f);
    else if (!warnedSkipped.has(f)) {
      warnedSkipped.add(f);
      log.warn(`Skipping ${f} in ${migrationsDir}: not a migration file name (expected NNN-name.sql)`);
    }
  }
  return files.sort();
}

function pendingMigrations() {
  const applied = new Set(db.prepare('SELECT name FROM _migrations').all().map(r => r.name));
  return migrationFiles().filter(f => !applied.has(f));
}

function runMigrations() {
  ensureMigrationsTable();

  const migrationsDir = migrationsPath();
  if (!existsSync(migrationsDir)) return;

  const files = migrationFiles();

  const applied = new Set(
    db.prepare('SELECT name FROM _migrations').all().map(r => r.name)
  );

  // Migrations whose first non-blank line is `-- migration:no-transaction`
  // are run outside the implicit db.transaction wrapper. Required for any
  // SQL that touches connection-level state SQLite refuses to mutate inside
  // a transaction (PRAGMA writable_schema, PRAGMA foreign_keys, ...). The
  // tradeoff is a partial failure mid-file leaves the DB in an inconsistent
  // state, so keep these short and safely re-runnable.
  const NO_TX_RE = /^\s*--\s*migration:\s*no-transaction\b/im;

  for (const file of files) {
    if (applied.has(file)) continue;

    log.info(`Applying migration: ${file}`);
    const sql = readFileSync(join(migrationsDir, file), 'utf8');
    const noTransaction = NO_TX_RE.test(sql);

    if (noTransaction) {
      log.info(`  (running outside transaction; file declares migration:no-transaction)`);
      db.exec(sql);
      db.prepare('INSERT INTO _migrations (name) VALUES (?)').run(file);
    } else {
      db.transaction(() => {
        db.exec(sql);
        db.prepare('INSERT INTO _migrations (name) VALUES (?)').run(file);
      })();
    }

    log.info(`Migration ${file} applied`);
  }
}

export default { initDb, getDb };
