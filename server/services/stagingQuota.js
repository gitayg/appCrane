import { existsSync, readFileSync, readdirSync, statSync } from 'fs';
import { join, resolve } from 'path';
import { getDb } from '../db.js';
import { AppError } from '../utils/errors.js';

// How much one person may have staged at a time, over every way of staging a
// file: the bytes sit in DATA_DIR until they are used or swept, so without a
// limit a loop of uploads fills the disk the database is on.

export function stagedUserMaxBytes() {
  return parseInt(process.env.STAGED_USER_MAX_BYTES || String(2 * 1024 ** 3), 10);
}

// Chunked uploads (routes/stagedFiles.js) live only on disk until finalized.
function chunkedBytes(userId) {
  const root = join(resolve(process.env.DATA_DIR || './data'), 'staged');
  if (!existsSync(root)) return 0;
  let total = 0;
  for (const name of readdirSync(root)) {
    try {
      const meta = JSON.parse(readFileSync(join(root, name, 'upload.json'), 'utf8'));
      if (meta.user_id === userId) total += statSync(join(root, name, meta.filename)).size;
    } catch (_) { /* not a chunked upload, or just swept */ }
  }
  return total;
}

// Uploads still arriving, which no row or finished file shows yet.
const arriving = new Map();

/** Bytes this person has staged or been promised (an unused upload URL counts at its declared size). */
export function stagedBytes(userId, db = getDb()) {
  const n = (sql) => db.prepare(sql).get(userId).n || 0;
  return n('SELECT SUM(size_bytes) n FROM staged_files WHERE user_id = ?')
    + n("SELECT SUM(size_bytes) n FROM stage_upload_tokens WHERE user_id = ? AND used_at IS NULL AND expires_at > datetime('now')")
    + n('SELECT SUM(length(content)) n FROM stage_chunks WHERE user_id = ?')
    + chunkedBytes(userId) + (arriving.get(userId) || 0);
}

/** Throws 413 STAGING_FULL when `incoming` more bytes would pass the person's limit. */
export function assertStagingRoom(userId, incoming = 0, db = getDb()) {
  const max = stagedUserMaxBytes();
  const have = stagedBytes(userId, db);
  if (have + incoming > max) {
    throw new AppError(`You have ${have} bytes staged and ${incoming} more would pass the limit of ${max} per person. Staged files are removed when they expire; use or wait for the ones you have.`, 413, 'STAGING_FULL');
  }
}

/** Holds room for an upload that is about to arrive; call the returned function when it is over. */
export function reserveStagingRoom(userId, bytes) {
  assertStagingRoom(userId, bytes);
  arriving.set(userId, (arriving.get(userId) || 0) + bytes);
  let held = true;
  return () => {
    if (!held) return;
    held = false;
    const left = arriving.get(userId) - bytes;
    if (left > 0) arriving.set(userId, left); else arriving.delete(userId);
  };
}
