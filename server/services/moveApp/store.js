// Rows and directories of app moves (migration 373), shared by both directions.

import { existsSync, mkdirSync, readdirSync, rmSync, statfsSync } from 'fs';
import { join, resolve } from 'path';
import { randomBytes } from 'crypto';
import { getDb } from '../../db.js';
import { AppError } from '../../utils/errors.js';

export const KEEP_HOURS = 24;
export const dataDir = () => resolve(process.env.DATA_DIR || './data');
const root = () => join(dataDir(), 'app-moves');
export const dirOf = (id) => join(root(), id);
export const fileOf = (id) => join(dirOf(id), 'app.file');
export const wipe = (id) => rmSync(dirOf(id), { recursive: true, force: true });
export const now = () => new Date().toISOString().slice(0, 19).replace('T', ' ');
const RUNNING = "('exporting', 'reading', 'importing')";

// Tests: the engine handles, the file copy, the provisioning and the create tool.
export const seam = {};
export function __setMoveAppSeamForTests(s) { for (const k of Object.keys(seam)) delete seam[k]; Object.assign(seam, s || {}); }

export function freeSpace() {
  try { const s = statfsSync(existsSync(root()) ? root() : dataDir()); return s.bavail * s.bsize; } catch { return Infinity; }
}

export function create({ direction, appId = null, userId, filename, size = 0, status }) {
  const id = randomBytes(12).toString('hex');
  mkdirSync(root(), { recursive: true, mode: 0o700 });
  mkdirSync(dirOf(id), { mode: 0o700 });
  getDb().prepare(`INSERT INTO app_moves (id, direction, app_id, user_id, filename, size_bytes, status, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now', '+${KEEP_HOURS} hours'))`)
    .run(id, direction, appId, userId, filename, size, status);
  return row(id);
}

export const row = (id) => getDb().prepare('SELECT * FROM app_moves WHERE id = ?').get(id);

export function set(id, patch) {
  const k = Object.keys(patch);
  getDb().prepare(`UPDATE app_moves SET ${k.map((c) => `${c} = ?`).join(', ')} WHERE id = ?`).run(...k.map((c) => patch[c]), id);
}

export function remove(r) {
  if (['exporting', 'reading', 'importing'].includes(r.status)) throw new AppError('This is still running. Wait for it to finish.', 409, 'MOVE_RUNNING');
  wipe(r.id);
  getDb().prepare('DELETE FROM app_moves WHERE id = ?').run(r.id);
}

export const view = (r) => ({
  id: r.id, filename: r.filename, size_bytes: r.size_bytes, status: r.status, step: r.step, error: r.error,
  report: r.report_json ? JSON.parse(r.report_json) : null, result: r.result_json ? JSON.parse(r.result_json) : null,
  created_at: r.created_at, finished_at: r.finished_at, expires_at: r.expires_at,
});

// A request answers at once; tests wait for the work behind it.
export const withDone = (v, work) => Object.defineProperty(v, 'done', { value: work, enumerable: false });

/** Only messages written for a person reach one; anything else is for the log. */
export const shown = (e, fallback) => (e instanceof AppError ? e.message : e?.code === 'ENOSPC' || /No space left/i.test(e?.message || '') ? 'This server ran out of disk space.' : fallback);

/** Every few minutes: files past their day, and directories no row knows. */
export function sweepAppMoves() {
  const db = getDb();
  for (const r of db.prepare(`SELECT id FROM app_moves WHERE expires_at < datetime('now') AND status NOT IN ${RUNNING}`).all()) {
    wipe(r.id);
    db.prepare('DELETE FROM app_moves WHERE id = ?').run(r.id);
  }
  if (!existsSync(root())) return;
  for (const n of readdirSync(root())) if (!row(n)) wipe(n);
}

/** At boot: nothing is running any more. */
export function failInterruptedMoves() {
  const db = getDb();
  for (const r of db.prepare(`SELECT m.id, m.status, a.slug FROM app_moves m LEFT JOIN apps a ON a.id = m.app_id WHERE m.status IN ${RUNNING}`).all()) {
    wipe(r.id);
    const error = r.status === 'exporting' ? 'AppCrane restarted during the export. Export the app again.'
      : r.status === 'importing' && r.slug ? `AppCrane restarted before the app was complete. Delete ${r.slug} and bring the file in again.`
        : 'AppCrane restarted while working on the file. Upload it again.';
    db.prepare("UPDATE app_moves SET status = 'failed', step = NULL, error = ?, finished_at = datetime('now') WHERE id = ?").run(error, r.id);
  }
}
