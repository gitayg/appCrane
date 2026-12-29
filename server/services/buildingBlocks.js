// Approved building blocks (v2.216.0): the company's own starting points for new
// apps, next to AppCrane's three templates. An app's owner offers the app's code
// (its sign-in, its components, its look). A platform admin reads the files and
// approves. From then on anyone who may create apps can start from it, without
// being able to open the app it came from.
//
// What is approved is a frozen copy: one commit, no history, no .env file. Later
// changes to the app reach nobody until its owner offers it again and it is
// approved again. Only code is in it: no data, variable, secret or person.
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'fs';
import { join, resolve } from 'path';
import { getDb } from '../db.js';
import { AppError } from '../utils/errors.js';
import { isAdmin } from '../utils/roles.js';
import { logAudit } from '../middleware/audit.js';
import { isAppOwnerOrPlatformAdmin } from './permissions.js';
import { copyRefusal, snapshotOfApp } from './copyApp.js';

export const MAX_BUNDLE_BYTES = 10 * 1024 * 1024;
const SHOWN_FILE_BYTES = 256 * 1024;

const COLUMNS = `b.id, b.key, b.name, b.description, b.source_app_id, b.source_slug, b.commit_sha, b.file_count, b.status, b.note, b.proposed_by, b.proposed_at, b.decided_at, b.times_used,
  p.name AS proposed_by_name, d.name AS decided_by_name`;
const FROM = 'FROM building_blocks b LEFT JOIN users p ON p.id = b.proposed_by LEFT JOIN users d ON d.id = b.decided_by';

const text = (v, max) => String(v ?? '').replace(/[\u0000-\u001f\u007f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, max);
export const keyOf = (name) => String(name).toLowerCase().normalize('NFKD').replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40).replace(/-+$/, '');

async function withScratch(fn) {
  const root = join(resolve(process.env.DATA_DIR || './data'), 'tmp');
  mkdirSync(root, { recursive: true });
  const dir = mkdtempSync(join(root, 'block-'));
  try { return await fn(dir); } finally { rmSync(dir, { recursive: true, force: true }); }
}

/** What anyone who may create apps sees: approved ones, without the app they came from. */
export function approvedBlocks(db = getDb()) {
  return db.prepare(`SELECT b.key, b.name, b.description, b.file_count, b.decided_at AS approved_at, p.name AS from_person ${FROM} WHERE b.status = 'approved' ORDER BY b.name COLLATE NOCASE`).all();
}

/** Every offer, newest first, for platform admins. */
export function allBlocks(db = getDb()) {
  return db.prepare(`SELECT ${COLUMNS} ${FROM} ORDER BY b.status = 'pending' DESC, b.status = 'approved' DESC, b.id DESC LIMIT 200`).all();
}

export function blocksOfApp(app, db = getDb()) {
  return db.prepare(`SELECT ${COLUMNS} ${FROM} WHERE b.source_app_id = ? ORDER BY b.id DESC LIMIT 20`).all(app.id);
}

export function pendingBlockCount(db = getDb()) {
  return db.prepare("SELECT COUNT(*) AS n FROM building_blocks WHERE status = 'pending'").get().n;
}

const byId = (db, id) => {
  const b = db.prepare(`SELECT ${COLUMNS} ${FROM} WHERE b.id = ?`).get(Number(id));
  if (!b) throw new AppError('There is no such building block', 404, 'NOT_FOUND');
  return b;
};

/** Why this app cannot be offered, or null. */
export function offerRefusal(db, app) {
  if (app.source_type === 'image') return 'It runs a ready-made image, so there is no code to start from.';
  return copyRefusal(db, app)?.replace('to copy', 'to offer') || null;
}

export async function offerBlock(user, app, input = {}, db = getDb()) {
  if (!isAppOwnerOrPlatformAdmin(user, app)) throw new AppError("Only the app owner or a platform admin can offer an app's code as a building block.", 403, 'FORBIDDEN');
  const refusal = offerRefusal(db, app);
  if (refusal) throw new AppError(refusal, 409, 'NO_CODE');
  const name = text(input.name, 60); const description = text(input.description, 300); const key = keyOf(name);
  if (!key || !description) throw new AppError('A building block needs a name and a line on what it gives a new app.', 400, 'VALIDATION');
  const other = db.prepare("SELECT source_app_id FROM building_blocks WHERE key = ? AND status IN ('approved', 'pending') AND source_app_id IS NOT ?").get(key, app.id);
  if (other) throw new AppError(`There is already a building block called "${name}". Choose another name.`, 409, 'NAME_TAKEN');

  const made = await withScratch(async (dir) => {
    const git = await import('./localGit.js');
    const { snap } = await snapshotOfApp(db, app, join(dir, 'tree'), `Building block: ${name}`);
    const file = join(dir, 'block.bundle');
    git.bundleSnapshotSync(snap, file);
    const size = statSync(file).size;
    if (size > MAX_BUNDLE_BYTES) throw new AppError(`The code is ${Math.ceil(size / 1048576)} MB packed; a building block may be ${MAX_BUNDLE_BYTES / 1048576} MB. Take large files out of the repository first.`, 413, 'TOO_LARGE');
    mkdirSync(join(dir, 'read'));
    return { commit: snap.commit, bundle: readFileSync(file), files: git.openSnapshotSync(file, join(dir, 'read')).list().length };
  });
  if (!made.files) throw new AppError('The repository has no files.', 409, 'NO_CODE');

  const id = db.transaction(() => {
    // Offered again before anybody decided: the newer code takes its place.
    db.prepare("UPDATE building_blocks SET status = 'withdrawn', bundle = NULL, decided_at = datetime('now') WHERE key = ? AND status = 'pending'").run(key);
    return Number(db.prepare('INSERT INTO building_blocks (key, name, description, source_app_id, source_slug, commit_sha, file_count, bundle, proposed_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
      .run(key, name, description, app.id, app.slug, made.commit, made.files, made.bundle, user.id).lastInsertRowid);
  })();
  logAudit(user.id, app.id, 'building-block-offer', { id, block: key, commit: made.commit, files: made.files });
  return byId(db, id);
}

function assertPlatformAdmin(user) {
  if (!isAdmin(user)) throw new AppError('Only a platform admin decides about building blocks.', 403, 'FORBIDDEN');
}

/** approve | decline | retire, by a platform admin. `commit` must be the one that was looked at. */
export function decideBlock(user, id, { decision, note, commit } = {}, db = getDb()) {
  assertPlatformAdmin(user);
  const b = byId(db, id);
  const say = text(note, 300) || null;
  const from = { approve: 'pending', decline: 'pending', retire: 'approved' }[decision];
  if (!from) throw new AppError('decision must be approve, decline or retire', 400, 'VALIDATION');
  if (b.status !== from) throw new AppError(`This building block is ${b.status}, so it cannot be ${decision}d.`, 409, 'WRONG_STATE');
  if (decision === 'approve' && commit !== b.commit_sha) throw new AppError('Say which version you approve: its commit is missing or not this one.', 409, 'COMMIT_MISMATCH');
  db.transaction(() => {
    const end = db.prepare("UPDATE building_blocks SET status = ?, note = COALESCE(?, note), decided_by = ?, decided_at = datetime('now'), bundle = CASE WHEN ? THEN bundle END WHERE id = ?");
    if (decision === 'approve') for (const old of db.prepare("SELECT id FROM building_blocks WHERE key = ? AND status = 'approved'").all(b.key)) end.run('retired', null, user.id, 0, old.id);
    end.run({ approve: 'approved', decline: 'declined', retire: 'retired' }[decision], say, user.id, decision === 'approve' ? 1 : 0, b.id);
  })();
  logAudit(user.id, b.source_app_id, `building-block-${decision}`, { id: b.id, block: b.key, commit: b.commit_sha, note: say });
  return byId(db, b.id);
}

/** The person who offered it, or the app's owner, takes a pending offer back. */
export function withdrawBlock(user, id, db = getDb()) {
  const b = byId(db, id);
  const app = b.source_app_id && db.prepare('SELECT * FROM apps WHERE id = ?').get(b.source_app_id);
  if (!isAdmin(user) && !(app && isAppOwnerOrPlatformAdmin(user, app))) throw new AppError('There is no such building block', 404, 'NOT_FOUND');
  if (b.status !== 'pending') throw new AppError(`This building block is ${b.status}.`, 409, 'WRONG_STATE');
  db.prepare("UPDATE building_blocks SET status = 'withdrawn', bundle = NULL, decided_by = ?, decided_at = datetime('now') WHERE id = ?").run(user.id, b.id);
  logAudit(user.id, b.source_app_id, 'building-block-withdraw', { id: b.id, block: b.key });
  return byId(db, b.id);
}

/** What a platform admin reads before deciding: the file list, or one file. */
export async function blockFiles(user, id, path = null, db = getDb()) {
  assertPlatformAdmin(user);
  const b = byId(db, id);
  const row = db.prepare('SELECT bundle FROM building_blocks WHERE id = ?').get(b.id);
  if (!row.bundle) throw new AppError('The code of this one is no longer kept.', 410, 'GONE');
  return withScratch(async (dir) => {
    const git = await import('./localGit.js');
    writeFileSync(join(dir, 'block.bundle'), row.bundle, { mode: 0o600 });
    mkdirSync(join(dir, 'read'));
    const s = git.openSnapshotSync(join(dir, 'block.bundle'), join(dir, 'read'));
    if (path == null) return { commit: b.commit_sha, files: s.list() };
    const body = s.read(String(path));
    if (!body) throw new AppError('There is no such file', 404, 'NOT_FOUND');
    const binary = body.subarray(0, 8000).includes(0);
    return { path, size: body.length, binary, cut: !binary && body.length > SHOWN_FILE_BYTES, content: binary ? null : body.subarray(0, SHOWN_FILE_BYTES).toString('utf8') };
  });
}

/** Throws for a `building_block` argument that names no approved one. Returns its row, or null when omitted. */
export function assertBuildingBlock(ref, db = getDb()) {
  if (ref === undefined || ref === null || ref === '') return null;
  const b = db.prepare("SELECT id, key, name, commit_sha, file_count FROM building_blocks WHERE status = 'approved' AND key = ?").get(keyOf(ref));
  if (b) return b;
  const have = approvedBlocks(db).map((x) => x.key);
  throw new AppError(`There is no approved building block "${text(ref, 60)}". ${have.length ? `Use one of: ${have.join(', ')}.` : 'None is approved yet.'}`, 404, 'NO_SUCH_BLOCK');
}

/**
 * Make the block's code the first commit of a just-created app's repository. Never
 * throws: the app exists by now, so a failure is returned, as a template's is.
 */
export async function seedFromBlock(app, block, user, db = getDb()) {
  try {
    // By id: the version that was approved when the request was checked.
    const row = db.prepare("SELECT bundle FROM building_blocks WHERE id = ? AND status = 'approved'").get(block.id);
    if (!row?.bundle) throw new Error('it was withdrawn a moment ago');
    await withScratch(async (dir) => {
      const git = await import('./localGit.js');
      const file = join(dir, 'block.bundle');
      writeFileSync(file, row.bundle, { mode: 0o600 });
      git.adoptSnapshotSync(app.slug, app.branch || 'main', { dir: file, commit: block.commit_sha });
    });
    db.prepare('UPDATE apps SET last_managed_push_sha = ? WHERE id = ?').run(block.commit_sha, app.id);
    db.prepare('UPDATE building_blocks SET times_used = times_used + 1 WHERE id = ?').run(block.id);
    logAudit(user.id, app.id, 'building-block-use', { id: block.id, block: block.key, commit: block.commit_sha });
    return { id: block.key, seeded: true, files: block.file_count, commit: block.commit_sha };
  } catch (e) {
    return { id: block.key, seeded: false, error: e.message };
  }
}
