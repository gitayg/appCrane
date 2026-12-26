// Comments pinned on an app's sandbox or previews (migration 358). Anyone who
// can open the app reads and writes them. A thread is one comment with its
// replies, open until somebody resolves it.
import { getDb } from '../../db.js';
import { logAudit } from '../../middleware/audit.js';
import { AppError } from '../../utils/errors.js';
import { isAppOwnerOrPlatformAdmin } from '../permissions.js';
import { previewOf } from '../previews/store.js';

export const MAX_BODY = 4000;
export const MAX_OPEN_THREADS = 500;
const MAX_REPLIES = 200;
const LIST_LIMIT = 500;

const bad = (m) => new AppError(m, 400, 'VALIDATION');

/** Where a comment made on `app` belongs: the app itself, and the preview when `app` is one. */
export function commentPlace(app, db = getDb()) {
  const pv = previewOf(app.id, db);
  if (!pv) return { appId: app.id, slug: app.slug, name: app.name, preview: null };
  return { appId: pv.parent_id, slug: pv.parent_slug, name: pv.parent_name, preview: { slug: app.slug, branch: pv.branch, commit: pv.deployed_sha } };
}

function text(v, name, max, { required = false } = {}) {
  if (v === undefined || v === null) v = '';
  if (typeof v !== 'string') throw bad(`${name} must be text`);
  // eslint-disable-next-line no-control-regex
  const s = v.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '').trim();
  if (required && !s) throw bad(`${name} is required`);
  if (s.length > max) throw bad(`${name} is longer than ${max} characters`);
  return s;
}

function fraction(v, name) {
  if (v === undefined || v === null) return null;
  if (typeof v !== 'number' || !(v >= 0 && v <= 1)) throw bad(`${name} must be a number from 0 to 1`);
  return v;
}

/** A path inside the app: no host, and no query string, which can carry a token. */
function pagePath(v) {
  const p = text(v, 'page', 1000) || '/';
  if (!p.startsWith('/') || p.startsWith('//')) throw bad('page must be a path that starts with /');
  return p.split('?')[0];
}

const SELECT = `SELECT c.*, u.name AS author_name, r.name AS resolver_name
  FROM app_comments c LEFT JOIN users u ON u.id = c.user_id LEFT JOIN users r ON r.id = c.resolved_by`;

function view(row, user, manages) {
  return {
    id: row.id, body: row.body, created_at: row.created_at,
    author: { id: row.user_id, name: row.author_name || 'Removed user' },
    via_agent: row.via === 'agent',
    can_delete: manages || (row.user_id !== null && row.user_id === user.id),
  };
}

function threadView(row, replies, user, manages) {
  return {
    ...view(row, user, manages),
    page: row.page, selector: row.selector, element: row.element, off_x: row.off_x, off_y: row.off_y,
    preview: row.preview_slug ? { slug: row.preview_slug, branch: row.branch } : null,
    commit: row.commit_hash ? row.commit_hash.slice(0, 8) : null,
    resolved_at: row.resolved_at, resolved_by: row.resolved_at ? (row.resolver_name || 'Removed user') : null,
    replies: replies.map((r) => view(r, user, manages)),
  };
}

/**
 * Threads, newest first. On a preview: that preview's. On the app: the ones on
 * its sandbox, or with `everywhere` those of its previews too, running or gone.
 */
export function listComments(app, user, { status = 'all', everywhere = false } = {}) {
  if (!['open', 'resolved', 'all'].includes(status)) throw bad('status must be open, resolved or all');
  const db = getDb();
  const place = commentPlace(app, db);
  const where = ['c.app_id = ?', 'c.thread_id IS NULL'];
  const params = [place.appId];
  if (place.preview) { where.push('c.preview_slug = ?'); params.push(place.preview.slug); }
  else if (!everywhere) where.push('c.preview_slug IS NULL');
  if (status !== 'all') where.push(`c.resolved_at IS ${status === 'open' ? '' : 'NOT '}NULL`);
  const roots = db.prepare(`${SELECT} WHERE ${where.join(' AND ')} ORDER BY c.resolved_at IS NOT NULL, c.id DESC LIMIT ${LIST_LIMIT}`).all(...params);
  const manages = isAppOwnerOrPlatformAdmin(user, app);
  const repliesOf = db.prepare(`${SELECT} WHERE c.thread_id = ? ORDER BY c.id`);
  return {
    app: place.slug, preview: place.preview && { slug: place.preview.slug, branch: place.preview.branch },
    open: roots.filter((r) => !r.resolved_at).length,
    threads: roots.map((r) => threadView(r, repliesOf.all(r.id), user, manages)),
  };
}

function root(db, place, id) {
  const n = Number(id);
  const row = Number.isInteger(n) ? db.prepare(`${SELECT} WHERE c.id = ? AND c.app_id = ?`).get(n, place.appId) : null;
  // Asked through a preview, only that preview's comments exist.
  if (!row || (place.preview && row.preview_slug !== place.preview.slug)) throw new AppError('Comment not found', 404, 'NOT_FOUND');
  return row;
}
function threadRoot(db, place, id) {
  const row = root(db, place, id);
  if (row.thread_id) throw bad('That is a reply; use the id of the first comment of its thread');
  return row;
}
const one = (app, user, id) => {
  const db = getDb();
  const row = db.prepare(`${SELECT} WHERE c.id = ?`).get(id);
  return threadView(row, db.prepare(`${SELECT} WHERE c.thread_id = ? ORDER BY c.id`).all(id), user, isAppOwnerOrPlatformAdmin(user, app));
};

export function addComment(app, user, body, { via = 'person' } = {}) {
  const db = getDb();
  const place = commentPlace(app, db);
  const row = {
    body: text(body?.body, 'body', MAX_BODY, { required: true }),
    page: pagePath(body?.page),
    selector: text(body?.selector, 'selector', 2000),
    element: text(body?.element, 'element', 120),
    x: fraction(body?.off_x, 'off_x'),
    y: fraction(body?.off_y, 'off_y'),
  };
  const open = db.prepare('SELECT COUNT(*) AS n FROM app_comments WHERE app_id = ? AND thread_id IS NULL AND resolved_at IS NULL').get(place.appId).n;
  if (open >= MAX_OPEN_THREADS) throw new AppError(`This app has ${open} open comments. Resolve some first.`, 409, 'COMMENT_LIMIT');
  const commit = place.preview?.commit
    ?? db.prepare("SELECT commit_hash FROM deployments WHERE app_id = ? AND env = 'sandbox' AND status = 'live' ORDER BY id DESC LIMIT 1").get(app.id)?.commit_hash ?? null;
  const id = Number(db.prepare(`INSERT INTO app_comments
      (app_id, preview_slug, branch, user_id, via, body, page, selector, element, off_x, off_y, commit_hash)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
    .run(place.appId, place.preview?.slug ?? null, place.preview?.branch ?? null, user.id, via, row.body, row.page, row.selector, row.element, row.x, row.y, commit).lastInsertRowid);
  return one(app, user, id);
}

/** Replying to a resolved thread opens it again, unless `resolve` closes it with this reply. */
export function replyToComment(app, user, id, body, { via = 'person', resolve = false } = {}) {
  const db = getDb();
  const place = commentPlace(app, db);
  const r = threadRoot(db, place, id);
  const said = text(body, 'body', MAX_BODY, { required: true });
  if (db.prepare('SELECT COUNT(*) AS n FROM app_comments WHERE thread_id = ?').get(r.id).n >= MAX_REPLIES) {
    throw new AppError(`A thread holds at most ${MAX_REPLIES} replies. Start a new comment.`, 409, 'COMMENT_LIMIT');
  }
  db.transaction(() => {
    db.prepare(`INSERT INTO app_comments (app_id, thread_id, preview_slug, branch, user_id, via, body, page) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(r.app_id, r.id, r.preview_slug, r.branch, user.id, via, said, r.page);
    setState(db, r, resolve, user);
  })();
  return one(app, user, r.id);
}

function setState(db, r, resolved, user) {
  if (!!r.resolved_at === resolved) return;
  db.prepare(`UPDATE app_comments SET resolved_at = ${resolved ? "datetime('now')" : 'NULL'}, resolved_by = ? WHERE id = ?`).run(resolved ? user.id : null, r.id);
  logAudit(user.id, r.app_id, resolved ? 'comment-resolve' : 'comment-reopen', { comment: r.id, preview: r.preview_slug });
}

export function resolveComment(app, user, id, resolved) {
  if (typeof resolved !== 'boolean') throw bad('resolved must be true or false');
  const db = getDb();
  const r = threadRoot(db, commentPlace(app, db), id);
  setState(db, r, resolved, user);
  return one(app, user, r.id);
}

/** The author, the app's owner or a platform admin. Removing the first comment removes its thread. */
export function deleteComment(app, user, id) {
  const db = getDb();
  const r = root(db, commentPlace(app, db), id);
  if (r.user_id !== user.id && !isAppOwnerOrPlatformAdmin(user, app)) throw new AppError('Only its author, the app owner or a platform admin can delete a comment', 403, 'FORBIDDEN');
  db.prepare('DELETE FROM app_comments WHERE id = ?').run(r.id);
  logAudit(user.id, r.app_id, 'comment-delete', { comment: r.id, thread: r.thread_id, author_id: r.user_id });
}
