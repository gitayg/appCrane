// Rows and rules of app previews (migration 356). No deploys here, so every
// listing can import it without pulling in the deployer.
import { getDb } from '../../db.js';
import { AppError } from '../../utils/errors.js';

export const PREVIEW_DEFAULTS = Object.freeze({ enabled: false, share_sandbox_env: false, comment_on_pr: false, max_active: 3, ttl_days: 14 });
const BOUNDS = { max_active: [1, 20], ttl_days: [1, 90] };

/** SQL condition that keeps previews out of a list of apps; `alias` is the apps table's. */
export const notPreview = (alias = 'apps') => `NOT EXISTS (SELECT 1 FROM app_previews pv WHERE pv.app_id = ${alias}.id)`;

/** The preview row of an app that is itself a preview, else null. */
export function previewOf(appId, db = getDb()) {
  return db.prepare(`SELECT p.*, a.slug AS parent_slug, a.name AS parent_name FROM app_previews p
    JOIN apps a ON a.id = p.parent_id WHERE p.app_id = ?`).get(appId) || null;
}

/** Map of preview app id -> { slug, name, branch } of what it previews. */
export function previewParentsById(db = getDb()) {
  return new Map(db.prepare('SELECT p.app_id, p.branch, a.slug, a.name FROM app_previews p JOIN apps a ON a.id = p.parent_id').all()
    .map((r) => [r.app_id, { slug: r.slug, name: r.name, branch: r.branch }]));
}

export function previewsOfParent(parentId, db = getDb()) {
  return db.prepare(`SELECT p.*, a.slug FROM app_previews p JOIN apps a ON a.id = p.app_id
    WHERE p.parent_id = ? ORDER BY p.last_push_at DESC, p.app_id DESC`).all(parentId);
}

export function getPreviewSettings(appId, db = getDb()) {
  const r = db.prepare('SELECT * FROM app_preview_settings WHERE app_id = ?').get(appId);
  if (!r) return { ...PREVIEW_DEFAULTS };
  return {
    enabled: !!r.enabled, share_sandbox_env: !!r.share_sandbox_env, comment_on_pr: !!r.comment_on_pr,
    max_active: r.max_active, ttl_days: r.ttl_days,
  };
}

export function savePreviewSettings(appId, body, userId, db = getDb()) {
  const next = getPreviewSettings(appId, db);
  let changed = 0;
  for (const k of ['enabled', 'share_sandbox_env', 'comment_on_pr']) {
    if (body[k] === undefined) continue;
    if (typeof body[k] !== 'boolean') throw new AppError(`${k} must be true or false`, 400, 'VALIDATION');
    next[k] = body[k];
    changed++;
  }
  for (const [k, [min, max]] of Object.entries(BOUNDS)) {
    if (body[k] === undefined) continue;
    if (!Number.isInteger(body[k]) || body[k] < min || body[k] > max) throw new AppError(`${k} must be a whole number from ${min} to ${max}`, 400, 'VALIDATION');
    next[k] = body[k];
    changed++;
  }
  if (!changed) throw new AppError('Nothing to change: send enabled, share_sandbox_env, comment_on_pr, max_active or ttl_days', 400, 'VALIDATION');
  db.prepare(`INSERT INTO app_preview_settings (app_id, enabled, share_sandbox_env, comment_on_pr, max_active, ttl_days, updated_by)
    VALUES (?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(app_id) DO UPDATE SET enabled = excluded.enabled, share_sandbox_env = excluded.share_sandbox_env,
      comment_on_pr = excluded.comment_on_pr, max_active = excluded.max_active, ttl_days = excluded.ttl_days,
      updated_by = excluded.updated_by, updated_at = datetime('now')`)
    .run(appId, next.enabled ? 1 : 0, next.share_sandbox_env ? 1 : 0, next.comment_on_pr ? 1 : 0, next.max_active, next.ttl_days, userId ?? null);
  return next;
}

/** A branch name that is safe as a git argument and in a page. Stricter than git, which is fine: a refused name is just not previewed. */
export function validBranch(b) {
  return typeof b === 'string' && b.length <= 200 && /^[A-Za-z0-9_][A-Za-z0-9_./@+#=-]*$/.test(b)
    && !b.includes('..') && !b.includes('//') && !b.includes('@{') && !b.endsWith('/') && !b.endsWith('.') && !b.endsWith('.lock');
}
export const validSha = (s) => typeof s === 'string' && /^[0-9a-f]{40}$/.test(s);
