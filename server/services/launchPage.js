// What the Launch page says about an app: tags, screenshots, and what the person
// looking may do with it (v2.211.0).

import { existsSync, mkdirSync, rmSync, writeFileSync } from 'fs';
import { join, resolve } from 'path';
import { AppError } from '../utils/errors.js';
import { isAppOwnerOrPlatformAdmin, userHasPlatformPermission } from './permissions.js';
import { copyRefusal } from './copyApp.js';

export const TAGS_MAX = 8;
export const TAG_LENGTH = 24;
export const SHOTS_MAX = 4;
export const SHOT_BYTES = 2 * 1024 * 1024;
export const SHOT_TYPES = Object.freeze({ png: 'image/png', jpg: 'image/jpeg', webp: 'image/webp' });

export const tagsOf = (db, appId) => db.prepare('SELECT tag FROM app_tags WHERE app_id = ? ORDER BY tag').all(appId).map((r) => r.tag);

/** Replace an app's tags. The caller has checked who may. */
export function setTags(db, app, tags) {
  if (!Array.isArray(tags) || tags.some((t) => typeof t !== 'string')) throw new AppError('tags must be a list of words', 400, 'VALIDATION');
  const seen = new Map();
  for (const raw of tags) {
    const t = raw.replace(/\s+/g, ' ').trim();
    if (!t) continue;
    if (t.length > TAG_LENGTH || !/^[\p{L}\p{N}][\p{L}\p{N} &+./-]*$/u.test(t)) throw new AppError(`A tag is up to ${TAG_LENGTH} letters, digits and spaces`, 400, 'VALIDATION');
    if (!seen.has(t.toLowerCase())) seen.set(t.toLowerCase(), t);
  }
  if (seen.size > TAGS_MAX) throw new AppError(`An app can have ${TAGS_MAX} tags`, 400, 'VALIDATION');
  db.transaction(() => {
    db.prepare('DELETE FROM app_tags WHERE app_id = ?').run(app.id);
    for (const t of seen.values()) db.prepare('INSERT INTO app_tags (app_id, tag) VALUES (?, ?)').run(app.id, t);
  })();
  return tagsOf(db, app.id);
}

const shotDir = (app) => join(resolve(process.env.DATA_DIR || './data'), 'apps', app.slug, 'screenshots');
const shotFile = (app, s) => join(shotDir(app), `${s.id}.${s.ext}`);
export const screenshotsOf = (db, appId) => db.prepare('SELECT id, caption FROM app_screenshots WHERE app_id = ? ORDER BY id').all(appId);

/** From the bytes, never from the name or type the browser sent. */
export function imageExt(buf) {
  if (buf.length > 24 && buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'png';
  if (buf.length > 24 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'jpg';
  if (buf.length > 24 && buf.toString('latin1', 0, 4) === 'RIFF' && buf.toString('latin1', 8, 12) === 'WEBP') return 'webp';
  return null;
}

export function addScreenshot(db, app, user, buf, caption) {
  const ext = Buffer.isBuffer(buf) ? imageExt(buf) : null;
  if (!ext) throw new AppError('A screenshot is a PNG, JPEG or WebP picture', 400, 'INVALID_FILE');
  if (buf.length > SHOT_BYTES) throw new AppError('A screenshot can be up to 2 MB', 400, 'FILE_TOO_LARGE');
  if (screenshotsOf(db, app.id).length >= SHOTS_MAX) throw new AppError(`An app can have ${SHOTS_MAX} screenshots. Remove one first.`, 409, 'LIMIT');
  const text = typeof caption === 'string' ? caption.replace(/\s+/g, ' ').trim().slice(0, 140) : '';
  db.transaction(() => {
    const id = db.prepare('INSERT INTO app_screenshots (app_id, ext, caption, created_by) VALUES (?, ?, ?, ?)').run(app.id, ext, text || null, user.id).lastInsertRowid;
    mkdirSync(shotDir(app), { recursive: true });
    writeFileSync(shotFile(app, { id, ext }), buf);
  })();
  return screenshotsOf(db, app.id);
}

const shotRow = (db, app, id) => {
  const row = db.prepare('SELECT id, ext FROM app_screenshots WHERE id = ? AND app_id = ?').get(Number(id), app.id);
  if (!row) throw new AppError('Screenshot not found', 404, 'NOT_FOUND');
  return row;
};

export function removeScreenshot(db, app, id) {
  const row = shotRow(db, app, id);
  db.prepare('DELETE FROM app_screenshots WHERE id = ?').run(row.id);
  rmSync(shotFile(app, row), { force: true });
  return screenshotsOf(db, app.id);
}

/** { path, type } of one picture. */
export function screenshotFile(db, app, id) {
  const row = shotRow(db, app, id);
  const path = shotFile(app, row);
  if (!existsSync(path)) throw new AppError('Screenshot not found', 404, 'NOT_FOUND');
  return { path, type: SHOT_TYPES[row.ext] };
}

export function aboutApp(db, app, user) {
  const manages = isAppOwnerOrPlatformAdmin(user, app);
  const live = db.prepare("SELECT 1 FROM deployments WHERE app_id = ? AND env = 'production' AND status = 'live' LIMIT 1").get(app.id);
  return {
    slug: app.slug, name: app.name, description: app.description || null, category: app.category || null,
    tags: tagsOf(db, app.id), screenshots: screenshotsOf(db, app.id),
    owners: db.prepare("SELECT u.name FROM app_user_roles r JOIN users u ON u.id = r.user_id WHERE r.app_id = ? AND r.app_role = 'owner' AND u.active = 1 ORDER BY u.id").all(app.id).map((r) => r.name),
    in_production: !!live,
    can_edit: manages,
    ...(manages && { copy: { allowed: userHasPlatformPermission(user, 'platform.create_app') && !copyRefusal(db, app), why_not: copyRefusal(db, app) || (userHasPlatformPermission(user, 'platform.create_app') ? null : 'You may not create apps on this server.') } }),
    limits: { tags: TAGS_MAX, screenshots: SHOTS_MAX },
  };
}
