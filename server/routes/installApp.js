import { Router } from 'express';
import { existsSync, readFileSync } from 'fs';
import { join, resolve } from 'path';
import { getDb } from '../db.js';
import { hashApiKey } from '../services/encryption.js';
import { isolationEnabled } from '../services/appOrigin.js';
import { readSessionCookie } from '../utils/sessionCookie.js';
import { resolveAppRole } from './identity.js';

// An app on a phone's home screen (v2.211.0). The Launch page links the manifest while
// "Put it on your phone" is open; the browser fetches it with the session cookie.
//   GET /launch/:slug/app.webmanifest   signed in and allowed to open the app, else 404
//   GET /launch/:slug/app-icon.svg      public, like /api/apps/:slug/icon; says nothing
//                                       about whether the app exists
export const installAppRouter = Router();
const SLUG_RE = /^[a-z0-9][a-z0-9-]*$/;
const ICONS = { png: 'image/png', jpg: 'image/jpeg', webp: 'image/webp', gif: 'image/gif' };

function appFor(req) {
  const slug = req.params.slug; const token = readSessionCookie(req);
  if (!SLUG_RE.test(slug) || !token) return null;
  const db = getDb();
  const app = db.prepare('SELECT * FROM apps WHERE slug = ?').get(slug);
  const session = app && db.prepare(`SELECT s.user_id, u.role AS crane_role FROM identity_sessions s JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ? AND s.scope = 'platform' AND datetime(s.expires_at) > datetime('now') AND u.active = 1`).get(hashApiKey(token));
  return session && resolveAppRole(db, session, app) !== 'none' ? app : null;
}

installAppRouter.get('/:slug/app.webmanifest', (req, res) => {
  res.setHeader('Cache-Control', 'private, no-store');
  const app = appFor(req);
  if (!app) return res.status(404).end();
  // On the platform host the app itself opens, full screen. An app with a host of its
  // own is another site to the phone, so there the Launch page's frame opens it.
  const start = isolationEnabled(getDb()) ? `/launch/${app.slug}` : `/${app.slug}/`;
  res.type('application/manifest+json').send(JSON.stringify({
    id: `/launch/${app.slug}`, name: app.name, short_name: app.name.length > 12 ? app.name.split(/\s+/)[0].slice(0, 12) : app.name,
    ...(app.description && { description: app.description.slice(0, 300) }),
    start_url: start, scope: '/', display: 'standalone',
    icons: [{ src: `/launch/${app.slug}/app-icon.svg`, sizes: 'any', type: 'image/svg+xml', purpose: 'any' }],
  }));
});

installAppRouter.get('/:slug/app-icon.svg', (req, res) => {
  const { slug } = req.params;
  if (!SLUG_RE.test(slug)) return res.status(404).end();
  const dir = resolve(join(process.env.DATA_DIR || './data', 'apps', slug));
  const ext = Object.keys(ICONS).find((e) => existsSync(join(dir, `icon.${e}`)));
  const inner = ext
    ? `<image width="512" height="512" preserveAspectRatio="xMidYMid slice" href="data:${ICONS[ext]};base64,${readFileSync(join(dir, `icon.${ext}`)).toString('base64')}"/>`
    : `<rect width="512" height="512" fill="#2563eb"/><text x="256" y="350" font-family="Arial, sans-serif" font-size="280" font-weight="700" fill="#fff" text-anchor="middle">${slug[0].toUpperCase()}</text>`;
  res.setHeader('Content-Security-Policy', "default-src 'none'; img-src data:; sandbox");
  res.setHeader('Cache-Control', 'public, max-age=300');
  res.type('image/svg+xml').send(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">${inner}</svg>`);
});
