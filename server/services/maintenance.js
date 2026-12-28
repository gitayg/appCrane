// Maintenance mode (v2.213.0). While it is on for an app's environment, people
// who open it get a page with the owner's message instead of the app; the app's
// owners and admins, and platform admins, still get in, to test. Nothing about
// the app itself changes: it keeps running, and so do deploys, jobs and workers.
//
// Two places answer, together every route Caddy has to an app:
//   - routes with sign-in: /api/identity/verify (routes/identity.js) returns the
//     page, which forward_auth hands to the client. Works from the next request.
//   - routes without it (headless, bypass paths, a custom domain without
//     sign-in): caddy.js points them at /api/_maintenance, so nobody passes
//     there, owners included. Turning it on or off reloads Caddy for these.
// A raw TCP port goes straight to the container and is not covered.

import { getDb } from '../db.js';
import { AppError } from '../utils/errors.js';
import { fromSqlTime, toSqlTime } from './envActivity.js';
import { caddyCountedRoutes } from './sleepPolicy.js';
import { frameLikeApp, tokenOk, WAKE_HEADER } from './sleepWakeHandler.js';
import { getIngressForApp } from './tcpIngress.js';

export const MESSAGE_MAX = 500;
export const MINUTES_MAX = 7 * 24 * 60;
const ENVS = ['production', 'sandbox'];

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

export const maintenanceRow = (db, appId, env) => db.prepare('SELECT * FROM app_maintenance WHERE app_id = ? AND env = ?').get(appId, env) || null;
/** App-envs in maintenance, as `id:env` (caddy.js). */
export const maintenanceSet = (db) => new Set(db.prepare('SELECT app_id, env FROM app_maintenance').all().map((r) => `${r.app_id}:${r.env}`));
/** Owners and admins of the app, and platform admins (resolveAppRole makes them admins), keep access. */
export const passesMaintenance = (appRole) => appRole === 'owner' || appRole === 'admin';

export function maintenanceView(db, app) {
  const out = {};
  for (const env of ENVS) {
    const r = maintenanceRow(db, app.id, env);
    out[env] = {
      on: !!r, message: r?.message ?? null, started_at: r?.started_at ?? null, expected_end_at: r?.expected_end_at ?? null,
      started_by: r?.started_by ? db.prepare('SELECT name FROM users WHERE id = ?').get(r.started_by)?.name ?? null : null,
      // Routes where even an owner gets the page, and a port the page cannot cover.
      closed_to_all: caddyCountedRoutes(app, env),
      tcp_port_open: getIngressForApp(db, app.id).ingress_type !== 'http',
    };
  }
  return out;
}

export async function setMaintenance(db, app, user, env, { on, message, minutes } = {}, now = Date.now()) {
  if (!ENVS.includes(env)) throw new AppError("env must be 'production' or 'sandbox'", 400, 'VALIDATION');
  if (typeof on !== 'boolean') throw new AppError('on must be true or false', 400, 'VALIDATION');
  if (message != null && (typeof message !== 'string' || message.length > MESSAGE_MAX)) throw new AppError(`message must be text of at most ${MESSAGE_MAX} characters`, 400, 'VALIDATION');
  if (minutes != null && (!Number.isInteger(minutes) || minutes < 1 || minutes > MINUTES_MAX)) throw new AppError(`minutes must be a whole number from 1 to ${MINUTES_MAX}`, 400, 'VALIDATION');
  const was = maintenanceRow(db, app.id, env);
  if (on) {
    db.prepare(`INSERT INTO app_maintenance (app_id, env, message, started_at, expected_end_at, started_by) VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(app_id, env) DO UPDATE SET message = excluded.message, expected_end_at = excluded.expected_end_at`)
      .run(app.id, env, message?.trim() || null, toSqlTime(now), minutes ? toSqlTime(now + minutes * 60_000) : null, user?.id ?? null);
  } else db.prepare('DELETE FROM app_maintenance WHERE app_id = ? AND env = ?').run(app.id, env);

  if (!!was !== on) {
    if (caddyCountedRoutes(app, env).length) {
      try { await (await import('./caddy.js')).reloadCaddy(); } catch (e) {
        // The row and the routes must agree, or part of the app says one thing and part another.
        if (on) db.prepare('DELETE FROM app_maintenance WHERE app_id = ? AND env = ?').run(app.id, env);
        else db.prepare('INSERT OR IGNORE INTO app_maintenance (app_id, env, message, started_at, expected_end_at, started_by) VALUES (?, ?, ?, ?, ?, ?)')
          .run(was.app_id, was.env, was.message, was.started_at, was.expected_end_at, was.started_by);
        throw new AppError(`The web server did not take the change, so nothing changed: ${e.message}`, 502, 'CADDY_RELOAD_FAILED');
      }
    }
    // No "down" mail goes out during maintenance (healthChecker.js); an app that is still down afterwards gets it now.
    if (!on && db.prepare('SELECT is_down FROM health_state WHERE app_id = ? AND env = ?').get(app.id, env)?.is_down) {
      import('./emailService.js').then((m) => m.notifyHealthChange(app.id, env, 'down')).catch(() => {});
    }
  }
  return maintenanceView(db, app);
}

function backIn(row, now) {
  const end = fromSqlTime(row.expected_end_at);
  if (!end) return null;
  const min = Math.ceil((end - now) / 60_000);
  if (min <= 0) return 'It should be back any moment.';
  if (min < 90) return `Expected back in about ${min} minute${min === 1 ? '' : 's'}.`;
  const h = Math.round(min / 60);
  return h < 36 ? `Expected back in about ${h} hours.` : `Expected back in about ${Math.round(h / 24)} days.`;
}

/** Answer a request for an app in maintenance: a page for a browser, JSON for anything else. */
export function sendMaintenance(db, req, res, app, env, row, now = Date.now()) {
  const name = app.name || app.slug;
  const end = fromSqlTime(row.expected_end_at);
  const wait = end && end > now ? Math.min(3600, Math.ceil((end - now) / 1000)) : 300;
  res.status(503).set('Cache-Control', 'no-store').set('Retry-After', String(wait));
  const method = String(req.headers['x-forwarded-method'] || req.method);
  if (!(method === 'GET' || method === 'HEAD') || !String(req.headers.accept || '').includes('text/html')) {
    return res.json({ error: { code: 'MAINTENANCE', message: row.message || `${name} is down for maintenance.`, expected_end_at: end ? new Date(end).toISOString() : null } });
  }
  // It stands in for the app, so it may be framed where the app may, and by the dashboard.
  frameLikeApp(db, app, res);
  if (res.getHeader('X-Frame-Options')) {
    res.removeHeader('X-Frame-Options');
    res.set('Content-Security-Policy', `frame-ancestors 'self'${process.env.CRANE_DOMAIN ? ` https://${process.env.CRANE_DOMAIN}` : ''}`);
  }
  const back = backIn(row, now);
  return res.type('html').send(`<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><meta http-equiv="refresh" content="60"><title>${esc(name)} is down for maintenance</title>
<style>:root{color-scheme:light dark}body{background:light-dark(#f1f5f9,#0f1117);color:light-dark(#0f172a,#e4e4e7);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;box-sizing:border-box}
.card{background:light-dark(#fff,#1a1d27);border:1px solid light-dark(#e2e8f0,#2a2d3a);border-radius:12px;padding:36px;max-width:520px;width:100%;text-align:center;box-sizing:border-box}
h1{margin:0 0 12px;font-size:1.35rem;font-weight:600}.msg{white-space:pre-line;overflow-wrap:anywhere}p{line-height:1.55;margin:10px 0}.dim{color:light-dark(#64748b,#a1a1aa);font-size:.9rem}</style></head>
<body><main class="card"><h1>${esc(name)} is down for maintenance</h1>
<p class="msg">${esc(row.message || 'We are working on it and it will be back soon.')}</p>
${back ? `<p><strong>${esc(back)}</strong></p>` : ''}<p class="dim">This page opens the app by itself when it is ready.</p></main></body></html>`);
}

/**
 * /api/_maintenance/<slug>[-sandbox], where Caddy sends the routes without
 * sign-in. Anyone can call it directly, so without Caddy's token it says
 * nothing about the app. Maintenance that has just ended answers "try again".
 */
export function maintenanceRoute(req, res) {
  const db = getDb();
  const seg = String(req.params.target || '');
  const env = seg.endsWith('-sandbox') ? 'sandbox' : 'production';
  const app = tokenOk(db, req.headers[WAKE_HEADER]) ? db.prepare('SELECT * FROM apps WHERE slug = ?').get(seg.replace(/-sandbox$/, '')) : null;
  const row = app && maintenanceRow(db, app.id, env);
  if (!row) return res.status(503).set('Cache-Control', 'no-store').set('Retry-After', '5').type('text').send('This app is not available right now. Try again in a moment.');
  return sendMaintenance(db, req, res, app, env, row);
}
