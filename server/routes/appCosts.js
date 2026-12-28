import { Router } from 'express';
import { getDb } from '../db.js';
import { requireAppAccess, requireAuth, requirePlatformAdmin } from '../middleware/auth.js';
import { auditMiddleware } from '../middleware/audit.js';
import { AppError } from '../utils/errors.js';
import { appCosts, costMonths, costsCsv, monthCosts, setServerPrice, setTeam } from '../services/appCosts.js';

// What each app costs (services/appCosts.js).
//   GET /api/admin/costs?month=2026-12     platform admin: apps, teams, totals
//   GET /api/admin/costs.csv?month=
//   PUT /api/admin/costs/settings          { server_monthly_usd: number | null }
//   PUT /api/admin/costs/teams/:slug       { team: text | null }
//   GET /api/apps/:slug/costs              owner, platform admin (services/manageAccess.js)
const router = Router();
const monthOf = (req) => (typeof req.query.month === 'string' ? req.query.month : null);

router.get('/admin/costs', requireAuth, requirePlatformAdmin, (req, res) => {
  const db = getDb();
  res.json({ ...monthCosts(db, monthOf(req)), months: costMonths(db) });
});

router.get('/admin/costs.csv', requireAuth, requirePlatformAdmin, (req, res) => {
  const c = monthCosts(getDb(), monthOf(req));
  res.set('Content-Type', 'text/csv; charset=utf-8').set('Content-Disposition', `attachment; filename="app-costs-${c.month}.csv"`).set('Cache-Control', 'no-store');
  res.send(costsCsv(c));
});

router.put('/admin/costs/settings', requireAuth, requirePlatformAdmin, auditMiddleware('cost-settings'), (req, res) => {
  res.json({ server_monthly_usd: setServerPrice(getDb(), req.body?.server_monthly_usd, req.user) });
});

router.put('/admin/costs/teams/:slug', requireAuth, requirePlatformAdmin, auditMiddleware('app-team'), (req, res) => {
  const db = getDb();
  const app = db.prepare('SELECT * FROM apps WHERE slug = ?').get(req.params.slug);
  if (!app) throw new AppError('App not found', 404, 'NOT_FOUND');
  req.appRow = app;
  if (req.body?.team === undefined) throw new AppError('team is required: text, or null for the owner\'s department', 400, 'VALIDATION');
  setTeam(db, app, req.body.team);
  res.json({ ok: true });
});

router.get('/apps/:slug/costs', requireAuth, requireAppAccess, (req, res) => {
  res.json({ months: appCosts(getDb(), req.appRow) });
});

export default router;
