import { Router } from 'express';
import { requireAuth, requireAppAccess } from '../middleware/auth.js';
import { getDb } from '../db.js';
import { appAnalytics, parseAnalyticsQuery } from '../services/appAnalytics/report.js';

// GET /api/apps/:slug/analytics?env=production|sandbox&days=7|30|90
//
// Traffic and page speed of one app (services/appAnalytics/). Behind the Manage
// page: requireAppAccess refuses app admins and members, because
// manageAccess.js does not list this route.
const router = Router();

router.get('/apps/:slug/analytics', requireAuth, requireAppAccess, (req, res) => {
  res.json(appAnalytics(getDb(), req.appRow, parseAnalyticsQuery(req.query)));
});

export default router;
