import { Router } from 'express';
import { requireAuth, requirePlatformAdmin } from '../middleware/auth.js';
import { getDb } from '../db.js';
import { ownershipReport } from '../services/ownership/report.js';
import { ownershipReportCsv } from '../services/ownership/csv.js';

// The ownership report (platform admins). Mounted at /api. The dormant window
// is the protected setting owner_dormant_after_days
// (PUT /api/settings/protected/owner_dormant_after_days).
const router = Router();

/** GET /api/admin/ownership-report — every app, its owners, their last activity and its state. */
router.get('/admin/ownership-report', requireAuth, requirePlatformAdmin, (req, res) => {
  res.json(ownershipReport(getDb()));
});

/** GET /api/admin/ownership-report.csv — the same report as CSV, one row per app. */
router.get('/admin/ownership-report.csv', requireAuth, requirePlatformAdmin, (req, res) => {
  const report = ownershipReport(getDb());
  res.set('Content-Type', 'text/csv; charset=utf-8');
  res.set('Content-Disposition', `attachment; filename="ownership-report-${report.generated_at.slice(0, 10)}.csv"`);
  res.set('Cache-Control', 'no-store');
  res.send(ownershipReportCsv(report));
});

export default router;
