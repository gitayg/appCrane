import { Router } from 'express';
import { requireAuth, requirePlatformAdmin } from '../middleware/auth.js';
import { logAudit } from '../middleware/audit.js';
import { getDb } from '../db.js';
import { governanceOverview, productionChanges } from '../services/governance/overview.js';
import { CSV_COLUMNS, changesCsvRows } from '../services/governance/changes.js';
import { toCsv } from '../services/evidencePack/util.js';

const router = Router();

const day = (iso) => iso.slice(0, 10);

router.get('/governance/overview', requireAuth, requirePlatformAdmin, (req, res) => {
  res.json(governanceOverview(getDb()));
});

// Evidence exports: the same overview as a file, and the production-change
// list as CSV. Both are audited, like the other evidence exports.
router.get('/governance/export.json', requireAuth, requirePlatformAdmin, (req, res) => {
  const o = governanceOverview(getDb());
  logAudit(req.user.id, null, 'governance-export', { format: 'json' });
  res.setHeader('Content-Disposition', `attachment; filename="governance-${day(o.generated_at)}.json"`);
  res.json(o);
});

router.get('/governance/production-changes.csv', requireAuth, requirePlatformAdmin, (req, res) => {
  const c = productionChanges(getDb());
  logAudit(req.user.id, null, 'governance-export', { format: 'csv' });
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="production-changes-${day(c.generated_at)}.csv"`);
  res.send(toCsv(changesCsvRows(c), CSV_COLUMNS));
});

export default router;
