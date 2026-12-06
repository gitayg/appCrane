import { Router } from 'express';
import { requireAuth, requirePlatformAdmin } from '../middleware/auth.js';
import { logAudit } from '../middleware/audit.js';
import { getDb } from '../db.js';
import { buildReport } from '../services/attestation/report.js';
import { renderReportHtml } from '../services/attestation/render.js';
import { verifyReport } from '../services/attestation/sign.js';

// The attestation report (services/attestation): platform admins only, no
// step-up to view. Every generation is audited as `attestation-report`.

const router = Router();

const day = (iso) => iso.slice(0, 10);

router.get('/attestation/report', requireAuth, requirePlatformAdmin, async (req, res, next) => {
  try {
    const r = await buildReport(getDb());
    const download = req.query.download === '1';
    logAudit(req.user.id, null, 'attestation-report', { format: 'json', download, summary: r.summary });
    if (download) res.setHeader('Content-Disposition', `attachment; filename="attestation-report-${day(r.generated_at)}.json"`);
    res.json(r);
  } catch (e) { next(e); }
});

router.get('/attestation/report.html', requireAuth, requirePlatformAdmin, async (req, res, next) => {
  try {
    const r = await buildReport(getDb());
    logAudit(req.user.id, null, 'attestation-report', { format: 'html', summary: r.summary });
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'");
    res.send(renderReportHtml(r));
  } catch (e) { next(e); }
});

router.post('/attestation/verify', requireAuth, requirePlatformAdmin, (req, res) => {
  const result = verifyReport(req.body);
  logAudit(req.user.id, null, 'attestation-report-verify', { ok: result.ok, generated_at: result.generated_at });
  res.json(result);
});

export default router;
