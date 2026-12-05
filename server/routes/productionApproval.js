import { Router } from 'express';
import { getDb } from '../db.js';
import { requireAuth, requireAppAccess } from '../middleware/auth.js';
import { auditMiddleware } from '../middleware/audit.js';
import { requireStepUp } from '../services/stepUp.js';
import { AppError } from '../utils/errors.js';
import { isPlatformAdmin } from '../utils/roles.js';
import {
  dualApprovalOn, setDualApproval, sidesFor, requestsForApp, viewRequest, describeRequest,
  approveRequest, rejectRequest, cancelRequest,
} from '../services/productionApproval.js';

// Dual approval for production (services/productionApproval.js).
//
//   GET  /api/apps/:slug/production-approval            the switch, the open request, the last few (any app member)
//   PUT  /api/apps/:slug/production-approval            { enabled } (platform admin, step-up, audited)
//   POST /api/apps/:slug/promotion-requests/:id/approve { side? } (owner or platform admin, step-up)
//   POST /api/apps/:slug/promotion-requests/:id/reject  { note? } (owner or platform admin, step-up)
//   POST /api/apps/:slug/promotion-requests/:id/cancel  (the requester)
//
// Requests are created by POST /api/apps/:slug/promote (routes/deploy.js).
// Every :id is looked up together with the app requireAppAccess authorized,
// so a request of another app is "not found", and the approver's roles are
// read at decision time, never from the request row.

const router = Router();
router.use(requireAuth);

function requirePlatformAdmin(req, res, next) {
  if (!isPlatformAdmin(req.user)) return next(new AppError('Only a platform admin can turn dual approval for production on or off.', 403, 'FORBIDDEN'));
  next();
}

function state(db, req) {
  const app = req.appRow;
  return {
    enabled: dualApprovalOn(db, app.id),
    can_change: isPlatformAdmin(req.user),
    you: sidesFor(req.user, app),
    ...requestsForApp(db, app, req.user),
  };
}

router.get('/:slug/production-approval', requireAppAccess, (req, res) => {
  res.json(state(getDb(), req));
});

router.put('/:slug/production-approval', requireAppAccess, requirePlatformAdmin, requireStepUp('security_settings'),
  auditMiddleware('production-approval-set'), (req, res) => {
    const enabled = req.body?.enabled;
    if (typeof enabled !== 'boolean') throw new AppError('enabled must be true or false', 400, 'VALIDATION');
    const db = getDb();
    setDualApproval(db, req.appRow, enabled, req.user);
    res.json(state(db, req));
  });

router.post('/:slug/promotion-requests/:id/approve', requireAppAccess, requireStepUp('promote_production'),
  auditMiddleware('promotion-request-approve'), async (req, res) => {
    const db = getDb();
    const side = req.body?.side ?? null;
    const out = await approveRequest({ db, app: req.appRow, user: req.user, requestId: req.params.id, side });
    const request = viewRequest(db, out.request, req.user, req.appRow);
    if (out.error) {
      const e = out.error;
      return res.status(e.status || 500).json({
        error: { code: e.code || 'PROMOTE_FAILED', message: e.message },
        ...(e.releaseCheck && { release_check: e.releaseCheck }),
        request,
      });
    }
    if (out.promoted) {
      const r = out.promoted;
      return res.json({
        message: `Approved. Promoting sandbox v${r.version || '?'} to production.`,
        deployment: { id: r.deployment_id, from_sandbox: r.from_sandbox, status: r.status },
        request,
      });
    }
    res.json({ message: `Approved. ${describeRequest(request)}`, request });
  });

router.post('/:slug/promotion-requests/:id/reject', requireAppAccess, requireStepUp('promote_production'),
  auditMiddleware('promotion-request-reject'), (req, res) => {
    const db = getDb();
    const row = rejectRequest({ db, app: req.appRow, user: req.user, requestId: req.params.id, note: req.body?.note });
    res.json({ message: `Promotion request #${row.id} rejected. Production was not changed.`, request: viewRequest(db, row, req.user, req.appRow) });
  });

router.post('/:slug/promotion-requests/:id/cancel', requireAppAccess, auditMiddleware('promotion-request-cancel'), (req, res) => {
  const db = getDb();
  const row = cancelRequest({ db, app: req.appRow, user: req.user, requestId: req.params.id });
  res.json({ message: `Promotion request #${row.id} cancelled.`, request: viewRequest(db, row, req.user, req.appRow) });
});

export default router;
