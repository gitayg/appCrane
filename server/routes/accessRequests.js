import { Router } from 'express';
import { requireAuth, requireAppAccess } from '../middleware/auth.js';
import { getDb } from '../db.js';
import { AppError } from '../utils/errors.js';
import { accessRequest, accessRequestView, decideAccess, mayDecideAccess } from '../services/accessDecision.js';

// One request for access to an app (services/accessDecision.js). Owner or platform admin.
//   GET  /api/apps/:slug/access-requests/:id
//   POST /api/apps/:slug/access-requests/:id/decide  { decision: 'approve'|'deny', reason? }
// The id is looked up together with the app requireAppAccess authorized.

const router = Router();

function mayDecide(req, _res, next) {
  next(mayDecideAccess(req.user, req.appRow) ? undefined : new AppError("Only the app's owner or a platform admin can decide who gets access.", 403, 'FORBIDDEN'));
}

router.get('/:slug/access-requests/:id', requireAuth, requireAppAccess, mayDecide, (req, res) => {
  const db = getDb();
  res.json({ request: accessRequestView(db, req.appRow, accessRequest(db, req.appRow, req.params.id)), app: { slug: req.appRow.slug, name: req.appRow.name } });
});

router.post('/:slug/access-requests/:id/decide', requireAuth, requireAppAccess, mayDecide, async (req, res) => {
  const { decision, reason } = req.body || {};
  res.json({ request: await decideAccess({ db: getDb(), app: req.appRow, user: req.user, requestId: req.params.id, decision, reason }) });
});

export default router;
