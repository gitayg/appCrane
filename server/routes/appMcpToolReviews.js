import { Router } from 'express';
import { getDb } from '../db.js';
import { requireAuth, requireAppAccess } from '../middleware/auth.js';
import { requireStepUp } from '../services/stepUp.js';
import { isAppOwnerOrPlatformAdmin } from '../services/permissions.js';
import { AppError } from '../utils/errors.js';
import { reviewsForApp, approveReview, rejectReview } from '../services/appMcp/toolPins.js';

// Withheld MCP tools of a hosted app (services/appMcp/toolPins.js).
//
//   GET  /api/apps/:slug/mcp-tool-reviews              open reviews and the last decided ones (any app member)
//   POST /api/apps/:slug/mcp-tool-reviews/:id/approve  { note?, def_hash? } pins the definition; the tool is served again
//        (def_hash: the definition the owner read; refused with 409 if the review shows another one now)
//   POST /api/apps/:slug/mcp-tool-reviews/:id/reject   { note? } the tool stays withheld
//
// A decision is made by a person: the app's owner or a platform admin, from a
// signed-in dashboard session, after a recent sign-in (step-up
// approve_mcp_tool). No API key, MCP key or agent can approve a tool, so an
// agent cannot clear the poisoned description it is reading. Every :id is
// looked up together with the app requireAppAccess authorized.

const router = Router();
router.use(requireAuth);

function requireOwnerSession(req, res, next) {
  if (!isAppOwnerOrPlatformAdmin(req.user, req.appRow) || req.view_as) {
    return next(new AppError("Only an owner of this app (or a platform admin) can approve or reject its MCP tools.", 403, 'FORBIDDEN'));
  }
  if (req.auth_kind !== 'session') {
    return next(new AppError('MCP tools are approved or rejected only from a signed-in dashboard session, not with an API key, MCP key or agent.', 403, 'SESSION_REQUIRED'));
  }
  next();
}

function view(db, req) {
  return {
    can_decide: isAppOwnerOrPlatformAdmin(req.user, req.appRow) && !req.view_as,
    reviews: reviewsForApp(db, req.appRow.id),
  };
}

router.get('/:slug/mcp-tool-reviews', requireAppAccess, (req, res) => {
  res.json(view(getDb(), req));
});

router.post('/:slug/mcp-tool-reviews/:id/approve', requireAppAccess, requireOwnerSession, requireStepUp('approve_mcp_tool'), (req, res) => {
  const db = getDb();
  const defHash = typeof req.body?.def_hash === 'string' ? req.body.def_hash : null;
  const r = approveReview(db, { app: req.appRow, user: req.user, id: req.params.id, note: req.body?.note, defHash });
  res.json({ message: `Approved: agents can use ${r.tool_name} on ${r.env} again.`, ...view(db, req) });
});

router.post('/:slug/mcp-tool-reviews/:id/reject', requireAppAccess, requireOwnerSession, requireStepUp('approve_mcp_tool'), (req, res) => {
  const db = getDb();
  const r = rejectReview(db, { app: req.appRow, user: req.user, id: req.params.id, note: req.body?.note });
  res.json({ message: `Rejected: ${r.tool_name} stays withheld on ${r.env} until a new definition is approved.`, ...view(db, req) });
});

export default router;
