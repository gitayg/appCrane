import { Router } from 'express';
import { requireAuth, requireAppAccess } from '../middleware/auth.js';
import { AppError } from '../utils/errors.js';
import { isAppOwnerOrPlatformAdmin } from '../services/permissions.js';
import { createPreview, deletePreview, listPreviews, redeployPreview, updatePreviewSettings } from '../services/previews/index.js';

// A pull request or branch of an app at its own URL (services/previews/).
// Anyone who may deploy to the app's sandbox may open one (deploys are any
// member's); whether there are any, and what they are given, is the owner's.
// Mounted at /api; auth is per route.

const router = Router();

function requireOwner(req, res, next) {
  if (!isAppOwnerOrPlatformAdmin(req.user, req.appRow)) return next(new AppError('Preview settings are changed by the app owner or a platform admin', 403, 'FORBIDDEN'));
  next();
}
const list = (req) => listPreviews(req.appRow, { manages: isAppOwnerOrPlatformAdmin(req.user, req.appRow) });

/** GET /api/apps/:slug/previews */
router.get('/apps/:slug/previews', requireAuth, requireAppAccess, (req, res) => res.json(list(req)));

/** PUT /api/apps/:slug/previews/settings — { enabled?, share_sandbox_env?, comment_on_pr?, max_active?, ttl_days? } */
router.put('/apps/:slug/previews/settings', requireAuth, requireAppAccess, requireOwner, async (req, res, next) => {
  try {
    await updatePreviewSettings(req.appRow, req.body && typeof req.body === 'object' ? req.body : {}, req.user.id);
    res.json(list(req));
  } catch (e) { next(e); }
});

/** POST /api/apps/:slug/previews — { branch } */
router.post('/apps/:slug/previews', requireAuth, requireAppAccess, async (req, res, next) => {
  try {
    res.status(201).json({ preview: await createPreview(req.appRow, { branch: String(req.body?.branch ?? '').trim(), userId: req.user.id }) });
  } catch (e) { next(e); }
});

/** POST /api/apps/:slug/previews/:id/redeploy — build the same commit again */
router.post('/apps/:slug/previews/:id/redeploy', requireAuth, requireAppAccess, (req, res) => {
  redeployPreview(req.appRow, req.params.id);
  res.json(list(req));
});

/** DELETE /api/apps/:slug/previews/:id */
router.delete('/apps/:slug/previews/:id', requireAuth, requireAppAccess, async (req, res, next) => {
  try {
    const state = await deletePreview(req.appRow, req.params.id, req.user.id);
    res.json({ state, ...list(req) });
  } catch (e) { next(e); }
});

export default router;
