// Approved building blocks (services/buildingBlocks.js). appRouter: an owner offers
// an app's code. router: the approved list for whoever may create apps, and the
// platform admins' review.
import { Router } from 'express';
import { requireAppUser, requireAuth, requirePlatformAdmin } from '../middleware/auth.js';
import { getDb } from '../db.js';
import { AppError } from '../utils/errors.js';
import { isAdmin } from '../utils/roles.js';
import { userHasPlatformPermission } from '../services/permissions.js';
import { allBlocks, approvedBlocks, blockFiles, blocksOfApp, decideBlock, offerBlock, offerRefusal, withdrawBlock } from '../services/buildingBlocks.js';

const router = Router();
export const appRouter = Router();

router.get('/', requireAuth, (req, res) => {
  const admin = isAdmin(req.user);
  if (!admin && !userHasPlatformPermission(req.user, 'platform.create_app')) throw new AppError('Building blocks are for people who may create apps.', 403, 'FORBIDDEN');
  res.json({ approved: approvedBlocks(), can_decide: admin, ...(admin && { all: allBlocks() }) });
});
router.get('/:id/files', requireAuth, requirePlatformAdmin, async (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json(await blockFiles(req.user, req.params.id, typeof req.query.path === 'string' ? req.query.path : null));
});
router.post('/:id/decision', requireAuth, requirePlatformAdmin, (req, res) => { res.json({ block: decideBlock(req.user, req.params.id, req.body || {}) }); });
router.post('/:id/withdraw', requireAuth, (req, res) => { res.json({ block: withdrawBlock(req.user, req.params.id) }); });

appRouter.get('/:slug/building-blocks', requireAuth, requireAppUser, (req, res) => {
  res.json({ blocks: blocksOfApp(req.appRow), why_not: offerRefusal(getDb(), req.appRow) });
});
appRouter.post('/:slug/building-blocks', requireAuth, requireAppUser, async (req, res) => {
  res.status(201).json({ block: await offerBlock(req.user, req.appRow, req.body || {}) });
});

export default router;
