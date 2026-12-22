import { Router } from 'express';
import { requireAuth, requireAppAccess } from '../middleware/auth.js';
import { AppError } from '../utils/errors.js';
import { isAppOwnerAdminOrPlatformAdmin, isAppOwnerOrPlatformAdmin } from '../services/permissions.js';
import { getPullView, savePullSettings, pullFromGithub } from '../services/githubPull.js';

// Pull a Crane-hosted app's code from GitHub with the owner's own token
// (services/githubPull.js). Mounted at /api; auth is per route. The token is
// write-only: no response here ever carries it, only has_token.

const router = Router();

function requirePullAdmin(req, res, next) {
  if (!isAppOwnerAdminOrPlatformAdmin(req.user, req.appRow)) {
    return next(new AppError('Pulling from GitHub is managed by the owner or an admin of this app', 403, 'FORBIDDEN'));
  }
  next();
}

const flag = (req, name) => ['1', 'true'].includes(new URL(req.originalUrl, 'http://local').searchParams.get(name));

/** GET /api/apps/:slug/github-pull[?check=1[&refresh=1]] — settings, last outcome, and with check the same/ahead/behind comparison. */
router.get('/apps/:slug/github-pull', requireAuth, requireAppAccess, requirePullAdmin, async (req, res, next) => {
  try {
    res.json(await getPullView(req.appRow, { check: flag(req, 'check'), refresh: flag(req, 'refresh') }));
  } catch (e) { next(e); }
});

/** PUT /api/apps/:slug/github-pull — { repo_url?, branch?, token? (null clears), auto_pull?, interval_minutes? } */
router.put('/apps/:slug/github-pull', requireAuth, requireAppAccess, requirePullAdmin, async (req, res, next) => {
  try {
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    if (body.token !== undefined && !isAppOwnerOrPlatformAdmin(req.user, req.appRow)) {
      throw new AppError('Only the app owner or a platform admin can set or remove the GitHub token', 403, 'FORBIDDEN');
    }
    res.json(await savePullSettings(req.appRow, body, req.user.id));
  } catch (e) { next(e); }
});

/** POST /api/apps/:slug/github-pull/run — pull now; a moved branch deploys to sandbox only. */
router.post('/apps/:slug/github-pull/run', requireAuth, requireAppAccess, requirePullAdmin, async (req, res, next) => {
  try {
    const { triggered, ...out } = await pullFromGithub(req.appRow, { trigger: 'manual', actorId: req.user.id });
    res.json({ ...out, sandbox: triggered });
  } catch (e) { next(e); }
});

export default router;
