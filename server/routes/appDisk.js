import { Router } from 'express';
import { getDb } from '../db.js';
import { requireAuth, requireAppAccess, requirePlatformAdmin } from '../middleware/auth.js';
import { AppError } from '../utils/errors.js';
import { roleForUserOnApp } from '../services/permissions.js';
import { stepUpRefusal, ctxFromReq, windowMinutes } from '../services/stepUp.js';
import { appView, setEnvLimits, convertEnv, dropOldCopy, platformOverview, assertEnv } from '../services/appDisk/operations.js';

// Per-app disk limits (services/appDisk).
// appRouter       /api/apps/:slug/disk                 both envs (owner, app admin, platform admin)
//                 PUT /api/apps/:slug/disk/:env        limits (platform admin, audited)
//                 POST /api/apps/:slug/disk/:env/convert         put the env on a disk image
//                 DELETE /api/apps/:slug/disk/:env/old-copy      delete what the convert left
//                                                      (both: platform admin, dashboard session, step-up)
// platformRouter  /api/platform/app-disks              every app env + defaults (platform admin)

// Read before requireAppAccess (written when it shadowed Express's req.app, which req.ip reads through).
function noteIp(req, _res, next) {
  req.disk_ip = req.ip || req.socket?.remoteAddress || 'unknown';
  next();
}

function requireDiskViewer(req, _res, next) {
  if (req.user.role === 'platform_admin') return next();
  const tier = roleForUserOnApp(req.user, req.appRow);
  if (tier !== 'owner' && tier !== 'admin') return next(new AppError('Only an owner or admin of this app can see its disk limits.', 403, 'FORBIDDEN'));
  next();
}

function requireDiskSession(req, _res, next) {
  if (req.auth_kind !== 'session') {
    return next(new AppError('A disk image is converted or its old copy deleted only from a signed-in dashboard session, not with an API key, MCP key or agent.', 403, 'SESSION_REQUIRED'));
  }
  next();
}

function requireDiskStepUp(req, _res, next) {
  const db = getDb();
  const err = stepUpRefusal(db, ctxFromReq(req), 'platform_archive');
  if (err) err.message = `Confirm it's you: to convert an app's data to a disk image or delete its old copy you need to have signed in within the last ${windowMinutes(db)} minutes.`;
  next(err || undefined);
}

function requireConfirm(req, _res, next) {
  if (req.body?.confirm !== true) return next(new AppError('send {"confirm": true}', 400, 'CONFIRM_REQUIRED'));
  next();
}

export const appRouter = Router();

appRouter.get('/:slug/disk', requireAuth, requireAppAccess, requireDiskViewer, async (req, res) => {
  res.json(await appView(req.appRow, req.user));
});

appRouter.put('/:slug/disk/:env', requireAuth, requirePlatformAdmin, requireAppAccess, async (req, res) => {
  assertEnv(req.params.env);
  res.json(await setEnvLimits(req.appRow, req.params.env, req.body, req.real_user || req.user));
});

appRouter.post('/:slug/disk/:env/convert', requireAuth, requirePlatformAdmin, noteIp, requireAppAccess, requireDiskSession, requireConfirm, requireDiskStepUp, async (req, res) => {
  res.json(await convertEnv(req.appRow, req.params.env, req.real_user || req.user, req.disk_ip));
});

appRouter.delete('/:slug/disk/:env/old-copy', requireAuth, requirePlatformAdmin, noteIp, requireAppAccess, requireDiskSession, requireConfirm, requireDiskStepUp, async (req, res) => {
  res.json(await dropOldCopy(req.appRow, req.params.env, req.real_user || req.user, req.disk_ip));
});

export const platformRouter = Router();

platformRouter.get('/app-disks', requireAuth, requirePlatformAdmin, async (req, res) => {
  res.json(await platformOverview());
});

export default appRouter;
