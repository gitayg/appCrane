import { Router } from 'express';
import { requireAuth, requireAppAccess, requirePlatformAdmin } from '../middleware/auth.js';
import { requireStepUp } from '../services/stepUp.js';
import { AppError } from '../utils/errors.js';
import { getDb } from '../db.js';
import { roleForUserOnApp } from '../services/permissions.js';
import { egressMode, setEgressMode, setAppEnforced, appEgressView } from '../services/egress/policy.js';
import { coderEgressView, setCoderEgressMode, helperEgressLog, HELPER_KINDS } from '../services/egress/helperPolicy.js';
import { proxyProbeStatus } from '../services/egress/helperContainer.js';

const coderView = () => ({ ...coderEgressView(), proxy_checks: proxyProbeStatus() });

// Egress allow-list (services/egress/*).
// adminRouter  /api/egress/settings          platform mode (platform admin)
//              /api/egress/coder             egress_coder_mode for the coder and
//                                            helper containers (platform admin)
//              /api/egress/coder/log         their logged destinations, per
//                                            container kind and app
// appRouter    /api/apps/:slug/egress         this app's state, allow-list and
//                                             recent egress events (owner, app
//                                             admin, platform admin); PUT turns
//                                             enforcement on for one app
//                                             (platform admin)

export const adminRouter = Router();

adminRouter.get('/settings', requireAuth, requirePlatformAdmin, (req, res) => {
  res.json({ mode: egressMode(), takes_effect: 'at the next deploy or restart of each app environment' });
});

adminRouter.put('/settings', requireAuth, requirePlatformAdmin, requireStepUp('security_settings'), (req, res) => {
  res.json({ mode: setEgressMode(req.body?.mode, req.user), takes_effect: 'at the next deploy or restart of each app environment' });
});

adminRouter.get('/coder', requireAuth, requirePlatformAdmin, (req, res) => {
  res.json(coderView());
});

adminRouter.put('/coder', requireAuth, requirePlatformAdmin, requireStepUp('security_settings'), (req, res) => {
  setCoderEgressMode(req.body?.mode, req.user);
  res.json(coderView());
});

adminRouter.get('/coder/log', requireAuth, requirePlatformAdmin, (req, res) => {
  const { kind, app, decision, limit } = req.query;
  if (kind != null && !HELPER_KINDS.includes(kind)) throw new AppError(`kind must be one of ${HELPER_KINDS.join(', ')}`, 400, 'VALIDATION');
  if (decision != null && decision !== 'allowed' && decision !== 'refused') throw new AppError('decision must be allowed or refused', 400, 'VALIDATION');
  if (app != null && typeof app !== 'string') throw new AppError('app must be one slug', 400, 'VALIDATION');
  const rows = helperEgressLog({ kind: kind || null, app: app ?? null, decision: decision || null, limit });
  const groups = {};
  for (const r of rows) {
    const key = `${r.kind}|${r.app}`;
    (groups[key] ||= { kind: r.kind, app: r.app || null, allowed: 0, refused: 0, destinations: [] });
    groups[key][r.decision] += 1;
    groups[key].destinations.push(r);
  }
  res.json({ ...coderView(), groups: Object.values(groups), rows: rows.length });
});

export const appRouter = Router();

function requireEgressViewer(req, _res, next) {
  if (req.user.role === 'platform_admin') return next();
  const tier = roleForUserOnApp(req.user, req.appRow);
  if (tier !== 'owner' && tier !== 'admin') return next(new AppError('Only an owner or admin of this app can see its egress settings.', 403, 'FORBIDDEN'));
  next();
}

function view(app) {
  const events = getDb().prepare(`SELECT ts, kind, summary, data FROM events WHERE app_id = ? AND kind IN ('egress.allowed', 'egress.refused')
    ORDER BY id DESC LIMIT 50`).all(app.id).map((e) => { let d = {}; try { d = JSON.parse(e.data || '{}'); } catch (_) {} return { ts: e.ts, kind: e.kind, ...d }; });
  return { ...appEgressView(app), recent: events };
}

appRouter.get('/:slug/egress', requireAuth, requireAppAccess, requireEgressViewer, (req, res) => {
  res.json(view(req.appRow));
});

appRouter.put('/:slug/egress', requireAuth, requirePlatformAdmin, requireAppAccess, requireStepUp('security_settings'), (req, res) => {
  setAppEnforced(req.appRow, req.body?.enforced, req.user);
  res.json({ ...view(req.appRow), redeploy_needed: true });
});
