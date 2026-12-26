import { Router } from 'express';
import { getDb } from '../db.js';
import { requireAuth, requirePlatformAdmin } from '../middleware/auth.js';
import { logAudit } from '../middleware/audit.js';
import { AppError } from '../utils/errors.js';
import { createOAuthLimiter } from '../services/oauthRateLimit.js';
import { clientIp } from '../utils/clientIp.js';
import { refuseUnlessSsoOptional } from '../services/authPolicy.js';
import { redeemSetupLink, setupLinkUser } from '../services/setupLink.js';
import { hideSetupCard, setupStatus } from '../services/setupStatus.js';
import { addDemoApp } from '../services/demoApp.js';

// A new server's first steps.
//   POST /api/setup/link/check  { token }            whose sign-in link this is (open: the token is the proof)
//   POST /api/setup/link        { token, password }  spend it: sets that admin's first password
//   GET  /api/setup/status      the Get started card (platform admin)
//   POST /api/setup/demo-app    create and deploy the demo app (platform admin)
//   PUT  /api/setup/card        { hidden } (platform admin)

const router = Router();

const LIMIT = { max: 20, windowMs: 15 * 60_000 };
const linkLimit = createOAuthLimiter('setup-link', LIMIT, {
  refuse: (res) => res.status(429).json({ error: { code: 'RATE_LIMITED', message: 'Too many tries. Wait a quarter of an hour.' } }),
});

router.post('/link/check', linkLimit, (req, res) => {
  const user = setupLinkUser(getDb(), req.body?.token);
  if (!user) throw new AppError('This link was used already or is too old. Get a new one on the server: crane signin-link', 410, 'SETUP_LINK_INVALID');
  res.set('Cache-Control', 'no-store').json({ name: user.name, email: user.email });
});

router.post('/link', linkLimit, (req, res) => {
  const db = getDb();
  refuseUnlessSsoOptional(db, req, { method: 'setup-link', userId: setupLinkUser(db, req.body?.token)?.id ?? null });
  const user = redeemSetupLink(db, req.body?.token, req.body?.password);
  logAudit(user.id, null, 'setup-link-used', { method: 'setup-link', ip: clientIp(req) });
  res.set('Cache-Control', 'no-store').json({ email: user.email });
});

router.get('/status', requireAuth, requirePlatformAdmin, (req, res) => {
  res.set('Cache-Control', 'no-store').json(setupStatus(getDb()));
});

router.post('/demo-app', requireAuth, requirePlatformAdmin, async (req, res) => {
  const demo = await addDemoApp(req.user);
  logAudit(req.user.id, null, 'demo-app-added', { slug: demo.slug });
  res.status(202).json({ demo });
});

router.put('/card', requireAuth, requirePlatformAdmin, (req, res) => {
  if (typeof req.body?.hidden !== 'boolean') throw new AppError('hidden must be true or false', 400, 'VALIDATION');
  hideSetupCard(getDb(), req.body.hidden, req.user.id);
  res.json(setupStatus(getDb()));
});

export default router;
