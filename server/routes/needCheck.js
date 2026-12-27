import { Router } from 'express';
import { getDb } from '../db.js';
import { requireAppAccess, requireAuth, requirePlatformAdmin } from '../middleware/auth.js';
import { auditMiddleware } from '../middleware/audit.js';
import { DAYS_MAX, DAYS_MIN, answerNeedCheck, needCheckSettings, needCheckView, setNeedCheckSettings } from '../services/needCheck.js';

// "Still need this app?" (services/needCheck.js).
//   GET/POST /api/apps/:slug/need-check   the app owner and platform admins
//                                         (services/manageAccess.js closes it to everyone else)
//   GET/PUT  /api/need-check/settings     platform admins: { enabled, days }
const router = Router();
const limits = { days: [DAYS_MIN, DAYS_MAX] };

router.get('/apps/:slug/need-check', requireAuth, requireAppAccess, (req, res) => {
  res.json({ check: needCheckView(getDb(), req.appRow, req.user) });
});

router.post('/apps/:slug/need-check', requireAuth, requireAppAccess, auditMiddleware('need-check-answer'), (req, res) => {
  const { answer, note } = req.body || {};
  res.json({ check: answerNeedCheck(getDb(), req.appRow, req.user, { answer, note }) });
});

router.get('/need-check/settings', requireAuth, requirePlatformAdmin, (req, res) => {
  res.json({ settings: needCheckSettings(getDb()), limits });
});

router.put('/need-check/settings', requireAuth, requirePlatformAdmin, auditMiddleware('need-check-settings'), (req, res) => {
  const { enabled, days } = req.body || {};
  res.json({ settings: setNeedCheckSettings(getDb(), { enabled, days }, req.user.id), limits });
});

export default router;
