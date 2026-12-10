import { Router } from 'express';
import { getDb } from '../db.js';
import { requireAuth } from '../middleware/auth.js';
import { getPrefs, setPref } from '../services/alertPrefs.js';

// Mounted at /api/me/alert-prefs: which operational alert mail the caller gets.
//   GET  /api/me/alert-prefs   the caller's settings (services/alertPrefs.js getPrefs)
//   PUT  /api/me/alert-prefs   { app_id: number|null, family, enabled: true|false|null }
// app_id is checked by setPref against the apps the caller owns or administers.
const router = Router();
router.use(requireAuth);

const self = (req) => req.real_user || req.user;

router.get('/', (req, res) => {
  res.json(getPrefs(getDb(), self(req).id));
});

router.put('/', (req, res) => {
  const db = getDb();
  const userId = self(req).id;
  const { app_id: appId = null, family, enabled } = req.body || {};
  try {
    setPref(db, userId, { appId, family, enabled });
  } catch (e) {
    if (e.status) return res.status(e.status).json({ error: e.message });
    throw e;
  }
  res.json(getPrefs(db, userId));
});

export default router;
