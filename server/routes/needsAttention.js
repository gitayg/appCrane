import { Router } from 'express';
import { requireAuth, requirePlatformAdmin } from '../middleware/auth.js';
import { getDb } from '../db.js';
import { collectNeedsAttention, digestHour, digestEnabled } from '../services/needsAttention.js';

// GET /api/needs-attention: everything on this server waiting for a platform
// admin, most severe first, with the daily mail's settings (platform admin).
const router = Router();

router.get('/needs-attention', requireAuth, requirePlatformAdmin, (req, res) => {
  const db = getDb();
  res.json({ ...collectNeedsAttention(db), digest: { enabled: digestEnabled(db), hour: digestHour(db) } });
});

export default router;
