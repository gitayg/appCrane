import { Router } from 'express';
import { requireAuth } from '../middleware/auth.js';
import { getDb } from '../db.js';
import { navAttentionCounts } from '../services/navAttention.js';

// GET /api/nav/attention: { counts: { <nav id>: n } } for the sidebar badges.
const router = Router();

router.get('/nav/attention', requireAuth, (req, res) => {
  res.json({ counts: navAttentionCounts(getDb(), req.user) });
});

export default router;
