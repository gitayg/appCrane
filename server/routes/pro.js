import { Router } from 'express';
import { requireAuth, requirePlatformAdmin } from '../middleware/auth.js';
import { requireStepUp } from '../services/stepUp.js';
import { installId } from '../services/installCheckin.js';
import { logAudit } from '../middleware/audit.js';
import { AppError } from '../utils/errors.js';
import { getDb } from '../db.js';
import { checkLicence, loadPro, proStatus, LICENCE_SETTING } from '../pro/index.js';

// AppCrane Pro licence and status (server/pro/). Platform admin only.
//   GET    /api/pro          status; the install ID a licence is issued for.
//                            Never the licence text.
//   PUT    /api/pro/licence  { licence }: checked before it is stored, so a
//                            typo never replaces a working licence (step-up)
//   DELETE /api/pro/licence  removes it (step-up)

const router = Router();
const guard = [requireAuth, requirePlatformAdmin];
const view = () => ({ ...proStatus(), install_id: installId() });

router.get('/', ...guard, (req, res) => {
  res.json(view());
});

router.put('/licence', ...guard, requireStepUp('security_settings'), async (req, res) => {
  const text = req.body?.licence;
  if (typeof text !== 'string' || !text.trim()) throw new AppError('licence is required: paste the licence key you were sent', 400, 'VALIDATION');
  const v = checkLicence(text);
  if (!v.valid) throw new AppError(`This licence key was not accepted: ${v.reason}. The current licence is unchanged.`, 400, 'INVALID_LICENCE');
  getDb().prepare(`INSERT INTO settings (key, value) VALUES (?, ?)
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')`).run(LICENCE_SETTING, text.trim());
  logAudit(req.user.id, null, 'pro-licence-set', { licensee: v.licensee, features: v.features, expires_at: v.expires_at });
  await loadPro();
  res.json(view());
});

router.delete('/licence', ...guard, requireStepUp('security_settings'), async (req, res) => {
  const had = getDb().prepare('DELETE FROM settings WHERE key = ?').run(LICENCE_SETTING).changes > 0;
  logAudit(req.user.id, null, 'pro-licence-removed', { had_licence: had });
  await loadPro();
  res.json(view());
});

export default router;
