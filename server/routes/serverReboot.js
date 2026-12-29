// /api/server/reboot: restart the server AppCrane runs on (services/serverReboot.js).
// Every app goes down for a few minutes, so a platform admin must have just
// confirmed it's them; an API key or agent needs their one-off grant.
import { Router } from 'express';
import { getDb } from '../db.js';
import { requireAuth, requirePlatformAdmin } from '../middleware/auth.js';
import { logAudit } from '../middleware/audit.js';
import { requireStepUp } from '../services/stepUp.js';
import { cancelReboot, rebootState, scheduleReboot } from '../services/serverReboot.js';

const router = Router();
let deps;
export const _setRebootDepsForTests = (d) => { deps = d; };

router.get('/', requireAuth, requirePlatformAdmin, async (req, res) => {
  res.json(await rebootState(getDb(), deps));
});

router.post('/', requireAuth, requirePlatformAdmin, requireStepUp('restart_server'), async (req, res) => {
  const db = getDb();
  const { needed } = await rebootState(db, deps);
  await scheduleReboot(db, deps);
  logAudit(req.user.id, null, 'server-reboot-scheduled', { in_seconds: 60, for_updates: needed.packages });
  res.json(await rebootState(db, deps));
});

router.delete('/', requireAuth, requirePlatformAdmin, async (req, res) => {
  await cancelReboot(deps);
  logAudit(req.user.id, null, 'server-reboot-cancelled', {});
  res.json(await rebootState(getDb(), deps));
});

export default router;
