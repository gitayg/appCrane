import { Router } from 'express';
import { requireAuth, requireAppUser } from '../middleware/auth.js';
import { logAudit } from '../middleware/audit.js';
import { AppError } from '../utils/errors.js';
import { getDb } from '../db.js';
import { isAppOwnerOrPlatformAdmin } from '../services/permissions.js';
import { agentHintFiles, agentHintStatus, canWriteRepo } from '../services/agentHint.js';

// "This app lives on AppCrane" in the app's AGENTS.md and CLAUDE.md
// (services/agentHint.js). The answer says what is in the repository, so it is
// the owner's and platform admins', like the rest of the code.
//   GET  /api/apps/:slug/agent-hint
//   POST /api/apps/:slug/agent-hint   commits the section; starts no deploy
const router = Router();

const ownerOnly = (req) => {
  if (!isAppOwnerOrPlatformAdmin(req.user, req.appRow)) throw new AppError("Only the app owner or a platform admin can see or change the app's code", 403, 'FORBIDDEN');
};

router.get('/:slug/agent-hint', requireAuth, requireAppUser, async (req, res) => {
  ownerOnly(req);
  res.json(await agentHintStatus(req.appRow));
});

router.post('/:slug/agent-hint', requireAuth, requireAppUser, async (req, res) => {
  ownerOnly(req);
  const app = req.appRow;
  if (!canWriteRepo(app)) throw new AppError("AppCrane does not write to this app's repository. Copy the text into AGENTS.md there.", 409, 'NOT_MANAGED');
  const files = await agentHintFiles(app);
  if (files.length) {
    const { pushFilesToManagedRepo } = await import('../services/managedRepo.js');
    const result = await pushFilesToManagedRepo(app, files, {
      message: 'docs: tell coding agents this app is hosted on AppCrane', branch: app.branch || undefined, actorId: req.user.id, deployOnPush: false,
    });
    if (/^[0-9a-f]{40}$/.test(result?.commit?.sha || '')) {
      getDb().prepare('UPDATE apps SET last_managed_push_sha = ? WHERE id = ?').run(result.commit.sha, app.id);
    }
    logAudit(req.user.id, app.id, 'agent-hint-add', { files: files.map((f) => f.path), commit: result?.commit?.sha || null });
  }
  res.json({ ...(await agentHintStatus(app)), committed: files.map((f) => f.path) });
});

export default router;
