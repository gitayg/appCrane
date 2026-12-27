import express, { Router } from 'express';
import { requireAuth, requirePlatformAdmin } from '../middleware/auth.js';
import { requireStepUp } from '../services/stepUp.js';
import { logAudit } from '../middleware/audit.js';
import { getDb } from '../db.js';
import log from '../utils/logger.js';
import { AppError } from '../utils/errors.js';
import { ChatError } from '../services/chatNotify.js';
import { botRow, botView, deleteBot, readBotInput, saveBot, setDirectRelease } from '../services/teamsBot/config.js';
import { fetchToken, forgetToken } from '../services/teamsBot/connector.js';
import { NotFromTeams, verifyActivity } from '../services/teamsBot/verify.js';
import { handleActivity } from '../services/teamsBot/inbound.js';
import { refreshCards } from '../services/teamsBot/post.js';
import { teamsPackage } from '../services/teamsBot/package.js';
import { craneBaseUrl } from '../services/stepUp.js';

// The Teams bot (services/teamsBot/).
//   POST   /api/teams-bot/messages         Microsoft's Bot Connector; its signed token is the only credential
//   GET    /api/settings/teams-bot         { bot, endpoint }                          platform admin
//   PUT    /api/settings/teams-bot         { app_id, tenant_id, secret? }              + step-up; checked with Microsoft before it is saved
//   PUT    /api/settings/teams-bot/direct-release { direct_release }                   + step-up
//   DELETE /api/settings/teams-bot                                                     + step-up
//   GET    /api/settings/teams-bot/package  the zip a Teams admin uploads
// The secret is never returned.

export const messagesRouter = Router();
// Mounted before the global body parser, with a small one of its own: Teams
// limits an activity to about 100 KB, and nobody has signed in here.
messagesRouter.post('/messages', (req, res, next) => (botRow() ? next() : res.status(404).end()), express.json({ limit: '256kb', inflate: false }), async (req, res) => {
  const activity = req.body && typeof req.body === 'object' ? req.body : {};
  try {
    await verifyActivity(req.headers.authorization, activity, botRow().app_id);
  } catch (e) {
    if (!(e instanceof NotFromTeams)) throw e;
    log.warn(`[teams-bot] refused a request: ${e.message}`);
    return res.status(403).end();
  }
  try {
    const { body } = await handleActivity(activity);
    if (body) return res.json(body);
  } catch (e) {
    log.warn(`[teams-bot] ${activity.type || 'activity'} failed: ${e.message}`);
  }
  res.status(200).end();
});

const router = Router();
const guard = [requireAuth, requirePlatformAdmin];
const change = [...guard, requireStepUp('security_settings')];
const wrap = (fn) => async (req, res) => {
  try { await fn(req, res); } catch (e) {
    if (e instanceof ChatError) throw new AppError(e.message, e.status, e.code);
    throw e;
  }
};
const state = () => ({ bot: botView(), endpoint: `${craneBaseUrl()}/api/teams-bot/messages` });

router.get('/teams-bot', ...guard, (req, res) => { res.json(state()); });

router.put('/teams-bot', ...change, wrap(async (req, res) => {
  const input = readBotInput(req.body || {});
  await fetchToken(input);
  saveBot({ ...input, userId: req.user.id });
  forgetToken();
  logAudit(req.user.id, null, 'teams-bot-set', { app_id: input.appId, tenant_id: input.tenantId });
  res.json(state());
}));

router.put('/teams-bot/direct-release', ...change, wrap(async (req, res) => {
  setDirectRelease(req.body?.direct_release);
  logAudit(req.user.id, null, 'teams-bot-direct-release', { on: req.body.direct_release });
  refreshCards({}, getDb()).catch((e) => log.warn(`[teams-bot] ${e.message}`));
  res.json(state());
}));

router.delete('/teams-bot', ...change, wrap((req, res) => {
  deleteBot();
  forgetToken();
  logAudit(req.user.id, null, 'teams-bot-remove', {});
  res.json(state());
}));

router.get('/teams-bot/package', ...guard, wrap((req, res) => {
  const bot = botRow();
  if (!bot) throw new AppError('Set the bot up first', 409, 'NO_TEAMS_BOT');
  res.setHeader('Content-Type', 'application/zip');
  res.setHeader('Content-Disposition', 'attachment; filename="appcrane-teams.zip"');
  res.send(teamsPackage(bot.app_id));
}));

export default router;
