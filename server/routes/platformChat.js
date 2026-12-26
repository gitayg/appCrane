import { Router } from 'express';
import { requireAuth, requirePlatformAdmin } from '../middleware/auth.js';
import { logAudit } from '../middleware/audit.js';
import { AppError } from '../utils/errors.js';
import { ChatError } from '../services/chatNotify.js';
import {
  PLATFORM_CHAT_EVENTS, channelView, createChannel, deleteChannel, listChannels, sendTestAlert, setChannelEvents,
} from '../services/platformChat.js';

// AppCrane's own alerts in Teams (services/platformChat.js). Platform admin only.
//   GET    /api/settings/teams-alerts           channels and the events there are
//   POST   /api/settings/teams-alerts           { name, url, events? }
//   PUT    /api/settings/teams-alerts/:channel  { events }
//   POST   /api/settings/teams-alerts/:channel/test
//   DELETE /api/settings/teams-alerts/:channel
// The webhook URL is never returned.

const router = Router();
const guard = [requireAuth, requirePlatformAdmin];
const wrap = (fn) => async (req, res) => {
  try { await fn(req, res); } catch (e) {
    if (e instanceof ChatError) throw new AppError(e.message, e.status, e.code);
    throw e;
  }
};
const channelId = (req) => {
  const id = Number(req.params.channel);
  if (!Number.isInteger(id) || id <= 0) throw new AppError('invalid channel id', 400, 'VALIDATION');
  return id;
};

router.get('/teams-alerts', ...guard, (req, res) => {
  res.json({
    channels: listChannels().map(channelView),
    events: Object.entries(PLATFORM_CHAT_EVENTS).map(([key, e]) => ({ key, label: e.label, default: e.default })),
  });
});

router.post('/teams-alerts', ...guard, wrap((req, res) => {
  const { name, url, events } = req.body || {};
  const row = createChannel({ name, url, events, userId: req.user.id });
  logAudit(req.user.id, null, 'teams-alerts-channel-add', { id: row.id, name: row.name, host: row.url_host, events: channelView(row).events });
  res.status(201).json({ channel: channelView(row) });
}));

router.put('/teams-alerts/:channel', ...guard, wrap((req, res) => {
  const row = setChannelEvents(channelId(req), req.body?.events);
  logAudit(req.user.id, null, 'teams-alerts-channel-update', { id: row.id, name: row.name, events: channelView(row).events });
  res.json({ channel: channelView(row) });
}));

router.post('/teams-alerts/:channel/test', ...guard, wrap(async (req, res) => {
  res.json({ channel: channelView(await sendTestAlert(channelId(req))) });
}));

router.delete('/teams-alerts/:channel', ...guard, wrap((req, res) => {
  const row = deleteChannel(channelId(req));
  logAudit(req.user.id, null, 'teams-alerts-channel-remove', { id: row.id, name: row.name, host: row.url_host });
  res.json({ deleted: row.id });
}));

export default router;
