import { Router } from 'express';
import { getDb } from '../db.js';
import { requireAppAccess, requireAuth } from '../middleware/auth.js';
import { auditMiddleware } from '../middleware/audit.js';
import { currentMessage, endMessage, messagesView, sendMessage } from '../services/appMessages.js';
import { maintenanceView, setMaintenance } from '../services/maintenance.js';
import { uptimeView } from '../services/uptime.js';

// Maintenance mode, messages to an app's users and uptime history.
//   GET    /api/apps/:slug/message            anybody with access: the message shown now
//   GET    /api/apps/:slug/messages           owner, platform admin (services/manageAccess.js), as is all below
//   POST   /api/apps/:slug/messages           { body, hours, email }
//   DELETE /api/apps/:slug/messages/current
//   GET    /api/apps/:slug/maintenance
//   PUT    /api/apps/:slug/maintenance/:env   { on, message, minutes }
//   GET    /api/apps/:slug/uptime
const router = Router();
const guard = [requireAuth, requireAppAccess];

router.get('/apps/:slug/message', ...guard, (req, res) => {
  res.json({ message: currentMessage(getDb(), req.appRow) });
});

router.get('/apps/:slug/messages', ...guard, (req, res) => {
  res.json(messagesView(getDb(), req.appRow));
});

router.post('/apps/:slug/messages', ...guard, auditMiddleware('app-message'), (req, res) => {
  const { body, hours, email } = req.body || {};
  const sent = sendMessage(getDb(), req.appRow, req.user, { body, hours, email });
  res.status(201).json({ sent, ...messagesView(getDb(), req.appRow) });
});

router.delete('/apps/:slug/messages/current', ...guard, auditMiddleware('app-message-end'), (req, res) => {
  endMessage(getDb(), req.appRow);
  res.json(messagesView(getDb(), req.appRow));
});

router.get('/apps/:slug/maintenance', ...guard, (req, res) => {
  res.json({ maintenance: maintenanceView(getDb(), req.appRow) });
});

router.put('/apps/:slug/maintenance/:env', ...guard, auditMiddleware('app-maintenance'), async (req, res) => {
  const { on, message, minutes } = req.body || {};
  res.json({ maintenance: await setMaintenance(getDb(), req.appRow, req.user, req.params.env, { on, message, minutes }) });
});

router.get('/apps/:slug/uptime', ...guard, (req, res) => {
  res.json({ uptime: uptimeView(getDb(), req.appRow) });
});

export default router;
