import { Router } from 'express';
import { requireAuth, requireAppUser } from '../middleware/auth.js';
import { logAudit } from '../middleware/audit.js';
import { AppError } from '../utils/errors.js';
import { isAppOwnerOrPlatformAdmin } from '../services/permissions.js';
import { ChatError, createDestination, deleteDestination, listDestinations, publicView } from '../services/chatNotify.js';

// One app's Slack and Teams destinations (services/chatNotify.js). Assigned app
// users see the names and hosts, so they know what the app can post to; only the
// owner (or an assigned platform admin) adds or removes them. The webhook URL is
// never returned. Rows are keyed on req.appRow.id, so another app's id is a 404.
const router = Router();

const ownerOnly = (req) => {
  if (!isAppOwnerOrPlatformAdmin(req.user, req.appRow)) throw new AppError("Only the app owner can change its chat destinations", 403, 'FORBIDDEN');
};
const wrap = (fn) => (req, res) => {
  try { return fn(req, res); } catch (e) {
    if (e instanceof ChatError) throw new AppError(e.message, e.status, e.code);
    throw e;
  }
};

router.get('/:slug/chat-destinations', requireAuth, requireAppUser, (req, res) => {
  res.json({ destinations: listDestinations(req.appRow.id).map(publicView) });
});

router.post('/:slug/chat-destinations', requireAuth, requireAppUser, wrap((req, res) => {
  ownerOnly(req);
  const { name, kind, url } = req.body || {};
  const row = createDestination({ appId: req.appRow.id, name, kind, url, userId: req.user.id });
  logAudit(req.user.id, req.appRow.id, 'chat-destination-create', { id: row.id, name: row.name, kind: row.kind, host: row.url_host });
  res.status(201).json({ destination: publicView(row) });
}));

router.delete('/:slug/chat-destinations/:id', requireAuth, requireAppUser, wrap((req, res) => {
  ownerOnly(req);
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) throw new AppError('invalid destination id', 400, 'VALIDATION');
  const row = deleteDestination(req.appRow.id, id);
  logAudit(req.user.id, req.appRow.id, 'chat-destination-delete', { id: row.id, name: row.name, kind: row.kind, host: row.url_host });
  res.json({ deleted: row.id });
}));

export default router;
