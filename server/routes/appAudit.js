import { Router } from 'express';
import { requireStepUp } from '../services/stepUp.js';
import { requireAuth, requirePlatformAdmin, requireAppAccess } from '../middleware/auth.js';
import { userHasAppPermission, isAppOwnerOrPlatformAdmin, isAppOwnerAdminOrPlatformAdmin } from '../services/permissions.js';
import { logAudit } from '../middleware/audit.js';
import { AppError } from '../utils/errors.js';
import { validAction, LIMITS } from '../services/appAudit/schema.js';
import {
  listAppEvents, listEventTypes, getAppAuditSettings, setAppAuditSettings, toCsv, EXPORT_MAX,
} from '../services/appAudit/store.js';
import { getAppAuditRetentionDays, setAppAuditRetentionDays, validDays, MIN_DAYS, MAX_DAYS } from '../services/appAudit/retention.js';
import { getDb } from '../db.js';
import { getSync as proFeature } from '../pro/index.js';
import { proRequiredError } from '../pro/required.js';

// App audit events (services/appAudit/*): what hosted apps wrote about
// themselves, read by the people the role matrix lets see the app's audit
// trail (app.audit.view: owner and app admins by default, platform admins
// always); event types by the owner or app admins. Mounted once at '/api';
// every route carries its own guards (a router.use() here would gate every
// /api request). Owner streams to a SIEM are AppCrane Pro (audit_streams):
// their routes are the Pro module's appAuditStreamsRouter, and the stream
// policy below comes from the Pro registry (the stub reports streams off).

const router = Router();

// The query string is parsed from the URL (from when requireAppAccess shadowed
// Express's req.app and broke req.query; the row is on req.appRow now).
const queryOf = (req) => Object.fromEntries(new URL(req.originalUrl || req.url, 'http://local').searchParams);

function rethrow(e) {
  if (e instanceof AppError) return e;
  if (e?.status) return new AppError(e.message, e.status, e.code || 'VALIDATION');
  return e;
}

function canRead(req) {
  if (!userHasAppPermission(req.user, req.appRow, 'app.audit.view')) {
    throw new AppError('Viewing the audit trail for this app is not permitted by your role', 403, 'FORBIDDEN');
  }
}

function sendExport(res, q, appId, name) {
  const { events } = listAppEvents(appId, { ...q, limit: EXPORT_MAX }, { max: EXPORT_MAX });
  const stamp = new Date().toISOString().slice(0, 10);
  if (q.format === 'csv') {
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="${name}-audit-events-${stamp}.csv"`);
    return { count: events.length, send: () => res.send(toCsv(events)) };
  }
  res.setHeader('Content-Disposition', `attachment; filename="${name}-audit-events-${stamp}.json"`);
  return { count: events.length, send: () => res.json({ exported_at: new Date().toISOString(), truncated: events.length >= EXPORT_MAX, events }) };
}

// ── per app: events ──────────────────────────────────────────────────────

router.get('/apps/:slug/audit-events', requireAuth, requireAppAccess, (req, res) => {
  canRead(req);
  try { res.json(listAppEvents(req.appRow.id, queryOf(req))); } catch (e) { throw rethrow(e); }
});

router.get('/apps/:slug/audit-events/export', requireAuth, requireAppAccess, (req, res) => {
  canRead(req);
  const q = queryOf(req);
  let out;
  try { out = sendExport(res, q, req.appRow.id, req.appRow.slug); } catch (e) { throw rethrow(e); }
  logAudit(req.user.id, req.appRow.id, 'app-audit-events-export', { format: q.format === 'csv' ? 'csv' : 'json', count: out.count });
  out.send();
});

router.get('/apps/:slug/audit-events/config', requireAuth, requireAppAccess, (req, res) => {
  canRead(req);
  res.json({
    types: listEventTypes(req.appRow.id), settings: getAppAuditSettings(req.appRow.id), retention_days: getAppAuditRetentionDays(),
    can_manage_types: isAppOwnerAdminOrPlatformAdmin(req.user, req.appRow), can_manage_streams: isAppOwnerOrPlatformAdmin(req.user, req.appRow),
  });
});

function canManageTypes(req) {
  if (!isAppOwnerAdminOrPlatformAdmin(req.user, req.appRow)) {
    throw new AppError('Only the app owner, an app admin or a platform admin can change audit event types', 403, 'FORBIDDEN');
  }
}

router.post('/apps/:slug/audit-events/types', requireAuth, requireAppAccess, (req, res) => {
  canManageTypes(req);
  const { action, description } = req.body || {};
  if (!validAction(action)) throw new AppError('action must look like "invoice.paid": lower-case words joined by dots, at most 64 characters', 400, 'VALIDATION');
  if (description != null && (typeof description !== 'string' || description.length > LIMITS.descriptionMax)) {
    throw new AppError(`description must be a string of at most ${LIMITS.descriptionMax} characters`, 400, 'VALIDATION');
  }
  const db = getDb();
  const r = db.prepare('INSERT OR IGNORE INTO app_audit_event_types (app_id, action, description, created_by) VALUES (?, ?, ?, ?)')
    .run(req.appRow.id, action, description || null, req.user.id);
  if (!r.changes) throw new AppError(`${action} is already registered`, 409, 'EXISTS');
  logAudit(req.user.id, req.appRow.id, 'app-audit-type-create', { action });
  res.status(201).json({ types: listEventTypes(req.appRow.id) });
});

router.delete('/apps/:slug/audit-events/types/:id', requireAuth, requireAppAccess, (req, res) => {
  canManageTypes(req);
  const db = getDb();
  const row = db.prepare('SELECT * FROM app_audit_event_types WHERE id = ? AND app_id = ?').get(Number(req.params.id), req.appRow.id);
  if (!row) throw new AppError('Event type not found', 404, 'NOT_FOUND');
  db.prepare('DELETE FROM app_audit_event_types WHERE id = ?').run(row.id);
  logAudit(req.user.id, req.appRow.id, 'app-audit-type-delete', { action: row.action });
  res.json({ types: listEventTypes(req.appRow.id) });
});

router.put('/apps/:slug/audit-events/settings', requireAuth, requireAppAccess, (req, res) => {
  if (!isAppOwnerOrPlatformAdmin(req.user, req.appRow)) throw new AppError('Only the app owner or a platform admin can change this', 403, 'FORBIDDEN');
  const v = req.body?.allow_unregistered;
  if (typeof v !== 'boolean') throw new AppError('allow_unregistered must be true or false', 400, 'VALIDATION');
  const settings = setAppAuditSettings(req.appRow.id, { allow_unregistered: v }, req.user.id);
  logAudit(req.user.id, req.appRow.id, 'app-audit-settings', settings);
  res.json({ settings });
});

// ── platform ─────────────────────────────────────────────────────────────

router.get('/app-audit-events', requireAuth, requirePlatformAdmin, (req, res) => {
  try { res.json(listAppEvents(null, queryOf(req))); } catch (e) { throw rethrow(e); }
});

router.get('/app-audit-events/export', requireAuth, requirePlatformAdmin, (req, res) => {
  const q = queryOf(req);
  let out;
  try { out = sendExport(res, q, null, q.app || 'all-apps'); } catch (e) { throw rethrow(e); }
  logAudit(req.user.id, null, 'app-audit-events-export', { format: q.format === 'csv' ? 'csv' : 'json', count: out.count, app: q.app || null });
  out.send();
});

router.get('/app-audit/settings', requireAuth, requirePlatformAdmin, (req, res) => {
  const streams = proFeature('audit_streams');
  res.json({ retention_days: getAppAuditRetentionDays(), min_days: MIN_DAYS, max_days: MAX_DAYS, ...streams.platformPolicy(), owner_streams_available: streams.available });
});

router.put('/app-audit/settings', requireAuth, requirePlatformAdmin, requireStepUp('security_settings'), (req, res) => {
  const b = req.body || {};
  const streams = proFeature('audit_streams');
  for (const k of ['owner_streams_enabled', 'owner_streams_private']) {
    if (b[k] !== undefined && typeof b[k] !== 'boolean') throw new AppError(`${k} must be true or false`, 400, 'VALIDATION');
    if (b[k] !== undefined && !streams.available) throw proRequiredError('audit_streams');
  }
  if (b.retention_days !== undefined) {
    const d = validDays(b.retention_days);
    if (d == null) throw new AppError(`retention_days must be a whole number from ${MIN_DAYS} to ${MAX_DAYS}`, 400, 'VALIDATION');
    setAppAuditRetentionDays(d, req.user.id);
  }
  const policy = streams.available ? streams.setPlatformPolicy(b, req.user.id) : streams.platformPolicy();
  const out = { retention_days: getAppAuditRetentionDays(), ...policy };
  logAudit(req.user.id, null, 'app-audit-settings', out);
  res.json(out);
});

export default router;
