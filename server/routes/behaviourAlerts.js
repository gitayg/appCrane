import { Router } from 'express';
import { getDb } from '../db.js';
import { requireAuth, requirePlatformAdmin } from '../middleware/auth.js';
import { logAudit } from '../middleware/audit.js';
import { AppError } from '../utils/errors.js';
import { RULES, listAlerts, openCount, ackAlert } from '../services/mcpBehaviour/alerts.js';
import { SETTINGS, KEYS, effectiveValue } from '../services/mcpBehaviour/config.js';

// Mounted at /api/behaviour-alerts (v2.193.0), platform admin only. MCP
// behaviour alerts (services/mcpBehaviour/): list them and acknowledge one.
// Not under /api/mcp, which personal MCP keys may call: the alerts describe
// credentials, so only a platform admin's own sign-in or API key reads them.
// The thresholds are protected settings, changed at /api/settings/protected/:key.

const router = Router();
const admin = [requireAuth, requirePlatformAdmin];

function settingsView(db) {
  const rows = db.prepare(`SELECT key, value FROM settings WHERE key IN (${KEYS.map(() => '?').join(',')})`).all(...KEYS);
  const raw = Object.fromEntries(rows.map((r) => [r.key, r.value]));
  return KEYS.map((key) => {
    const s = SETTINGS[key];
    return {
      key, value: raw[key] ?? null, effective: effectiveValue(key, raw[key] ?? null), kind: s.kind, default: s.default,
      ...(s.kind === 'integer' ? { min: s.min, max: s.max } : {}),
      route: `PUT /api/settings/protected/${key}`,
    };
  });
}

router.get('/', ...admin, (req, res) => {
  const db = getDb();
  const status = ['open', 'acked', 'all'].includes(req.query.status) ? req.query.status : 'open';
  const rule = typeof req.query.rule === 'string' && Object.hasOwn(RULES, req.query.rule) ? req.query.rule : null;
  res.json({
    blocking: false,
    note: 'Alerting only: MCP behaviour alerts never refuse, delay or change a call.',
    rules: Object.entries(RULES).map(([id, r]) => ({ id, ...r })),
    settings: settingsView(db),
    open: openCount(db),
    alerts: listAlerts(db, { status, rule, limit: req.query.limit }),
  });
});

router.post('/:id/ack', ...admin, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id < 1) throw new AppError('id must be a positive whole number', 400, 'VALIDATION');
  const who = req.real_user || req.user;
  const db = getDb();
  const out = ackAlert(db, id, who.id);
  if (!out) throw new AppError('No such alert', 404, 'NOT_FOUND');
  if (out.changed) {
    logAudit(who.id, null, 'mcp-behaviour-alert-ack', { alert_id: id, rule: out.row.rule, credential: out.row.credential_key });
  }
  res.json({ alert: out.row, changed: out.changed });
});

export default router;
