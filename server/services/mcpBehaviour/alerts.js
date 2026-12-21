// Raising, listing and acknowledging MCP behaviour alerts.
//
// One row per (credential, rule, UTC hour): the first hit inserts the row,
// writes one 'mcp.alert' event (which SIEM streaming delivers) and mails the
// platform admins and the credential's owner; later hits in the same hour only
// raise the row's count and last_at. Evidence is a summary the detector built
// (tool names, app slugs, counts, networks, times): never a request body, an
// argument value or a secret.

import { getDb } from '../../db.js';
import log from '../../utils/logger.js';
import { recordEvent } from '../eventStore.js';
import { enqueueEmail } from '../emailQueue.js';
import { brandedFromText } from '../mail/brandedLayout.js';
import { dashboardBaseUrl } from '../vulnRequests.js';

export const RULES = Object.freeze({
  burst: { label: 'Call burst', severity: 'warning', about: 'Far more calls in one minute than this credential normally makes.' },
  read_then_exfil: { label: 'Secret read, then data out', severity: 'critical', about: 'A secret was read, then within minutes the same credential wrote to another app, set a secret elsewhere or made an outbound-capable call.' },
  first_high_risk_scope: { label: 'First high-risk scope', severity: 'warning', about: 'The first time this credential used production deploy, secret reading, app deletion, member management or platform settings.' },
  new_client: { label: 'New network or client', severity: 'warning', about: 'Used from an address range (/24 or /48) or a client program it has not used before.' },
  denial_storm: { label: 'Refusal storm', severity: 'warning', about: 'Many refused calls in a short time, which looks like probing for what the credential may do.' },
});

const KIND_WORDS = {
  mcp_key: 'personal MCP key', oauth: 'OAuth connection', api_key: 'API key', crew_token: 'Crew agent token', session: 'dashboard session',
};

export const MAX_MAILED_PER_HOUR = 30;
const RETENTION_DAYS = 180;
let mailed = { hour: null, n: 0 };
let prunedHour = null;

const hourOf = (ms) => new Date(ms).toISOString().slice(0, 13);

export function describeCredential(c) {
  const words = KIND_WORDS[c.kind] || c.kind;
  return c.label ? `${words} "${c.label}"` : `${words} ${c.key.split(':').slice(1).join(':')}`;
}

function prune(db, nowMs) {
  const hour = hourOf(nowMs);
  if (prunedHour === hour) return;
  prunedHour = hour;
  const cutoff = new Date(nowMs - RETENTION_DAYS * 86400_000).toISOString();
  db.prepare('DELETE FROM mcp_behaviour_alerts WHERE last_at < ?').run(cutoff);
  db.prepare('DELETE FROM mcp_behaviour_credentials WHERE last_seen_at < ?').run(cutoff);
}

/**
 * Record one hit of a rule for a credential. Returns { id, created }.
 * cred: { key, kind, label, ownerId }. Never throws.
 */
export function raiseAlert(db, cred, rule, { summary, evidence }, nowMs = Date.now(), { sendMail = enqueueEmail } = {}) {
  try {
    const info = RULES[rule];
    const at = new Date(nowMs).toISOString();
    const row = db.prepare(`INSERT INTO mcp_behaviour_alerts
        (credential_key, credential_kind, credential_label, owner_user_id, rule, severity, summary, evidence, hour_bucket, first_at, last_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(credential_key, rule, hour_bucket) DO UPDATE SET count = count + 1, last_at = excluded.last_at
      RETURNING id, count`).get(
      cred.key, cred.kind, cred.label ?? null, cred.ownerId ?? null, rule, info.severity,
      String(summary).slice(0, 500), JSON.stringify(evidence ?? {}), hourOf(nowMs), at, at,
    );
    if (row.count > 1) return { id: row.id, created: false };
    prune(db, nowMs);
    const who = describeCredential(cred);
    recordEvent({
      kind: 'mcp.alert',
      severity: info.severity,
      userId: cred.ownerId ?? null,
      subjectUserId: cred.ownerId ?? null,
      summary: `MCP behaviour alert (${info.label}): ${summary}; ${who}`,
      refTable: 'mcp_behaviour_alerts',
      refId: row.id,
      data: { rule, alert_id: row.id, caller: { kind: cred.kind, ref: cred.key, label: cred.label ?? null }, evidence, blocked: false },
    });
    mailAlert(db, { id: row.id, cred, rule, summary, evidence, at }, nowMs, sendMail);
    return { id: row.id, created: true };
  } catch (e) {
    log.warn(`[mcp-behaviour] alert not recorded: ${e.message}`);
    return { id: null, created: false };
  }
}

function evidenceLines(evidence) {
  const out = [];
  for (const [k, v] of Object.entries(evidence || {})) {
    if (v == null || (Array.isArray(v) && !v.length)) continue;
    const val = typeof v === 'object' ? JSON.stringify(v) : String(v);
    out.push(`- ${k.replace(/_/g, ' ')}: ${val.slice(0, 400)}`);
  }
  return out;
}

function mailAlert(db, a, nowMs, sendMail) {
  const hour = hourOf(nowMs);
  if (mailed.hour !== hour) mailed = { hour, n: 0 };
  if (mailed.n >= MAX_MAILED_PER_HOUR) {
    log.warn(`[mcp-behaviour] alert ${a.id} recorded, not mailed: more than ${MAX_MAILED_PER_HOUR} alerts this hour`);
    return;
  }
  mailed.n += 1;
  const info = RULES[a.rule];
  const who = describeCredential(a.cred);
  const owner = a.cred.ownerId != null
    ? db.prepare('SELECT id, name, username, email, active FROM users WHERE id = ?').get(a.cred.ownerId)
    : null;
  const ownerName = owner ? (owner.name || owner.username || `user ${owner.id}`) : 'unknown';
  const recipients = [];
  const seen = new Set();
  const add = (u, role) => {
    const email = String(u.email || '').trim();
    if (!email || seen.has(email.toLowerCase())) return;
    seen.add(email.toLowerCase());
    recipients.push({ id: u.id, email, role });
  };
  if (owner?.active) add(owner, 'owner');
  for (const u of db.prepare("SELECT id, email FROM users WHERE role = 'platform_admin' AND active = 1 AND email IS NOT NULL ORDER BY id").all()) add(u, 'admin');
  const base = dashboardBaseUrl();
  const subject = `[AppCrane] MCP behaviour alert: ${info.label} for ${who}`.slice(0, 200);
  const text = [
    `${info.about}`,
    '',
    `What happened: ${a.summary}`,
    `Credential: ${who}`,
    `Owner: ${ownerName}`,
    `When: ${a.at}`,
    '',
    'Evidence:',
    ...evidenceLines(a.evidence),
    '',
    'AppCrane did not block anything: MCP behaviour alerts only report. If you do not recognise this activity, revoke the credential (personal MCP keys and OAuth connections on the MCP page, API keys on the account page) and review the audit log.',
    'Repeats of this rule for this credential within the hour are counted on the same alert and not mailed again.',
  ].join('\n');
  for (const r of recipients) {
    const isOwner = r.role === 'owner';
    const html = brandedFromText({
      text,
      preheader: `${info.label}: ${a.summary}`.slice(0, 140),
      cta: isOwner ? { label: 'Review your MCP connections', url: `${base}/settings#mcp` } : { label: 'Open MCP behaviour alerts', url: `${base}/settings#security` },
      footer: isOwner
        ? 'You get this because the credential named above is yours.'
        : 'You get this because you are a platform admin of this AppCrane.',
    });
    try {
      sendMail({ to: r.email, subject, text, html, appId: null, idempotencyKey: `mcp-alert:${a.id}:${r.id}`, source: 'mcp-alert' });
    } catch (e) {
      log.warn(`[mcp-behaviour] mail for alert ${a.id} skipped: ${e.message}`);
    }
  }
}

/** Newest first. status: 'open' | 'acked' | 'all'. */
export function listAlerts(db = getDb(), { status = 'open', rule = null, limit = 200 } = {}) {
  const where = [];
  const args = [];
  if (status === 'open') where.push('a.acked_at IS NULL');
  else if (status === 'acked') where.push('a.acked_at IS NOT NULL');
  if (rule) { where.push('a.rule = ?'); args.push(rule); }
  const rows = db.prepare(`SELECT a.*, u.name AS owner_name, u.username AS owner_username, b.name AS acked_by_name
    FROM mcp_behaviour_alerts a
    LEFT JOIN users u ON u.id = a.owner_user_id
    LEFT JOIN users b ON b.id = a.acked_by
    ${where.length ? `WHERE ${where.join(' AND ')}` : ''}
    ORDER BY a.id DESC LIMIT ?`).all(...args, Math.min(Math.max(1, Number(limit) || 200), 500));
  return rows.map((r) => {
    let evidence = {};
    try { evidence = JSON.parse(r.evidence); } catch (_) {}
    return { ...r, evidence };
  });
}

export function openCount(db = getDb()) {
  return db.prepare('SELECT COUNT(*) AS n FROM mcp_behaviour_alerts WHERE acked_at IS NULL').get().n;
}

/** Acknowledge one alert. Returns the row, or null when there is none. */
export function ackAlert(db, id, userId) {
  const r = db.prepare("UPDATE mcp_behaviour_alerts SET acked_at = datetime('now'), acked_by = ? WHERE id = ? AND acked_at IS NULL").run(userId, id);
  const row = db.prepare('SELECT * FROM mcp_behaviour_alerts WHERE id = ?').get(id);
  return row ? { row, changed: r.changes > 0 } : null;
}

export function _resetAlertsForTests() {
  mailed = { hour: null, n: 0 };
  prunedHour = null;
}
