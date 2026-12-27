// Needs attention: one list, for platform admins, of everything on this server
// that waits for a person, gathered from the places that already track it, each
// item linking to the page where it is dealt with. The same list is mailed once
// a day (default 08:00 server-local) to platform admins, and only when it is
// not empty.
//
// Every source is read in its own try/catch: a source that throws becomes an
// item saying it could not be checked, so one broken table never hides the rest.

import { getDb } from '../db.js';
import log from '../utils/logger.js';
import { openApprovalsCount } from './governance/approvals.js';
import { ownershipSummary } from './ownership/report.js';
import { countRequests } from './capabilities/store.js';
import { overdueCampaignCount } from './accessReviews/campaigns.js';
import { openFindingsCount } from './reconcileState.js';
import { getJobHealth, jobStarted, trackJob } from './jobHealth.js';
import { getLastHostSample, describeResource } from './hostResources.js';
import { filterRecipients } from './alertPrefs.js';
import { needCheckAttention } from './needCheck.js';
import { renderBrandedEmail, esc, BRAND } from './mail/brandedLayout.js';

export const SEVERITIES = ['critical', 'warning', 'info'];
const RANK = { critical: 0, warning: 1, info: 2 };
export const PATCH_LOOKBACK_DAYS = 7;
const DEFAULT_HOUR = 8;
const K = { hour: 'attention_digest_hour', lastRun: 'attention_digest_last_run', enabled: 'attention_digest_enabled' };

const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const appLink = (slug, tab = 'overview') => `/app?slug=${encodeURIComponent(slug)}&tab=${tab}`;

/** Apps whose health check says down, skipping envs Idle reclaim put to sleep. */
function appsDown(db) {
  return db.prepare(`
    SELECT a.slug, a.name, h.env, h.consecutive_fails, h.last_check_at, h.last_status
      FROM health_state h
      JOIN apps a ON a.id = h.app_id
      JOIN health_configs c ON c.app_id = h.app_id AND c.env = h.env AND c.enabled = 1
      LEFT JOIN env_sleep s ON s.app_id = h.app_id AND s.env = h.env
     WHERE h.is_down = 1 AND COALESCE(s.state, 'awake') = 'awake'
     ORDER BY h.env = 'production' DESC, a.name COLLATE NOCASE`).all().map((r) => ({
    key: `app-down:${r.slug}:${r.env}`,
    area: 'Apps',
    severity: r.env === 'production' ? 'critical' : 'warning',
    title: `${r.name || r.slug} (${r.env}) is down`,
    detail: `Health check failed ${plural(r.consecutive_fails, 'time')} in a row`
      + (r.last_status ? `, last answer HTTP ${r.last_status}` : ', no answer'),
    since: r.last_check_at || null,
    link: appLink(r.slug),
  }));
}

function jobs() {
  return getJobHealth().filter((j) => j.status === 'failing' || j.status === 'late').map((j) => ({
    key: `job:${j.id}`,
    area: 'Background jobs',
    severity: 'warning',
    title: `${j.label}: ${j.status === 'failing' ? 'failing' : 'late'}`,
    detail: j.status === 'failing'
      ? (j.last_error || 'Its last run failed')
      : `No run since ${j.last_run?.finished_at || 'this server started'}`,
    since: j.status === 'failing' ? (j.last_run?.finished_at || null) : (j.late_after || null),
    link: '/settings#jobs',
  }));
}

function server() {
  const sample = getLastHostSample();
  if (!sample) return [];
  return (sample.resources || []).filter((r) => r.level === 'warning' || r.level === 'critical').map((r) => ({
    key: `server:${r.id}`,
    area: 'Server',
    severity: r.level,
    title: `${r.label} is ${r.level}`,
    detail: describeResource(r),
    since: sample.at || null,
    link: '/settings#jobs',
  }));
}

function count(key, area, n, title, detail, link, severity = 'info') {
  return n > 0 ? [{ key, area, severity, title: title(n), detail, since: null, link, count: n }] : [];
}

function approvals(db) {
  return count('approvals', 'Decisions', openApprovalsCount(db),
    (n) => `${plural(n, 'approval')} waiting`,
    'Production promotions, capability requests, owner transfers, access reviews and intake waiting on a decision.',
    '/governance', 'warning');
}

function capabilities(db) {
  return count('capabilities-unreviewed', 'Decisions', countRequests(db, { status: 'unreviewed' }),
    (n) => `${plural(n, 'capability grant')} not yet reviewed`,
    'Granted automatically and still waiting for a platform admin to look at them.',
    '/capability-approvals');
}

function campaigns(db) {
  return count('access-reviews-overdue', 'Decisions', overdueCampaignCount(db),
    (n) => `${plural(n, 'access review campaign')} overdue`,
    'Past their due date with reviews still open.', '/access-reviews/campaigns', 'warning');
}

function ownership(db) {
  const s = ownershipSummary(db);
  const out = [];
  if (s.orphaned) {
    out.push(...count('ownership-orphaned', 'Ownership', s.orphaned,
      (n) => `${plural(n, 'app')} without an active owner`,
      'Nobody active can change or answer for these apps.', '/ownership', 'warning'));
  }
  if (s.dormant) {
    out.push(...count('ownership-dormant', 'Ownership', s.dormant,
      (n) => `${plural(n, 'app')} whose owners have not signed in for a long time`,
      'The owners may have left; confirm or hand them over.', '/ownership'));
  }
  return out;
}

function reconcile(db) {
  return count('reconcile', 'Server', openFindingsCount(db),
    (n) => `${plural(n, 'deployment record')} out of step with Docker or disk`,
    'Open warnings and errors from the state reconcile.', '/reconcile', 'warning');
}

/** Auto-patch runs of the last PATCH_LOOKBACK_DAYS that ended needing a person. */
function patchRuns(db, now) {
  const since = new Date(now - PATCH_LOOKBACK_DAYS * 86_400_000).toISOString().replace('T', ' ').slice(0, 19);
  const rows = [];
  const sources = [
    ['auto_patch_runs', 'package', 'Dependency'],
    ['runtime_patch_runs', 'runtime', 'Runtime'],
    ['image_patch_runs', 'from_image', 'Image'],
  ];
  for (const [table, subject, kind] of sources) {
    try {
      rows.push(...db.prepare(`
        SELECT '${kind}' AS kind, p.id, p.status, p.${subject} AS subject, p.reason,
               COALESCE(p.finished_at, p.started_at) AS at, a.slug, a.name
          FROM ${table} p JOIN apps a ON a.id = p.app_id
         WHERE p.status IN ('fallback', 'rolled_back') AND COALESCE(p.finished_at, p.started_at) >= ?
           AND NOT EXISTS (
             SELECT 1 FROM ${table} q
              WHERE q.app_id = p.app_id AND q.status = 'applied' AND q.id > p.id)`).all(since));
    } catch (e) {
      if (!/no such table/.test(e.message)) throw e;
    }
  }
  // One line per patch (kind, app, package/runtime/image), not per attempt: the
  // worker retries, and each failed attempt is a row. The line carries the newest
  // attempt's reason and time, the attempt count and the first attempt's date.
  const iso = (t) => (t ? `${String(t).replace(' ', 'T')}${/Z$/.test(t) ? '' : 'Z'}` : null);
  const groups = new Map();
  for (const r of rows.sort((a, b) => String(b.at).localeCompare(String(a.at)))) {
    const k = `${r.kind}\u0000${r.slug}\u0000${r.subject ?? ''}`;
    const g = groups.get(k);
    if (!g) groups.set(k, { latest: r, first: r, count: 1, rolledBack: r.status === 'rolled_back' });
    else { g.first = r; g.count++; g.rolledBack ||= r.status === 'rolled_back'; }
  }
  return [...groups.values()].map(({ latest: r, first, count, rolledBack }) => {
    const firstDay = iso(first.at)?.slice(0, 10);
    return {
      key: `patch:${r.kind.toLowerCase()}:${r.slug}:${r.subject ?? ''}`,
      area: 'Security patches',
      severity: rolledBack ? 'critical' : 'warning',
      title: `${r.kind} patch for ${r.name || r.slug} ${r.status === 'rolled_back' ? 'was rolled back' : 'needs a person'}`
        + (r.subject ? ` (${r.subject})` : '')
        + (count > 1 ? `, ${count} attempts${firstDay ? ` since ${firstDay}` : ''}` : ''),
      detail: r.reason || (r.status === 'rolled_back' ? 'Production failed after the patch and was put back.' : 'AppCrane could not apply it on its own.'),
      since: iso(r.at),
      link: appLink(r.slug, 'security'),
      ...(count > 1 ? { count } : {}),
    };
  });
}

// [id, area, read]: id is unique per source (two sources share the Server area).
const SOURCES = [
  ['apps-down', 'Apps', (db) => appsDown(db)],
  ['patch-runs', 'Security patches', (db, now) => patchRuns(db, now)],
  ['server-resources', 'Server', () => server()],
  ['jobs', 'Background jobs', () => jobs()],
  ['decisions', 'Decisions', (db) => [...approvals(db), ...capabilities(db), ...campaigns(db)]],
  ['ownership', 'Ownership', (db) => ownership(db)],
  ['need-check', 'Unused apps', (db, now) => needCheckAttention(db, now)],
  ['reconcile', 'Server', (db) => reconcile(db)],
];

/**
 * Everything waiting for a platform admin, most severe first.
 * @returns {{ generated_at: string, items: object[], counts: {critical:number, warning:number, info:number} }}
 */
export function collectNeedsAttention(db = getDb(), { now = Date.now(), sources = SOURCES } = {}) {
  const items = [];
  for (const [id, area, read] of sources) {
    try {
      items.push(...read(db, now));
    } catch (e) {
      log.warn(`[needs-attention] ${id} could not be read: ${e.message}`);
      items.push({
        key: `unreadable:${id}`, area, severity: 'warning',
        title: `${area}: could not be checked`, detail: e.message, since: null, link: null,
      });
    }
  }
  const order = (i) => RANK[i.severity] ?? 3;
  items.sort((a, b) => order(a) - order(b));
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, items.filter((i) => i.severity === s).length]));
  return { generated_at: new Date(now).toISOString(), items, counts };
}

// ---------------------------------------------------------------------------
// Daily mail

function getSetting(db, key, fallback) {
  const row = db.prepare('SELECT value FROM settings WHERE key = ?').get(key);
  return row && row.value != null ? row.value : fallback;
}
function setSetting(db, key, value) {
  db.prepare(
    `INSERT INTO settings (key, value, updated_at) VALUES (?, ?, datetime('now'))
     ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = datetime('now')`
  ).run(key, String(value));
}

/** Local calendar day: the hour gate reads getHours(), which is local (see vulnDigest.today). */
export function localDay(d = new Date()) {
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
}

export function digestHour(db) {
  const h = parseInt(getSetting(db, K.hour, String(DEFAULT_HOUR)), 10);
  return Number.isInteger(h) && h >= 0 && h <= 23 ? h : DEFAULT_HOUR;
}

export function digestEnabled(db) {
  return getSetting(db, K.enabled, '1') !== '0';
}

/** Due once per local day, at or after the configured hour. */
export function digestDue(db, now = new Date()) {
  return digestEnabled(db) && getSetting(db, K.lastRun, '') !== localDay(now) && now.getHours() >= digestHour(db);
}

const SEV_LABEL = { critical: 'Critical', warning: 'Warning', info: 'To review' };
const SEV_COLOR = { critical: '#dc2626', warning: '#b7791f', info: '#6b7280' };
export const MAIL_ITEM_CAP = 40;

export function buildDigestMail(result, baseUrl) {
  const { items, counts } = result;
  const pageUrl = `${baseUrl}/needs-attention`;
  const shown = items.slice(0, MAIL_ITEM_CAP);
  const rest = items.length - shown.length;
  const summary = SEVERITIES.filter((s) => counts[s]).map((s) => `${counts[s]} ${SEV_LABEL[s].toLowerCase()}`).join(', ');
  const subject = `[AppCrane] Needs attention: ${plural(items.length, 'item')}${counts.critical ? ` (${counts.critical} critical)` : ''}`;
  const abs = (link) => (link ? (link.startsWith('/') ? `${baseUrl}${link}` : link) : null);

  let text = `${plural(items.length, 'thing')} on this AppCrane ${items.length === 1 ? 'waits' : 'wait'} for a person (${summary}).\n`;
  for (const s of SEVERITIES) {
    const group = shown.filter((i) => i.severity === s);
    if (!group.length) continue;
    text += `\n${SEV_LABEL[s]}\n`;
    for (const i of group) {
      text += `- ${i.title}${i.detail ? `: ${i.detail}` : ''}${i.link ? ` (${abs(i.link)})` : ''}\n`;
    }
  }
  if (rest > 0) text += `\n+ ${rest} more on the Needs attention page.\n`;
  text += `\nSee them all: ${pageUrl}\n`;

  return {
    subject, text, shown, rest,
    html: renderBrandedEmail({
      preheader: `${summary} on this AppCrane.`,
      greeting: 'Hi,',
      bodyHtml: digestBodyHtml({ shown, rest, summary, abs }),
      cta: { label: 'Open Needs attention', url: pageUrl },
      footer: 'You get this because you are a platform admin of this AppCrane. Turn it off under Settings > Alerts (Background jobs).',
    }),
  };
}

function digestBodyHtml({ shown, rest, summary, abs }) {
  let body = `<p style="margin:0 0 4px;font-size:14px;line-height:21px;color:${BRAND.text};">${esc(summary)}.</p>`;
  for (const s of SEVERITIES) {
    const group = shown.filter((i) => i.severity === s);
    if (!group.length) continue;
    const rows = group.map((i) => {
      const url = abs(i.link);
      const title = url ? `<a href="${esc(url)}" style="color:${BRAND.text};text-decoration:none;">${esc(i.title)}</a>` : esc(i.title);
      return `<tr><td style="padding:8px 10px;border-top:1px solid #eef0f3;">`
        + `<div style="font-size:14px;color:${BRAND.text};">${title}</div>`
        + (i.detail ? `<div style="font-size:12px;color:${BRAND.dim};margin-top:2px;">${esc(i.detail)}</div>` : '')
        + `</td></tr>`;
    }).join('');
    body += `<div style="margin:20px 0 0;"><div style="font-size:15px;font-weight:600;color:${SEV_COLOR[s]};padding-bottom:6px;border-bottom:2px solid #e5e7eb;">${SEV_LABEL[s]} <span style="font-weight:400;color:${BRAND.dim};">&middot; ${group.length}</span></div>`
      + `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;">${rows}</table></div>`;
  }
  if (rest > 0) body += `<p style="margin:12px 0 0;font-size:13px;color:${BRAND.dim};">+ ${rest} more on the Needs attention page.</p>`;
  return body;
}

function adminEmails(db) {
  return db.prepare(`SELECT email FROM users WHERE role = 'platform_admin' AND active = 1
                     AND email IS NOT NULL AND trim(email) != ''`).all().map((r) => r.email);
}

/**
 * Mail today's list to every platform admin who has not turned off the
 * "Background jobs" alert family. Nothing is sent when the list is empty.
 * Idempotency-keyed per local day and address.
 */
export async function sendAttentionDigest(db = getDb(), { now = new Date() } = {}) {
  const result = collectNeedsAttention(db, { now: now.getTime() });
  if (!result.items.length) return { items: 0, sent: [], already: [], failed: [] };
  const [{ enqueueEmail }, { dashboardBaseUrl }] = await Promise.all([import('./emailQueue.js'), import('./vulnRequests.js')]);
  const mail = buildDigestMail(result, dashboardBaseUrl());
  const day = localDay(now);
  const sent = [];
  const already = []; // queued earlier today (the idempotency key refused a second copy)
  const failed = [];
  const seen = new Set();
  for (const to of filterRecipients(db, adminEmails(db), null, 'jobs')) {
    const addr = to.trim().toLowerCase();
    if (seen.has(addr)) continue;
    seen.add(addr);
    try {
      enqueueEmail({ to, subject: mail.subject, text: mail.text, html: mail.html, appId: null, source: 'needs-attention',
        idempotencyKey: `needs-attention:${day}:${addr}` });
      sent.push(to);
    } catch (e) {
      if (e.code === 'SQLITE_CONSTRAINT_UNIQUE') already.push(to);
      else { failed.push(to); log.warn(`[needs-attention] mail to ${to} skipped: ${e.message}`); }
    }
  }
  return { items: result.items.length, sent, already, failed };
}

let _timer = null;
export const TICK_MS = 10 * 60 * 1000;

/**
 * The day is marked done once a mail is queued, now or earlier today (a retry
 * after a crash between queueing and marking finds its own copy refused by the
 * idempotency key, and that closes the day too), and only when no recipient
 * failed: a partial fan-out stays open so the rest are retried. A send that throws, or a
 * list that is empty at the first check, is tried again on the next tick that
 * day; the per-day, per-address idempotency key keeps that from mailing twice.
 */
export async function attentionTick(db = getDb(), now = new Date()) {
  if (!digestDue(db, now)) return null;
  const result = await sendAttentionDigest(db, { now });
  const queued = result.sent.length + result.already.length;
  if (queued && !result.failed.length) setSetting(db, K.lastRun, localDay(now));
  return result;
}

export function startAttentionDigestScheduler() {
  if (_timer) return;
  const tick = () => {
    trackJob('needs-attention-mail', () => attentionTick())
      .catch((e) => log.warn(`[needs-attention] digest failed: ${e.message}`));
  };
  jobStarted('needs-attention-mail', { enabled: () => digestEnabled(getDb()) });
  // First look a minute after boot, so the jobs and the server sample it reads have run once.
  setTimeout(tick, 60_000).unref?.();
  _timer = setInterval(tick, TICK_MS);
  _timer.unref?.();
  log.info('[needs-attention] daily digest scheduler started');
}

export function stopAttentionDigestScheduler() {
  if (_timer) { clearInterval(_timer); _timer = null; }
}
