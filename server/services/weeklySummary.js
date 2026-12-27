// The Monday summary (v2.208.0): one mail a week. An app's owner gets last week
// for each app they own and what waits for them; a platform admin also gets the
// server as a whole. Nothing is mailed to someone for whom there is nothing to
// say, and each person can turn it off on their Account page.
//
// It counts and links. It never quotes an error, a log line, a request's text or
// a visitor's name: those are behind the links, for whoever may read them.

import { getDb } from '../db.js';
import log from '../utils/logger.js';
import { enqueueEmail } from './emailQueue.js';
import { filterRecipients } from './alertPrefs.js';
import { jobStarted, trackJobSync } from './jobHealth.js';
import { notPreview } from './previews/store.js';
import { dashboardBaseUrl } from './vulnRequests.js';
import { collectNeedsAttention, localDay } from './needsAttention.js';
import { openApprovalsCount } from './governance/approvals.js';
import { visitBlindSpots } from './sleepPolicy.js';
import { renderBrandedEmail, esc, BRAND } from './mail/brandedLayout.js';

export const WEEKLY_SOURCE = 'weekly-summary';
export const UNUSED_DAYS = 60;
const DAY = 86_400_000;
const APPS_SHOWN = 15;
const K = { enabled: 'weekly_summary_enabled', hour: 'weekly_summary_hour', last: 'weekly_summary_last_run' };

const sql = (ms) => new Date(ms).toISOString().slice(0, 19).replace('T', ' ');
const n = (c, one, many = `${one}s`) => `${c} ${c === 1 ? one : many}`;
const setting = (db, key) => db.prepare('SELECT value FROM settings WHERE key = ?').get(key)?.value ?? null;
const put = (db, key, value) => db.prepare(`INSERT INTO settings (key, value, updated_at) VALUES (?, ?, datetime('now'))
  ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`).run(key, String(value));
const one = (db, q, ...a) => Object.values(db.prepare(q).get(...a))[0] || 0;

/** Nobody opened production for UNUSED_DAYS, and AppCrane would have seen it. */
function unused(db, app, now) {
  const a = db.prepare("SELECT last_request_at, tracking_since FROM env_activity_last WHERE app_id = ? AND env = 'production'").get(app.id);
  const since = sql(now - UNUSED_DAYS * DAY);
  const quiet = a && a.tracking_since.replace('T', ' ') < since && (!a.last_request_at || a.last_request_at.replace('T', ' ') < since);
  return !!quiet && visitBlindSpots(db, app, 'production').length === 0;
}

/** { app, waiting, problems, week } as lines { text, tab } for one owned app. */
export function appWeek(db, app, now = Date.now()) {
  const from = sql(now - 7 * DAY);
  const iso = new Date(now - 7 * DAY).toISOString();
  const waiting = [];
  const problems = [];
  const week = [];
  const add = (list, c, text, link) => { if (c) list.push({ text, link }); };
  const tab = (t, env) => `/app?slug=${encodeURIComponent(app.slug)}&tab=${t}${env ? `&env=${env}` : ''}`;

  const release = db.prepare("SELECT id FROM promotion_requests WHERE app_id = ? AND status = 'pending' AND owner_approved_at IS NULL ORDER BY id DESC LIMIT 1").get(app.id);
  add(waiting, release, 'A production release waits for your approval', `/decide?app=${encodeURIComponent(app.slug)}&release=${release?.id}`);
  const access = "app_slug = ? AND status NOT IN ('done', 'no_changes_needed') AND (kind = 'access' OR message LIKE 'Access request for app%')";
  const asks = one(db, `SELECT COUNT(*) FROM enhancement_requests WHERE ${access}`, app.slug);
  add(waiting, asks, `${n(asks, 'person asks', 'people ask')} for access`, tab('access'));
  const reqs = one(db, `SELECT COUNT(*) FROM enhancement_requests WHERE app_slug = ? AND status NOT IN ('done', 'no_changes_needed') AND validated_at IS NULL
    AND COALESCE(kind, '') != 'access' AND message NOT LIKE 'Access request for app%'`, app.slug);
  add(waiting, reqs, `${n(reqs, 'open request')}`, '/requests');

  const down = db.prepare(`SELECT h.env FROM health_state h JOIN health_configs c ON c.app_id = h.app_id AND c.env = h.env AND c.enabled = 1
    LEFT JOIN env_sleep s ON s.app_id = h.app_id AND s.env = h.env WHERE h.app_id = ? AND h.env = 'production' AND h.is_down = 1 AND COALESCE(s.state, 'awake') = 'awake'`).get(app.id);
  add(problems, down, 'Production is down', tab('overview'));
  const jobs = one(db, 'SELECT COUNT(*) FROM app_cron_jobs WHERE app_id = ? AND enabled = 1 AND failing_since IS NOT NULL', app.id);
  add(problems, jobs, `${n(jobs, 'scheduled job is', 'scheduled jobs are')} failing`, tab('jobs'));
  const errors = one(db, "SELECT COUNT(*) FROM app_errors WHERE app_id = ? AND env = 'production' AND resolved_at IS NULL AND muted = 0 AND first_seen >= ?", app.id, iso);
  add(problems, errors, `${n(errors, 'new error')} in production`, tab('errors', 'production'));
  const last = db.prepare("SELECT status FROM deployments WHERE app_id = ? AND env = 'production' ORDER BY id DESC LIMIT 1").get(app.id);
  add(problems, last?.status === 'failed', 'The last production deploy failed', tab('releases'));
  const ends = one(db, 'SELECT COUNT(*) FROM app_access_ends WHERE app_id = ? AND julianday(ends_at) BETWEEN julianday(?) AND julianday(?)', app.id, sql(now), sql(now + 7 * DAY));
  add(waiting, ends, `Access ends this week for ${n(ends, 'person', 'people')}`, tab('access'));
  add(waiting, unused(db, app, now), `Nobody opened it for ${UNUSED_DAYS} days or more. Do you still need it?`, tab('overview'));

  const deploys = one(db, "SELECT COUNT(*) FROM deployments WHERE app_id = ? AND env = 'production' AND started_at >= ? AND status != 'failed'", app.id, from);
  add(week, deploys, n(deploys, 'production deploy'), tab('releases'));
  const day = from.slice(0, 10);
  const people = one(db, "SELECT COUNT(DISTINCT user_id) FROM env_activity_users WHERE app_id = ? AND env = 'production' AND day >= ?", app.id, day);
  add(week, people, `${n(people, 'signed-in person', 'signed-in people')} used it`, tab('usage'));
  return { app, waiting, problems, week };
}

const appsOf = (db, userId) => db.prepare(`SELECT a.* FROM apps a JOIN app_user_roles r ON r.app_id = a.id WHERE r.user_id = ? AND r.app_role = 'owner' AND ${notPreview('a')} ORDER BY a.name COLLATE NOCASE`).all(userId);

/** The server as a whole, for platform admins. */
export function serverWeek(db, now = Date.now()) {
  const from = sql(now - 7 * DAY);
  const day = from.slice(0, 10);
  const c = (q, ...a) => one(db, q, ...a);
  const apps = c(`SELECT COUNT(*) FROM apps WHERE ${notPreview()}`);
  const fresh = c(`SELECT COUNT(*) FROM apps WHERE created_at >= ? AND ${notPreview()}`, from);
  const ok = c("SELECT COUNT(*) FROM deployments WHERE env = 'production' AND started_at >= ? AND status != 'failed'", from);
  const bad = c("SELECT COUNT(*) FROM deployments WHERE env = 'production' AND started_at >= ? AND status = 'failed'", from);
  const people = c('SELECT COUNT(DISTINCT user_id) FROM env_activity_users WHERE day >= ?', day);
  const approvals = openApprovalsCount(db);
  const attention = collectNeedsAttention(db, { now }).items.filter((i) => i.key !== 'approvals');
  const idle = db.prepare(`SELECT * FROM apps WHERE ${notPreview()} ORDER BY name COLLATE NOCASE`).all().filter((a) => unused(db, a, now));
  const waiting = [
    ...(approvals ? [{ text: `${n(approvals, 'approval')} waiting`, link: '/governance' }] : []),
    ...(attention.length ? [{ text: `${n(attention.length, 'thing needs', 'things need')} attention`, link: '/needs-attention' }] : []),
    ...(idle.length ? [{ text: `Nobody opened ${idle.length === 1 ? 'this app' : `these ${idle.length} apps`} for ${UNUSED_DAYS} days or more: ${idle.slice(0, 8).map((a) => a.name || a.slug).join(', ')}${idle.length > 8 ? ' and others' : ''}`, link: '/applications' }] : []),
  ];
  const week = [
    { text: `${n(apps, 'app')}${fresh ? `, ${fresh} new` : ''}`, link: '/applications' },
    ...(ok || bad ? [{ text: `${n(ok, 'production deploy')}${bad ? `, and ${bad} that failed` : ''}`, link: '/applications' }] : []),
    ...(people ? [{ text: `${n(people, 'signed-in person', 'signed-in people')} used an app`, link: '/applications' }] : []),
  ];
  return { waiting, week, quiet: !waiting.length && !fresh && !ok && !bad && !people };
}

const list = (lines, base) => `<ul style="margin:6px 0 0;padding-left:18px;font-size:14px;line-height:21px;color:${BRAND.text};">${lines.map((l) => `<li><a href="${esc(base + l.link)}" style="color:${BRAND.text};">${esc(l.text)}</a></li>`).join('')}</ul>`;
const heading = (t) => `<div style="margin:20px 0 0;font-size:15px;font-weight:600;color:${BRAND.text};">${esc(t)}</div>`;

/** The mail for one person, or null when there is nothing to say. */
export function buildWeekly(db, user, { now = Date.now(), server = null } = {}) {
  const base = dashboardBaseUrl();
  const all = appsOf(db, user.id).map((a) => appWeek(db, a, now));
  const score = (a) => a.waiting.length * 10 + a.problems.length * 10 + a.week.length;
  const apps = all.filter((a) => score(a)).sort((a, b) => score(b) - score(a));
  if (!apps.length && (!server || server.quiet)) return null;
  const todo = apps.reduce((s, a) => s + a.waiting.length + a.problems.length, 0) + (server ? server.waiting.length : 0);
  const blocks = [
    ...(server && !server.quiet ? [{ title: 'This server', lines: [...server.waiting, ...server.week] }] : []),
    ...apps.slice(0, APPS_SHOWN).map((a) => ({ title: a.app.name || a.app.slug, lines: [...a.waiting, ...a.problems, ...a.week] })),
  ];
  const more = apps.length - APPS_SHOWN;
  const intro = todo ? `${n(todo, 'thing is', 'things are')} waiting for you or need${todo === 1 ? 's' : ''} a look.` : 'A quiet week: nothing is waiting for you.';
  const rest = more > 0 ? `And ${n(more, 'more app')} with something to show.` : '';
  const cta = server ? { label: 'Open Needs attention', url: `${base}/needs-attention` } : { label: 'Open your apps', url: `${base}/applications` };
  return {
    subject: `[AppCrane] Your week: ${todo ? `${n(todo, 'thing')} to look at` : 'nothing waiting'}`,
    text: `Hi${user.name ? ` ${user.name}` : ''},\n\n${intro}\n${blocks.map((b) => `\n${b.title}\n${b.lines.map((l) => `- ${l.text}: ${base}${l.link}`).join('\n')}\n`).join('')}${rest ? `\n${rest}\n` : ''}\n${cta.label}: ${cta.url}\n`,
    html: renderBrandedEmail({
      preheader: intro, greeting: `Hi${user.name ? ` ${user.name}` : ''},`, intro,
      bodyHtml: blocks.map((b) => heading(b.title) + list(b.lines, base)).join('') + (rest ? `<p style="margin:14px 0 0;font-size:13px;color:${BRAND.dim};">${esc(rest)}</p>` : ''),
      cta, footer: `You get this on Mondays because you ${server ? 'are a platform admin of this AppCrane' : 'own an app on AppCrane'}. Turn it off on your Account page, under My alerts.`,
    }),
  };
}

const recipients = (db) => db.prepare(`SELECT id, name, email, role FROM users u WHERE active = 1 AND COALESCE(kind, 'human') = 'human' AND email IS NOT NULL AND trim(email) != ''
  AND (role = 'platform_admin' OR EXISTS (SELECT 1 FROM app_user_roles r WHERE r.user_id = u.id AND r.app_role = 'owner')) ORDER BY id`).all();

/** Queue this week's mails. Safe to call twice: one mail per person per week. */
export function sendWeeklySummaries(db = getDb(), { now = new Date() } = {}) {
  const at = now.getTime();
  const people = filterRecipients(db, recipients(db), null, 'weekly');
  const server = people.some((p) => p.role === 'platform_admin') ? serverWeek(db, at) : null;
  let sent = 0;
  for (const p of people) {
    try {
      const mail = buildWeekly(db, p, { now: at, server: p.role === 'platform_admin' ? server : null });
      if (!mail) continue;
      const r = enqueueEmail({ to: p.email, subject: mail.subject, text: mail.text, html: mail.html, source: WEEKLY_SOURCE, idempotencyKey: `${WEEKLY_SOURCE}:${localDay(now)}:${p.id}` });
      if (!r?.deduped) sent++;
    } catch (e) {
      if (e.code !== 'SQLITE_CONSTRAINT_UNIQUE') log.warn(`[weekly-summary] mail to user ${p.id} skipped: ${e.message}`);
    }
  }
  return { sent, people: people.length };
}

/** Mondays, server time, from the configured hour (default 8), once. */
export function weeklyDue(db, now = new Date()) {
  const h = Number(setting(db, K.hour) ?? 8);
  return setting(db, K.enabled) !== '0' && now.getDay() === 1 && now.getHours() >= (Number.isInteger(h) && h >= 0 && h <= 23 ? h : 8) && setting(db, K.last) !== localDay(now);
}

let timer = null;
export function startWeeklySummary() {
  if (timer) return;
  jobStarted('weekly-summary');
  const tick = () => {
    try {
      const db = getDb();
      const now = new Date();
      if (!weeklyDue(db, now)) return;
      put(db, K.last, localDay(now)); // first, so a failing run is not repeated every ten minutes
      const r = trackJobSync('weekly-summary', () => sendWeeklySummaries(db, { now }));
      log.info(`[weekly-summary] queued ${r?.sent ?? 0} mail(s)`);
    } catch (e) { log.warn(`[weekly-summary] ${e.message}`); }
  };
  setTimeout(tick, 120_000).unref?.();
  timer = setInterval(tick, 10 * 60_000);
  timer.unref?.();
}
