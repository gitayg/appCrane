// "Still need this app?" (v2.209.0). Once a day AppCrane looks for apps nobody
// has used for N days (60 by default) and asks the owners, in one mail per
// owner, whether each is still needed. It asks; it never stops or deletes an
// app, whatever the answer or without one.
//
//   Keep it            not asked again for KEEP_DAYS
//   No longer needed   shown to platform admins under Needs attention; the app
//                      stays until somebody deletes it
//   no answer          one reminder, then shown to platform admins
//   somebody opens it  the question closes by itself
//
// An app counts as unused only when AppCrane would have seen a use: see inUse().

import { createHash } from 'node:crypto';
import { getDb } from '../db.js';
import log from '../utils/logger.js';
import { AppError } from '../utils/errors.js';
import { enqueueEmail } from './emailQueue.js';
import { activeOwners } from './appOwnership.js';
import { flushActivity, fromSqlTime, toSqlTime } from './envActivity.js';
import { visitClock } from './envSleeper.js';
import { visitBlindSpots } from './sleepPolicy.js';
import { userHasAppPermission } from './permissions.js';
import { notPreview } from './previews/store.js';
import { jobStarted, trackJobSync } from './jobHealth.js';
import { dashboardBaseUrl } from './vulnRequests.js';
import { brandedFromText } from './mail/brandedLayout.js';

export const DEFAULT_DAYS = 60;
export const DAYS_MIN = 14;
export const DAYS_MAX = 365;
export const KEEP_DAYS = 180;
export const REMIND_DAYS = 14;
export const ESCALATE_DAYS = 28;
export const NOTE_MAX = 300;
const DAY = 86_400_000;
const SOURCE = 'need-check';
const K = { enabled: 'need_check_enabled', days: 'need_check_days' };
const ENVS = ['production', 'sandbox'];

const setting = (db, key) => db.prepare('SELECT value FROM settings WHERE key = ?').get(key)?.value ?? null;

export function needCheckSettings(db = getDb()) {
  const d = Number(setting(db, K.days) ?? DEFAULT_DAYS);
  return { enabled: setting(db, K.enabled) !== '0', days: Number.isInteger(d) && d >= DAYS_MIN && d <= DAYS_MAX ? d : DEFAULT_DAYS };
}

export function setNeedCheckSettings(db, { enabled, days }, userId = null) {
  if (enabled !== undefined && typeof enabled !== 'boolean') throw new AppError('enabled must be true or false', 400, 'VALIDATION');
  if (days !== undefined && (!Number.isInteger(days) || days < DAYS_MIN || days > DAYS_MAX)) throw new AppError(`days must be a whole number from ${DAYS_MIN} to ${DAYS_MAX}`, 400, 'VALIDATION');
  const put = db.prepare(`INSERT INTO settings (key, value, updated_by, updated_at) VALUES (?, ?, ?, datetime('now'))
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at`);
  if (enabled !== undefined) put.run(K.enabled, enabled ? '1' : '0', userId);
  if (days !== undefined) put.run(K.days, String(days), userId);
  return needCheckSettings(db);
}

/**
 * Since when nobody has used the app (ms), or null when it is in use or AppCrane
 * cannot tell. In use: a visit to either environment, a deploy by a person, an
 * enabled scheduled job, a call through the LLM gateway. Cannot tell: a raw TCP
 * port or visits that are not measured (visitBlindSpots), and an app whose tools
 * agents can call, since such a call is not a visit.
 */
export function quietSince(db, app, days, now = Date.now()) {
  const cut = now - days * DAY;
  const created = fromSqlTime(app.created_at);
  if (!created || created > cut) return null;
  if (db.prepare('SELECT 1 FROM app_cron_jobs WHERE app_id = ? AND enabled = 1 LIMIT 1').get(app.id)) return null;
  if (db.prepare('SELECT 1 FROM app_workers WHERE app_id = ? AND paused = 0 LIMIT 1').get(app.id)) return null;
  if (db.prepare('SELECT 1 FROM app_mcp_tools WHERE app_id = ? LIMIT 1').get(app.id)) return null;
  if (db.prepare('SELECT 1 FROM llm_gateway_usage WHERE app_id = ? AND created_at >= ? LIMIT 1').get(app.id, toSqlTime(cut))) return null;
  const last = db.prepare("SELECT MAX(started_at) AS at FROM deployments WHERE app_id = ? AND deployed_by IS NOT NULL AND COALESCE(log, '') NOT LIKE 'auto-heal:%'").get(app.id);
  let at = Math.max(created, fromSqlTime(last?.at) || 0);
  for (const env of ENVS) {
    const live = db.prepare("SELECT 1 FROM deployments WHERE app_id = ? AND env = ? AND status = 'live' LIMIT 1").get(app.id, env);
    if (!live) continue;
    if (visitBlindSpots(db, app, env).length) return null;
    const seen = visitClock(db, app, env);
    if (!seen) return null; // not watched yet
    at = Math.max(at, seen);
  }
  return at <= cut ? at : null;
}

const latest = (db, appId) => db.prepare('SELECT * FROM app_need_checks WHERE app_id = ? ORDER BY id DESC LIMIT 1').get(appId);
const nameOf = (app) => app.name || app.slug;
const dayText = (ms) => new Date(ms).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });
const link = (app) => `${dashboardBaseUrl()}/app?slug=${encodeURIComponent(app.slug)}&tab=overview`;
/** The newest visit to either environment, ms or null. */
const lastVisit = (db, appId) => fromSqlTime(db.prepare('SELECT MAX(last_request_at) AS at FROM env_activity_last WHERE app_id = ?').get(appId)?.at);

function mailOwner(db, owner, items, { reminder, now }) {
  const one = items.length === 1;
  const what = one ? nameOf(items[0].app) : `${items.length} apps`;
  const text = [
    `Hi ${owner.name || 'there'},`, '',
    one ? `Nobody has used ${what} for a while. Do you still need it?` : 'Nobody has used these apps for a while. Do you still need them?', '',
    ...items.map(({ app, since }) => `- ${nameOf(app)}, not used since ${dayText(since)}: ${link(app)}`), '',
    `Open ${one ? 'it' : 'each one'} and choose "Keep it" or "No longer needed".`, '',
    `Nothing is stopped or deleted, whatever you answer. ${reminder ? 'If nobody answers, your platform admins see the app on their list.' : 'Opening the app also counts as an answer.'}`, '',
  ].join('\n');
  const r = enqueueEmail({
    appId: null, source: SOURCE, to: owner.email,
    subject: `${reminder ? 'Reminder: d' : 'D'}o you still need ${what}?`, text,
    html: brandedFromText({
      text, preheader: 'Keep it, or say it is no longer needed. Nothing is deleted.',
      cta: one ? { label: 'Answer', url: link(items[0].app) } : { label: 'Open your apps', url: `${dashboardBaseUrl()}/applications` },
      footer: `You get this because you own ${one ? 'this app' : 'these apps'} on AppCrane. It is asked at most once in ${KEEP_DAYS} days for an app you keep.`,
    }),
    idempotencyKey: `${reminder ? 'remind' : 'ask'}:${owner.id}:${createHash('sha256').update(items.map((i) => i.id).join()).digest('hex').slice(0, 16)}`,
  });
  return r?.deduped ? 0 : 1;
}

/** One pass. Returns { asked, reminded, closed, mails }. */
export function runNeedCheck(db = getDb(), { now = Date.now() } = {}) {
  const { enabled, days } = needCheckSettings(db);
  if (!enabled) return { off: true };
  flushActivity(db, now);
  const out = { asked: 0, reminded: 0, closed: 0, mails: 0 };
  const perOwner = { ask: new Map(), remind: new Map() };
  const note = (kind, id, app, since) => {
    for (const o of activeOwners(db, app.id)) {
      if (!o.email) continue;
      if (!perOwner[kind].has(o.id)) perOwner[kind].set(o.id, { owner: o, items: [] });
      perOwner[kind].get(o.id).items.push({ id, app, since });
    }
  };
  for (const app of db.prepare(`SELECT * FROM apps WHERE ${notPreview()} ORDER BY name COLLATE NOCASE`).all()) {
    try {
      const row = latest(db, app.id);
      const since = quietSince(db, app, days, now);
      if (row?.status === 'open') {
        if (since === null) {
          db.prepare("UPDATE app_need_checks SET status = 'used', answered_at = ? WHERE id = ? AND status = 'open'").run(toSqlTime(now), row.id);
          out.closed++;
        } else if (!row.reminded_at && now - fromSqlTime(row.asked_at) >= REMIND_DAYS * DAY) {
          db.prepare('UPDATE app_need_checks SET reminded_at = ? WHERE id = ?').run(toSqlTime(now), row.id);
          note('remind', row.id, app, since);
          out.reminded++;
        }
        continue;
      }
      if (since === null || row?.status === 'not_needed') continue;
      if (row?.ask_again_at && fromSqlTime(row.ask_again_at) > now) continue;
      const id = db.prepare('INSERT INTO app_need_checks (app_id, quiet_since, asked_at) VALUES (?, ?, ?)').run(app.id, toSqlTime(since), toSqlTime(now)).lastInsertRowid;
      note('ask', id, app, since);
      out.asked++;
    } catch (e) { log.warn(`[need-check] ${app.slug} skipped: ${e.message}`); }
  }
  for (const kind of ['ask', 'remind']) {
    for (const { owner, items } of perOwner[kind].values()) {
      try { out.mails += mailOwner(db, owner, items, { reminder: kind === 'remind', now }); }
      catch (e) { if (e.code !== 'SQLITE_CONSTRAINT_UNIQUE') log.warn(`[need-check] mail to user ${owner.id} skipped: ${e.message}`); }
    }
  }
  return out;
}

/** What the Manage page shows: the newest question about the app, or null when there is nothing to say. */
export function needCheckView(db, app, user) {
  const r = latest(db, app.id);
  if (!r || r.status === 'used') return null;
  const seen = lastVisit(db, app.id);
  return {
    id: r.id, status: r.status, quiet_since: r.quiet_since, asked_at: r.asked_at, answered_at: r.answered_at, note: r.note, ask_again_at: r.ask_again_at,
    answered_by: r.answered_by ? db.prepare('SELECT name FROM users WHERE id = ?').get(r.answered_by)?.name ?? null : null,
    opened_since: r.status === 'not_needed' && seen && seen > fromSqlTime(r.answered_at) ? toSqlTime(seen) : null,
    can_delete: userHasAppPermission(user, app, 'app.delete'),
  };
}

/** Answer, or change the answer. The caller has checked the owner or platform admin rule. */
export function answerNeedCheck(db, app, user, { answer, note }, now = Date.now()) {
  if (answer !== 'keep' && answer !== 'not_needed') throw new AppError("answer must be 'keep' or 'not_needed'", 400, 'VALIDATION');
  if (note !== undefined && note !== null && (typeof note !== 'string' || note.length > NOTE_MAX)) throw new AppError(`note must be text of at most ${NOTE_MAX} characters`, 400, 'VALIDATION');
  const r = latest(db, app.id);
  if (!r || r.status === 'used') throw new AppError('AppCrane is not asking about this app', 409, 'NOT_ASKED');
  const keep = answer === 'keep';
  db.prepare('UPDATE app_need_checks SET status = ?, answered_at = ?, answered_by = ?, note = ?, ask_again_at = ? WHERE id = ?')
    .run(keep ? 'kept' : 'not_needed', toSqlTime(now), user.id, note?.trim() || null, keep ? toSqlTime(now + KEEP_DAYS * DAY) : null, r.id);
  return needCheckView(db, app, user);
}

/** For Needs attention: apps an owner no longer needs, and questions nobody answered. */
export function needCheckAttention(db, now = Date.now()) {
  return db.prepare(`SELECT c.*, a.slug, a.name, u.name AS by_name FROM app_need_checks c JOIN apps a ON a.id = c.app_id LEFT JOIN users u ON u.id = c.answered_by
    WHERE c.status IN ('open', 'not_needed') AND c.id = (SELECT MAX(id) FROM app_need_checks WHERE app_id = c.app_id) ORDER BY a.name COLLATE NOCASE`).all().flatMap((r) => {
    const base = { key: `need-check:${r.slug}`, area: 'Unused apps', severity: 'info', link: `/app?slug=${encodeURIComponent(r.slug)}&tab=overview` };
    const quiet = `Not used since ${dayText(fromSqlTime(r.quiet_since))}.`;
    if (r.status === 'not_needed') {
      const seen = lastVisit(db, r.app_id);
      const again = seen && seen > fromSqlTime(r.answered_at) ? ` Somebody has opened it since, on ${dayText(seen)}.` : '';
      return [{ ...base, title: `${nameOf(r)} is no longer needed`, detail: `${r.by_name || 'An owner'} said so on ${dayText(fromSqlTime(r.answered_at))}.${again || ` ${quiet}`} Delete it, or keep it.`, since: r.answered_at }];
    }
    const owners = activeOwners(db, r.app_id).length;
    if (owners && now - fromSqlTime(r.asked_at) < ESCALATE_DAYS * DAY) return [];
    return [{ ...base, title: `Nobody uses ${nameOf(r)}`, detail: `${quiet} ${owners ? 'Its owner was asked twice and has not answered.' : 'It has no active owner to ask.'}`, since: r.asked_at }];
  });
}

let timer = null;
export function startNeedCheck() {
  if (timer) return;
  jobStarted('need-check');
  const tick = () => {
    try {
      const r = trackJobSync('need-check', () => runNeedCheck(getDb()));
      if (r?.asked || r?.reminded) log.info(`[need-check] asked about ${r.asked} app(s), reminded about ${r.reminded}`);
    } catch (e) { log.warn(`[need-check] ${e.message}`); }
  };
  setTimeout(tick, 15 * 60_000).unref?.();
  timer = setInterval(tick, DAY);
  timer.unref?.();
}
