// Who hears about a memory-admission refusal or warning, and how often.
//
// Refused: the person who triggered it (a deploy's deployed_by, the coder's
// user) gets "try again later"; a deploy with no human behind it (git push,
// webhook, poller, auto-heal) goes to the app's owners instead. One mail per
// recipient, app and environment per hour.
// Refused or warned: every platform admin gets the numbers and the containers
// holding the most memory, one mail per app per hour, plus an audit row.
// Evicted (idle envs were stopped and the start then fitted): the platform
// admins get a mail too, once per set of stopped envs per hour. Whenever envs
// were stopped, the mail lists each (app, env, last visit, MB freed) and the
// outcome. Owners of a stopped env get no mail: they see a note (envSleepState.js).
//
// Every committed figure (subject line, intro, list, audit committed_mb) is the
// one after this start, evictions included (verdict.afterBytes); the figure
// before it appears only labelled "before".
//
// Platform mail (app_id NULL), deduped by the idempotency key, which migration
// 133 makes unique for source 'memory-admission'.

import { enqueueEmail } from './emailQueue.js';
import { dashboardBaseUrl } from './vulnRequests.js';
import { BRAND, esc, bulletList, renderBrandedEmail } from './mail/brandedLayout.js';
import { admissionMailContext, adviceHtml, linksText } from './admissionMailContext.js';
import { readUsage, toMb, needText } from './memoryAdmission.js';
import { logAudit } from '../middleware/audit.js';
import { filterRecipients } from './alertPrefs.js';
import log from '../utils/logger.js';

export const MEMORY_MAIL_SOURCE = 'memory-admission';
const TOP_N = 5;
const ADVICE = "Lower a container's memory limit, stop an unused sandbox, or raise the reserve in Settings > Job Health.";

export { serverName } from './mailServerName.js';
import { serverName } from './mailServerName.js';

function hourBucket(now = new Date()) {
  return now.toISOString().slice(0, 13);
}

function humanWithEmail(db, userId) {
  if (userId == null) return null;
  return db.prepare(`SELECT id, name, email FROM users WHERE id = ? AND active = 1
                     AND email IS NOT NULL AND trim(email) != '' AND COALESCE(kind, 'human') = 'human'`).get(userId) || null;
}

export function appOwners(db, appId) {
  if (appId == null) return [];
  return db.prepare(`
    SELECT u.id, u.name, u.email FROM app_user_roles r JOIN users u ON u.id = r.user_id
    WHERE r.app_id = ? AND r.app_role = 'owner' AND u.active = 1
      AND u.email IS NOT NULL AND trim(u.email) != '' AND COALESCE(u.kind, 'human') = 'human'
    ORDER BY u.id
  `).all(appId);
}

export function platformAdmins(db) {
  return db.prepare(`SELECT id, name, email FROM users WHERE role = 'platform_admin' AND active = 1
                     AND email IS NOT NULL AND trim(email) != ''`).all();
}

/** The people told to try again later: the trigger, or the owners of an automatic deploy. */
export function userRecipients(db, { userId, automatic, appId }) {
  const who = automatic ? null : humanWithEmail(db, userId);
  const list = who ? [who] : appOwners(db, appId);
  const seen = new Set();
  return list.filter((u) => {
    const k = u.email.trim().toLowerCase();
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

function send(m) {
  try {
    enqueueEmail({ ...m, appId: null, source: MEMORY_MAIL_SOURCE });
    return true;
  } catch (e) {
    if (e.code !== 'SQLITE_CONSTRAINT_UNIQUE') log.warn(`[memory-admission] mail to ${m.to} skipped: ${e.message}`);
    return false;
  }
}

async function topContainers(measurement) {
  const top = [...measurement.containers].sort((a, b) => b.countedBytes - a.countedBytes).slice(0, TOP_N);
  const usage = await readUsage(top.map((c) => c.name));
  return top.map((c) => ({
    label: c.label, name: c.name, image: c.image || null, kind: c.kind, countedFrom: c.countedFrom,
    capMb: c.unlimited ? null : toMb(c.capBytes),
    guaranteedMb: c.reservedBytes > 0 ? toMb(c.reservedBytes) : null,
    usageMb: usage.has(c.name) ? toMb(usage.get(c.name)) : null,
  }));
}

// The image says what a container is when its name does not (Docker's random
// names, or a container AppCrane did not start). A container with a guaranteed
// amount (an app: half its max) shows both, since admission counts the first.
function containerLine(c) {
  const cap = c.capMb == null ? 'no limit'
    : c.guaranteedMb != null ? `guaranteed ${c.guaranteedMb} MB, max ${c.capMb} MB` : `cap ${c.capMb} MB`;
  const use = c.usageMb == null ? 'usage unknown' : `using ${c.usageMb} MB`;
  const image = c.image ? ` [image ${c.image}]` : '';
  const counted = c.kind === 'other' ? ', not started by AppCrane, counted at its usage' : '';
  return `${c.label}${image}: ${cap}, ${use}${counted}`;
}

function visitText(at) {
  return at ? `last visit ${String(at).slice(0, 16).replace('T', ' ')} UTC` : 'no visit recorded';
}

export function evictedLines(evicted) {
  return evicted.map((e) => `${e.slug} (${e.env}): ${visitText(e.lastVisitAt)}, ${e.freedMb} MB freed`);
}

export async function notifyMemoryAdmission({
  db, outcome, message, verdict, measurement, subject, what, slug, env, appId = null, userId = null, automatic = false, evicted = [], deployId = null,
}) {
  const hour = hourBucket();
  const base = dashboardBaseUrl();
  const server = serverName();
  const sent = { users: [], admins: [] };
  const refused = outcome === 'refused';
  const evictedOnly = outcome === 'evicted';
  // A start through docker.startApp without an admission context carries the slug only.
  const alertAppId = appId ?? (slug ? db.prepare('SELECT id FROM apps WHERE slug = ?').get(slug)?.id ?? null : null);

  if (refused) {
    for (const u of filterRecipients(db, userRecipients(db, { userId, automatic, appId }), alertAppId, 'capacity')) {
      const ok = send({
        to: u.email,
        subject: `[AppCrane: ${server}] ${subject}: ${what} refused, not enough server memory`,
        text: `Hi${u.name ? ` ${u.name}` : ''},\n\nServer: ${server}\n\n${message}\n\nPlease try again later.\n`,
        html: renderBrandedEmail({
          preheader: `Your ${what} of ${subject} was not started. Try again later.`,
          greeting: `Hi${u.name ? ` ${u.name}` : ''},`,
          intro: message,
          bodyHtml: `<p style="margin:12px 0 0;font-size:14px;line-height:21px;color:${BRAND.text};">Server: ${esc(server)}</p>`
            + `<p style="margin:12px 0 0;font-size:14px;line-height:21px;color:${BRAND.text};">Please try again later.</p>`,
          cta: { label: 'Open AppCrane', url: base },
          footer: automatic
            ? `You get this because you own ${slug || subject} and this ${what} started automatically.`
            : `You get this because you started this ${what}.`,
        }),
        idempotencyKey: `memory-admission:user:${slug || subject}:${env || '-'}:${hour}:${u.email.trim().toLowerCase()}`,
      });
      if (ok) sent.users.push(u.email);
    }
  }

  const top = await topContainers(measurement);
  const beforeBytes = verdict.beforeBytes ?? verdict.committedBytes;
  const about = admissionMailContext(db, { appId: alertAppId, env, userId, automatic, deployId, what });
  const numbers = [
    `Server: ${server}`,
    ...about.lines,
    `Needed: ${needText(verdict)}${verdict.replacedBytes ? ` (replacing ${toMb(verdict.replacedBytes)} MB)` : ''}`,
    `Free: ${toMb(verdict.freeBytes)} MB`,
    `Committed after this ${what}${evicted.length ? ' and the stops below' : ''} (guaranteed amounts, or the cap where a container has none): ${toMb(verdict.afterBytes)} MB of ${toMb(verdict.capacityBytes)} MB capacity`,
    `Committed before this ${what}: ${toMb(beforeBytes)} MB`,
    `Host memory: ${toMb(measurement.totalBytes)} MB (${measurement.totalSource === 'docker' ? 'from docker info' : 'docker info failed; this machine\'s RAM'}), reserve ${toMb(measurement.reserveBytes)} MB`,
  ];
  const stopped = evictedLines(evicted);
  const outcomeLine = evicted.length
    ? `Outcome: ${verdict.fits ? 'fits now' : `still over capacity after stopping ${evicted.length} environment${evicted.length === 1 ? '' : 's'}`}`
    : null;
  const stoppedText = evicted.length
    ? `Idle environments stopped to free memory (they start again on their next visit):\n${stopped.map((l) => `- ${l}`).join('\n')}\n${outcomeLine}\n\n`
    : '';
  const adminText = `${message}\n\n${stoppedText}${numbers.join('\n')}\n\nContainers holding the most memory:\n`
    + `${top.map((c) => `- ${containerLine(c)}`).join('\n') || '- (none running)'}\n\n`
    + `${ADVICE}\n\n${linksText(about)}`;
  const stoppedHtml = evicted.length
    ? `<p style="margin:14px 0 0;font-size:14px;font-weight:600;color:${BRAND.text};">Idle environments stopped to free memory</p>`
      + bulletList(stopped)
      + `<p style="margin:8px 0 0;font-size:14px;color:${BRAND.text};">${esc(outcomeLine)}. They start again on their next visit.</p>`
    : '';
  const adminSubject = evictedOnly
    ? `Memory admission: stopped ${evicted.length} idle environment${evicted.length === 1 ? '' : 's'} to start ${subject}`
    : `Memory admission ${refused ? 'refused' : 'warning'}: ${subject}`;
  const evictKey = evicted.length ? `:evicted:${evicted.map((e) => `${e.slug}/${e.env}`).join(',')}` : '';
  for (const a of filterRecipients(db, platformAdmins(db), alertAppId, 'capacity')) {
    const ok = send({
      to: a.email,
      subject: `[AppCrane: ${server}] ${adminSubject}`,
      text: adminText,
      html: renderBrandedEmail({
        preheader: `${subject} on ${server}: ${evictedOnly ? 'started after stopping idle environments' : refused ? 'refused' : 'started past capacity'}`,
        greeting: 'Hi,',
        intro: message,
        bodyHtml: stoppedHtml + bulletList(numbers)
          + `<p style="margin:14px 0 0;font-size:14px;font-weight:600;color:${BRAND.text};">Containers holding the most memory</p>`
          + bulletList(top.length ? top.map(containerLine) : ['(none running)'])
          + adviceHtml(ADVICE, about.jobHealthUrl),
        cta: about.cta,
        footer: `You get this because you are a platform admin of the AppCrane at ${server}.`,
      }),
      idempotencyKey: `memory-admission:admin:${slug || subject}${evictKey}:${hour}:${a.email.trim().toLowerCase()}`,
    });
    if (ok) sent.admins.push(a.email);
  }

  try {
    logAudit(userId ?? null, appId ?? null, `memory.admission.${evictedOnly ? 'evicted' : refused ? 'refused' : 'warned'}`, {
      what, subject, env: env || null, automatic: !!automatic,
      need_mb: toMb(verdict.newBytes), free_mb: toMb(verdict.freeBytes),
      committed_mb: toMb(verdict.afterBytes), committed_before_mb: toMb(beforeBytes), capacity_mb: toMb(verdict.capacityBytes),
      ...(evicted.length ? { evicted: evicted.map((e) => ({ slug: e.slug, env: e.env, last_visit_at: e.lastVisitAt, freed_mb: e.freedMb })), fits_now: !!verdict.fits } : {}),
    });
  } catch (e) {
    log.warn(`[memory-admission] audit row skipped: ${e.message}`);
  }
  return sent;
}
