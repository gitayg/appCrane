/**
 * v2.14.1: email the requester when their enhancement request is fulfilled
 * (status → 'done'). Uses the platform email service, which only ever sends to
 * registered AppCrane users — the requester is one (they have a user_id), so
 * no new recipient surface. Best-effort: never throws into the caller.
 */
import { appLabel, sendPlatformAlert } from './platformChat.js';
import { getDb } from '../db.js';
import { enqueueEmail } from './emailQueue.js';
import log from '../utils/logger.js';
import { stripNoteControls, DONE_NOTE_MAX } from './requestDoneNote.js';
import { requestUrl, dashboardBaseUrl } from './vulnRequests.js';
import { brandedFromText } from './mail/brandedLayout.js';

// The button under a request mail: the request's page when the server has a public address.
function requestCta(requestId) {
  if (!process.env.CRANE_DOMAIN && !process.env.BASE_URL) return null;
  return { label: 'Open the request', url: requestUrl(requestId) };
}

// Where a new-request mail sends its reader: the request's own page
// (/requests/<id>), built like the dependency-scan mails. With no public
// address configured (dashboardBaseUrl() would fall back to localhost) the
// mail keeps the old sentence instead of a link nobody can open.
function reviewLine(requestId) {
  if (!process.env.CRANE_DOMAIN && !process.env.BASE_URL) return 'Review it in AppCrane -> Requests.';
  return `Open the request: ${requestUrl(requestId)}`;
}

/** The page with the two buttons for one access request. */
const decidePage = (row) => `${dashboardBaseUrl()}/decide?app=${encodeURIComponent(row.app_slug)}&access=${row.id}`;

const hasAddress = () => !!(process.env.CRANE_DOMAIN || process.env.BASE_URL);
const accessCta = (row) => (hasAddress() ? { label: 'Approve or deny', url: decidePage(row) } : null);
const reviewAccessLine = (row) => (hasAddress()
  ? `Approve or deny it: ${decidePage(row)}\n\nApproving lets them open the app as a user.`
  : 'Ask your agent to list the access requests of this app, and approve or deny it there.');

export function notifyRequesterFulfilled(enhancementId, actorUserId) {
  try {
    const db = getDb();
    const row = db.prepare(
      'SELECT id, app_slug, user_id, message, fix_version, status, done_note FROM enhancement_requests WHERE id = ?'
    ).get(enhancementId);
    if (!row || !row.user_id) return;

    const user = db.prepare('SELECT email, name FROM users WHERE id = ? AND active = 1').get(row.user_id);
    if (!user?.email) return;

    // v2.19.0: sign the reply with the app owner/admin who actioned the
    // request (marked it done / shipped / won't-do), not a generic AppCrane.
    // Falls back to AppCrane if the actor is unknown or nameless.
    let signer = 'AppCrane';
    if (actorUserId) {
      const actor = db.prepare('SELECT name FROM users WHERE id = ?').get(actorUserId);
      if (actor?.name) signer = actor.name;
    }

    let appName = row.app_slug || 'your app';
    const app = db.prepare('SELECT name FROM apps WHERE slug = ?').get(row.app_slug);
    if (app?.name) appName = app.name;

    const wontDo = row.status === 'no_changes_needed';
    const verPart = row.fix_version ? ` in v${row.fix_version}` : '';
    const requestText = String(row.message || '').slice(0, 500);
    // The note was cleaned when it was written; clean and cap it again here
    // because this reads whatever is in the column, whoever wrote it. Indented
    // like the quoted request so it reads as one block in plain text.
    const note = row.done_note ? stripNoteControls(row.done_note).trim().slice(0, DONE_NOTE_MAX) : '';
    const noteBlock = note
      ? `${wontDo ? 'Note:' : 'What was done:'}\n${note.split('\n').map((l) => '  ' + l).join('\n')}\n\n`
      : '';
    const subject = wontDo
      ? `Update on your request for ${appName}`
      : `Your request for ${appName} was completed`;

    // Requester gets a personal note; platform admins get a copy for visibility.
    const recipients = new Set([user.email]);
    for (const a of db.prepare("SELECT email FROM users WHERE role = 'platform_admin' AND active = 1 AND email IS NOT NULL").all()) {
      recipients.add(a.email);
    }

    for (const to of recipients) {
      const forRequester = to === user.email;
      let text;
      if (forRequester) {
        text = wontDo
          ? `Hi${user.name ? ' ' + user.name : ''},\n\n` +
            `After review, this request won't be actioned (no change needed / out of scope):\n\n` +
            `  "${requestText}"\n\n` +
            noteBlock +
            `If you think that's a mistake, reply to your app admin.\n\n— ${signer}`
          : `Hi${user.name ? ' ' + user.name : ''},\n\n` +
            `Good news — a request you submitted for ${appName} has been completed${verPart}:\n\n` +
            `  "${requestText}"\n\n` +
            noteBlock +
            `You'll see it the next time you open the app.\n\n— ${signer}`;
      } else {
        text =
          `Request #${row.id} from ${user.name || user.email} for ${appName} was ` +
          `${wontDo ? "closed as won't-do" : 'completed'} by ${signer}.\n\n  "${requestText}"\n\n` +
          noteBlock + `— ${signer}`;
      }
      const html = brandedFromText({
        text,
        preheader: `Request #${row.id} for ${appName}: ${wontDo ? "closed as won't-do" : 'completed'}.`,
        cta: requestCta(row.id),
        footer: forRequester ? `You get this because you submitted this request for ${appName}.` : 'You get this because you are a platform admin of this AppCrane.',
      });
      try { enqueueEmail({ to, subject, text, html, source: 'request-fulfilled' }); } catch (_) { /* skip bad recipient */ }
    }
    log.info(`[request-notify] queued ${wontDo ? "won't-do" : 'fulfillment'} email for request ${row.id} → ${recipients.size} recipient(s)`);
  } catch (e) {
    log.warn(`[request-notify] could not notify for enhancement ${enhancementId}: ${e.message}`);
  }
}

/**
 * Who hears about a new request on an app:
 *   - an access request goes to the app's admins (app_role 'admin'), who are
 *     the people that grant access. An app with no admin falls back to its
 *     owners, then to the platform admins, so a request is never unseen.
 *   - every other request goes to the app's owners; an app with no owner
 *     falls back to the platform admins.
 */
export function newRequestRecipients(db, appId, isAccess) {
  const byRole = (role) => db.prepare(`
    SELECT DISTINCT u.email, u.name
    FROM app_user_roles aur
    JOIN users u ON u.id = aur.user_id
    WHERE aur.app_id = ? AND aur.app_role = ? AND u.active = 1 AND u.email IS NOT NULL
  `).all(appId, role);
  const platformAdmins = () => db.prepare(
    "SELECT email, name FROM users WHERE role = 'platform_admin' AND active = 1 AND email IS NOT NULL"
  ).all();
  const unique = (rows) => {
    const seen = new Map();
    for (const r of rows) {
      const k = String(r.email).toLowerCase();
      if (!seen.has(k)) seen.set(k, r);
    }
    return [...seen.values()];
  };
  if (isAccess) {
    const admins = byRole('admin');
    if (admins.length) return unique(admins);
  }
  const owners = byRole('owner');
  return unique(owners.length ? owners : platformAdmins());
}

/** Email the people who act on a new request for an app (see newRequestRecipients). */
export function notifyAppAdminsOfNewRequest(enhancementId) {
  try {
    const db = getDb();
    const row = db.prepare('SELECT id, app_slug, user_name, message, kind FROM enhancement_requests WHERE id = ?').get(enhancementId);
    if (!row?.app_slug) return;
    const app = db.prepare('SELECT id, name FROM apps WHERE slug = ?').get(row.app_slug);
    if (!app) return;

    const msg = String(row.message || '').trim();
    const isAccess = row.kind === 'access' || /^Access request for app/i.test(msg);
    if (isAccess) {
      sendPlatformAlert('access_request', {
        key: String(row.id), title: `${row.user_name || 'Someone'} asked for access to ${appLabel({ name: app.name, slug: row.app_slug })}`,
        lines: ["The app's owner, an app admin or a platform admin can answer."], url: decidePage(row), button: 'Review', subject: { kind: 'access', id: row.id },
      }, { db });
    }
    const recipients = newRequestRecipients(db, app.id, isAccess);
    if (!recipients.length) return;

    const appName = app.name || row.app_slug;
    const who = row.user_name || 'A user';
    const subject = isAccess ? `Access request for ${appName}` : `New request for ${appName}`;

    for (const a of recipients) {
      const hi = `Hi${a.name ? ' ' + a.name : ''},\n\n`;
      const text = isAccess
        ? hi +
          `${who} has requested access to ${appName}.\n\n` +
          `${reviewAccessLine(row)}\n\n— AppCrane`
        : hi +
          `${who} submitted a new request for ${appName}:\n\n` +
          `  "${msg.slice(0, 500)}"\n\n` +
          `${reviewLine(row.id)}\n\n— AppCrane`;
      const html = brandedFromText({
        text,
        preheader: isAccess ? `${who} has requested access to ${appName}.` : `${who} submitted a new request for ${appName}.`,
        cta: isAccess ? accessCta(row) : requestCta(row.id),
        footer: `You get this because you ${isAccess ? 'grant access to' : 'own'} ${appName}, or administer this AppCrane.`,
      });
      try { enqueueEmail({ to: a.email, subject, text, html, source: isAccess ? 'access-request' : 'new-request' }); } catch (_) { /* skip bad recipient */ }
    }
    log.info(`[request-notify] notified ${recipients.length} recipient(s) of ${isAccess ? 'access' : 'new'} request #${row.id} for ${appName}`);
  } catch (e) {
    log.warn(`[request-notify] could not notify for enhancement ${enhancementId}: ${e.message}`);
  }
}

/**
 * v2.21.5: email platform admins when someone files a request against the
 * AppCrane platform itself (app_slug '_platform'). These requests are visible
 * only to platform admins, so this is how they learn about a new one.
 */
export function notifyPlatformAdminsOfPlatformRequest(enhancementId) {
  try {
    const db = getDb();
    const row = db.prepare('SELECT id, user_name, message FROM enhancement_requests WHERE id = ?').get(enhancementId);
    if (!row) return;
    const admins = db.prepare("SELECT email, name FROM users WHERE role = 'platform_admin' AND active = 1 AND email IS NOT NULL").all();
    if (!admins.length) return;
    const who = row.user_name || 'A user';
    const msg = String(row.message || '').trim().slice(0, 500);
    for (const a of admins) {
      const text = `Hi${a.name ? ' ' + a.name : ''},\n\n` +
        `${who} submitted a request for the AppCrane platform itself:\n\n  "${msg}"\n\n` +
        `${reviewLine(row.id)}\n\n— AppCrane`;
      const html = brandedFromText({
        text,
        preheader: `${who} submitted a request for the AppCrane platform itself.`,
        cta: requestCta(row.id),
        footer: 'You get this because you are a platform admin of this AppCrane.',
      });
      try { enqueueEmail({ to: a.email, subject: 'New AppCrane platform request', text, html, source: 'platform-request' }); } catch (_) { /* skip bad recipient */ }
    }
    log.info(`[request-notify] notified ${admins.length} platform admin(s) of platform request #${row.id}`);
  } catch (e) {
    log.warn(`[request-notify] platform-request notify failed for ${enhancementId}: ${e.message}`);
  }
}
