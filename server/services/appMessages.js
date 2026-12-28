// A message from an app's owner to the people who use it (v2.213.0): a bar above
// the app in AppCrane's own window until it ends, and, when asked, an e-mail.
// One message is shown at a time; a new one replaces the last.
//
// Who gets the e-mail: active people with a role on the app that has not run
// out, and, for an app open to every member, people who opened it in the last
// USED_DAYS days. Never service accounts.

import { AppError } from '../utils/errors.js';
import { enqueueEmail } from './emailQueue.js';
import { toSqlTime } from './envActivity.js';
import { appUrl } from './appOrigin.js';
import { dashboardBaseUrl } from './vulnRequests.js';
import { brandedFromText } from './mail/brandedLayout.js';

export const BODY_MAX = 1000;
export const HOURS_MAX = 30 * 24;
export const USED_DAYS = 30;
export const MAILS_PER_DAY = 3;
const SOURCE = 'app-message';

export function messageRecipients(db, app, now = Date.now()) {
  return db.prepare(`SELECT DISTINCT u.id, u.name, u.email FROM users u
    LEFT JOIN app_user_roles r ON r.user_id = u.id AND r.app_id = @app
    LEFT JOIN app_access_ends e ON e.user_id = u.id AND e.app_id = @app
    WHERE u.active = 1 AND u.kind IN ('human', 'guest') AND COALESCE(u.email, '') <> ''
      AND ((r.app_role IS NOT NULL AND r.app_role <> 'none' AND (e.ends_at IS NULL OR datetime(e.ends_at) > datetime(@now)))
        OR (r.app_role IS NULL AND @open = 1 AND u.kind = 'human' AND EXISTS (SELECT 1 FROM app_visits v WHERE v.app_id = @app AND v.user_id = u.id AND v.day >= @since)))
    ORDER BY u.id`).all({ app: app.id, now: toSqlTime(now), open: app.visibility === 'public' ? 1 : 0, since: new Date(now - USED_DAYS * 86_400_000).toISOString().slice(0, 10) });
}

/** The message people see now, or null. No sender address: a member may read it. */
export function currentMessage(db, app, now = Date.now()) {
  return db.prepare(`SELECT m.id, m.body, m.created_at, m.ends_at, u.name AS from_name FROM app_messages m LEFT JOIN users u ON u.id = m.created_by
    WHERE m.app_id = ? AND m.ended_at IS NULL AND m.ends_at > ? ORDER BY m.id DESC LIMIT 1`).get(app.id, toSqlTime(now)) || null;
}

const mailsToday = (db, app, now) => db.prepare('SELECT COUNT(*) AS n FROM app_messages WHERE app_id = ? AND mailed > 0 AND created_at > ?').get(app.id, toSqlTime(now - 86_400_000)).n;

export function messagesView(db, app, now = Date.now()) {
  return {
    current: currentMessage(db, app, now),
    recipients: messageRecipients(db, app, now).length,
    mails_left_today: Math.max(0, MAILS_PER_DAY - mailsToday(db, app, now)),
    history: db.prepare(`SELECT m.id, m.body, m.created_at, m.ends_at, m.ended_at, m.mailed, u.name AS from_name FROM app_messages m
      LEFT JOIN users u ON u.id = m.created_by WHERE m.app_id = ? ORDER BY m.id DESC LIMIT 10`).all(app.id),
  };
}

export function sendMessage(db, app, user, { body, hours = 24, email = false } = {}, now = Date.now()) {
  if (typeof body !== 'string' || !body.trim() || body.length > BODY_MAX) throw new AppError(`Write a message of at most ${BODY_MAX} characters`, 400, 'VALIDATION');
  if (!Number.isInteger(hours) || hours < 1 || hours > HOURS_MAX) throw new AppError(`hours must be a whole number from 1 to ${HOURS_MAX}`, 400, 'VALIDATION');
  if (typeof email !== 'boolean') throw new AppError('email must be true or false', 400, 'VALIDATION');
  if (email && mailsToday(db, app, now) >= MAILS_PER_DAY) throw new AppError(`This app has e-mailed its users ${MAILS_PER_DAY} times in the last 24 hours. Show the message without e-mail, or try again later.`, 429, 'MAIL_LIMIT');
  const text = body.trim();
  const name = app.name || app.slug;
  return db.transaction(() => {
    db.prepare('UPDATE app_messages SET ended_at = ? WHERE app_id = ? AND ended_at IS NULL').run(toSqlTime(now), app.id);
    const id = Number(db.prepare('INSERT INTO app_messages (app_id, body, created_by, created_at, ends_at) VALUES (?, ?, ?, ?, ?)')
      .run(app.id, text, user.id, toSqlTime(now), toSqlTime(now + hours * 3_600_000)).lastInsertRowid);
    let mailed = 0;
    if (email) {
      const mail = `${text}\n\n${user.name || 'The app owner'}`;
      const html = brandedFromText({
        text: mail, preheader: text.slice(0, 120),
        cta: { label: `Open ${name}`, url: appUrl(db, app.slug, 'production', { craneBase: dashboardBaseUrl() }) },
        footer: `You get this because you use ${name}. An owner of the app wrote it; a reply goes to them.`,
      });
      for (const r of messageRecipients(db, app, now)) {
        enqueueEmail({ appId: app.id, source: SOURCE, to: r.email, fromName: name, replyTo: user.email || null, subject: `A message about ${name}`, text: mail, html, idempotencyKey: `app-message:${id}:${r.id}` });
        mailed++;
      }
      db.prepare('UPDATE app_messages SET mailed = ? WHERE id = ?').run(mailed, id);
    }
    return { id, mailed };
  })();
}

export function endMessage(db, app, now = Date.now()) {
  return db.prepare('UPDATE app_messages SET ended_at = ? WHERE app_id = ? AND ended_at IS NULL').run(toSqlTime(now), app.id).changes > 0;
}
