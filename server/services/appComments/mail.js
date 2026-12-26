// Mail for new comments: one per person and app for everything written in the
// last few minutes, so a round of review is one mail and not twenty. It goes to
// the app's owners and to whoever wrote in the same thread, if they can still
// open the app, and never tells anybody about their own comment.
import { getDb } from '../../db.js';
import log from '../../utils/logger.js';
import { enqueueEmail } from '../emailQueue.js';
import { BRAND, esc, renderBrandedEmail } from '../mail/brandedLayout.js';
import { userCanOpenApp } from '../surveys.js';
import { dashboardBaseUrl } from '../vulnRequests.js';

export const COMMENT_MAIL_SOURCE = 'app-comments';
const QUIET_MINUTES = 3;    // wait until nobody has written for this long
const LATEST_MINUTES = 15;  // but never hold one longer than this
const SHOWN = 10;

const where = (c) => `${c.branch ? `branch ${c.branch}` : 'sandbox'}, page ${c.page}`;
const link = (app, c) => `${dashboardBaseUrl()}/launch/${encodeURIComponent(c.preview_running ? c.preview_slug : app.slug)}?comment=${c.thread_id ?? c.id}`;
const cut = (s, n = 600) => (s.length > n ? `${s.slice(0, n)}…` : s);

export function renderCommentMail({ app, comments, name }) {
  const n = comments.length;
  const people = [...new Set(comments.map((c) => c.author_name || 'Someone'))];
  const who = people.length > 2 ? `${people[0]} and ${people.length - 1} others` : people.join(' and ');
  const subject = `[AppCrane] ${who} commented on ${app.name}`;
  const intro = n === 1 ? `${who} left a comment on ${app.name}.` : `${who} left ${n} comments on ${app.name}.`;
  const footer = `You get this because you own ${app.name} or wrote in the same thread.`;
  const shown = comments.slice(0, SHOWN);
  const more = n - shown.length;

  let text = `Hi${name ? ` ${name}` : ''},\n\n${intro}\n\n`;
  for (const c of shown) text += `${c.author_name || 'Someone'}${c.via === 'agent' ? ' (through an agent)' : ''}, ${where(c)}:\n${cut(c.body)}\n${link(app, c)}\n\n`;
  if (more > 0) text += `And ${more} more.\n\n`;
  text += `${footer}\n`;

  const rows = shown.map((c) => `<tr><td style="padding:12px 0;border-top:1px solid ${BRAND.border};">`
    + `<div style="font-size:13px;line-height:19px;color:${BRAND.dim};"><strong style="color:${BRAND.text};">${esc(c.author_name || 'Someone')}</strong>`
    + `${c.via === 'agent' ? ' (through an agent)' : ''} &middot; ${esc(where(c))}</div>`
    + `<div style="margin-top:4px;font-size:14px;line-height:21px;color:${BRAND.text};white-space:pre-wrap;">${esc(cut(c.body))}</div>`
    + `<div style="margin-top:4px;font-size:13px;"><a href="${esc(link(app, c))}" style="color:${BRAND.accentStrong};">Open it on the page</a></div>`
    + '</td></tr>').join('');
  const html = renderBrandedEmail({
    preheader: cut(shown[0].body, 120),
    greeting: `Hi${name ? ` ${name}` : ''},`,
    intro,
    bodyHtml: `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:16px 0 0;">${rows}</table>`
      + (more > 0 ? `<p style="margin:8px 0 0;font-size:13px;color:${BRAND.dim};">And ${more} more.</p>` : ''),
    cta: { label: n === 1 ? 'Open the comment' : 'Open the latest comment', url: link(app, comments[n - 1]) },
    footer,
  });
  return { subject, text, html };
}

/** One pass: mail every app whose newest unmailed comment has settled. */
export function sendCommentMail({ enqueue = enqueueEmail } = {}) {
  const db = getDb();
  const due = db.prepare(`SELECT app_id FROM app_comments WHERE mailed_at IS NULL GROUP BY app_id
    HAVING MAX(created_at) <= datetime('now', ?) OR MIN(created_at) <= datetime('now', ?)`)
    .all(`-${QUIET_MINUTES} minutes`, `-${LATEST_MINUTES} minutes`);
  let sent = 0;
  for (const { app_id: appId } of due) {
    const app = db.prepare('SELECT id, slug, name FROM apps WHERE id = ?').get(appId);
    const rows = db.prepare(`SELECT c.*, u.name AS author_name,
        EXISTS (SELECT 1 FROM app_previews p JOIN apps a ON a.id = p.app_id WHERE a.slug = c.preview_slug) AS preview_running
      FROM app_comments c LEFT JOIN users u ON u.id = c.user_id
      WHERE c.app_id = ? AND c.mailed_at IS NULL ORDER BY c.id`).all(appId);
    // Marked first: a fault below may lose a mail, never repeat one every minute.
    db.prepare("UPDATE app_comments SET mailed_at = datetime('now') WHERE app_id = ? AND mailed_at IS NULL AND id <= ?").run(appId, rows[rows.length - 1].id);
    const owners = db.prepare("SELECT user_id FROM app_user_roles WHERE app_id = ? AND app_role = 'owner'").all(appId).map((r) => r.user_id);
    const wrote = db.prepare('SELECT DISTINCT user_id FROM app_comments WHERE (id = @t OR thread_id = @t) AND user_id IS NOT NULL');
    const perUser = new Map();
    for (const c of rows) {
      const to = new Set([...owners, ...wrote.all({ t: c.thread_id ?? c.id }).map((r) => r.user_id)]);
      to.delete(c.user_id);
      for (const id of to) perUser.set(id, [...(perUser.get(id) || []), c]);
    }
    const seen = new Set();
    for (const [userId, comments] of perUser) {
      const u = db.prepare("SELECT id, name, email, role FROM users WHERE id = ? AND active = 1 AND COALESCE(kind, 'human') = 'human' AND trim(COALESCE(email, '')) != ''").get(userId);
      if (!u || !userCanOpenApp(db, u, app)) continue;
      const addr = u.email.trim().toLowerCase();
      if (seen.has(addr)) continue;
      seen.add(addr);
      try {
        const { subject, text, html } = renderCommentMail({ app, comments, name: u.name });
        enqueue({ to: u.email, subject, text, html, appId, env: 'sandbox', idempotencyKey: `app-comments:${comments[comments.length - 1].id}:${userId}`, source: COMMENT_MAIL_SOURCE });
        sent++;
      } catch (e) { log.warn(`[comments] mail for ${app.slug} to user ${userId} not queued: ${e.message}`); }
    }
  }
  return sent;
}

export function startCommentMail() {
  setInterval(() => {
    try { sendCommentMail(); } catch (e) { log.error(`[comments] mail: ${e.message}`); }
  }, 60_000).unref?.();
}
