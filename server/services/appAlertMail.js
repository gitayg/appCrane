// Who hears about one app's failing jobs and server errors, and the mail itself.
//
// These mails quote the app's own output, which only its owners and platform
// admins may read, so app admins and members are not on the list. An app without
// a reachable owner goes to the platform admins. Previews send nothing: they are
// short-lived copies, and their branch's author is looking at them.

import log from '../utils/logger.js';
import { enqueueEmail } from './emailQueue.js';
import { filterRecipients } from './alertPrefs.js';
import { dashboardBaseUrl } from './vulnRequests.js';
import { previewOf } from './previews/store.js';
import { renderBrandedEmail, esc, BRAND } from './mail/brandedLayout.js';

export function ownerEmails(db, appId) {
  const pick = (sql, ...a) => db.prepare(sql).all(...a).map((r) => r.email.trim());
  const owners = pick(`SELECT u.email FROM app_user_roles r JOIN users u ON u.id = r.user_id
    WHERE r.app_id = ? AND r.app_role = 'owner' AND u.active = 1 AND COALESCE(u.kind, 'human') = 'human'
      AND u.email IS NOT NULL AND trim(u.email) != '' ORDER BY u.id`, appId);
  const list = owners.length ? owners : pick(`SELECT email FROM users WHERE role = 'platform_admin' AND active = 1
    AND COALESCE(kind, 'human') = 'human' AND email IS NOT NULL AND trim(email) != '' ORDER BY id`);
  return [...new Map(list.map((e) => [e.toLowerCase(), e])).values()];
}

export const outputBlock = (text) => `<pre style="margin:12px 0 0;padding:10px 12px;font-size:12px;line-height:1.45;white-space:pre-wrap;word-break:break-word;border:1px solid ${BRAND.border};border-radius:6px;">${esc(text)}</pre>`;

/** Queue one mail per person who wants this family. Returns how many were queued. */
export function sendAppAlert(db, { app, env, family, source, key, tab, subject, intro, plain, bodyHtml, cta }) {
  if (previewOf(app.id, db)) return 0;
  const url = `${dashboardBaseUrl()}/app?slug=${encodeURIComponent(app.slug)}&tab=${tab}&env=${env}`;
  let n = 0;
  for (const to of filterRecipients(db, ownerEmails(db, app.id), app.id, family)) {
    try {
      enqueueEmail({
        to, subject, appId: app.id, env, source,
        text: `${intro}\n\n${plain}\n\n${cta}: ${url}\n`,
        html: renderBrandedEmail({
          preheader: intro, greeting: 'Hi,', intro, bodyHtml, cta: { label: cta, url },
          footer: 'You get this because you own this app on AppCrane. Choose which alerts you get on your Account page.',
        }),
        idempotencyKey: `${source}:${app.id}:${env}:${key}:${to.toLowerCase()}`,
      });
      n++;
    } catch (e) {
      if (e.code !== 'SQLITE_CONSTRAINT_UNIQUE') log.warn(`[${source}] mail to an owner of ${app.slug} skipped: ${e.message}`);
    }
  }
  return n;
}
