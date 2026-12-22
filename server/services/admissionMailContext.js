// What a CPU or memory admission mail to platform admins says about the start
// behind it: who owns the app, who started it, and a link straight to it.

import { dashboardBaseUrl } from './vulnRequests.js';
import { BRAND, esc } from './mail/brandedLayout.js';

const JOB_HEALTH = 'Settings > Job Health';

const person = (u) => {
  const name = String(u.name || '').trim();
  const email = String(u.email || '').trim();
  return name && email && name !== email ? `${name} (${email})` : name || email || `user #${u.id}`;
};

/**
 * `lines` is empty for a start that belongs to no app (a managed database
 * server). With a deploy id the button opens that deploy's log; an app start
 * without one (a wake) opens the app's Resources tab.
 */
export function admissionMailContext(db, { appId = null, slug = null, env = null, userId = null, automatic = false, deployId = null, what = 'deploy' }) {
  const base = dashboardBaseUrl();
  const app = appId != null
    ? db.prepare('SELECT id, slug FROM apps WHERE id = ?').get(appId)
    : slug ? db.prepare('SELECT id, slug FROM apps WHERE slug = ?').get(slug) : null;
  const jobHealthUrl = `${base}/settings#jobs`;
  if (!app) return { lines: [], cta: { label: 'Open Job Health', url: jobHealthUrl }, jobHealthUrl };

  const owners = db.prepare(`SELECT u.id, u.name, u.email FROM app_user_roles r JOIN users u ON u.id = r.user_id
                             WHERE r.app_id = ? AND r.app_role = 'owner' AND u.active = 1 ORDER BY u.id`).all(app.id);
  const starter = userId != null ? db.prepare('SELECT id, name, email FROM users WHERE id = ?').get(userId) : null;
  const lines = [`App owner${owners.length > 1 ? 's' : ''}: ${owners.map(person).join(', ') || 'none set'}`];
  if (starter) lines.push(`Started by: ${person(starter)}`);
  else if (automatic) lines.push(`Started by: AppCrane, automatically (no person started this ${what})`);

  const page = `${base}/app?slug=${encodeURIComponent(app.slug)}`;
  const cta = deployId != null
    ? { label: 'Open this deploy', url: `${page}&tab=logs&env=${encodeURIComponent(env || 'production')}&deploy=${Number(deployId)}` }
    : { label: 'Open the app', url: `${page}&tab=resources` };
  return { lines, cta, jobHealthUrl };
}

/** The advice under the numbers, with Job Health as a link: the button goes to the deploy. */
export function adviceHtml(advice, jobHealthUrl) {
  const link = `<a href="${esc(jobHealthUrl)}" style="color:${BRAND.accentStrong};">${esc(JOB_HEALTH)}</a>`;
  return `<p style="margin:12px 0 0;font-size:13px;line-height:20px;color:${BRAND.dim};">${esc(advice).replace(esc(JOB_HEALTH), link)}</p>`;
}

/** The same links for the plain-text part. */
export function linksText({ cta, jobHealthUrl }) {
  return cta.url === jobHealthUrl ? `${cta.label}: ${cta.url}\n` : `${cta.label}: ${cta.url}\nJob Health: ${jobHealthUrl}\n`;
}
