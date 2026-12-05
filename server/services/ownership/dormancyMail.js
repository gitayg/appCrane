// The e-mail platform admins get once when an app's owners go quiet.

import { BRAND, esc, renderBrandedEmail } from '../mail/brandedLayout.js';
import { appManageUrl } from '../appOwnershipMail.js';
import { dashboardBaseUrl } from '../vulnRequests.js';

const p = (s) => `<p style="margin:12px 0 0;font-size:14px;line-height:21px;color:${BRAND.text};">${esc(s)}</p>`;
const day = (iso) => (iso ? iso.slice(0, 10) : 'never');

export function ownershipReportUrl() {
  return `${dashboardBaseUrl()}/ownership`;
}

export function renderDormant({ app, user, owners, days }) {
  const appName = app.name || app.slug;
  const greeting = `Hi${user?.name ? ` ${user.name}` : ''},`;
  const intro = `None of the owners of ${appName} has done anything on it for ${days} days or more.`;
  const lines = [
    ...owners.map((o) => `${o.name || o.email || `User #${o.id}`}: last activity on this app ${day(o.last_activity_at)}`),
    'Activity means a change, a deploy or an agent call on this app by the owner or an agent acting for them. Signing in alone does not count.',
    'Check that the owners still look after the app. If not, hand it over to someone who does from the app page.',
  ];
  const cta = { label: `Open ${appName}`, url: appManageUrl(app.slug) };
  const footer = `You get this because you are a platform admin on AppCrane. All apps and their owners: ${ownershipReportUrl()}`;
  const html = renderBrandedEmail({ preheader: intro, greeting, intro, bodyHtml: lines.map(p).join(''), cta, footer });
  const text = [greeting, '', intro, '', ...lines, '', `${cta.label}: ${cta.url}`, '', footer, ''].join('\n');
  return { subject: `[AppCrane] ${appName}: owners inactive for ${days} days`, text, html };
}
