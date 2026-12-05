// The e-mails an app's owners and the platform admins get when an owner audit
// stream gets stuck, and again when it recovers.

import { BRAND, esc, renderBrandedEmail } from '../mail/brandedLayout.js';
import { appManageUrl } from '../appOwnershipMail.js';

const p = (s) => `<p style="margin:12px 0 0;font-size:14px;line-height:21px;color:${BRAND.text};">${esc(s)}</p>`;

export function renderStreamAlert({ kind, app, stream, user, health, isOwner }) {
  const appName = app.name || app.slug;
  const greeting = `Hi${user?.name ? ` ${user.name}` : ''},`;
  const stuck = kind === 'stuck';
  const intro = stuck
    ? `The audit stream "${stream.name}" of ${appName} is stuck: ${health.problem}.`
    : `The audit stream "${stream.name}" of ${appName} is delivering again.`;
  const lines = stuck
    ? [
      `Events not yet sent: ${health.events_behind}${health.events_behind_capped ? '+' : ''}. Oldest waiting: ${health.lag_seconds}s.`,
      `Last successful delivery: ${health.last_success_at || 'never'}.`,
      ...(health.last_error ? [`Last error: ${health.last_error}`] : []),
      'Nothing is lost: AppCrane keeps the events and sends them, oldest first, once the destination accepts them again (within the audit retention window).',
      'Check the destination, its credential and its certificate, then use Test or Flush on the stream.',
    ]
    : [
      `Events still waiting: ${health.events_behind}${health.events_behind_capped ? '+' : ''}. Oldest waiting: ${health.lag_seconds}s.`,
    ];
  const cta = { label: `Open ${appName}`, url: appManageUrl(app.slug) };
  const footer = isOwner
    ? `You get this because you own ${appName} on AppCrane.`
    : 'You get this because you are a platform admin on AppCrane.';
  const html = renderBrandedEmail({ preheader: intro, greeting, intro, bodyHtml: lines.map(p).join(''), cta, footer });
  const text = [greeting, '', intro, '', ...lines, '', `${cta.label}: ${cta.url}`, '', footer, ''].join('\n');
  const subject = stuck
    ? `[AppCrane] ${appName}: audit stream "${stream.name}" is stuck`
    : `[AppCrane] ${appName}: audit stream "${stream.name}" recovered`;
  return { subject, text, html };
}
