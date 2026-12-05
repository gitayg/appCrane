// The e-mails an app's owners and the platform admins get when an owner audit
// stream gets stuck, and again when it recovers.

import { BRAND, esc, renderBrandedEmail } from '../mail/brandedLayout.js';
import { appManageUrl } from '../appOwnershipMail.js';

// Durations in words for people ("38 minutes"), not raw seconds.
export function humanSeconds(sec) {
  const n = Math.max(0, Math.round(Number(sec) || 0));
  const unit = (v, w) => `${v} ${w}${v === 1 ? '' : 's'}`;
  if (n < 90) return unit(n, 'second');
  if (n < 90 * 60) return unit(Math.round(n / 60), 'minute');
  if (n < 48 * 3600) return unit(Math.round(n / 3600), 'hour');
  return unit(Math.round(n / 86400), 'day');
}
const humanProblem = (s) => String(s || '').replace(/\b(\d+)s\b/g, (_, n) => humanSeconds(n));

const p = (s) => `<p style="margin:12px 0 0;font-size:14px;line-height:21px;color:${BRAND.text};">${esc(s)}</p>`;

export function renderStreamAlert({ kind, app, stream, user, health, isOwner }) {
  const appName = app.name || app.slug;
  const greeting = `Hi${user?.name ? ` ${user.name}` : ''},`;
  const stuck = kind === 'stuck';
  const intro = stuck
    ? `The audit stream "${stream.name}" of ${appName} is stuck: ${humanProblem(health.problem)}.`
    : `The audit stream "${stream.name}" of ${appName} is delivering again.`;
  const lines = stuck
    ? [
      `Events not yet sent: ${health.events_behind}${health.events_behind_capped ? '+' : ''}. Oldest waiting: ${humanSeconds(health.lag_seconds)}.`,
      `Last successful delivery: ${health.last_success_at || 'never'}.`,
      ...(health.last_error ? [`Last error: ${health.last_error}`] : []),
      'Nothing is lost: AppCrane keeps the events and sends them, oldest first, once the destination accepts them again (within the audit retention window).',
      'Check the destination, its credential and its certificate, then use Test or Flush on the stream.',
    ]
    : [
      `Events still waiting: ${health.events_behind}${health.events_behind_capped ? '+' : ''}. Oldest waiting: ${humanSeconds(health.lag_seconds)}.`,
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
