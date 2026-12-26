// The mails around guests and end dates: the invitation, the sign-in code,
// "ends in a few days" and "has ended". Members' own "access removed" mail is
// services/appAccessMail.js.

import { enqueueEmail } from './emailQueue.js';
import { BRAND, brandedFromText, esc, renderBrandedEmail } from './mail/brandedLayout.js';
import { dashboardBaseUrl } from './vulnRequests.js';
import { activeOwners } from './appOwnership.js';
import { activeBranding } from './branding.js';
import { parseUtc } from './sessionPolicy.js';
import log from '../utils/logger.js';

const SOURCE = 'access-end';
const nameOf = (app) => app.name || app.slug;
const here = () => activeBranding()?.name || 'AppCrane';
export const day = (at) => new Date(parseUtc(at)).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });
export const guestUrl = (slug = null) => `${dashboardBaseUrl()}/guest${slug ? `?app=${encodeURIComponent(slug)}` : ''}`;

function send(mail) {
  try { enqueueEmail({ appId: null, source: SOURCE, ...mail }); }
  catch (e) { if (e.code !== 'SQLITE_CONSTRAINT_UNIQUE') log.warn(`[guests] mail not queued: ${e.message}`); }
}

export function sendInvite(db, { app, guest, inviter, endsAt }) {
  const who = inviter?.name || inviter?.email || 'Someone';
  const text = [
    `Hi ${guest.name},`, '',
    `${who} invited you to use ${nameOf(app)}.`, '',
    `Open ${guestUrl(app.slug)} and enter this e-mail address. We mail you a code to sign in with; there is no password to set.`, '',
    `Your access ends on ${day(endsAt)}.`, '',
  ].join('\n');
  send({
    to: guest.email, subject: `${who} invited you to ${nameOf(app)}`, text,
    html: brandedFromText({
      text, preheader: `Sign in with a code. Your access ends on ${day(endsAt)}.`,
      cta: { label: `Open ${nameOf(app)}`, url: guestUrl(app.slug) },
      footer: `You get this because ${who} gave you access to an app on ${here()}. If you did not expect it, ignore this mail.`,
    }),
  });
}

export function sendCode(db, { guest, code, minutes }) {
  const text = [
    `Your sign-in code: ${code}`, '',
    `Type it into the page that asked for it within ${minutes} minutes. It works once, and only in that browser.`, '',
    'Nobody will ever ask you for this code. If you did not ask for it, ignore this mail.', '',
  ].join('\n');
  const p = (s) => `<p style="margin:12px 0 0;font-size:14px;line-height:21px;color:${BRAND.text};">${esc(s)}</p>`;
  enqueueEmail({
    appId: null, source: 'guest-code', to: guest.email, subject: `Your sign-in code: ${code}`, text,
    html: renderBrandedEmail({
      preheader: `It works for ${minutes} minutes.`, intro: 'Your sign-in code',
      bodyHtml: `<p style="margin:16px 0 0;font-size:28px;line-height:36px;letter-spacing:4px;font-weight:700;font-family:Consolas,Menlo,monospace;color:${BRAND.text};">${esc(code)}</p>`
        + p(`Type it into the page that asked for it within ${minutes} minutes. It works once, and only in that browser.`)
        + p('Nobody will ever ask you for this code. If you did not ask for it, ignore this mail.'),
      footer: `You get this because someone asked to sign in to ${here()} as a guest with this address.`,
    }),
  });
}

export function sendAccessEnded(db, app, userId, endsAt) {
  const u = db.prepare("SELECT name, email FROM users WHERE id = ? AND active = 1").get(userId);
  if (!u?.email) return;
  const text = [`Hi ${u.name},`, '', `Your access to ${nameOf(app)} ended on ${day(endsAt)}, the date it was given until.`, '',
    'If you still need it, ask the person who invited you.', ''].join('\n');
  send({
    to: u.email, subject: `Your access to ${nameOf(app)} has ended`, text, idempotencyKey: `ended:${app.id}:${userId}:${endsAt}`,
    html: brandedFromText({ text, preheader: 'It was given until a date, and that date has passed.', footer: `You get this because you had access to an app on ${here()} until a date.` }),
  });
}

/** r is an app_access_ends row. One mail to the person, one to each active owner. */
export function sendEndingSoon(db, r) {
  const app = db.prepare('SELECT id, slug, name FROM apps WHERE id = ?').get(r.app_id);
  const u = db.prepare('SELECT id, name, email, kind, active FROM users WHERE id = ?').get(r.user_id);
  if (!app || !u) return;
  const on = day(r.ends_at);
  const key = `ending:${app.id}:${u.id}:${r.ends_at}`;
  if (u.email && u.active && u.kind !== 'agent') {
    const text = [`Hi ${u.name},`, '', `Your access to ${nameOf(app)} ends on ${on}.`, '',
      `Save anything you need from it before then. If you need it for longer, ask ${u.kind === 'guest' ? 'the person who invited you' : 'an owner of the app'}.`, ''].join('\n');
    send({
      to: u.email, subject: `Your access to ${nameOf(app)} ends on ${on}`, text, idempotencyKey: `${key}:person`,
      html: brandedFromText({
        text, preheader: `It ends on ${on}.`,
        cta: { label: `Open ${nameOf(app)}`, url: u.kind === 'guest' ? guestUrl(app.slug) : `${dashboardBaseUrl()}/launch/${encodeURIComponent(app.slug)}` },
        footer: `You get this because your access to an app on ${here()} has an end date.`,
      }),
    });
  }
  const access = `${dashboardBaseUrl()}/app?slug=${encodeURIComponent(app.slug)}&tab=access`;
  for (const o of activeOwners(db, app.id)) {
    if (!o.email || o.id === u.id) continue;
    const text = [`Hi ${o.name},`, '', `${u.name}${u.email ? ` (${u.email})` : ''}${u.kind === 'guest' ? ', a guest,' : ''} loses access to ${nameOf(app)} on ${on}.`, '',
      'Nothing to do if that is right. To give them longer, set a new date on the Access tab.', ''].join('\n');
    send({
      to: o.email, subject: `${u.name}'s access to ${nameOf(app)} ends on ${on}`, text, idempotencyKey: `${key}:owner:${o.id}`,
      html: brandedFromText({ text, preheader: 'Set a new date if they need longer.', cta: { label: 'Open the Access tab', url: access }, footer: `You get this because you own ${nameOf(app)} on ${here()}.` }),
    });
  }
}
