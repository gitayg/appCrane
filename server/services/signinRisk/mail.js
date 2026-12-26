import crypto from 'crypto';
import { hashApiKey } from '../encryption.js';
import { enqueueEmail } from '../emailQueue.js';
import { dashboardBaseUrl } from '../vulnRequests.js';
import { brandedFromText } from '../mail/brandedLayout.js';

// Platform mail for sign-in risk signals, through the e-mail queue (which
// only ever mails active registered users). Each function returns true when
// a message was queued, never throws.

const REPORT_TTL_DAYS = 7;

/** A single-use "not you?" link for userId. The raw token exists only in the e-mail. */
export function createReportLink(db, userId, devicePublicId = null) {
  const token = crypto.randomBytes(32).toString('base64url');
  db.prepare(`INSERT INTO signin_report_links (token_hash, user_id, device_public_id, expires_at)
    VALUES (?, ?, ?, datetime('now', ?))`).run(hashApiKey(token), userId, devicePublicId, `+${REPORT_TTL_DAYS} days`);
  return `${dashboardBaseUrl()}/api/signin-security/not-me?t=${token}`;
}

export function sendNewDeviceMail(db, user, { devicePublicId, ua, ip, method }) {
  try {
    const link = createReportLink(db, user.id, devicePublicId);
    const when = new Date().toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
    const text = [
      'Your AppCrane account was just signed in to from a browser it has not seen before.',
      '',
      `When: ${when}`,
      `Browser: ${ua || 'Unknown browser'}`,
      `IP address: ${ip || 'unknown'}`,
      ...(method ? [`Method: ${method}`] : []),
      '',
      'If this was you, there is nothing to do.',
      '',
      'Not you? Open this link to sign out every session and forget every remembered device on your account,',
      `then change your password (or ask your platform admin to reset it): ${link}`,
      `The link works once and expires in ${REPORT_TTL_DAYS} days.`,
    ].join('\n');
    enqueueEmail({
      appId: null,
      source: 'signin-risk',
      to: user.email,
      subject: '[AppCrane] New sign-in to your account',
      text,
      html: brandedFromText({
        text,
        preheader: 'Your AppCrane account was signed in to from a new browser.',
        footer: 'You get this because your AppCrane account was signed in to from a new browser.',
      }),
    });
    return true;
  } catch (_) {
    return false;
  }
}

const SECURITY_CHANGES = Object.freeze({
  mfa_on: ['Two-factor sign-in was turned on', 'Two-factor sign-in was turned on for your AppCrane account. Signing in now asks for a code from the authenticator app that was set up.'],
  mfa_off: ['Two-factor sign-in was turned off', 'Two-factor sign-in was turned off for your AppCrane account. Signing in no longer asks for a code.'],
  password_set: ['A password was set', 'A password was set for your AppCrane account, which had none. It can now be used to sign in.'],
});

/** Tell a person that a way into their account changed. `what` is a SECURITY_CHANGES key. */
export function sendSecurityChangeMail(db, user, what, { ip } = {}) {
  try {
    const [title, line] = SECURITY_CHANGES[what];
    const text = [
      line,
      '',
      `When: ${new Date().toISOString().replace('T', ' ').slice(0, 16)} UTC`,
      `IP address: ${ip || 'unknown'}`,
      '',
      'If this was you, there is nothing to do.',
      '',
      `Not you? Open this link to sign out every session on your account, then tell your platform admin: ${createReportLink(db, user.id)}`,
      `The link works once and expires in ${REPORT_TTL_DAYS} days.`,
    ].join('\n');
    enqueueEmail({
      appId: null,
      source: 'signin-risk',
      to: user.email,
      subject: `[AppCrane] ${title} on your account`,
      text,
      html: brandedFromText({ text, preheader: `${title} on your AppCrane account.`, footer: 'You get this because the way you sign in to AppCrane changed.' }),
    });
    return true;
  } catch (_) {
    return false;
  }
}

export function sendLockedMail(user, { untilIso, minutes, ip }) {
  try {
    const text = [
      `Too many wrong passwords were entered for your AppCrane account, so password sign-in is paused for ${minutes} minute(s), until ${untilIso.replace('T', ' ').slice(0, 16)} UTC.`,
      `Last attempt from IP address: ${ip || 'unknown'}`,
      '',
      'You can still sign in with single sign-on, or with your password from a browser you have signed in from before. Sessions you already have keep working.',
      'A platform admin can lift the pause early. If these attempts were not you, consider changing your password.',
    ].join('\n');
    enqueueEmail({
      appId: null,
      source: 'signin-risk',
      to: user.email,
      subject: '[AppCrane] Password sign-in to your account was paused',
      text,
      html: brandedFromText({
        text,
        preheader: `Password sign-in to your account is paused for ${minutes} minute(s).`,
        footer: 'You get this because too many wrong passwords were entered for your AppCrane account.',
      }),
    });
    return true;
  } catch (_) {
    return false;
  }
}
