// Image auto-patch mail: one e-mail to each owner per run outcome, the same
// outcomes and recipients as the dependency auto-patch (mail.js): platform admins
// too when the run failed in production (mailRecipients.js). Idempotent on
// (app, run, outcome, recipient) through the e-mail queue's idempotency key,
// which lives in the database, so a restart never sends one twice.

import { enqueueEmail } from '../emailQueue.js';
import { patchMailRecipients, OWNER_FOOTER, ADMIN_FOOTER } from './mailRecipients.js';
import { requestUrl } from '../vulnRequests.js';
import { bulletList, renderBrandedEmail } from '../mail/brandedLayout.js';
import { POLICY_NAME } from './policy.js';
import { preExistingFindings } from '../releaseCheck.js';
import log from '../../utils/logger.js';

export const IMAGE_MAIL_SOURCE = 'image-patch';

const isLayer = (r) => r.method === 'packages';
const what = (r) => (isLayer(r) ? `OS-package upgrade of ${r.from_ref}` : `move of ${r.from_ref}`);

const HEADLINE = {
  applied: (r) => (isLayer(r) ? `Upgraded the OS packages of ${r.from_ref} in production` : `Moved ${r.from_ref} → ${r.to_ref} in production`),
  rolled_back: (r) => `Image auto-patch (${what(r)}) rolled back: production failed its health check`,
  awaiting_approval: (r) => `Image auto-patch (${what(r)}) is in sandbox, awaiting approval for production`,
  applied_sandbox: (r) => (isLayer(r)
    ? `Upgraded the OS packages of ${r.from_ref} in sandbox only; the app has no live production release`
    : `Moved ${r.from_ref} → ${r.to_ref} in sandbox only; the app has no live production release`),
  fallback: (r) => (r.production_deployment_id
    ? `Image auto-patch (${what(r)}) failed in production and was NOT rolled back: act now`
    : `Image auto-patch did not fix ${r.from_ref}: back to you`),
};

const list = (json) => {
  try {
    const v = JSON.parse(json || '[]');
    return Array.isArray(v) ? v.filter((x) => typeof x === 'string') : [];
  } catch { return []; }
};
const brief = (ids) => (ids.length > 10 ? `${ids.slice(0, 10).join(', ')} and ${ids.length - 10} more` : ids.join(', '));

export function imagePatchMail(app, run, { preExisting = [], asAdmin = false } = {}) {
  const subject = `[AppCrane] ${app.slug}: ${HEADLINE[run.status](run)}`;
  const targeted = list(run.advisories_json);
  const fixed = list(run.fixed_json);
  const remaining = list(run.remaining_json);
  // A run on an app with no live production release scans sandbox (env 'sandbox') and never promotes.
  const sandboxOnly = run.env === 'sandbox';
  const flaw = run.advisory_kind === 'rce' ? 'a remote-code-execution flaw' : 'flaws rated high or critical severity';
  const lines = [
    `Environment${sandboxOnly ? '' : 's'}: ${sandboxOnly ? 'sandbox' : 'sandbox, then production'}`,
    `Image: ${run.from_ref || '?'}${run.to_ref ? ` → ${run.to_ref}` : ''}`,
    `Method: ${isLayer(run) ? 'OS-package layer on the same image' : 'newer tag of the same image'}`,
    targeted.length ? `Advisories (${targeted.length}): ${brief(targeted)}` : null,
    fixed.length ? `Gone after the fix (${fixed.length}): ${brief(fixed)}` : null,
    remaining.length ? `Still reported (${remaining.length}): ${brief(remaining)}` : null,
    `Approved by: ${POLICY_NAME} (AppCrane image auto-patch), not a person`,
    run.sandbox_deployment_id ? `Sandbox deployment: #${run.sandbox_deployment_id}` : null,
    run.production_deployment_id ? `Production deployment: #${run.production_deployment_id}` : null,
    run.reason ? `${run.status === 'applied' || run.status === 'applied_sandbox' ? 'Note' : run.status === 'awaiting_approval' ? 'Status' : 'Why'}: ${run.reason}` : null,
    preExisting.length ? `Already in production before this fix, unchanged by it (${preExisting.length}): ${preExisting.join('; ')}` : null,
  ].filter(Boolean);
  const fix = isLayer(run) ? 'upgraded its OS packages in a layer on the same image' : 'moved it to a newer tag of the same image';
  const intro = run.status === 'awaiting_approval'
    ? `The image your app runs has ${flaw}. AppCrane ${fix} and it is live in sandbox. This app needs an app owner and a platform admin to approve production releases, so it waits for them on the app's page. Nothing has failed.`
    : run.status === 'applied'
    ? `The image your app ran had ${flaw}. AppCrane ${fix}, checked it in sandbox, and shipped it to production without a person approving it. The request closes itself after the next clean scan.`
    : run.status === 'applied_sandbox'
    ? `The image your app ran had ${flaw}. AppCrane ${fix} and it is live in sandbox, without a person approving it. This app has no live production release, so nothing was released to production.`
    : run.status === 'rolled_back'
      ? 'The fix reached production, failed its health check there, and production was rolled back to the previous image; any managed database the move could change was restored from the snapshot taken before it. The app still runs the vulnerable image: a person must pick a newer image or upgrade it by hand.'
      : run.production_deployment_id
        ? 'The fix reached production and failed its health check there, and the automatic rollback did not run. A person must check production and roll it back now.'
        : 'A guardrail did not hold, so nothing was promoted to production. The app still runs the vulnerable image: a person must read the reason below and move the image or upgrade it by hand.';
  const text = [intro, '', ...lines.map((l) => `- ${l}`), '', run.request_id ? requestUrl(run.request_id) : ''].join('\n');
  const html = renderBrandedEmail({
    preheader: HEADLINE[run.status](run), intro, bodyHtml: bulletList(lines),
    cta: run.request_id ? { label: 'Open the request', url: requestUrl(run.request_id) } : null,
    footer: asAdmin ? ADMIN_FOOTER : OWNER_FOOTER,
  });
  return { subject, text, html };
}

export function sendImagePatchMail(db, app, run) {
  if (!HEADLINE[run.status]) return 0;
  const preExisting = preExistingFindings(db, run.release_check_id);
  const mail = { owner: imagePatchMail(app, run, { preExisting }) };
  let sent = 0;
  for (const to of patchMailRecipients(db, app.id, run)) {
    const m = mail[to.as] ||= imagePatchMail(app, run, { preExisting, asAdmin: true });
    try {
      const r = enqueueEmail({
        appId: app.id, to: to.email, subject: m.subject, text: m.text, html: m.html,
        source: IMAGE_MAIL_SOURCE, idempotencyKey: `image-patch:${run.id}:${run.status}:${to.as === 'admin' ? 'admin:' : ''}${to.id}`,
      });
      if (!r.deduped) sent++;
    } catch (e) {
      log.warn(`[image-patch] mail to ${to.as} ${to.id} of ${app.slug} skipped: ${e.message}`);
    }
  }
  return sent;
}
