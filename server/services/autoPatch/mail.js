// One e-mail to each owner per auto-patch outcome: applied, applied in sandbox
// only (no production release), awaiting approval, rolled back, or
// handed back to the human flow. A run that failed in production (rolled back,
// or not rolled back) also mails the active platform admins (mailRecipients.js).
// Idempotent on (app, run, outcome, recipient).

import { enqueueEmail } from '../emailQueue.js';
import { patchMailRecipients, OWNER_FOOTER, ADMIN_FOOTER } from './mailRecipients.js';
import { requestUrl } from '../vulnRequests.js';
import { bulletList, renderBrandedEmail } from '../mail/brandedLayout.js';
import { POLICY_NAME } from './policy.js';
import { preExistingFindings } from '../releaseCheck.js';
import log from '../../utils/logger.js';

export const AUTO_PATCH_MAIL_SOURCE = 'auto-patch';

const HEADLINE = {
  applied: (r) => `Auto-patched ${r.package} ${r.from_version} → ${r.to_version} in production`,
  rolled_back: (r) => `Auto-patch of ${r.package} rolled back: production failed its health check`,
  awaiting_approval: (r) => `Auto-patch of ${r.package} is in sandbox, awaiting approval for production`,
  applied_sandbox: (r) => `Auto-patched ${r.package} ${r.from_version} → ${r.to_version} in sandbox only; the app has no live production release`,
  fallback: (r) => (r.production_deployment_id
    ? `Auto-patch of ${r.package} failed in production and was NOT rolled back: act now`
    : `Auto-patch did not apply ${r.package}: back to you`),
};

/** The lockfiles a run patches (auto_patch_runs.lockfiles_json), [] when none were recorded. */
export function runLockfiles(run) {
  try {
    const v = JSON.parse(run?.lockfiles_json || '[]');
    return Array.isArray(v) ? v.filter((x) => typeof x === 'string') : [];
  } catch { return []; }
}

/** The classification a run recorded (auto_patch_runs.classification_json), or null. */
export function runClassification(run) {
  try {
    const v = JSON.parse(run?.classification_json || 'null');
    return v && typeof v === 'object' ? v : null;
  } catch { return null; }
}

/** "a remote-code-execution advisory" or "an advisory rated high severity (CVSS 7.5)". */
export function advisoryPhrase(cls) {
  if (cls?.rce) return 'a remote-code-execution advisory';
  if (cls?.kind === 'high-severity' && cls.why) return `an advisory rated ${cls.why}`;
  return 'a security advisory';
}

export function autoPatchMail(app, run, { preExisting = [], asAdmin = false } = {}) {
  const subject = `[AppCrane] ${app.slug}: ${HEADLINE[run.status](run)}`;
  const cls = runClassification(run);
  const lines = [
    `Advisory: ${run.advisory_id}`,
    cls?.eligible && cls.why ? `Why it qualifies: ${cls.why}` : null,
    `Package: ${run.package} ${run.from_version || '?'}${run.to_version ? ` → ${run.to_version}` : ''} (${run.ecosystem})`,
    runLockfiles(run).length ? `Lockfile${runLockfiles(run).length > 1 ? 's' : ''}: ${runLockfiles(run).join(', ')}` : null,
    run.also_moved && run.commit_sha ? `Also moved, because the fixed version requires it: ${run.also_moved}` : null,
    `Approved by: ${POLICY_NAME} (AppCrane auto-patch), not a person`,
    run.commit_sha ? `Commit: ${run.commit_sha.slice(0, 12)}` : null,
    run.sandbox_deployment_id ? `Sandbox deployment: #${run.sandbox_deployment_id}` : null,
    run.production_deployment_id ? `Production deployment: #${run.production_deployment_id}` : null,
    run.reason ? `${run.status === 'applied' || run.status === 'applied_sandbox' ? 'Note' : run.status === 'awaiting_approval' ? 'Status' : 'Why'}: ${run.reason}` : null,
    preExisting.length ? `Already in production before this fix, unchanged by it (${preExisting.length}): ${preExisting.join('; ')}` : null,
  ].filter(Boolean);
  const intro = run.status === 'awaiting_approval'
    ? `A dependency fix for ${advisoryPhrase(cls)} passed every guardrail and is live in sandbox. This app needs an app owner and a platform admin to approve production releases, so it waits for them on the app's page. Nothing has failed.`
    : run.status === 'applied'
    ? `A dependency fix for ${advisoryPhrase(cls)} passed every guardrail and was shipped without a person approving it. The request closes itself after the next clean scan.`
    : run.status === 'applied_sandbox'
    ? `A dependency fix for ${advisoryPhrase(cls)} passed its checks and is live in sandbox, deployed without a person approving it. This app has no live production release, so nothing was released to production. The request closes itself when no environment's latest scan finds the advisory.`
    : run.status === 'rolled_back'
      ? 'The fix reached production, failed its health check there, and production was rolled back to the previous release. The request is back in your queue.'
      : run.production_deployment_id
        ? 'The fix reached production and failed its health check there, and the automatic rollback did not run. A person must check production and roll it back now.'
        : 'A guardrail did not hold, so nothing was promoted to production. The request stays in your queue for a person to handle as before.';
  const text = [intro, '', ...lines.map((l) => `- ${l}`), '', run.request_id ? requestUrl(run.request_id) : ''].join('\n');
  const html = renderBrandedEmail({
    preheader: HEADLINE[run.status](run),
    intro,
    bodyHtml: bulletList(lines),
    cta: run.request_id ? { label: 'Open the request', url: requestUrl(run.request_id) } : null,
    footer: asAdmin ? ADMIN_FOOTER : OWNER_FOOTER,
  });
  return { subject, text, html };
}

export function sendAutoPatchMail(db, app, run) {
  if (!HEADLINE[run.status]) return 0;
  const preExisting = preExistingFindings(db, run.release_check_id);
  const mail = { owner: autoPatchMail(app, run, { preExisting }) };
  let sent = 0;
  for (const to of patchMailRecipients(db, app.id, run)) {
    const m = mail[to.as] ||= autoPatchMail(app, run, { preExisting, asAdmin: true });
    try {
      const r = enqueueEmail({
        appId: app.id, to: to.email, subject: m.subject, text: m.text, html: m.html,
        source: AUTO_PATCH_MAIL_SOURCE, idempotencyKey: `auto-patch:${run.id}:${run.status}:${to.as === 'admin' ? 'admin:' : ''}${to.id}`,
      });
      if (!r.deduped) sent++;
    } catch (e) {
      log.warn(`[auto-patch] mail to ${to.as} ${to.id} of ${app.slug} skipped: ${e.message}`);
    }
  }
  return sent;
}
