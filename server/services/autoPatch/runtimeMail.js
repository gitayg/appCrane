// Runtime patch mail: one e-mail to each owner per run outcome, and one e-mail
// to the platform admins per runtime advisory listing every affected app.

import { enqueueEmail } from '../emailQueue.js';
import { appOwners } from '../memoryAdmissionMail.js';
import { requestUrl, dashboardBaseUrl } from '../vulnRequests.js';
import { bulletList, renderBrandedEmail } from '../mail/brandedLayout.js';
import { POLICY_NAME } from './policy.js';
import { preExistingFindings } from '../releaseCheck.js';
import { RUNTIMES, runKind, isSecurityReleaseId } from './runtimeAdvisories.js';
import log from '../../utils/logger.js';

export const RUNTIME_MAIL_SOURCE = 'runtime-patch';
export const ADVISORY_MAIL_SOURCE = 'runtime-advisory';

const label = (run) => RUNTIMES[run.runtime]?.label || run.runtime;
const SHORT = { node: 'Node', php: 'PHP' };
const releaseOf = (runtime, fixed) => `a ${SHORT[runtime] || runtime} security release (${fixed}) fixes this version`;
const describeId = (id) => {
  const m = String(id).match(/^([a-z]+)-security-release-(.+)$/);
  return m ? `${SHORT[m[1]] || m[1]} security release ${m[2]}` : id;
};

// A runtime some versions behind can carry dozens of advisories; a subject names three.
const briefly = (ids) => (ids.length > 3 ? `${ids.slice(0, 3).join(', ')} and ${ids.length - 3} more` : ids.join(', '));

const HEADLINE = {
  applied: (r) => `Rebuilt on patched ${label(r)} ${r.to_version} in production`,
  rolled_back: (r) => `Rebuild on patched ${label(r)} rolled back: production failed its health check`,
  awaiting_approval: (r) => `Rebuild on patched ${label(r)} is in sandbox, awaiting approval for production`,
  applied_sandbox: (r) => `Rebuilt on patched ${label(r)} ${r.to_version} in sandbox only; the app has no live production release`,
  fallback: (r) => (r.production_deployment_id
    ? `Rebuild on patched ${label(r)} failed in production and was NOT rolled back: act now`
    : `${label(r)} ${r.from_version} needs a person: not rebuilt automatically`),
};

export function runtimePatchMail(app, run, { preExisting = [] } = {}) {
  const subject = `[AppCrane] ${app.slug}: ${HEADLINE[run.status](run)}`;
  const kind = runKind(run);
  const release = kind === 'security-release';
  const flawWords = kind === 'high-severity' ? 'a flaw rated high or critical severity' : 'a remote-code-execution flaw';
  const lines = [
    release ? `Security release: ${run.fixed_version}` : `Advisories: ${run.advisory_key}`,
    `${label(run)}: ${run.from_version || '?'}${run.to_version ? ` → ${run.to_version}` : ''}${run.fixed_version ? ` (fixed in ${run.fixed_version})` : ''}`,
    run.base_image ? `Base image: ${run.base_image}` : null,
    `Approved by: ${POLICY_NAME} (AppCrane runtime patch), not a person`,
    run.commit_sha ? `Commit: ${run.commit_sha.slice(0, 12)} (unchanged; same code on a patched runtime)` : null,
    run.sandbox_deployment_id ? `Sandbox deployment: #${run.sandbox_deployment_id}` : null,
    run.production_deployment_id ? `Production deployment: #${run.production_deployment_id}` : null,
    run.reason ? `${run.status === 'applied' || run.status === 'applied_sandbox' ? 'Note' : run.status === 'awaiting_approval' ? 'Status' : 'Why'}: ${run.reason}` : null,
    preExisting.length ? `Already in production before this fix, unchanged by it (${preExisting.length}): ${preExisting.join('; ')}` : null,
  ].filter(Boolean);
  const flaw = release
    ? `The ${label(run)} version your app runs is out of date: ${releaseOf(run.runtime, run.fixed_version)}.`
    : `The ${label(run)} runtime your app runs has ${flawWords}.`;
  const was = release
    ? `The ${label(run)} version your app ran was out of date: ${releaseOf(run.runtime, run.fixed_version)}.`
    : `The ${label(run)} runtime your app ran had ${flawWords}.`;
  const intro = run.status === 'awaiting_approval'
    ? `${flaw} AppCrane rebuilt the same code on the patched runtime and it is live in sandbox. This app needs an app owner and a platform admin to approve production releases, so it waits for them on the app's page. Nothing has failed.`
    : run.status === 'applied'
    ? `${was} AppCrane rebuilt the same code on the patched runtime, checked it in sandbox, and shipped it to production without a person approving it.`
    : run.status === 'applied_sandbox'
    ? `${was} AppCrane rebuilt the same code on the patched runtime and it is live in sandbox, without a person approving it. This app has no live production release, so nothing was released to production.`
    : run.status === 'rolled_back'
      ? 'The rebuild reached production, failed its health check there, and production was rolled back to the previous release. A person must act: the app still runs the vulnerable runtime.'
      : run.production_deployment_id
        ? 'The rebuild reached production and failed its health check there, and the automatic rollback did not run. A person must check production now.'
        : `${release ? `${flaw} ` : ''}A guardrail did not hold, so nothing was promoted to production. The app still runs the vulnerable runtime and a person must act.`;
  const text = [intro, '', ...lines.map((l) => `- ${l}`), '', run.request_id ? requestUrl(run.request_id) : ''].join('\n');
  const html = renderBrandedEmail({
    preheader: HEADLINE[run.status](run), intro, bodyHtml: bulletList(lines),
    cta: run.request_id ? { label: 'Open the request', url: requestUrl(run.request_id) } : null,
    footer: 'You receive this as an owner of the app. Owners and platform admins can turn auto-patch off on the app\'s Manage page.',
  });
  return { subject, text, html };
}

export function sendRuntimePatchMail(db, app, run) {
  if (!HEADLINE[run.status]) return 0;
  const m = runtimePatchMail(app, run, { preExisting: preExistingFindings(db, run.release_check_id) });
  let sent = 0;
  for (const owner of appOwners(db, app.id)) {
    try {
      const r = enqueueEmail({
        appId: app.id, to: owner.email, subject: m.subject, text: m.text, html: m.html,
        source: RUNTIME_MAIL_SOURCE, idempotencyKey: `runtime-patch:${run.id}:${run.status}:${owner.id}`,
      });
      if (!r.deduped) sent++;
    } catch (e) {
      log.warn(`[runtime-patch] mail to owner ${owner.id} of ${app.slug} skipped: ${e.message}`);
    }
  }
  return sent;
}

function adminEmails(db) {
  return db.prepare("SELECT email FROM users WHERE role = 'platform_admin' AND active = 1 AND email IS NOT NULL AND trim(email) != ''")
    .all().map((r) => r.email);
}

/**
 * E-mail the platform admins about advisories they have not been told about,
 * with every affected app. Returns the advisory ids announced.
 */
export function notifyAdminsOfAdvisories(db, rows) {
  const byAdvisory = new Map();
  for (const r of rows) for (const id of r.advisories) {
    if (!byAdvisory.has(id)) byAdvisory.set(id, []);
    byAdvisory.get(id).push(r);
  }
  const fresh = [...byAdvisory.keys()].filter((id) => !db.prepare('SELECT 1 FROM runtime_advisory_notices WHERE advisory_id = ?').get(id)).sort();
  if (!fresh.length) return [];
  const affected = rows.filter((r) => r.advisories.some((id) => fresh.includes(id)));
  const lines = affected.map((r) => `${r.slug} (${r.env}): ${RUNTIMES[r.runtime]?.label || r.runtime} ${r.version}, fixed in ${r.fixed_version || 'no release on this branch'}; ${r.handling === 'auto' ? 'AppCrane will rebuild it' : `a person must act: ${r.why}`}`);
  const appCount = new Set(affected.map((r) => r.slug)).size;
  const apps = `${appCount} app${appCount === 1 ? '' : 's'}`;
  const detail = new Map();
  for (const r of affected) for (const a of r.advisory_details || []) if (!detail.has(a.id)) detail.set(a.id, a);
  const flawIds = fresh.filter((id) => !isSecurityReleaseId(id));
  const rceIds = flawIds.filter((id) => detail.get(id)?.rce !== false);
  const highIds = flawIds.filter((id) => detail.get(id)?.rce === false);
  const releases = fresh.filter(isSecurityReleaseId).map(describeId).join(', ');
  const subject = `[AppCrane] ${apps} run a runtime ${[
    rceIds.length ? `with a remote-code-execution flaw (${briefly(rceIds)})` : null,
    highIds.length ? `with a flaw rated high or critical severity (${briefly(highIds)})` : null,
    releases ? `that a newer security release fixes (${releases})` : null,
  ].filter(Boolean).join(' or ')}`;
  const intro = `These apps run a language runtime ${[
    flawIds.length ? `affected by ${flawIds.map((id) => (detail.get(id)?.why ? `${id} (${detail.get(id).why})` : id)).join(', ')}` : null,
    releases ? `older than ${releases}` : null,
  ].filter(Boolean).join(' or ')}. Apps marked for AppCrane are rebuilt on the patched runtime automatically; the rest need a person.`;
  const url = `${dashboardBaseUrl()}/settings`;
  const text = [intro, '', ...lines.map((l) => `- ${l}`), '', `Settings > Job Health: ${url}`].join('\n');
  const html = renderBrandedEmail({ preheader: subject, intro, bodyHtml: bulletList(lines), cta: { label: 'Open Job Health', url }, footer: 'You receive this as a platform admin, once per advisory.' });
  const key = `runtime-advisory:${fresh.join(',')}`;
  db.transaction(() => {
    for (const id of fresh) db.prepare('INSERT OR IGNORE INTO runtime_advisory_notices (advisory_id, app_count) VALUES (?, ?)').run(id, byAdvisory.get(id).length);
  })();
  for (const to of adminEmails(db)) {
    try {
      enqueueEmail({ to, subject, text, html, appId: null, source: ADVISORY_MAIL_SOURCE, idempotencyKey: `${key}:${to}` });
    } catch (e) {
      if (e.code !== 'SQLITE_CONSTRAINT_UNIQUE') log.warn(`[runtime-patch] advisory mail to an admin skipped: ${e.message}`);
    }
  }
  return fresh;
}
