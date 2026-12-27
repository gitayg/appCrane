// Dual approval for production (migration 326, table app_production_approval).
//
// A per-app switch, off by default, that only a platform admin can change.
// While it is on, every NEW release into production needs two approvals: one
// from an owner of the app and one from a platform admin. One person who is
// both may give both.
//
// The only way in is a promotion request, pinned to the sandbox deployment that
// was live when it was made. The requester's own role counts for its side; when
// both sides have approved, promoteApp runs with the pinned sandbox id, so a
// sandbox that changed in between fails the request instead of shipping
// something nobody approved. One open request per app: a new one supersedes it.
// Either side may reject, the requester may cancel, and a pending request
// expires after REQUEST_TTL_DAYS.
//
// Direct production deploys (REST, MCP, artifact uploads) and deploy-on-push to
// production are refused while the switch is on. Exempt, because they ship
// nothing new: rollbacks, restarts/recreates, and the redeploys of the release
// already live in production (container recovery, the boot-time bulk redeploy
// pinned to the live commit). deployApp checks every production deploy against
// assertProductionDeployApproved, so a new path that forgets the gate is
// refused there rather than shipping.

import { appLabel, sendPlatformAlert } from './platformChat.js';
import { getDb } from '../db.js';
import { AppError } from '../utils/errors.js';
import { isAdmin } from '../utils/roles.js';
import { roleForUserOnApp } from './permissions.js';
import { logAudit } from '../middleware/audit.js';
import log from '../utils/logger.js';
import { appOwners, platformAdmins } from './memoryAdmissionMail.js';
import { enqueueEmail } from './emailQueue.js';
import { dashboardBaseUrl } from './vulnRequests.js';
import { brandedFromText } from './mail/brandedLayout.js';

export const REQUEST_TTL_DAYS = 7;
export const OPEN_STATUSES = Object.freeze(['pending', 'promoting']);
export const APPROVAL_REQUIRED = 'PRODUCTION_APPROVAL_REQUIRED';
const SWEEP_MS = 60 * 60 * 1000;

let promoteImpl = null;
/** Test seam: replaces deployer.promoteApp. */
export function _setPromoteForTests(fn) { promoteImpl = fn; }
async function promote(...a) {
  if (promoteImpl) return promoteImpl(...a);
  return (await import('./deployer.js')).promoteApp(...a);
}

const sqlNow = () => new Date().toISOString().slice(0, 19).replace('T', ' ');

/** Is dual approval on for this app? Read from the row, never from a cached app object. */
export function dualApprovalOn(db, appId) {
  return db.prepare('SELECT enabled FROM app_production_approval WHERE app_id = ?').get(appId)?.enabled === 1;
}

/** Turn the switch on or off. The caller has checked platform admin and step-up. */
export function setDualApproval(db, app, enabled, actor) {
  const on = enabled ? 1 : 0;
  const before = dualApprovalOn(db, app.id) ? 1 : 0;
  db.prepare(`INSERT INTO app_production_approval (app_id, enabled, updated_by, updated_at) VALUES (?, ?, ?, datetime('now'))
    ON CONFLICT(app_id) DO UPDATE SET enabled = excluded.enabled, updated_by = excluded.updated_by, updated_at = excluded.updated_at`)
    .run(app.id, on, actor?.id ?? null);
  if (before !== on) {
    logAudit(actor?.id ?? null, app.id, on ? 'production_approval.enabled' : 'production_approval.disabled', { slug: app.slug });
    // Switching it off leaves nothing to approve: the open request would
    // otherwise promote on approval through a gate that no longer exists.
    if (!on) {
      const open = openRequest(db, app.id);
      if (open) finishRequest(db, open, 'cancelled', { note: 'Dual approval was turned off for this app.', by: actor?.id ?? null });
    }
  }
  return !!on;
}

/** The refusal for a path that would ship straight to production while the gate is on. */
export function approvalRequiredError(what) {
  return new AppError(
    `Production releases of this app need approval from an app owner and a platform admin, so ${what} to production is not allowed. ` +
    'Deploy to sandbox, then request a promotion to production (POST /api/apps/:slug/promote or appcrane_promote).',
    409, APPROVAL_REQUIRED,
  );
}

/** Throws APPROVAL_REQUIRED when the gate is on. For direct production deploys. */
export function assertDirectProductionAllowed(db, app, what = 'a direct deploy') {
  if (dualApprovalOn(db, app.id)) throw approvalRequiredError(what);
}

/** Which sides of a request this person can approve, by their roles right now. */
export function sidesFor(user, app) {
  if (!user) return { owner: false, admin: false };
  return { owner: roleForUserOnApp(user, app) === 'owner', admin: isAdmin(user) };
}

export function openRequest(db, appId) {
  return db.prepare(`SELECT * FROM promotion_requests WHERE app_id = ? AND status IN ('pending', 'promoting') ORDER BY id DESC LIMIT 1`).get(appId) || null;
}

function liveSandbox(db, appId) {
  return db.prepare("SELECT * FROM deployments WHERE app_id = ? AND env = 'sandbox' AND status = 'live' ORDER BY started_at DESC, id DESC LIMIT 1").get(appId) || null;
}

function userName(db, id) {
  if (id == null) return null;
  const u = db.prepare('SELECT id, name, email FROM users WHERE id = ?').get(id);
  return u ? { id: u.id, name: u.name } : { id, name: null };
}

/** The request as the API returns it. `viewer` adds what that person may do with it. */
export function viewRequest(db, row, viewer = null, app = null) {
  if (!row) return null;
  const sides = viewer && app ? sidesFor(viewer, app) : null;
  const open = row.status === 'pending';
  return {
    id: row.id,
    status: row.status,
    sandbox_deployment_id: row.sandbox_deployment_id,
    version: row.sandbox_version,
    commit: row.sandbox_commit,
    source: row.source,
    requested_by: row.requested_by == null ? null : userName(db, row.requested_by),
    owner: { approved: !!row.owner_approved_at, by: userName(db, row.owner_approved_by), at: row.owner_approved_at },
    admin: { approved: !!row.admin_approved_at, by: userName(db, row.admin_approved_by), at: row.admin_approved_at },
    decided_by: userName(db, row.decided_by),
    decided_at: row.decided_at,
    note: row.decision_note,
    result_deployment_id: row.result_deployment_id,
    created_at: row.created_at,
    expires_at: row.expires_at,
    ...(sides && {
      can_approve_owner: open && sides.owner && !row.owner_approved_at,
      can_approve_admin: open && sides.admin && !row.admin_approved_at,
      can_reject: open && (sides.owner || sides.admin),
      can_cancel: open && row.requested_by != null && row.requested_by === viewer.id,
    }),
  };
}

/** One line for MCP and messages: who has approved which side. */
export function describeRequest(v) {
  const side = (s, label) => (s.approved ? `${label}: approved${s.by?.name ? ` by ${s.by.name}` : ''}` : `${label}: waiting`);
  return `Promotion request #${v.id} for sandbox deployment #${v.sandbox_deployment_id}` +
    `${v.version ? ` (v${v.version})` : ''} is ${v.status}. ${side(v.owner, 'App owner')}; ${side(v.admin, 'Platform admin')}.`;
}

function finishRequest(db, row, status, { note = null, by = null, resultDeploymentId = null } = {}) {
  db.prepare(`UPDATE promotion_requests SET status = ?, decided_by = COALESCE(?, decided_by), decided_at = datetime('now'),
    decision_note = COALESCE(?, decision_note), result_deployment_id = COALESCE(?, result_deployment_id) WHERE id = ?`)
    .run(status, by, note, resultDeploymentId, row.id);
  logAudit(by, row.app_id, `promotion_request.${status}`, { request_id: row.id, sandbox_deployment_id: row.sandbox_deployment_id, note }, by == null ? 'system' : null);
  const fresh = db.prepare('SELECT * FROM promotion_requests WHERE id = ?').get(row.id);
  settleSourceRun(db, fresh);
  return fresh;
}

const settling = new Set();
/** Test seam: resolves when every run settlement started so far has finished. */
export async function _settlementsForTests() { await Promise.all([...settling]); }

/**
 * An automatic request (auto-patch, runtime patch) hands its fate back to the
 * worker that filed it. Promoted: the worker runs the same post-promote steps
 * as its own promote (wait, health check and rollback; for a runtime patch also
 * the recorded base, the version check and the image retag), then records the
 * run as it always does. Anything else: the run goes back to a person.
 * Runs in the background: the wait can take as long as the deploy.
 */
function settleSourceRun(db, row) {
  if (!row?.source_run_id || row.source === 'user' || OPEN_STATUSES.includes(row.status)) return;
  const mod = row.source === 'auto-patch' ? './autoPatch/worker.js' : row.source === 'image-patch' ? './autoPatch/imageWorker.js' : './autoPatch/runtimeWorker.js';
  const p = import(mod)
    .then((m) => m.settleApprovedRun(db, row.source_run_id, row))
    .catch((e) => log.warn(`[production-approval] could not settle ${row.source} run #${row.source_run_id}: ${e.message}`))
    .finally(() => settling.delete(p));
  settling.add(p);
}

/**
 * Promote, or ask for the approvals. With the gate off this is promoteApp,
 * unchanged. With it on, a request pinned to the live sandbox deployment is
 * created (superseding any open one), the requester's roles approve their
 * sides, and when both are approved it promotes at once.
 *
 * `user` null = AppCrane itself (auto-patch): no side is approved.
 * Returns { promoted: <promoteApp result> } or { request: <row> }, plus
 * { promoted, request } when a request was approved in full on creation.
 */
export async function requestPromotion({ db = getDb(), app, user = null, source = 'user', sourceRunId = null, promoteOpts = {}, expectSandboxDeploymentId = null }) {
  if (!dualApprovalOn(db, app.id)) {
    return { promoted: await promote(app, user?.id ?? null, { ...promoteOpts, ...(expectSandboxDeploymentId != null && { expectSandboxDeploymentId }) }) };
  }
  const sb = liveSandbox(db, app.id);
  if (!sb) throw new AppError('No live sandbox deployment to promote', 400, 'NO_SANDBOX_DEPLOY');
  if (expectSandboxDeploymentId != null && sb.id !== expectSandboxDeploymentId) {
    throw new AppError(`The live sandbox deployment is #${sb.id}, not #${expectSandboxDeploymentId}; no promotion was requested.`, 409, 'SANDBOX_CHANGED');
  }
  const sides = sidesFor(user, app);
  const now = sqlNow();
  const row = db.transaction(() => {
    const prior = openRequest(db, app.id);
    if (prior) {
      if (prior.status === 'promoting') throw new AppError(`Promotion request #${prior.id} is being promoted right now; try again when it finishes.`, 409, 'PROMOTION_IN_PROGRESS');
      finishRequest(db, prior, 'superseded', { note: 'A newer promotion request replaced it.', by: user?.id ?? null });
    }
    const id = db.prepare(`INSERT INTO promotion_requests
      (app_id, status, sandbox_deployment_id, sandbox_version, sandbox_commit, requested_by, source, source_run_id, promote_opts_json,
       owner_approved_by, owner_approved_at, admin_approved_by, admin_approved_at, expires_at)
      VALUES (?, 'pending', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime(?, '+${REQUEST_TTL_DAYS} days'))`).run(
      app.id, sb.id, sb.version ?? null, sb.commit_sha || sb.commit_hash || null, user?.id ?? null, source, sourceRunId,
      Object.keys(promoteOpts || {}).length ? JSON.stringify(promoteOpts) : null,
      sides.owner ? user.id : null, sides.owner ? now : null, sides.admin ? user.id : null, sides.admin ? now : null, now,
    ).lastInsertRowid;
    return db.prepare('SELECT * FROM promotion_requests WHERE id = ?').get(id);
  })();
  logAudit(user?.id ?? null, app.id, 'promotion_request.created', {
    request_id: row.id, sandbox_deployment_id: sb.id, version: sb.version ?? null, source,
    owner_approved: !!row.owner_approved_at, admin_approved: !!row.admin_approved_at,
  }, user ? null : 'system');
  if (row.owner_approved_at && row.admin_approved_at) {
    const out = await runApproved(db, app, row, user);
    if (out.error) throw out.error;
    return { promoted: out.promoted, request: out.request };
  }
  try { notifyApprovers(db, app, row); } catch (e) { log.warn(`[production-approval] notify for request #${row.id}: ${e.message}`); }
  return { request: row };
}

/** Both sides approved: claim the request and run promoteApp on the pinned sandbox deployment. */
async function runApproved(db, app, row, actor) {
  const claimed = db.prepare("UPDATE promotion_requests SET status = 'promoting' WHERE id = ? AND status = 'pending'").run(row.id);
  if (!claimed.changes) {
    return { error: new AppError(`Promotion request #${row.id} is no longer pending.`, 409, 'REQUEST_NOT_PENDING'), request: db.prepare('SELECT * FROM promotion_requests WHERE id = ?').get(row.id) };
  }
  const sb = liveSandbox(db, app.id);
  if (!sb || sb.id !== row.sandbox_deployment_id) {
    const note = `The live sandbox changed since this request was made (it pinned deployment #${row.sandbox_deployment_id}, sandbox now runs ${sb ? `#${sb.id}` : 'nothing'}). Nothing was promoted; request a new promotion.`;
    const request = finishRequest(db, row, 'failed', { note, by: actor?.id ?? null });
    return { error: new AppError(note, 409, 'SANDBOX_CHANGED'), request };
  }
  let opts = {};
  try { opts = row.promote_opts_json ? JSON.parse(row.promote_opts_json) : {}; } catch { opts = {}; }
  let promoted;
  try {
    promoted = await promote(app, actor?.id ?? null, { ...opts, expectSandboxDeploymentId: row.sandbox_deployment_id, approvedPromotionId: row.id });
  } catch (e) {
    const request = finishRequest(db, row, 'failed', { note: `The promote was refused: ${e.message}`, by: actor?.id ?? null });
    return { error: e, request };
  }
  const request = finishRequest(db, row, 'promoted', { by: actor?.id ?? null, resultDeploymentId: Number(promoted.deployment_id) || null });
  return { promoted, request };
}

function requestFor(db, app, requestId) {
  const id = Number(requestId);
  if (!Number.isInteger(id) || id <= 0) throw new AppError('Invalid request id', 400, 'VALIDATION');
  // Scoped to the app the caller was authorized for: an id from another app is not found.
  const row = db.prepare('SELECT * FROM promotion_requests WHERE id = ? AND app_id = ?').get(id, app.id);
  if (!row) throw new AppError('Promotion request not found', 404, 'NOT_FOUND');
  return row;
}

function assertPending(db, row) {
  expireIfDue(db, row);
  const fresh = db.prepare('SELECT * FROM promotion_requests WHERE id = ?').get(row.id);
  if (fresh.status !== 'pending') throw new AppError(`Promotion request #${row.id} is ${fresh.status}, not pending.`, 409, 'REQUEST_NOT_PENDING');
  return fresh;
}

/**
 * Approve the side(s) this person holds right now. `side` narrows it to
 * 'owner' or 'admin'; omitted, every side they hold and that is still open.
 * Returns { request, promoted?, error? }.
 */
export async function approveRequest({ db = getDb(), app, user, requestId, side = null }) {
  const row = assertPending(db, requestFor(db, app, requestId));
  const sides = sidesFor(user, app);
  const want = side ? [side] : ['owner', 'admin'];
  if (side && !['owner', 'admin'].includes(side)) throw new AppError("side must be 'owner' or 'admin'", 400, 'VALIDATION');
  const take = want.filter((s) => sides[s] && !row[`${s}_approved_at`]);
  if (!take.length) {
    const held = want.filter((s) => sides[s]);
    if (!held.length) throw new AppError('Only an app owner or a platform admin can approve this promotion.', 403, 'FORBIDDEN');
    throw new AppError('Your side of this promotion is already approved; it is waiting for the other side.', 409, 'ALREADY_APPROVED');
  }
  const now = sqlNow();
  for (const s of take) {
    db.prepare(`UPDATE promotion_requests SET ${s}_approved_by = ?, ${s}_approved_at = ? WHERE id = ? AND status = 'pending' AND ${s}_approved_at IS NULL`).run(user.id, now, row.id);
  }
  logAudit(user.id, app.id, 'promotion_request.approved', { request_id: row.id, sides: take });
  const after = db.prepare('SELECT * FROM promotion_requests WHERE id = ?').get(row.id);
  if (after.owner_approved_at && after.admin_approved_at) return runApproved(db, app, after, user);
  try { notifyApprovers(db, app, after); } catch (e) { log.warn(`[production-approval] notify for request #${row.id}: ${e.message}`); }
  return { request: after };
}

export function rejectRequest({ db = getDb(), app, user, requestId, note = null }) {
  const row = assertPending(db, requestFor(db, app, requestId));
  const sides = sidesFor(user, app);
  if (!sides.owner && !sides.admin) throw new AppError('Only an app owner or a platform admin can reject this promotion.', 403, 'FORBIDDEN');
  return finishRequest(db, row, 'rejected', { note: note ? String(note).slice(0, 500) : null, by: user.id });
}

export function cancelRequest({ db = getDb(), app, user, requestId }) {
  const row = assertPending(db, requestFor(db, app, requestId));
  if (row.requested_by == null || row.requested_by !== user.id) throw new AppError('Only the person who requested this promotion can cancel it.', 403, 'FORBIDDEN');
  return finishRequest(db, row, 'cancelled', { by: user.id });
}

export function expireIfDue(db, row) {
  if (row.status === 'pending' && row.expires_at <= sqlNow()) {
    finishRequest(db, row, 'expired', { note: `Not approved within ${REQUEST_TTL_DAYS} days.` });
  }
}

/** Expire every pending request past its expiry. Returns how many. */
export function expireStaleRequests(db = getDb(), now = sqlNow()) {
  const rows = db.prepare("SELECT * FROM promotion_requests WHERE status = 'pending' AND expires_at <= ?").all(now);
  for (const r of rows) finishRequest(db, r, 'expired', { note: `Not approved within ${REQUEST_TTL_DAYS} days.` });
  return rows.length;
}

/** The app's open request (expiring it first when due) and its last few, for the dashboard. */
export function requestsForApp(db, app, viewer) {
  const open = openRequest(db, app.id);
  if (open) expireIfDue(db, open);
  const rows = db.prepare('SELECT * FROM promotion_requests WHERE app_id = ? ORDER BY id DESC LIMIT 10').all(app.id);
  const pending = rows.find((r) => OPEN_STATUSES.includes(r.status)) || null;
  return {
    pending: viewRequest(db, pending, viewer, app),
    recent: rows.filter((r) => r !== pending).slice(0, 5).map((r) => viewRequest(db, r)),
  };
}

/**
 * deployApp's check for every production deploy. Allowed when the gate is off,
 * for a rollback or a redeploy of the live release (opts.rollback,
 * opts.releaseCheck 'skip', a container-recovery row), and for the deploy a
 * promotion request that both sides approved is running. Anything else is a
 * new release that skipped the gate: refused.
 */
export function assertProductionDeployApproved({ db = getDb(), app, deployId, opts = {} }) {
  if (!dualApprovalOn(db, app.id)) return null;
  if (opts.rollback === true || opts.releaseCheck === 'skip') return 'redeploy of a release that already ran';
  const row = db.prepare('SELECT log FROM deployments WHERE id = ?').get(deployId);
  if (/^auto-heal:/.test(row?.log || '')) return 'container recovery of the live release';
  if (opts.approvedPromotionId != null) {
    const req = db.prepare('SELECT status, result_deployment_id FROM promotion_requests WHERE id = ? AND app_id = ?').get(opts.approvedPromotionId, app.id);
    if (req && (req.status === 'promoting' || (req.status === 'promoted' && Number(req.result_deployment_id) === Number(deployId)))) return 'approved promotion';
  }
  throw approvalRequiredError('this deploy');
}

/** promoteApp's check: with the gate on, only an approved request may promote. */
export function assertPromotionApproved({ db = getDb(), app, opts = {} }) {
  if (!dualApprovalOn(db, app.id)) return;
  if (opts.approvedPromotionId != null) {
    const req = db.prepare('SELECT status FROM promotion_requests WHERE id = ? AND app_id = ?').get(opts.approvedPromotionId, app.id);
    if (req?.status === 'promoting') return;
  }
  throw approvalRequiredError('a promotion without both approvals');
}

/** E-mail the side(s) still needed. Owners and platform admins, through the existing mail queue. */
export function notifyApprovers(db, app, row) {
  const needOwner = !row.owner_approved_at;
  const needAdmin = !row.admin_approved_at;
  if (!needOwner && !needAdmin) return 0;
  sendPlatformAlert('approval_waiting', {
    key: `promotion:${row.id}:${needOwner ? 'o' : ''}${needAdmin ? 'a' : ''}`,
    title: `${appLabel(app)}: production release waiting for approval`,
    lines: [`Still needed: ${[needOwner && 'an app owner', needAdmin && 'a platform admin'].filter(Boolean).join(' and ')}. The request expires ${row.expires_at} UTC.`],
    url: `${dashboardBaseUrl()}/decide?app=${encodeURIComponent(app.slug)}&release=${row.id}`, button: 'Review and approve',
    subject: { kind: 'release', id: row.id },
  }, { db });
  const people = new Map();
  if (needOwner) for (const p of appOwners(db, app.id)) people.set(p.id, p);
  if (needAdmin) for (const p of platformAdmins(db)) people.set(p.id, p);
  people.delete(row.requested_by);
  if (!people.size) return 0;
  const url = `${dashboardBaseUrl()}/decide?app=${encodeURIComponent(app.slug)}&release=${row.id}`;
  const requester = row.requested_by == null ? 'AppCrane auto-patch' : (userName(db, row.requested_by)?.name || `user #${row.requested_by}`);
  const waiting = [needOwner && 'an app owner', needAdmin && 'a platform admin'].filter(Boolean).join(' and ');
  const subject = `[AppCrane] ${app.slug}: production release waiting for approval`;
  const text = [
    `${requester} asked to promote sandbox deployment #${row.sandbox_deployment_id}${row.sandbox_version ? ` (v${row.sandbox_version})` : ''} of ${app.slug} to production.`,
    `This app needs an approval from an app owner and from a platform admin. Still waiting for: ${waiting}.`,
    `The request expires ${row.expires_at} UTC if it is not approved.`,
    '',
    `Approve or reject it: ${url}`,
  ].join('\n');
  const html = brandedFromText({
    text,
    preheader: `${app.slug}: a production release is waiting for ${waiting}.`,
    cta: { label: 'Approve or reject', url },
    footer: `You get this because you own ${app.slug} or are a platform admin of this AppCrane.`,
  });
  let sent = 0;
  for (const p of people.values()) {
    try {
      const r = enqueueEmail({ appId: app.id, to: p.email, subject, text, html, source: 'production-approval', idempotencyKey: `promotion-request:${row.id}:${needOwner ? 'o' : ''}${needAdmin ? 'a' : ''}:${p.id}` });
      if (!r.deduped) sent++;
    } catch (e) {
      log.warn(`[production-approval] mail to user ${p.id} skipped: ${e.message}`);
    }
  }
  return sent;
}

/**
 * At boot nothing can be mid-promote: a request left 'promoting' was cut off
 * by a restart. It is failed, so it neither blocks the app's next request (one
 * open request per app) nor promotes later without a person.
 */
export function recoverInterruptedPromotions(db = getDb()) {
  const rows = db.prepare("SELECT * FROM promotion_requests WHERE status = 'promoting'").all();
  for (const r of rows) finishRequest(db, r, 'failed', { note: 'AppCrane restarted while this promotion was starting; check production, then request a new promotion if it did not change.' });
  return rows.length;
}

let timer = null;
/** Hourly: expire pending requests past their 7 days. */
export function startPromotionRequestSweeper() {
  if (timer) return;
  try { recoverInterruptedPromotions(); } catch (e) { log.warn(`[production-approval] recovery failed: ${e.message}`); }
  const tick = () => {
    try {
      const n = expireStaleRequests();
      if (n) log.info(`[production-approval] expired ${n} promotion request(s)`);
    } catch (e) { log.warn(`[production-approval] expiry sweep failed: ${e.message}`); }
  };
  setTimeout(tick, 90_000).unref?.();
  timer = setInterval(tick, SWEEP_MS);
  timer.unref?.();
}

export function stopPromotionRequestSweeper() {
  if (timer) { clearInterval(timer); timer = null; }
}
