// Approve or deny one "let me into this app" request. The dashboard, the MCP
// tools and the Teams card all decide here, so who may do it and what it does
// cannot differ between them: the app's owner, an app admin or a platform admin, for a
// request of that app which is still open. An app admin lets people in as users;
// only the owner or a platform admin makes someone an admin or owner.
// Approving gives the role and nothing takes one away: someone who already has
// a higher role keeps it.

import { AppError } from '../utils/errors.js';
import { isPlatformAdmin } from '../utils/roles.js';
import { roleForUserOnApp } from './permissions.js';
import { applyAppRole } from './appRoleChange.js';
import { logAudit } from '../middleware/audit.js';
import { enqueueEmail } from './emailQueue.js';
import { brandedFromText } from './mail/brandedLayout.js';
import log from '../utils/logger.js';

export const ACCESS_RE = /^Access request for app/i;
const RANK = { user: 1, admin: 2, owner: 3 };
const MAX_REASON = 500;

export const DECIDE_REFUSAL = "Only the app's owner, an app admin or a platform admin can decide who gets access.";

const maySetAnyRole = (user, app) => isPlatformAdmin(user) || roleForUserOnApp(user, app) === 'owner';
export const mayDecideAccess = (user, app) => maySetAnyRole(user, app) || roleForUserOnApp(user, app) === 'admin';

export function accessRequest(db, app, id) {
  const n = Number(id);
  const row = Number.isInteger(n) && n > 0 ? db.prepare('SELECT * FROM enhancement_requests WHERE id = ? AND app_slug = ?').get(n, app.slug) : null;
  if (!row || !(row.kind === 'access' || ACCESS_RE.test(row.message || ''))) throw new AppError('Access request not found', 404, 'NOT_FOUND');
  return row;
}

const roleOf = (db, app, userId) => db.prepare('SELECT app_role FROM app_user_roles WHERE app_id = ? AND user_id = ?').get(app.id, userId)?.app_role || null;

export function accessRequestView(db, app, row) {
  const open = !['done', 'no_changes_needed'].includes(row.status);
  const role = roleOf(db, app, row.user_id);
  // The person's own words come after the first line that the button writes.
  const note = String(row.message || '').split('\n').slice(1).join('\n').trim();
  return { id: row.id, requested_by: { id: row.user_id, name: row.user_name }, note: note || null, created_at: row.created_at, status: open ? 'open' : role ? 'approved' : 'closed', role };
}

function mailDenied(db, app, row, reason) {
  const u = db.prepare("SELECT email, name FROM users WHERE id = ? AND active = 1 AND email IS NOT NULL AND trim(email) != ''").get(row.user_id);
  if (!u) return;
  const name = app.name || app.slug;
  const text = `Hi${u.name ? ` ${u.name}` : ''},\n\nYour request for access to ${name} was not approved.${reason ? `\n\nReason: ${reason}` : ''}\n\nIf you still need it, talk to the app's owner.`;
  try {
    enqueueEmail({ to: u.email, subject: `Your request for access to ${name}`, text, source: 'access-denied', idempotencyKey: `access-denied:${row.id}`,
      html: brandedFromText({ text, preheader: `Your request for access to ${name} was not approved.`, footer: `You get this because you asked for access to ${name}.` }) });
  } catch (e) { log.warn(`[access] mail for denied request #${row.id} skipped: ${e.message}`); }
}

/** decision: 'approve' | 'deny'. Returns the request as it is afterwards. */
export async function decideAccess({ db, app, user, requestId, decision, role = 'user', reason = '', via = 'dashboard' }) {
  if (!['approve', 'deny'].includes(decision)) throw new AppError("decision must be 'approve' or 'deny'", 400, 'VALIDATION');
  if (!RANK[role]) throw new AppError('role must be user, admin or owner', 400, 'VALIDATION');
  if (!mayDecideAccess(user, app)) throw new AppError(DECIDE_REFUSAL, 403, 'FORBIDDEN');
  if (decision === 'approve' && role !== 'user' && !maySetAnyRole(user, app)) throw new AppError("An app admin can give access as a user. Only the app's owner or a platform admin can make someone an admin or owner.", 403, 'FORBIDDEN');
  const row = accessRequest(db, app, requestId);
  const closed = () => new AppError('This access request was already decided.', 409, 'ALREADY_DECIDED');
  if (['done', 'no_changes_needed'].includes(row.status)) throw closed();
  const why = String(reason || '').trim().slice(0, MAX_REASON);

  if (decision === 'approve' && (RANK[roleOf(db, app, row.user_id)] || 0) < RANK[role]) {
    await applyAppRole(db, user.id, app, row.user_id, role, { cause: 'access-approve' });
  }
  const message = decision === 'deny' && why
    ? `${row.message}\n\n[DENIED by ${user.email || user.username || user.id} on ${new Date().toISOString().slice(0, 19).replace('T', ' ')}]\n${why}` : row.message;
  const done = db.prepare("UPDATE enhancement_requests SET status = 'done', message = ? WHERE id = ? AND status NOT IN ('done', 'no_changes_needed')").run(message, row.id);
  if (!done.changes) throw closed();
  logAudit(user.id, app.id, `access-request-${decision === 'approve' ? 'approved' : 'denied'}`, { request_id: row.id, for_user: row.user_id, ...(decision === 'approve' && { role }), via });
  if (decision === 'deny') mailDenied(db, app, row, why);
  return accessRequestView(db, app, accessRequest(db, app, row.id));
}
