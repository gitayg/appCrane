import { Router } from 'express';
import { getDb } from '../db.js';
import { hashApiKey } from '../services/encryption.js';
import { requireAuth, requireAdmin } from '../middleware/auth.js';
import { AppError } from '../utils/errors.js';
import { closeRequest, getAppForMirror } from '../services/github/issuesMirror.js';
import {
  listComments, createComment, setStatus as setCommentStatus,
  deleteComment, getComment,
} from '../services/enhancementComments.js';
import { BUCKETS, bucketize, applyBucket } from '../services/requestStatus.js';
import { userHasAppPermission } from '../services/permissions.js';
import { cleanDoneNote, writeDoneNote, NoteError } from '../services/requestDoneNote.js';
import { notifyRequesterFulfilled } from '../services/requestNotify.js';
import { insertRequest, announceRequest } from '../services/requestCreate.js';
import { assertUserKeyIngress } from '../utils/ingress.js';
import { resolveAppRole } from './identity.js';

const router = Router();

const ACCESS_REQUEST_RE = /^Access request for app/i;

const MY_WHERE = 'er.user_id = ?';
const OPEN_ONLY = "(er.status IS NULL OR LOWER(er.status) NOT IN ('done', 'merged', 'closed', 'failed', 'cancelled'))";

const VALID_STATUSES = ['new', 'selected', 'planning', 'in_progress', 'done', 'no_changes_needed'];

function noteFromBody(body) {
  try { return cleanDoneNote(body?.note); } catch (e) {
    if (e instanceof NoteError) throw new AppError(e.message, 400, 'VALIDATION');
    throw e;
  }
}

/**
 * Resolve an identity Bearer token to a user row.
 * Returns null if invalid/expired.
 */
function getUserFromBearer(token) {
  if (!token) return null;
  const db = getDb();
  const tokenHash = hashApiKey(token);
  const session = db.prepare(`
    SELECT s.*, u.id as user_id, u.name, u.email, u.username, u.role
    FROM identity_sessions s
    JOIN users u ON s.user_id = u.id
    WHERE s.token_hash = ? AND s.scope = 'platform' AND s.expires_at > datetime('now') AND u.active = 1
  `).get(tokenHash);
  return session || null;
}

/**
 * POST /api/enhancements
 * Submit an enhancement request. Requires identity Bearer token.
 * Body: { message: "...", app_slug: "..." (optional) }
 */
router.post('/', (req, res) => {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.replace(/^Bearer\s+/i, '').trim();
  const session = getUserFromBearer(token);

  // Fall back to API key auth (for admin dashboard submissions)
  let userId, userName, userRole;
  if (session) {
    userId = session.user_id;
    userName = session.name;
    userRole = session.role;
  } else {
    const apiKey = req.headers['x-api-key'];
    if (!apiKey) throw new AppError('Authentication required', 401, 'UNAUTHORIZED');
    const db2 = getDb();
    const user = db2.prepare('SELECT * FROM users WHERE api_key_hash = ?').get(hashApiKey(apiKey));
    if (!user) throw new AppError('Invalid API key', 401, 'UNAUTHORIZED');
    assertUserKeyIngress(req, user.id, 'enhancements');
    userId = user.id;
    userName = user.name;
    userRole = user.role;
  }

  const { message, app_slug } = req.body || {};
  if (!message || !message.trim()) {
    throw new AppError('message is required', 400, 'VALIDATION');
  }

  const db = getDb();
  const kindOf = ACCESS_REQUEST_RE.test(message.trim()) ? 'access' : null;
  // A request about an app comes from someone who can open it. An access request
  // is the exception (that is how a person without access asks), and so is a
  // request about AppCrane itself (no app_slug, or '_platform').
  if (app_slug && app_slug !== '_platform' && kindOf !== 'access') {
    const app = db.prepare('SELECT id, visibility FROM apps WHERE slug = ?').get(app_slug);
    if (!app) throw new AppError(`App '${app_slug}' not found`, 404, 'NOT_FOUND');
    if (resolveAppRole(db, { user_id: userId, crane_role: userRole }, app) === 'none') {
      throw new AppError('You can file requests only on apps you can open. Request access to the app first.', 403, 'FORBIDDEN');
    }
  }
  // One open access request per person per app. The pre-check gives the usual
  // answer; the unique index from migration 135 settles two requests racing.
  const kind = kindOf;
  const openAccessRequest = () => db.prepare(`
    SELECT id FROM enhancement_requests
    WHERE user_id = ? AND app_slug = ? AND kind = 'access' AND status != 'done'
  `).get(userId, app_slug);
  const refuseDuplicate = (id) => res.status(409).json({
    error: { code: 'DUPLICATE_ACCESS_REQUEST', message: 'You already have an open access request for this app.' },
    enhancement_id: id,
  });
  if (kind && app_slug) {
    const existing = openAccessRequest();
    if (existing) return refuseDuplicate(existing.id);
  }
  let lastInsertRowid;
  try {
    lastInsertRowid = insertRequest(db, { appSlug: app_slug, userId, userName, message: message.trim(), kind });
  } catch (e) {
    const existing = kind && app_slug && e.code === 'SQLITE_CONSTRAINT_UNIQUE' ? openAccessRequest() : null;
    if (existing) return refuseDuplicate(existing.id);
    throw e;
  }

  // v2: requests land in 'triage' for human/MCP-agent pickup. We no longer
  // auto-queue an AppStudio plan job — that whole pipeline (Anthropic API
  // calls + container-based code generation) was deprecated when AppCrane
  // pivoted to "AI is the user's tool, MCP is the integration." Letting an
  // invalid ANTHROPIC_API_KEY produce a noisy 401 on every request submission
  // (the user-reported bug) is exactly the noise this removal eliminates.
  // The request is now just a tracked work item; agents call appcrane_list_requests
  // to pick it up via local Claude Code / Cursor / any MCP-capable client.

  res.json({ message: 'Enhancement request submitted. Thank you!', enhancement_id: lastInsertRowid });

  // v2.21.5: '_platform' is a reserved slug for requests against AppCrane
  // itself — no GitHub mirror, notify platform admins instead of app admins.
  announceRequest(db, lastInsertRowid, app_slug);
});

/**
 * GET /api/enhancements/my
 * Get the current user's own enhancement requests.
 *
 * Accepts every credential requireAuth accepts. It used to take only a Bearer
 * session, so a dashboard signed in with an API key got a 401 here — and the
 * dashboard treats any 401 from a session-gated route as a lapsed session and
 * signs the user out, which it did on every page load.
 */
router.get('/my', requireAuth, (req, res) => {
  const session = { user_id: req.user.id };

  const db = getDb();
  const rows = db.prepare(`
    SELECT id, app_slug, message, created_at, status, done_note
    FROM enhancement_requests er
    WHERE ${MY_WHERE}
    ORDER BY created_at DESC
  `).all(session.user_id);
  res.json({ requests: rows });
});

// Open-request counts for the dashboard's Requests badge. Each one counts the
// rows its list endpoint returns, under the same auth and the same WHERE, minus
// the statuses the badge never counted (OPEN_ONLY) — so polling it shows no
// more than the list would, without shipping every row to count them.
router.get('/my/count', requireAuth, (req, res) => {
  const db = getDb();
  const { n } = db.prepare(`SELECT COUNT(*) AS n FROM enhancement_requests er WHERE ${MY_WHERE} AND ${OPEN_ONLY}`)
    .get(req.user.id);
  res.json({ count: n });
});

router.get('/owned/count', (req, res) => {
  const scope = ownedScope(req);
  if (!scope) return res.json({ count: 0 });
  const { n } = getDb().prepare(`SELECT COUNT(*) AS n FROM enhancement_requests er WHERE ${scope.where} AND ${OPEN_ONLY}`)
    .get(...scope.params);
  res.json({ count: n });
});

router.get('/count', requireAuth, requireAdmin, (req, res) => {
  const where = adminWhere(req);
  const { n } = getDb().prepare(`SELECT COUNT(*) AS n FROM enhancement_requests er ${where ? where + ' AND' : 'WHERE'} ${OPEN_ONLY}`).get();
  res.json({ count: n });
});

/**
 * GET /api/enhancements/owned
 * List enhancement requests filed against apps the caller may view requests
 * for — gated by the configurable `request.view_app` permission (per-app
 * role × the role_permissions matrix at /settings#roles). Default: owners
 * only; an operator can flip Admin or User on to widen the triage view.
 * Mirrors the rich shape of the admin /api/enhancements endpoint (bucket
 * label + latest job info) so the page renders identically without the
 * caller being a global admin. Users with no viewable app get [] (sidebar
 * then hides the Requests item entirely).
 *
 * Out of scope: requests the caller personally submitted on apps they have
 * no role on (that's /api/enhancements/my, kept separate so this view stays
 * an app-triage list rather than mixing two mental models).
 */
function ownedScope(req) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.replace(/^Bearer\s+/i, '').trim();
  const session = getUserFromBearer(token);
  if (!session) throw new AppError('Authentication required', 401, 'UNAUTHORIZED');

  const db = getDb();
  // Resolve the apps this caller may view requests for through the matrix
  // rather than hardcoding roles — so /settings#roles drives who sees what.
  // The candidate set is every app the caller has any per-app relationship
  // with (a role row or a bare assignment); userHasAppPermission then
  // applies the matrix (and the global-admin escape hatch) per app.
  // userHasAppPermission reads user.id (per-app role lookup) + user.role
  // (global-admin escape hatch). The session row's own `id` is the session
  // id, not the user id — normalize so roleForUserOnApp queries correctly.
  const principal = { id: session.user_id, role: session.role };
  const candidateApps = db.prepare(`
    SELECT DISTINCT a.id, a.slug FROM apps a
    WHERE a.id IN (SELECT app_id FROM app_user_roles WHERE user_id = ?)
       OR a.id IN (SELECT app_id FROM app_users      WHERE user_id = ?)
  `).all(session.user_id, session.user_id);
  const viewableSlugs = candidateApps
    .filter(a => userHasAppPermission(principal, a, 'request.view_app'))
    .map(a => a.slug);

  if (viewableSlugs.length === 0) return null;

  const includeDone = req.query.include_done === '1' || req.query.include_done === 'true';
  const placeholders = viewableSlugs.map(() => '?').join(', ');
  const doneCond = includeDone ? '' : "AND (er.status != 'done' OR er.status IS NULL)";
  return { where: `er.app_slug IN (${placeholders}) ${doneCond}`, params: viewableSlugs };
}

router.get('/owned', (req, res) => {
  const scope = ownedScope(req);
  if (!scope) return res.json({ requests: [] });

  const db = getDb();
  const rows = db.prepare(`
    SELECT
      er.id, er.app_slug, er.user_name, er.message, er.created_at, er.status,
      er.fix_version, er.cost_tokens, er.cost_usd_cents, er.branch_name, er.pr_url,
      er.validated_at, er.validated_by, er.coder_session_id,
      j.id        AS latest_job_id,
      j.phase     AS latest_job_phase,
      j.status    AS latest_job_status,
      j.error_message AS latest_job_error,
      j.cost_tokens   AS latest_job_tokens,
      j.cost_usd_cents AS latest_job_cents
    FROM enhancement_requests er
    LEFT JOIN enhancement_jobs j ON j.id = (
      SELECT id FROM enhancement_jobs WHERE enhancement_id = er.id ORDER BY id DESC LIMIT 1
    )
    WHERE ${scope.where}
    ORDER BY er.created_at DESC
  `).all(...scope.params);
  const enriched = rows.map(r => ({ ...r, bucket: bucketize(r.status, r.validated_at) }));
  res.json({ requests: enriched });
});

/**
 * GET /api/enhancements
 * List all enhancement requests. Requires admin API key.
 */
function adminWhere(req) {
  // By default hide requests the user marked as done — they're cleanup
  // clutter on the active list. ?include_done=1 shows everything.
  const includeDone = req.query.include_done === '1' || req.query.include_done === 'true';
  const conds = [];
  if (!includeDone) conds.push("(er.status != 'done' OR er.status IS NULL)");
  // v2.21.5: platform requests ('_platform') are visible only to platform
  // admins. Tier-2 admins and everyone else never see them in the triage list.
  if (req.user.role !== 'platform_admin') conds.push("(er.app_slug IS NULL OR er.app_slug != '_platform')");
  return conds.length ? 'WHERE ' + conds.join(' AND ') : '';
}

router.get('/', requireAuth, requireAdmin, (req, res) => {
  const db = getDb();
  const where = adminWhere(req);
  const rows = db.prepare(`
    SELECT
      er.id, er.app_slug, er.user_name, er.message, er.created_at, er.status,
      er.fix_version, er.cost_tokens, er.cost_usd_cents, er.branch_name, er.pr_url,
      er.validated_at, er.validated_by, er.coder_session_id,
      j.id        AS latest_job_id,
      j.phase     AS latest_job_phase,
      j.status    AS latest_job_status,
      j.error_message AS latest_job_error,
      j.cost_tokens   AS latest_job_tokens,
      j.cost_usd_cents AS latest_job_cents
    FROM enhancement_requests er
    LEFT JOIN enhancement_jobs j ON j.id = (
      SELECT id FROM enhancement_jobs WHERE enhancement_id = er.id ORDER BY id DESC LIMIT 1
    )
    ${where}
    ORDER BY er.created_at DESC
  `).all();
  // Add bucket label so the UI doesn't have to compute it
  const enriched = rows.map(r => ({ ...r, bucket: bucketize(r.status, r.validated_at) }));
  res.json({ requests: enriched });
});

/**
 * PUT /api/enhancements/:id/bucket
 * Move a request through the simplified lifecycle:
 *   triage → in_progress → shipped → validated
 * Body: { bucket: 'triage' | 'in_progress' | 'shipped' | 'validated', note?: string }
 * `note` (shipped only) says what was done; it goes into the requester's email.
 *
 * App-admins or AppCrane admins only. Mirrors back to GitHub on shipped.
 */
router.put('/:id/bucket', requireAuth, (req, res) => {
  const { bucket } = req.body || {};
  if (!BUCKETS.includes(bucket)) {
    throw new AppError(`bucket must be one of: ${BUCKETS.join(', ')}`, 400, 'VALIDATION');
  }
  const note = noteFromBody(req.body);
  const db = getDb();
  const id = parseInt(req.params.id, 10);
  const row = db.prepare(
    'SELECT id, app_slug, message, user_name, pr_url, status, validated_at FROM enhancement_requests WHERE id = ?'
  ).get(id);
  if (!row) throw new AppError('Not found', 404, 'NOT_FOUND');

  if (req.user.role !== 'platform_admin') {
    if (!row.app_slug) throw new AppError('Forbidden', 403, 'FORBIDDEN');
    const app = db.prepare('SELECT * FROM apps WHERE slug = ?').get(row.app_slug);
    const ar = db.prepare('SELECT app_role FROM app_user_roles WHERE app_id = ? AND user_id = ?').get(app?.id, req.user.id);
    // Admin/owner of app: most transitions allowed. The 'shipped' transition
    // is configurable via the request.ship permission.
    const hasAppRole = ar?.app_role === 'admin' || ar?.app_role === 'owner';
    if (!hasAppRole) throw new AppError('Forbidden', 403, 'FORBIDDEN');
    if (bucket === 'shipped' && !userHasAppPermission(req.user, app, 'request.ship')) {
      throw new AppError('Marking shipped is not permitted by your role on this app', 403, 'FORBIDDEN');
    }
  }

  applyBucket(db, id, bucket, req.user.id, note);
  res.json({ bucket });

  if (bucket === 'shipped' && row.app_slug) {
    const app = getAppForMirror(row.app_slug);
    if (app?.github_url) {
      closeRequest(app, { ...row, status: 'done' }, { resolution: 'Shipped via AppCrane.', prUrl: row.pr_url || null }).catch(() => {});
    }
  }
});

/**
 * POST /api/enhancements/:id/set-status
 * Set status for an enhancement request. Requires admin.
 * Body: { status: 'consideration' | 'in_progress' | 'done', note?: string }
 * `note` (done / no_changes_needed only) says what was done or why not.
 */
router.post('/:id/set-status', requireAuth, requireAdmin, (req, res) => {
  const { status } = req.body || {};
  if (!VALID_STATUSES.includes(status)) {
    throw new AppError(`status must be one of: ${VALID_STATUSES.join(', ')}`, 400, 'VALIDATION');
  }
  const note = noteFromBody(req.body);
  const db = getDb();
  const id = parseInt(req.params.id, 10);
  const row = db.prepare('SELECT id, app_slug, message, user_name, pr_url, status FROM enhancement_requests WHERE id = ?').get(id);
  if (!row) throw new AppError('Not found', 404, 'NOT_FOUND');
  db.prepare('UPDATE enhancement_requests SET status = ? WHERE id = ?').run(status, id);
  // Before the notify below: the email reads the note back from the row.
  writeDoneNote(db, id, row.status, status, note);
  res.json({ status });

  // v2.14.1/2: on first transition to a terminal state (done or won't-do),
  // email the requester + platform admins and close the mirrored GitHub issue.
  const terminal = status === 'done' || status === 'no_changes_needed';
  if (terminal && row.status !== status) {
    notifyRequesterFulfilled(id, req.user.id);
    if (row.app_slug) {
      const app = getAppForMirror(row.app_slug);
      if (app?.github_url) {
        const resolution = status === 'no_changes_needed' ? "Closed as won't-do in AppCrane." : 'Marked done in AppCrane.';
        closeRequest(app, { ...row, status }, { resolution, prUrl: row.pr_url || null }).catch(() => {});
      }
    }
  }
});

/**
 * GET /api/enhancements/portal
 * List all enhancement requests for the admin portal view.
 * Auth: Authorization: Bearer TOKEN (admin only)
 */
router.get('/portal', (req, res) => {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.replace(/^Bearer\s+/i, '').trim();
  const session = getUserFromBearer(token);
  if (!session) throw new AppError('Authentication required', 401, 'UNAUTHORIZED');
  if (session.role !== 'platform_admin') throw new AppError('Admin access required', 403, 'FORBIDDEN');

  const db = getDb();
  const rows = db.prepare(`
    SELECT
      er.id, er.app_slug, er.user_name, er.message, er.created_at, er.status,
      er.fix_version,
      j.status AS latest_job_status
    FROM enhancement_requests er
    LEFT JOIN enhancement_jobs j ON j.id = (
      SELECT id FROM enhancement_jobs WHERE enhancement_id = er.id ORDER BY id DESC LIMIT 1
    )
    ORDER BY er.created_at DESC
  `).all();
  res.json({ requests: rows });
});

/**
 * POST /api/enhancements/:id/delete
 * Delete an enhancement request. Admins can delete any request; regular
 * users can delete requests they submitted themselves. Refuses to delete
 * while a job is actively running.
 */
router.post('/:id/delete', (req, res) => {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.replace(/^Bearer\s+/i, '').trim();
  const session = getUserFromBearer(token);

  let userId, userRole;
  if (session) {
    userId = session.user_id;
    userRole = session.role;
  } else {
    const apiKey = req.headers['x-api-key'];
    if (!apiKey) throw new AppError('Authentication required', 401, 'UNAUTHORIZED');
    const db2 = getDb();
    const user = db2.prepare('SELECT * FROM users WHERE api_key_hash = ?').get(hashApiKey(apiKey));
    if (!user) throw new AppError('Invalid API key', 401, 'UNAUTHORIZED');
    assertUserKeyIngress(req, user.id, 'enhancements');
    userId = user.id;
    userRole = user.role;
  }

  const db = getDb();
  const id = parseInt(req.params.id, 10);
  const row = db.prepare('SELECT id, user_id FROM enhancement_requests WHERE id = ?').get(id);
  if (!row) throw new AppError('Not found', 404, 'NOT_FOUND');

  const isAdmin = userRole === 'platform_admin';
  const isOwner = row.user_id && row.user_id === userId;
  if (!isAdmin && !isOwner) throw new AppError('You can only delete your own requests', 403, 'FORBIDDEN');

  const active = db.prepare("SELECT 1 FROM enhancement_jobs WHERE enhancement_id = ? AND status IN ('queued', 'running') LIMIT 1").get(id);
  if (active) throw new AppError('Cannot delete a request with an active job — wait for it to finish first', 409, 'JOB_ACTIVE');

  db.transaction(() => {
    db.prepare('DELETE FROM enhancement_jobs WHERE enhancement_id = ?').run(id);
    db.prepare('DELETE FROM enhancement_requests WHERE id = ?').run(id);
  })();
  res.json({ message: 'Deleted' });
});

/**
 * Whether `user` may see one request: the union of what the list routes show
 * them. A platform admin sees every request (GET /); the requester sees their
 * own (/my); anyone else needs request.view_app on the request's app through a
 * role row or an assignment (/owned).
 */
function canViewRequest(db, user, row) {
  if (user.role === 'platform_admin') return true;
  if (row.user_id && row.user_id === user.id) return true;
  if (!row.app_slug) return false;
  const app = db.prepare('SELECT id, slug FROM apps WHERE slug = ?').get(row.app_slug);
  if (!app) return false;
  const related = db.prepare('SELECT 1 FROM app_user_roles WHERE app_id = ? AND user_id = ?').get(app.id, user.id)
               || db.prepare('SELECT 1 FROM app_users WHERE app_id = ? AND user_id = ?').get(app.id, user.id);
  return !!related && userHasAppPermission({ id: user.id, role: user.role }, app, 'request.view_app');
}

/**
 * GET /api/enhancements/:id
 * One request, for its own page. An unknown id and one the caller may not see
 * answer the same 404, so the route does not confirm which ids exist.
 */
router.get('/:id', requireAuth, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) throw new AppError('Request not found', 404, 'NOT_FOUND');
  const db = getDb();
  const row = db.prepare(`
    SELECT er.id, er.app_slug, er.user_id, er.user_name, er.message, er.created_at, er.status,
           er.validated_at, er.done_note, er.fix_version, er.branch_name, er.pr_url,
           er.coder_session_id, er.vuln_key, a.name AS app_name
    FROM enhancement_requests er
    LEFT JOIN apps a ON a.slug = er.app_slug
    WHERE er.id = ?
  `).get(id);
  if (!row || !canViewRequest(db, req.user, row)) throw new AppError('Request not found', 404, 'NOT_FOUND');
  const { user_id: _uid, vuln_key: vulnKey, ...rest } = row;
  res.json({
    request: {
      ...rest,
      bucket: bucketize(row.status, row.validated_at),
      // Opened by the dependency scan: its message is the advisory.
      dependency_scan: !!vulnKey,
    },
  });
});

// ── Comments thread (bugs / notes / reviews) ───────────────────────────
//
// Authenticates with the same Bearer-or-API-key pattern as the rest of
// this file. Read access for any authenticated user; write access for
// the request submitter or any admin (admins own the triage queue).

function resolveAuthOrThrow(req) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.replace(/^Bearer\s+/i, '').trim();
  const session = getUserFromBearer(token);
  if (session) return { userId: session.user_id, userName: session.name, role: session.role };

  const apiKey = req.headers['x-api-key'];
  if (apiKey) {
    const db = getDb();
    const user = db.prepare('SELECT * FROM users WHERE api_key_hash = ?').get(hashApiKey(apiKey));
    if (user) {
      assertUserKeyIngress(req, user.id, 'enhancements');
      return { userId: user.id, userName: user.name, role: user.role };
    }
  }
  throw new AppError('Authentication required', 401, 'UNAUTHORIZED');
}

function loadEnhOr404(id) {
  // SECURITY (v1.27.34 C3): pull app_slug too so the per-route access
  // check below knows which app gates this enhancement.
  const enh = getDb().prepare('SELECT id, user_id, app_slug FROM enhancement_requests WHERE id = ?').get(id);
  if (!enh) throw new AppError('Enhancement not found', 404, 'NOT_FOUND');
  return enh;
}

/**
 * Refuse access if the caller isn't admin and isn't assigned to enh.app_slug.
 * Mirror of appstudio.js ensureAppAccessForEnh (kept local here to avoid an
 * import cycle between routes files).
 */
function ensureAppAccessForEnh(auth, enh) {
  if (auth?.role === 'platform_admin') return;
  if (!enh?.app_slug) throw new AppError('Forbidden', 403, 'FORBIDDEN');
  const db = getDb();
  const app = db.prepare('SELECT id FROM apps WHERE slug = ?').get(enh.app_slug);
  if (!app) throw new AppError('Forbidden', 403, 'FORBIDDEN');
  const ok = db.prepare('SELECT 1 FROM app_users WHERE app_id = ? AND user_id = ?').get(app.id, auth.userId)
          || db.prepare('SELECT 1 FROM app_user_roles WHERE app_id = ? AND user_id = ?').get(app.id, auth.userId);
  if (!ok) throw new AppError('Forbidden', 403, 'FORBIDDEN');
}

router.get('/:id/comments', (req, res) => {
  const auth = resolveAuthOrThrow(req);
  const enh = loadEnhOr404(parseInt(req.params.id, 10));
  ensureAppAccessForEnh(auth, enh);
  res.json({ comments: listComments(parseInt(req.params.id, 10)) });
});

router.post('/:id/comments', (req, res) => {
  const auth = resolveAuthOrThrow(req);
  const enhId = parseInt(req.params.id, 10);
  const enh = loadEnhOr404(enhId);
  ensureAppAccessForEnh(auth, enh);
  const { type, body } = req.body || {};
  try {
    const c = createComment(enhId, {
      type: type || 'note',
      body,
      authorUserId: auth.userId,
      authorName:   auth.userName,
    });
    res.status(201).json({ comment: c });
  } catch (e) {
    throw new AppError(e.message, 400, 'VALIDATION');
  }
});

router.patch('/:id/comments/:cid', (req, res) => {
  const auth = resolveAuthOrThrow(req);
  const enhId = parseInt(req.params.id, 10);
  const cid   = parseInt(req.params.cid, 10);
  const enh = loadEnhOr404(enhId);
  ensureAppAccessForEnh(auth, enh);
  const { status } = req.body || {};
  try {
    const c = setCommentStatus(enhId, cid, status, auth.userId);
    res.json({ comment: c });
  } catch (e) {
    if (e.message === 'comment not found') throw new AppError(e.message, 404, 'NOT_FOUND');
    throw new AppError(e.message, 400, 'VALIDATION');
  }
});

router.delete('/:id/comments/:cid', (req, res) => {
  const auth = resolveAuthOrThrow(req);
  const enhId = parseInt(req.params.id, 10);
  const cid   = parseInt(req.params.cid, 10);
  const enh = loadEnhOr404(enhId);
  ensureAppAccessForEnh(auth, enh);
  const existing = getComment(enhId, cid);
  if (!existing) throw new AppError('comment not found', 404, 'NOT_FOUND');
  // Author can delete their own; admins (admin or platform_admin) can delete anyone's.
  const isAuthor = existing.author_user_id === auth.userId;
  if (!isAuthor && auth.role !== 'platform_admin') {
    throw new AppError('Forbidden', 403, 'FORBIDDEN');
  }
  deleteComment(enhId, cid);
  res.json({ deleted: true });
});

export default router;
