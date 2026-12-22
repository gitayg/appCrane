import { Router } from 'express';
import { logAudit } from '../middleware/audit.js';
import { readFileSync, existsSync } from 'fs';
import { join, resolve } from 'path';
import { randomBytes } from 'crypto';
import { getDb } from '../db.js';
import { hashApiKey } from '../services/encryption.js';
import { AppError } from '../utils/errors.js';
import { runAskJob, hasActiveContainer } from '../services/askClaude.js';
import { agentCredentialKind, NO_CREDENTIAL_MESSAGE } from '../services/llm/runAgent.js';
import { usesLocalRepo } from '../services/managedRepo.js';
import { isAppOwnerOrPlatformAdmin } from '../services/permissions.js';
import { ensureCodebaseContext } from '../services/appstudio/contextBuilder.js';
import { mirrorAsk } from '../services/github/issuesMirror.js';
import log from '../utils/logger.js';
import { assertUserKeyIngress } from '../utils/ingress.js';

const router = Router();

// jobId -> { logs, clients, done, answer, error, ownerUserId }
// jobId is an opaque 128-bit base64url handle from crypto.randomBytes —
// see feedback memory "Opaque token handles". Ownership is checked on the
// SSE stream as defense in depth.
const pendingJobs = new Map();

function resolveUser(req) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.replace(/^Bearer\s+/i, '').trim();
  const db = getDb();
  // Same dual-lookup as plan.js (v1.27.88): admin SPA users open
  // EventSource with their cc_api_key as ?token= and the SSE route
  // upgrades it to a Bearer header. Try identity_sessions first, then
  // users.api_key_hash so both portal and admin flows work.
  if (token) {
    const hash = hashApiKey(token);
    const session = db.prepare(`
      SELECT s.*, u.id as user_id, u.name, u.role
      FROM identity_sessions s JOIN users u ON s.user_id = u.id
      WHERE s.token_hash = ? AND s.scope = 'platform' AND s.expires_at > datetime('now') AND u.active = 1
    `).get(hash);
    if (session) return { userId: session.user_id, userName: session.name, role: session.role };

    const apiKeyUser = db.prepare('SELECT * FROM users WHERE api_key_hash = ?').get(hash);
    if (apiKeyUser && apiKeyUser.active) {
      assertUserKeyIngress(req, apiKeyUser.id, 'ask');
      return { userId: apiKeyUser.id, userName: apiKeyUser.name, role: apiKeyUser.role };
    }
  }
  const apiKey = req.headers['x-api-key'];
  if (apiKey) {
    const user = db.prepare('SELECT * FROM users WHERE api_key_hash = ?').get(hashApiKey(apiKey));
    if (user && user.active) {
      assertUserKeyIngress(req, user.id, 'ask');
      return { userId: user.id, userName: user.name, role: user.role };
    }
  }
  return null;
}

// Ask reads the app's code, and stored answers quote it: the app owner and
// platform admins only, past answers included.
function assertMayReadCode(user, app) {
  if (!app || !isAppOwnerOrPlatformAdmin({ id: user.userId, role: user.role }, app)) {
    throw new AppError("Only the app owner or a platform admin can use Ask Claude: it reads the app's code", 403, 'FORBIDDEN');
  }
}
const appBySlug = (slug) => getDb().prepare('SELECT * FROM apps WHERE slug = ?').get(slug);

// POST /api/ask/:appSlug — submit a question
router.post('/:appSlug', async (req, res) => {
  const user = resolveUser(req);
  if (!user) throw new AppError('Authentication required', 401, 'UNAUTHORIZED');

  const db = getDb();
  const app = db.prepare('SELECT * FROM apps WHERE slug = ?').get(req.params.appSlug);
  if (!app) throw new AppError('App not found', 404, 'NOT_FOUND');
  // A local-backed managed app has no github_url; its source is on this host.
  if (!app.github_url && !usesLocalRepo(app)) throw new AppError('App has no GitHub repository — Ask Claude requires source code access', 400, 'NO_REPO');

  // The answer quotes the app's source, so asking is for those who may read it.
  assertMayReadCode(user, app);

  // A dispatch needs exactly ONE credential and there are three sources:
  // the caller's own Claude subscription token, the app's uploaded
  // credentials.json, or the platform ANTHROPIC_API_KEY. This used to gate on
  // the platform key alone, which refused callers who had one of the other two.
  // Checked AFTER the access check so a caller with no access to the app
  // learns nothing about how the platform is credentialed.
  if (agentCredentialKind({ actingUserId: user.userId, appSlug: app.slug }) === 'none') {
    throw new AppError(NO_CREDENTIAL_MESSAGE, 503, 'NOT_CONFIGURED');
  }

  const { question, session_id } = req.body || {};
  if (!question?.trim()) throw new AppError('question is required', 400, 'VALIDATION');
  // Length only: a question can contain anything, including secrets.
  // resolveUser() returns { userId, ... }, not a users row: user.id was
  // undefined and every Ask row was written with no actor.
  logAudit(user.userId, app.id, 'ask', { question_chars: question.trim().length });

  let sessionId = session_id ? Number(session_id) : null;
  if (sessionId) {
    const s = db.prepare('SELECT id FROM ask_sessions WHERE id = ? AND user_id = ? AND app_slug = ?').get(sessionId, user.userId, app.slug);
    if (!s) sessionId = null;
  }
  if (!sessionId) {
    const { lastInsertRowid } = db.prepare('INSERT INTO ask_sessions (app_slug, user_id, title) VALUES (?, ?, ?)').run(app.slug, user.userId, question.trim().slice(0, 80));
    sessionId = lastInsertRowid;
  }

  db.prepare("INSERT INTO ask_messages (session_id, role, content) VALUES (?, 'user', ?)").run(sessionId, question.trim());
  db.prepare("UPDATE ask_sessions SET updated_at = datetime('now') WHERE id = ?").run(sessionId);

  const history = db.prepare("SELECT role, content FROM ask_messages WHERE session_id = ? ORDER BY id DESC LIMIT 20").all(sessionId).reverse().slice(0, -1);

  const ctxPath = join(resolve(process.env.DATA_DIR || './data'), 'apps', app.slug, 'agent-context.md'); // nosemgrep: path-join-resolve-traversal — slug is DB-validated
  const agentContext = existsSync(ctxPath) ? readFileSync(ctxPath, 'utf8') : '';

  const repoDir = join(resolve(process.env.DATA_DIR || './data'), 'apps', app.slug, 'production', 'current'); // nosemgrep: path-join-resolve-traversal — slug is DB-validated
  let contextDoc = null;
  try {
    if (existsSync(repoDir)) {
      const result = await ensureCodebaseContext(app.slug, repoDir);
      contextDoc = result.contextDoc || null;
    } else {
      const cached = getDb().prepare('SELECT context_doc FROM app_codebase_context WHERE app_slug = ?').get(app.slug);
      contextDoc = cached?.context_doc || null;
    }
  } catch (_) {}

  const jobId = randomBytes(16).toString('base64url');
  const jobState = { logs: [], clients: new Set(), done: false, answer: null, error: null, sessionId, tokens: 0, ownerUserId: user.userId };
  pendingJobs.set(jobId, jobState);

  runAskJob({ sessionId, app, question: question.trim(), history, agentContext, contextDoc,
    onTokens: (count) => {
      jobState.tokens = count;
      for (const c of jobState.clients) c.write(`data: ${JSON.stringify({ type: 'tokens', count })}\n\n`);
    },
    onLog: (line) => {
      jobState.logs.push(line);
      for (const c of jobState.clients) c.write(`data: ${JSON.stringify({ type: 'log', text: line })}\n\n`);
    },
  }).then(answer => {
    db.prepare("INSERT INTO ask_messages (session_id, role, content) VALUES (?, 'assistant', ?)").run(sessionId, answer);
    db.prepare("UPDATE ask_sessions SET updated_at = datetime('now') WHERE id = ?").run(sessionId);
    jobState.done = true; jobState.answer = answer;
    for (const c of jobState.clients) { c.write(`data: ${JSON.stringify({ type: 'done', answer, session_id: sessionId })}\n\n`); c.end(); }
    setTimeout(() => pendingJobs.delete(jobId), 120000).unref();

    if (app.github_url) {
      mirrorAsk(app, { question: question.trim(), answer, userName: user.userName, sessionId }).catch(() => {});
    }
  }).catch(err => {
    log.error(`Ask job ${jobId} failed: ${err.message}`);
    jobState.done = true; jobState.error = err.message;
    for (const c of jobState.clients) { c.write(`data: ${JSON.stringify({ type: 'error', message: err.message })}\n\n`); c.end(); }
    setTimeout(() => pendingJobs.delete(jobId), 120000).unref();
  });

  res.json({ session_id: sessionId, job_id: jobId });
});

// GET /api/ask/stream/:jobId — SSE stream
// Auth: EventSource cannot set headers, so accept ?token= query upgrade like
// /api/coder and /api/agents. Ownership check on top of unguessable jobId is
// defense in depth — see feedback memory "Opaque token handles".
router.get('/stream/:jobId', (req, res) => {
  if (req.query.token && !req.headers.authorization) req.headers.authorization = `Bearer ${req.query.token}`;
  const user = resolveUser(req);
  if (!user) return res.status(401).json({ error: 'Authentication required' });

  const jobId = String(req.params.jobId || '');
  if (!/^[A-Za-z0-9_-]{16,64}$/.test(jobId)) return res.status(400).json({ error: 'Invalid job id' });
  const job = pendingJobs.get(jobId);
  if (!job) return res.status(404).json({ error: 'Job not found or already completed' });
  if (job.ownerUserId !== user.userId && user.role !== 'platform_admin') {
    return res.status(403).json({ error: 'Forbidden' });
  }

  const asked = getDb().prepare('SELECT app_slug FROM ask_sessions WHERE id = ?').get(job.sessionId);
  assertMayReadCode(user, appBySlug(asked?.app_slug));

  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.setHeader('X-Accel-Buffering', 'no'); // disable nginx/Caddy proxy buffering

  // Send an immediate comment so the proxy sees bytes and doesn't time out the connection
  res.write(': connected\n\n');

  for (const line of job.logs) res.write(`data: ${JSON.stringify({ type: 'log', text: line })}\n\n`);
  if (job.tokens > 0) res.write(`data: ${JSON.stringify({ type: 'tokens', count: job.tokens })}\n\n`);

  if (job.done) {
    if (job.error) res.write(`data: ${JSON.stringify({ type: 'error', message: job.error })}\n\n`);
    else res.write(`data: ${JSON.stringify({ type: 'done', answer: job.answer, session_id: job.sessionId })}\n\n`);
    return res.end();
  }

  // Keepalive ping every 20s so proxies don't close the connection during long cold starts
  const keepalive = setInterval(() => { try { res.write(': ping\n\n'); } catch (_) {} }, 20000);

  job.clients.add(res);
  req.on('close', () => {
    clearInterval(keepalive);
    job.clients.delete(res);
  });
});

// GET /api/ask/sessions/:appSlug
router.get('/sessions/:appSlug', (req, res) => {
  const user = resolveUser(req);
  if (!user) throw new AppError('Authentication required', 401, 'UNAUTHORIZED');
  assertMayReadCode(user, appBySlug(req.params.appSlug));
  const sessions = getDb().prepare('SELECT id, title, created_at, updated_at FROM ask_sessions WHERE app_slug = ? AND user_id = ? ORDER BY updated_at DESC LIMIT 20').all(req.params.appSlug, user.userId);
  res.json({ sessions });
});

// GET /api/ask/session/:sessionId
router.get('/session/:sessionId', (req, res) => {
  const user = resolveUser(req);
  if (!user) throw new AppError('Authentication required', 401, 'UNAUTHORIZED');
  const db = getDb();
  const session = db.prepare('SELECT * FROM ask_sessions WHERE id = ?').get(parseInt(req.params.sessionId, 10));
  if (!session) throw new AppError('Session not found', 404, 'NOT_FOUND');
  if (session.user_id !== user.userId && user.role !== 'platform_admin') throw new AppError('Access denied', 403, 'FORBIDDEN');
  assertMayReadCode(user, appBySlug(session.app_slug));
  const messages = db.prepare('SELECT role, content, created_at FROM ask_messages WHERE session_id = ? ORDER BY id').all(session.id);
  res.json({ session, messages });
});

// GET /api/ask/jobs — active jobs + user's own requests (Bearer auth)
// Optional query: ?app_slug=xxx — if admin, also returns app_requests for that app
router.get('/jobs', (req, res) => {
  const user = resolveUser(req);
  if (!user) throw new AppError('Authentication required', 401, 'UNAUTHORIZED');
  const db = getDb();

  const my_requests = db.prepare(`
    SELECT er.id, er.app_slug, er.message, er.status, er.created_at,
           j.id as job_id, j.phase, j.status as job_status
    FROM enhancement_requests er
    LEFT JOIN enhancement_jobs j ON j.enhancement_id = er.id AND j.status IN ('queued', 'running')
    WHERE er.user_id = ?
    ORDER BY er.created_at DESC
    LIMIT 20
  `).all(user.userId);

  let active_jobs = [];
  let app_requests = [];

  // v2.3.3: app-scoped triage view is now visible to per-app owners as
  // well as global admins / platform_admins. Visibility rules:
  //   - global admin / platform_admin: see active_jobs across every app
  //     and (when ?app_slug=… is supplied) every request for that app
  //   - per-app owner: see active_jobs scoped to apps they own and (when
  //     ?app_slug=… matches one of those apps) every request for it
  //   - anyone else: my_requests only
  const isGlobalAdmin = user.role === 'platform_admin';
  const appSlug = req.query.app_slug;

  // Resolve owned-app slugs once. Cheap: indexed read, single user.
  const ownedSlugs = db.prepare(`
    SELECT a.slug
    FROM apps a
    JOIN app_user_roles aur ON aur.app_id = a.id AND aur.user_id = ?
    WHERE aur.app_role = 'owner'
  `).all(user.userId).map(r => r.slug);
  const ownsCurrentApp = !!(appSlug && ownedSlugs.includes(appSlug));

  if (isGlobalAdmin) {
    active_jobs = db.prepare(`
      SELECT j.id, j.phase, j.status, j.created_at,
             er.message as enhancement_message, er.app_slug, er.user_name
      FROM enhancement_jobs j
      JOIN enhancement_requests er ON er.id = j.enhancement_id
      WHERE j.status IN ('queued', 'running')
      ORDER BY j.id DESC
      LIMIT 30
    `).all();
  } else if (ownedSlugs.length > 0) {
    // Owners see active jobs only for apps they own. The IN-list is
    // bound positionally; cap at 30 owned-app slugs to avoid blowing the
    // SQLite parameter limit.
    const slugList = ownedSlugs.slice(0, 30);
    const placeholders = slugList.map(() => '?').join(',');
    active_jobs = db.prepare(`
      SELECT j.id, j.phase, j.status, j.created_at,
             er.message as enhancement_message, er.app_slug, er.user_name
      FROM enhancement_jobs j
      JOIN enhancement_requests er ON er.id = j.enhancement_id
      WHERE j.status IN ('queued', 'running') AND er.app_slug IN (${placeholders})
      ORDER BY j.id DESC
      LIMIT 30
    `).all(...slugList);
  }

  if (appSlug && (isGlobalAdmin || ownsCurrentApp)) {
    app_requests = db.prepare(`
      SELECT er.id, er.app_slug, er.user_name, er.message, er.status, er.created_at,
             j.id as latest_job_id, j.phase, j.status as job_status
      FROM enhancement_requests er
      LEFT JOIN enhancement_jobs j ON j.id = (
        SELECT id FROM enhancement_jobs WHERE enhancement_id = er.id ORDER BY id DESC LIMIT 1
      )
      WHERE er.app_slug = ?
      ORDER BY er.created_at DESC
      LIMIT 50
    `).all(appSlug);
  }

  res.json({ active_jobs, my_requests, app_requests });
});

// GET /api/ask/active/:appSlug — is any coder container live for this app?
// Returns true when an Ask session container OR an AppStudio coding job is running.
router.get('/active/:appSlug', (req, res) => {
  // v2.27.0 SECURITY: this had no authentication at all, so an anonymous
  // caller could probe whether an app slug exists and whether work is running
  // on it. Require a user, then confirm they may see this app — matching the
  // POST /:appSlug handler above.
  const user = resolveUser(req);
  if (!user) throw new AppError('Authentication required', 401, 'UNAUTHORIZED');
  const slug = req.params.appSlug;
  const db0 = getDb();
  const appRow = db0.prepare('SELECT id FROM apps WHERE slug = ?').get(slug);
  if (!appRow) throw new AppError('App not found', 404, 'NOT_FOUND');
  if (user.role !== 'platform_admin') {
    const access = db0.prepare('SELECT 1 FROM app_users WHERE app_id = ? AND user_id = ?').get(appRow.id, user.userId);
    if (!access) throw new AppError('Access denied', 403, 'FORBIDDEN');
  }
  const askActive = hasActiveContainer(slug);
  if (askActive) return res.json({ active: true });

  const db = getDb();
  const job = db.prepare(`
    SELECT j.id FROM enhancement_jobs j
    JOIN enhancement_requests er ON er.id = j.enhancement_id
    WHERE er.app_slug = ? AND j.phase = 'code' AND j.status IN ('queued', 'running')
    LIMIT 1
  `).get(slug);
  res.json({ active: !!job });
});

export default router;
