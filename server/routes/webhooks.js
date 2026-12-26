import { Router } from 'express';
import { userHasAppPermission, isAppOwnerOrPlatformAdmin } from '../services/permissions.js';
import crypto from 'crypto';
import { getDb } from '../db.js';
import { decrypt } from '../services/encryption.js';
import { requireAuth, requireAppUser, requireAppAccess } from '../middleware/auth.js';
import { auditMiddleware, logAudit } from '../middleware/audit.js';
import { requireStepUp } from '../services/stepUp.js';
import { rotateAppWebhookSecret } from '../services/webhookSecretRotation.js';
import { AppError } from '../utils/errors.js';
import log from '../utils/logger.js';
import { isFipsKeyLengthError, shortKeyForFipsError } from '../services/hmacKeys.js';
import { evaluatePush, recordDelivery, triggerAutoDeploys } from '../services/deployTrigger.js';
import { usesLocalRepo, localBranchHeadSha } from '../services/managedRepo.js';
import { resolveGitHubCredential, getInstallation } from '../services/githubCredential.js';
import { handlePullRequestEvent } from '../services/previews/index.js';

function parseGithubUrl(url) {
  const m = url.match(/github\.com[/:]([^/]+)\/([^/]+?)(?:\.git)?(?:\/.*)?$/);
  return m ? { owner: m[1], repo: m[2] } : null;
}

function getBaseUrl() {
  const craneDomain = process.env.CRANE_DOMAIN;
  return craneDomain
    ? `https://${craneDomain}`
    : (process.env.BASE_URL || `http://localhost:${process.env.PORT || 5001}`);
}

const router = Router();

// Per-token rate limiter: max 30 requests per 5 minutes
const _webhookAttempts = new Map();
function checkWebhookRateLimit(token) {
  const now = Date.now();
  const rec = _webhookAttempts.get(token);
  if (!rec || now > rec.resetAt) {
    _webhookAttempts.set(token, { count: 1, resetAt: now + 300_000 });
    return true;
  }
  if (rec.count >= 30) return false;
  rec.count++;
  return true;
}

/**
 * POST /api/webhooks/:token - GitHub webhook receiver (public, HMAC verified)
 */
router.post('/:token', async (req, res) => {
  const db = getDb();
  const config = db.prepare(`
    SELECT wc.*, a.id as app_id, a.slug, a.name as app_name, a.branch as app_branch
    FROM webhook_configs wc
    JOIN apps a ON a.id = wc.app_id
    WHERE wc.token = ?
  `).get(req.params.token);

  if (!config) {
    return res.status(404).json({ error: 'Unknown webhook token' });
  }

  if (!checkWebhookRateLimit(req.params.token)) {
    return res.status(429).json({ error: 'Too many webhook requests. Retry after 5 minutes.' });
  }

  // Capture request metadata once — used in delivery log at every exit point
  const deliveryId = req.headers['x-github-delivery'] || null;
  const event = req.headers['x-github-event'] || null;
  const body = JSON.stringify(req.body);
  const payloadHash = crypto.createHash('sha256').update(body).digest('hex').slice(0, 16);

  // Log every inbound request to webhook_deliveries (before any processing).
  // One row per triggered deployment; one row for every rejection/skip.
  // Retain last 100 rows per app to keep diagnostic data without unbounded growth.
  function logDelivery({ sigValid, actionTaken, branch = null, commitSha = null, deployId = null }) {
    recordDelivery({
      appId: config.app_id, event, deliveryId, payloadHash,
      sigValid, actionTaken, branch, commitSha, deployId,
    });
  }

  // Verify GitHub HMAC signature — REQUIRED (anyone with the token could fire
  // deploys otherwise, and the token is returned in API responses).
  const signature = req.headers['x-hub-signature-256'];
  if (!signature) {
    logDelivery({ sigValid: false, actionTaken: 'sig_invalid' });
    return res.status(401).json({ error: 'Missing X-Hub-Signature-256 header' });
  }
  let expected;
  try {
    expected = 'sha256=' + crypto.createHmac('sha256', config.secret).update(body).digest('hex');
  } catch (e) {
    if (!isFipsKeyLengthError(e)) throw e;
    const err = shortKeyForFipsError(`webhook secret of app ${config.slug}`,
      'rotate it: open the app\'s GitHub settings (or Settings -> Cryptography, which lists every short key) and press "Rotate secret"; it stores a new 32-byte secret and updates the repository webhook on GitHub, or shows the new secret to set there.');
    log.warn(`[webhook] ${config.slug}: ${err.code}: delivery refused, the stored webhook secret is too short for the FIPS provider`);
    logDelivery({ sigValid: false, actionTaken: 'secret_too_short_for_fips' });
    return res.status(err.status).json({ error: err.message, code: err.code, fix: err.fix });
  }
  const sigBuf = Buffer.from(signature);
  const expBuf = Buffer.from(expected);
  // timingSafeEqual throws on length mismatch — guard first
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    logDelivery({ sigValid: false, actionTaken: 'sig_invalid' });
    return res.status(401).json({ error: 'Invalid signature' });
  }

  if (event === 'pull_request') {
    const app = getDb().prepare('SELECT * FROM apps WHERE id = ?').get(config.app_id);
    const action = await handlePullRequestEvent(app, req.body);
    logDelivery({ sigValid: true, actionTaken: action });
    return res.json({ message: `Pull request event: ${action}` });
  }

  if (event !== 'push') {
    logDelivery({ sigValid: true, actionTaken: 'skipped_event' });
    return res.json({ message: `Ignored event: ${event}` });
  }

  // Check branch filter
  const ref = req.body?.ref || '';
  const branch = ref.replace('refs/heads/', '');
  const commitSha = req.body?.after?.slice(0, 8) || null;
  const gate = evaluatePush(config, branch);

  if (gate.action === 'skipped_branch') {
    logDelivery({ sigValid: true, actionTaken: 'skipped_branch', branch, commitSha });
    return res.json({ message: `Ignored push to branch ${branch} (filter: ${gate.filterBranch})` });
  }

  if (gate.action === 'skipped_no_auto') {
    logDelivery({ sigValid: true, actionTaken: 'skipped_no_auto', branch, commitSha });
    return res.json({ message: `Webhook received for ${config.slug} but no auto-deploy configured` });
  }

  // Trigger deploys — one delivery log row per environment triggered
  // (services/deployTrigger.js; a push to a local managed repo runs the same code).
  const triggered = (await triggerAutoDeploys({
    config, branch, commitSha,
    commitMessage: req.body?.head_commit?.message?.slice(0, 200),
    logDelivery: (d) => logDelivery({ sigValid: true, ...d }),
  })).map((t) => t.env);

  res.json({ message: `Webhook processed for ${config.slug}`, triggered });
});

/**
 * GET /api/apps/:slug/webhook - Get webhook config
 */
router.get('/:slug/webhook', requireAuth, requireAppAccess, (req, res) => {
  const db = getDb();
  const config = db.prepare(
    'SELECT token, auto_deploy_sandbox, auto_deploy_prod, branch_filter FROM webhook_configs WHERE app_id = ?'
  ).get(req.appRow.id);

  if (!config) throw new AppError('Webhook not configured', 404, 'NOT_FOUND');

  res.json({
    webhook_url: `${getBaseUrl()}/api/webhooks/${config.token}`,
    auto_deploy_sandbox: !!config.auto_deploy_sandbox,
    auto_deploy_prod: !!config.auto_deploy_prod,
    branch_filter: config.branch_filter,
  });
});

/**
 * PUT /api/apps/:slug/webhook - Update webhook config
 */
router.put('/:slug/webhook', requireAuth, requireAppUser, auditMiddleware('webhook-config'), (req, res) => {
  const { auto_deploy_sandbox, auto_deploy_prod, branch_filter } = req.body;
  const db = getDb();
  // Security audit 2026-10-06, H3: automatic production deploys are deploys to
  // production on every push, so turning them ON, or choosing which branch
  // they follow while they are on, needs deploy.production. Turning them off,
  // echoing the current value and the sandbox switch need nothing more.
  {
    const cur = db.prepare('SELECT auto_deploy_prod, branch_filter FROM webhook_configs WHERE app_id = ?').get(req.appRow.id) || {};
    const prodOnAfter = auto_deploy_prod !== undefined ? !!auto_deploy_prod : !!cur.auto_deploy_prod;
    const enablingProd = auto_deploy_prod !== undefined && !!auto_deploy_prod && !cur.auto_deploy_prod;
    const retargeting = branch_filter !== undefined && (branch_filter || null) !== (cur.branch_filter || null) && prodOnAfter;
    if ((enablingProd || retargeting) && !userHasAppPermission(req.user, req.appRow, 'deploy.production')) {
      throw new AppError('Automatic production deploys (and which branch they follow) need the deploy.production permission on this app', 403, 'FORBIDDEN');
    }
  }

  const updates = [];
  const values = [];

  if (auto_deploy_sandbox !== undefined) { updates.push('auto_deploy_sandbox = ?'); values.push(auto_deploy_sandbox ? 1 : 0); }
  if (auto_deploy_prod !== undefined) { updates.push('auto_deploy_prod = ?'); values.push(auto_deploy_prod ? 1 : 0); }
  if (branch_filter !== undefined) { updates.push('branch_filter = ?'); values.push(branch_filter); }

  if (updates.length > 0) {
    db.prepare(`UPDATE webhook_configs SET ${updates.join(', ')} WHERE app_id = ?`)
      .run(...values, req.appRow.id);
  }

  const config = db.prepare('SELECT * FROM webhook_configs WHERE app_id = ?').get(req.appRow.id);

  res.json({
    webhook_url: `${getBaseUrl()}/api/webhooks/${config.token}`,
    auto_deploy_sandbox: !!config.auto_deploy_sandbox,
    auto_deploy_prod: !!config.auto_deploy_prod,
    branch_filter: config.branch_filter,
    message: 'Webhook config updated',
  });
});

/**
 * POST /api/apps/:slug/webhook/rotate-secret - Replace the webhook secret
 *
 * The app's owner or a platform admin, from a dashboard session
 * with a recent sign-in. GitHub's copy is updated first when AppCrane manages
 * the hook; otherwise the new secret is returned once to set there by hand.
 */
function requireWebhookOwner(req, res, next) {
  if (!isAppOwnerOrPlatformAdmin(req.user, req.appRow)) {
    return next(new AppError('Rotating the webhook secret needs the app owner or a platform admin', 403, 'FORBIDDEN'));
  }
  next();
}

function requireDashboardSession(req, res, next) {
  if (req.auth_kind !== 'session') {
    return next(new AppError('The webhook secret is rotated only from a signed-in dashboard session, not with an API key, MCP key or agent.', 403, 'SESSION_REQUIRED'));
  }
  next();
}

router.post('/:slug/webhook/rotate-secret', requireAuth, requireAppAccess, requireWebhookOwner, requireDashboardSession, requireStepUp('rotate_webhook_secret'), async (req, res, next) => {
  const manual = req.body?.manual === true;
  let result;
  try {
    result = await rotateAppWebhookSecret(req.appRow, { manual });
  } catch (e) {
    if (e.code === 'GITHUB_HOOK_UPDATE_FAILED') logAudit(req.user.id, req.appRow.id, 'webhook-secret-rotate-failed', { slug: req.appRow.slug, error: e.code });
    return next(e);
  }
  logAudit(req.user.id, req.appRow.id, 'webhook-secret-rotate', { slug: req.appRow.slug, github: result.github, ...(result.hook_id && { hook_id: result.hook_id }), manual });
  log.info(`[webhook] ${req.appRow.slug}: webhook secret rotated by user ${req.user.id} (github: ${result.github})`);
  res.json({ rotated: true, ...result });
});

/**
 * GET /api/apps/:slug/webhook/deliveries - Recent webhook delivery log
 */
router.get('/:slug/webhook/deliveries', requireAuth, requireAppAccess, (req, res) => {
  const db = getDb();
  const rows = db.prepare(`
    SELECT id, received_at, event, delivery_id, branch, commit_hash,
           sig_valid, action_taken, deploy_id
    FROM webhook_deliveries WHERE app_id = ? ORDER BY id DESC LIMIT 100
  `).all(req.appRow.id);
  res.json({ deliveries: rows });
});

/**
 * GET /api/apps/:slug/updates - Check GitHub for newer commits vs what's deployed
 */
router.get('/:slug/updates', requireAuth, requireAppAccess, async (req, res) => {
  const app = req.appRow;

  // A managed app whose repository is on this host has no GitHub URL; its
  // "latest" is the branch tip of the local repo. Same response shape, so the
  // dashboard's update banner and its Deploy Now (a normal deploy, which
  // clones that repo) need no change. An unknown repo_backend marker is
  // reported, not guessed at.
  let localRepo;
  try { localRepo = usesLocalRepo(app); } catch (e) { return res.json({ available: false, reason: e.message }); }
  if (localRepo) {
    try {
      const latestSha = await localBranchHeadSha(app, app.branch || 'main');
      const cmp = compareDeployments(app.id, latestSha);
      return res.json({
        available: cmp.available,
        latest_sha: latestSha.slice(0, 8),
        latest_message: null,
        latest_date: null,
        production: cmp.production,
        sandbox: cmp.sandbox,
      });
    } catch (e) {
      return res.json({ available: false, reason: e.message });
    }
  }

  if (!app.github_url) return res.json({ available: false, not_applicable: true, reason: 'No GitHub URL configured' });

  const parsed = parseGithubUrl(app.github_url);
  if (!parsed) return res.json({ available: false, not_applicable: true, reason: 'Could not parse GitHub URL' });
  const { owner, repo } = parsed;
  const branch = app.branch || 'main';

  // v2.75.0: the one credential resolver — a GitHub App installation token
  // when this app has an installation attached, the stored PAT otherwise. A
  // failure on the installation path is reported as the reason; it is never
  // retried with the PAT.
  let token = null;
  let scheme = 'token';
  try {
    const cred = await resolveGitHubCredential(app);
    token = cred.token;
    if (cred.source === 'installation') scheme = 'Bearer';
  } catch (e) {
    return res.json({ available: false, reason: e.message });
  }

  try {
    const headers = { Accept: 'application/vnd.github.v3+json', 'User-Agent': 'AppCrane' };
    if (token) headers.Authorization = `${scheme} ${token}`;

    const r = await fetch(`https://api.github.com/repos/${owner}/${repo}/commits/${branch}`, { headers });
    if (!r.ok) {
      const body = await r.json().catch(() => ({}));
      return res.json({ available: false, reason: `GitHub ${r.status}: ${body.message || ''}` });
    }
    const data = await r.json();
    const latestSha = data.sha;
    const latestMessage = data.commit?.message?.split('\n')[0] || '';
    const latestDate = data.commit?.committer?.date || null;

    const cmp = compareDeployments(app.id, latestSha);

    res.json({
      available: cmp.available,
      latest_sha: latestSha.slice(0, 8),
      latest_message: latestMessage,
      latest_date: latestDate,
      production: cmp.production,
      sandbox:    cmp.sandbox,
    });
  } catch (e) {
    res.json({ available: false, reason: e.message });
  }
});

/**
 * The deployed-vs-latest comparison /updates reports, for any source of
 * `latestSha` (a full 40-hex commit).
 */
function compareDeployments(appId, latestSha) {
  const db = getDb();
  // Get most recent live deployment; fall back to any completed deployment
  // in case status never reached 'live' (e.g. first deploy still in progress).
  const latestDeploy = (env) =>
    db.prepare(
      "SELECT commit_hash FROM deployments WHERE app_id = ? AND env = ? AND status = 'live' ORDER BY id DESC LIMIT 1"
    ).get(appId, env)
    || db.prepare(
      "SELECT commit_hash FROM deployments WHERE app_id = ? AND env = ? ORDER BY id DESC LIMIT 1"
    ).get(appId, env);

  const prod = latestDeploy('production');
  const sand = latestDeploy('sandbox');

  // Returns true when sha is unknown/missing (can't confirm up-to-date → assume update available)
  // or when the stored hash genuinely differs from the latest SHA.
  const differs = (sha) => {
    if (!sha || sha === 'unknown') return true;
    return !latestSha.startsWith(sha) && !sha.startsWith(latestSha.slice(0, sha.length));
  };

  // Only report "up to date" when at least one env has a known hash AND it matches.
  const prodDiffers = prod ? differs(prod.commit_hash) : null;
  const sandDiffers = sand ? differs(sand.commit_hash) : null;
  return {
    available: !!(prodDiffers || sandDiffers),
    production: { deployed_sha: prod?.commit_hash || null, update_available: prodDiffers },
    sandbox:    { deployed_sha: sand?.commit_hash || null, update_available: sandDiffers },
  };
}

/**
 * POST /api/apps/:slug/webhook/register-github - Register AppCrane webhook on the GitHub repo
 */
router.post('/:slug/webhook/register-github', requireAuth, requireAppAccess, async (req, res) => {
  const app = req.appRow;

  if (!app.github_url) return res.status(400).json({ error: 'No GitHub URL configured for this app' });

  const parsed = parseGithubUrl(app.github_url);
  if (!parsed) return res.status(400).json({ error: 'Could not parse GitHub URL' });
  const { owner, repo } = parsed;

  // v2.75.0: registering a webhook is a WRITE (GitHub lists POST
  // /repos/{owner}/{repo}/hooks under "Repository permissions for Webhooks" at
  // write). The App this instance registers asks for read-only Contents,
  // Metadata and Pull requests and nothing else, so it cannot do this — and
  // quietly using the PAT instead would be the silent fallback this feature
  // exists to remove. Say so instead.
  if (getInstallation(app.id)) {
    return res.status(400).json({
      error: 'This app authenticates with the instance GitHub App, which is read-only (contents, metadata, pull requests). '
        + 'It cannot create a repository webhook. Add the payload URL and secret to the repository\'s webhook settings on GitHub by hand, '
        + 'or detach the GitHub App installation for this app to use a personal access token.',
    });
  }

  if (!app.github_token_encrypted) {
    return res.status(400).json({ error: `No GitHub token. Add via: PUT /api/apps/${app.slug} {"github_token":"ghp_..."}` });
  }

  let token;
  try { token = decrypt(app.github_token_encrypted); }
  catch (e) { return res.status(500).json({ error: 'Failed to decrypt GitHub token' }); }

  const db = getDb();
  const webhookConfig = db.prepare('SELECT * FROM webhook_configs WHERE app_id = ?').get(app.id);
  if (!webhookConfig) return res.status(404).json({ error: 'Webhook config not found' });

  const craneDomain = process.env.CRANE_DOMAIN;
  const baseUrl = craneDomain ? `https://${craneDomain}` : (process.env.BASE_URL || `http://localhost:${process.env.PORT || 5001}`);
  const webhookUrl = `${baseUrl}/api/webhooks/${webhookConfig.token}`;

  try {
    const r = await fetch(`https://api.github.com/repos/${owner}/${repo}/hooks`, {
      method: 'POST',
      headers: {
        Accept: 'application/vnd.github.v3+json',
        Authorization: `token ${token}`,
        'User-Agent': 'AppCrane',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        name: 'web',
        active: true,
        events: ['push', 'pull_request'],
        config: { url: webhookUrl, content_type: 'json', secret: webhookConfig.secret, insecure_ssl: '0' },
      }),
    });

    const data = await r.json();
    if (!r.ok) {
      const alreadyExists = r.status === 422 && data.errors?.some(e => /already exist/i.test(e.message));
      if (alreadyExists) return res.json({ success: true, message: 'Webhook already registered on GitHub', webhook_url: webhookUrl });
      return res.status(r.status).json({ error: data.message || 'GitHub API error' });
    }

    log.info(`GitHub webhook registered for ${app.slug} (hook id ${data.id})`);
    res.json({ success: true, message: 'Webhook registered on GitHub', webhook_url: webhookUrl, github_hook_id: data.id });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

export default router;
