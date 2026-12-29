// App previews: every pull request or branch at its own URL.
//
// A preview is a hidden child app (app_previews, migration 356). AppCrane checks
// the branch out itself and hands deployApp a finished release directory, the way
// an uploaded bundle arrives, so the child has no repository, no token and no
// webhook of its own, and nothing but this file ever puts code in it.
//
//   - sandbox only: deployApp refuses production for a preview.
//   - who may open it: the app's own roles, mirrored by triggers.
//   - pull requests from forks never run: anyone on GitHub can open one.
//   - the app's sandbox variables are given to it only when the owner said so.
//   - one build at a time, across all apps, so ten pushes do not take the host.
import crypto from 'crypto';
import { mkdirSync, rmSync } from 'fs';
import { join, resolve } from 'path';
import { getDb } from '../../db.js';
import { AppError } from '../../utils/errors.js';
import { logAudit } from '../../middleware/audit.js';
import log from '../../utils/logger.js';
import { usesLocalRepo } from '../managedRepo.js';
import { parseGithubRepo, resolveGitHubCredential } from '../githubCredential.js';
import { getNextSlot, getPortsForSlot } from '../portAllocator.js';
import { appUrl } from '../appOrigin.js';
import { slugRefusal, slugTakenRefusal } from '../../utils/slugPolicy.js';
import { dashboardBaseUrl } from '../vulnRequests.js';
import { markKeptUpload } from '../uploadConversion.js';
import { DEFAULT_IMAGE_RETENTION } from '../imageRetention.js';
import { getPreviewSettings, previewOf, previewsOfParent, savePreviewSettings, validBranch, validSha } from './store.js';
import { commentErrorText, githubBranchSha, upsertPrComment } from './github.js';

const IDLE_MINUTES = 60;
const SWEEP_MS = 15 * 60_000;
// Their pull requests would fill every slot with dependency bumps, and running a
// new dependency on arrival is what a cooldown is for. Still previewable by hand.
const SKIP_AUTHORS = new Set(['dependabot[bot]', 'renovate[bot]']);

let deps = {};
export function _setPreviewDepsForTests(d) { deps = d || {}; }

const dataDir = () => resolve(process.env.DATA_DIR || './data');
const deployBranch = (app) => app.branch || 'main';
const getApp = (id) => getDb().prepare('SELECT * FROM apps WHERE id = ?').get(id);
const setPreview = (appId, fields) => {
  const keys = Object.keys(fields);
  return getDb().prepare(`UPDATE app_previews SET ${keys.map((k) => `${k} = ?`).join(', ')} WHERE app_id = ?`).run(...keys.map((k) => fields[k]), appId).changes;
};

/** Why this app cannot have previews, or null. */
export function previewsUnsupported(app) {
  if (previewOf(app.id)) return 'This is itself a preview.';
  let local = false;
  try { local = usesLocalRepo(app); } catch (e) { return e.message; }
  if (local || (app.source_type === 'github' && parseGithubRepo(app.github_url))) return null;
  return 'Previews need an app built from a Git repository (GitHub or hosted by AppCrane). This app has no branches to preview.';
}

function childSlug(db, parent, { prNumber, branch }) {
  const word = branch.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 12).replace(/-+$/, '');
  const tail = prNumber ? `pr-${prNumber}` : `br-${word || 'x'}`;
  // `<slug>-sandbox` has to fit one DNS label (63) when apps have their own hosts.
  const base = `${parent.slug.slice(0, 30).replace(/-+$/, '')}-${tail}`;
  const ok = (s) => !slugRefusal(s, { role: 'platform_admin' }) && !slugTakenRefusal(db, s);
  if (ok(base)) return base;
  for (let i = 0; i < 20; i++) {
    const hex = crypto.randomBytes(3).toString('hex');
    const s = i < 10 ? `${base}-${hex}` : `${parent.slug.slice(0, 30).replace(/-+$/, '')}-${prNumber ? 'pr' : 'br'}-${hex}`;
    if (ok(s)) return s;
  }
  throw new Error(`no free slug for a preview of ${parent.slug}`);
}

/** The app's own limits on what its containers may do, copied so a preview is never less confined. */
function copyGuards(db, parentId, childId) {
  const copy = (table, cols, where = '') => db.prepare(`INSERT OR REPLACE INTO ${table} (app_id, ${cols}) SELECT ?, ${cols} FROM ${table} WHERE app_id = ? ${where}`).run(childId, parentId);
  copy('app_egress', 'enforced, updated_by, updated_at');
  copy('app_container_runtime', 'runtime, reason, updated_by, updated_at');
  copy('app_access_rules', 'env, source, rules_json, updated_by, updated_at', "AND env = 'sandbox' AND source = 'dashboard'");
  copy('app_usage_settings', 'aggregates_only, updated_at, updated_by');
}

/** The preview has exactly its app's people. The triggers keep it so; this starts it off, and mends it on each deploy. */
function syncRoles(db, parentId, childId) {
  db.transaction(() => {
    db.prepare('DELETE FROM app_user_roles WHERE app_id = ? AND user_id NOT IN (SELECT user_id FROM app_user_roles WHERE app_id = ?)').run(childId, parentId);
    db.prepare(`INSERT INTO app_user_roles (app_id, user_id, app_role) SELECT ?, user_id, app_role FROM app_user_roles WHERE app_id = ?
      ON CONFLICT(app_id, user_id) DO UPDATE SET app_role = excluded.app_role WHERE app_role <> excluded.app_role`).run(childId, parentId);
  })();
}

function insertChild(parent, p) {
  const db = getDb();
  return db.transaction(() => {
    const slug = childSlug(db, parent, p);
    const label = p.prNumber ? `PR #${p.prNumber}` : p.branch;
    // Not a new app for the licence or a person's quota: it is a copy of one that
    // is already counted, and max_active bounds how many there are.
    const id = Number(db.prepare(`
      INSERT INTO apps (name, slug, slot, source_type, branch, resource_limits, created_by, container_port, health_path, visibility, description, image_retention)
      VALUES (?, ?, ?, 'upload', ?, ?, ?, ?, ?, 'private', ?, ?)
    `).run(`${parent.name} (${label})`.slice(0, 120), slug, getNextSlot(db), p.branch, parent.resource_limits, parent.created_by,
      parent.container_port, parent.health_path, `Preview of ${parent.name}`, DEFAULT_IMAGE_RETENTION).lastInsertRowid);
    markKeptUpload(db, { id, slug });
    db.prepare("INSERT INTO health_configs (app_id, env) VALUES (?, 'sandbox')").run(id);
    db.prepare("INSERT INTO health_state (app_id, env) VALUES (?, 'sandbox')").run(id);
    db.prepare(`INSERT INTO app_previews (app_id, parent_id, branch, source, pr_number, pr_title, pr_url, pr_author, wanted_sha, created_by)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(id, parent.id, p.branch, p.source, p.prNumber ?? null, p.prTitle ?? null, p.prUrl ?? null, p.prAuthor ?? null, p.sha, p.userId ?? null);
    copyGuards(db, parent.id, id);
    db.prepare("INSERT INTO app_sleep_policy (app_id, sandbox_idle_minutes, updated_at) VALUES (?, ?, datetime('now'))").run(id, IDLE_MINUTES);
    syncRoles(db, parent.id, id);
    return id;
  })();
}

/**
 * Make sure `branch` has a preview at `sha`. Returns { action, app_id? } where
 * action is created | updated | unchanged | limit | skipped | closing.
 */
export function ensurePreview(parent, p) {
  const db = getDb();
  if (!validBranch(p.branch) || !validSha(p.sha)) return { action: 'skipped', reason: 'unreadable branch or commit' };
  if (p.branch === deployBranch(parent)) return { action: 'skipped', reason: 'this is the branch sandbox already runs' };
  const row = db.prepare('SELECT * FROM app_previews WHERE parent_id = ? AND branch = ?').get(parent.id, p.branch);
  if (row) {
    if (row.status === 'closing') return { action: 'closing', app_id: row.app_id };
    const pr = p.prNumber ? { pr_number: p.prNumber, pr_title: p.prTitle ?? null, pr_url: p.prUrl ?? null, pr_author: p.prAuthor ?? null } : {};
    if (row.wanted_sha === p.sha && !p.force) {
      if (Object.keys(pr).some((k) => pr[k] !== row[k])) setPreview(row.app_id, pr);
      return { action: 'unchanged', app_id: row.app_id };
    }
    // A build in progress finishes first; the pump sees the newer commit after it.
    setPreview(row.app_id, { ...pr, wanted_sha: p.sha, last_push_at: sqlNow(db), ...(row.status !== 'building' && { status: 'queued', error: null }) });
    startPump();
    return { action: 'updated', app_id: row.app_id };
  }
  const skip = db.prepare('SELECT * FROM app_preview_skips WHERE parent_id = ? AND branch = ?').get(parent.id, p.branch);
  if (skip && skip.reason !== 'limit' && skip.sha === p.sha && !p.force) return { action: 'skipped', reason: `its preview was ${skip.reason}` };
  const { max_active } = getPreviewSettings(parent.id, db);
  if (db.prepare('SELECT COUNT(*) AS n FROM app_previews WHERE parent_id = ?').get(parent.id).n >= max_active) {
    recordSkip(db, parent.id, p.branch, p.sha, 'limit');
    return { action: 'limit' };
  }
  db.prepare('DELETE FROM app_preview_skips WHERE parent_id = ? AND branch = ?').run(parent.id, p.branch);
  const id = insertChild(parent, p);
  logAudit(p.userId ?? null, parent.id, 'preview-create', { branch: p.branch, pr: p.prNumber ?? null, commit: p.sha.slice(0, 12), source: p.source, preview: getApp(id).slug });
  startPump();
  return { action: 'created', app_id: id };
}

const sqlNow = (db) => db.prepare("SELECT datetime('now') AS t").get().t;
function recordSkip(db, parentId, branch, sha, reason) {
  db.prepare(`INSERT INTO app_preview_skips (parent_id, branch, sha, reason) VALUES (?, ?, ?, ?)
    ON CONFLICT(parent_id, branch) DO UPDATE SET sha = excluded.sha, reason = excluded.reason, created_at = datetime('now')`).run(parentId, branch, sha, reason);
}

/**
 * Pull requests as GitHub describes them (the poller's list, or one from a
 * webhook). Open ones get a preview, closed ones lose it.
 */
export async function syncPullRequests(parent, prs) {
  if (!getPreviewSettings(parent.id).enabled || previewsUnsupported(parent)) return [];
  const repo = parseGithubRepo(parent.github_url)?.fullName.toLowerCase();
  if (!repo) return [];
  const out = [];
  // Closed first, so a merged pull request's slot is free for an open one.
  const list = (Array.isArray(prs) ? prs : []).filter((x) => Number.isInteger(x?.number));
  for (const pr of [...list].sort((a, b) => (a.state === 'open') - (b.state === 'open'))) {
    if (pr.state !== 'open') {
      const row = getDb().prepare('SELECT * FROM app_previews WHERE parent_id = ? AND pr_number = ?').get(parent.id, pr.number);
      if (row) out.push({ pr: pr.number, action: await closePreview(row, { why: pr.merged_at ? 'merged' : 'closed' }) });
      else getDb().prepare("DELETE FROM app_preview_skips WHERE parent_id = ? AND branch = ? AND reason = 'limit' AND sha = ?").run(parent.id, String(pr.head?.ref ?? ''), String(pr.head?.sha ?? ''));
      continue;
    }
    if (String(pr.head?.repo?.full_name || '').toLowerCase() !== repo) { out.push({ pr: pr.number, action: 'fork' }); continue; }
    if (SKIP_AUTHORS.has(pr.user?.login)) { out.push({ pr: pr.number, action: 'dependency_bot' }); continue; }
    out.push({ pr: pr.number, ...ensurePreview(parent, {
      branch: pr.head.ref, sha: pr.head.sha, source: 'pull_request', prNumber: pr.number,
      prTitle: String(pr.title || '').slice(0, 200),
      prUrl: /^https:\/\//.test(pr.html_url || '') ? pr.html_url : null, prAuthor: String(pr.user?.login || '').slice(0, 60),
    }) });
  }
  return out;
}

/** A pull_request delivery whose signature the caller has checked. */
export async function handlePullRequestEvent(parent, payload) {
  const repo = parseGithubRepo(parent.github_url)?.fullName.toLowerCase();
  if (!repo || String(payload?.repository?.full_name || '').toLowerCase() !== repo) return 'skipped_repo_mismatch';
  if (!getPreviewSettings(parent.id).enabled) return 'skipped_previews_off';
  if (!['opened', 'reopened', 'synchronize', 'edited', 'closed'].includes(payload.action)) return 'skipped_event';
  if (payload.action === 'reopened') getDb().prepare('DELETE FROM app_preview_skips WHERE parent_id = ? AND branch = ?').run(parent.id, String(payload.pull_request?.head?.ref ?? ''));
  const [r] = await syncPullRequests(parent, [payload.pull_request]);
  return `preview_${r?.action || 'none'}`;
}

/** A branch of a repository AppCrane hosts moved. Never throws: the push has landed. */
export async function onLocalBranchPush(parent, { branch, sha, userId = null }) {
  try {
    if (!getPreviewSettings(parent.id).enabled || !usesLocalRepo(parent)) return null;
    if (branch === 'agent' || String(branch).startsWith('agent/')) return null; // coder sessions' private branches
    if (branch !== deployBranch(parent) && await branchMerged(parent, sha)) return null;
    return ensurePreview(parent, { branch, sha, source: 'branch', userId });
  } catch (e) {
    log.warn(`[previews] ${parent.slug}: push to ${branch} not previewed: ${e.message}`);
    return null;
  }
}

async function branchMerged(parent, sha) {
  const { gitReadCapped } = await import('../localGit.js');
  const r = await gitReadCapped(parent.slug, ['rev-list', '--max-count=1', sha, `^refs/heads/${deployBranch(parent)}`], { maxBytes: 200 });
  return r.exitCode === 0 && r.stdout.length === 0;
}

/** A person asked for this branch. */
export async function createPreview(parent, { branch, userId }) {
  const why = previewsUnsupported(parent);
  if (why) throw new AppError(why, 409, 'PREVIEWS_UNSUPPORTED');
  if (!getPreviewSettings(parent.id).enabled) throw new AppError("Previews are off for this app. The app owner turns them on in the app's Previews tab.", 409, 'PREVIEWS_OFF');
  if (!validBranch(branch)) throw new AppError('branch must be the name of a branch in this app\'s repository', 400, 'VALIDATION');
  if (branch === deployBranch(parent)) throw new AppError(`${branch} is the branch sandbox already runs; open the sandbox instead.`, 409, 'DEPLOY_BRANCH');
  let sha = null;
  try {
    if (usesLocalRepo(parent)) {
      if (branch === 'agent' || branch.startsWith('agent/')) throw new Error('it is private to a coder session');
      sha = await (await import('../localGit.js')).getBranchHeadSha(parent.slug, branch);
    } else sha = await (deps.githubBranchSha || githubBranchSha)(parent, branch);
  } catch (e) {
    throw new AppError(`Branch ${branch} could not be read: ${e.message}`, e.status === 404 ? 404 : 409, 'BRANCH_UNREADABLE');
  }
  const r = ensurePreview(parent, { branch, sha, source: 'manual', userId, force: true });
  if (r.action === 'limit') {
    getDb().prepare("DELETE FROM app_preview_skips WHERE parent_id = ? AND branch = ? AND reason = 'limit'").run(parent.id, branch);
    throw new AppError(`All ${getPreviewSettings(parent.id).max_active} preview slots of this app are in use. Delete one, or raise the limit in the Previews tab.`, 409, 'PREVIEW_LIMIT');
  }
  if (r.action === 'closing') throw new AppError('The last preview of this branch is still being removed. Try again in a minute.', 409, 'PREVIEW_CLOSING');
  if (!r.app_id) throw new AppError(`Not previewed: ${r.reason}`, 409, 'PREVIEW_REFUSED');
  return previewView(parent, previewsOfParent(parent.id).find((x) => x.app_id === r.app_id));
}

export async function deletePreview(parent, appId, userId) {
  const row = getDb().prepare('SELECT * FROM app_previews WHERE parent_id = ? AND app_id = ?').get(parent.id, Number(appId));
  if (!row) throw new AppError('No such preview', 404, 'NOT_FOUND');
  recordSkip(getDb(), parent.id, row.branch, row.wanted_sha, 'deleted');
  return closePreview(row, { why: 'deleted', userId });
}

export async function updatePreviewSettings(app, body, userId) {
  if (body.enabled === true) {
    const why = previewsUnsupported(app);
    if (why) throw new AppError(why, 409, 'PREVIEWS_UNSUPPORTED');
  }
  const before = getPreviewSettings(app.id);
  const after = savePreviewSettings(app.id, body, userId);
  logAudit(userId, app.id, 'preview-settings', { before, after });
  if (before.enabled && !after.enabled) {
    getDb().prepare('DELETE FROM app_preview_skips WHERE parent_id = ?').run(app.id);
    for (const row of previewsOfParent(app.id)) await closePreview(row, { why: 'previews turned off', userId });
  }
  if (!before.enabled && after.enabled && app.source_type === 'github') {
    // Open pull requests appear now rather than at the poller's next round.
    import('../githubPoller.js').then((m) => m.fetchRecentPRs(app)).then((prs) => syncPullRequests(app, prs)).catch((e) => log.warn(`[previews] ${app.slug}: ${e.message}`));
  }
  // Taking the variables away must reach running containers, not just the next push.
  if (before.share_sandbox_env !== after.share_sandbox_env) {
    for (const row of previewsOfParent(app.id)) if (row.status !== 'closing') requeue(row);
  }
  return after;
}

function requeue(row) {
  // A build in progress has read the old settings; forgetting what is deployed makes the pump run once more.
  setPreview(row.app_id, row.status === 'building' ? { deployed_sha: 'stale' } : { status: 'queued', error: null });
  startPump();
}

export function redeployPreview(parent, appId) {
  const row = getDb().prepare('SELECT * FROM app_previews WHERE parent_id = ? AND app_id = ?').get(parent.id, Number(appId));
  if (!row) throw new AppError('No such preview', 404, 'NOT_FOUND');
  if (row.status === 'closing') throw new AppError('This preview is being removed.', 409, 'PREVIEW_CLOSING');
  if (row.status !== 'building') requeue(row);
}

/** Remove a preview: container, database, data and row. While it is building, the pump does it when the build ends. */
export async function closePreview(row, { why, userId = null } = {}) {
  const parent = getApp(row.parent_id);
  const cur = getDb().prepare('SELECT status FROM app_previews WHERE app_id = ?').get(row.app_id);
  if (!cur || _closing.has(row.app_id)) return 'closing';
  setPreview(row.app_id, { status: 'closing' });
  if (_building === row.app_id) return 'closing';
  _closing.add(row.app_id);
  try {
    const child = getApp(row.app_id);
    if (!child) return 'closed';
    await (deps.deleteApp || (await import('../appDelete.js')).deleteApp)(child, { purge: true });
    logAudit(userId, parent?.id ?? null, 'preview-remove', { branch: row.branch, pr: row.pr_number, preview: child.slug, why: why || 'closed' });
    log.info(`[previews] ${child.slug} removed (${why || 'closed'})`);
    reloadRoutes();
    return 'closed';
  } catch (e) {
    // Stays 'closing'; the sweep tries again.
    setPreview(row.app_id, { error: `Not removed yet: ${e.message}` });
    log.warn(`[previews] ${row.app_id} (${row.branch}) could not be removed: ${e.message}`);
    return 'closing';
  } finally { _closing.delete(row.app_id); }
}

function reloadRoutes() {
  if (deps.reloadCaddy) { deps.reloadCaddy(); return; }
  import('../caddy.js').then((m) => m.reloadCaddy()).catch((e) => log.warn(`[previews] Caddy not reloaded: ${e.message}`));
}

let _pump = null;
let _building = null;
const _closing = new Set();
// Builds run one at a time for the whole platform, so apps take turns: the
// next build is the one of the app whose last build started longest ago, and
// within an app the oldest push. One app with many branches then delays another
// by one build, not by all of them.
const _lastBuild = new Map();
let _turn = 0;
function nextQueued() {
  const rows = getDb().prepare("SELECT * FROM app_previews WHERE status = 'queued' ORDER BY last_push_at, app_id").all();
  const turn = (row) => _lastBuild.get(row.parent_id) ?? 0;
  return rows.reduce((best, row) => (!best || turn(row) < turn(best) ? row : best), null);
}

export function startPump() {
  if (deps.noPump || _pump) return _pump;
  _pump = (async () => {
    for (let row = nextQueued(); row; row = nextQueued()) await buildPreview(row);
  })().catch((e) => log.error(`[previews] ${e.message}`)).finally(() => {
    _pump = null;
    if (nextQueued()) setTimeout(startPump, 1000).unref?.();
  });
  return _pump;
}

/** A clean checkout of exactly `sha`, without its git directory. */
async function checkout(parent, child, branch, sha) {
  const dir = join(dataDir(), 'apps', child.slug, 'sandbox', 'releases', `${Date.now()}-preview`);
  mkdirSync(dir, { recursive: true });
  try {
    if (usesLocalRepo(parent)) {
      const git = await import('../localGit.js');
      git.cloneForDeploySync(parent.slug, dir, branch);
      git.pinDeployCloneSync(parent.slug, dir, sha, branch);
    } else {
      const { cloneGitRelease } = await import('../gitDeployClone.js');
      const { installationGitEnv, tokenGitEnv } = await import('../githubGitAuth.js');
      const cred = await resolveGitHubCredential(parent, { patErrors: 'throw' });
      const env = !cred.token ? undefined : cred.source === 'installation' ? installationGitEnv(parent.github_url, cred.token) : tokenGitEnv(parent.github_url, cred.token);
      await cloneGitRelease({
        cloneUrl: deps.cloneUrl || parent.github_url, branch, releaseDir: dir, targetCommit: sha,
        gitOpts: (ms) => ({ timeout: ms, stdio: 'pipe', ...(env && { env }) }),
        scrubGit: (m) => (cred.token ? String(m).replaceAll(cred.token, '***') : String(m)), appendLog: () => {},
      });
    }
    const { readReleaseCommit } = await import('../gitDeployClone.js');
    const head = await readReleaseCommit(dir);
    if (head.commitSha !== sha) throw new Error(`the checkout is at ${head.commitSha || 'an unreadable commit'}, not ${sha}`);
    (await import('../../utils/safeExtract.js')).dropGitMetadata(dir);
    return { dir, message: head.commitMessage };
  } catch (e) {
    rmSync(dir, { recursive: true, force: true });
    throw new Error(`The branch could not be read from its repository: ${gitReason(e.message, dir)}`);
  }
}

/** What git said, without the command line and the server's own paths around it. */
function gitReason(message, dir) {
  const said = [...String(message).matchAll(/^(?:fatal|error|remote): *(.+)$/gm)].map((m) => m[1]);
  return (said.length ? said.join(' ') : String(message)).replaceAll(dir, 'the checkout').slice(0, 300);
}

/**
 * The child's variables: a copy of the app's sandbox ones when the owner shares
 * them, else none of them. References to an external secret store are left out,
 * because each is bound to the app it was saved for.
 */
async function syncEnv(db, parentId, childId, share) {
  const rows = share ? db.prepare("SELECT key, value_encrypted, not_secret FROM env_vars WHERE app_id = ? AND env = 'sandbox'").all(parentId) : [];
  const { decrypt } = await import('../encryption.js');
  const { isSecretRef } = await import('../secretRefs.js');
  const { isExternalRef } = await import('../externalSecrets/refs.js');
  const plain = rows.filter((r) => { const v = decrypt(r.value_encrypted); return !isSecretRef(v) && !isExternalRef(v); });
  db.transaction(() => {
    db.prepare("DELETE FROM env_vars WHERE app_id = ? AND env = 'sandbox'").run(childId);
    const ins = db.prepare("INSERT INTO env_vars (app_id, env, key, value_encrypted, not_secret) VALUES (?, 'sandbox', ?, ?, ?)");
    for (const r of plain) ins.run(childId, r.key, r.value_encrypted, r.not_secret);
  })();
}

async function buildPreview(row) {
  const db = getDb();
  const parent = getApp(row.parent_id);
  const child = getApp(row.app_id);
  const sha = row.wanted_sha;
  _building = row.app_id;
  _lastBuild.set(row.parent_id, ++_turn);
  setPreview(row.app_id, { status: 'building', error: null, deployed_sha: row.deployed_sha === 'stale' ? null : row.deployed_sha });
  let error = null;
  try {
    const settings = getPreviewSettings(parent.id, db);
    const src = await (deps.checkout || checkout)(parent, child, row.branch, sha);
    db.prepare('UPDATE apps SET resource_limits = ?, container_port = ?, health_path = ? WHERE id = ?').run(parent.resource_limits, parent.container_port, parent.health_path, child.id);
    copyGuards(db, parent.id, child.id);
    syncRoles(db, parent.id, child.id);
    await syncEnv(db, parent.id, child.id, settings.share_sandbox_env);
    const id = Number(db.prepare(`INSERT INTO deployments (app_id, env, status, commit_hash, commit_message, deployed_by, log)
      VALUES (?, 'sandbox', 'pending', ?, ?, ?, ?)`).run(child.id, sha.slice(0, 8), src.message || null, row.created_by, `Preview of ${row.branch}`).lastInsertRowid);
    const { deployApp } = deps.deployApp ? deps : await import('../deployer.js');
    let thrown = null;
    try { await deployApp(id, getApp(child.id), 'sandbox', getPortsForSlot(child.slot), { preExtractedDir: src.dir, commitHash: sha.slice(0, 8) }); }
    catch (e) { thrown = e; }
    const dep = db.prepare('SELECT status, failure_reason FROM deployments WHERE id = ?').get(id);
    if (thrown || dep?.status !== 'live') error = thrown?.message || dep?.failure_reason || `the deploy ended as ${dep?.status}`;
  } catch (e) { error = e.message; }
  _building = null;

  const cur = db.prepare('SELECT * FROM app_previews WHERE app_id = ?').get(row.app_id);
  if (!cur) return;
  if (cur.status === 'closing') { await closePreview(cur, { why: 'closed while building' }); return; }
  const again = cur.wanted_sha !== sha || cur.deployed_sha === 'stale';
  setPreview(row.app_id, {
    status: again ? 'queued' : error ? 'failed' : 'live',
    error: error ? String(error).slice(0, 1000) : null,
    ...(!error && { deployed_sha: sha }), ...(error && cur.deployed_sha === 'stale' && { deployed_sha: null }),
  });
  if (error) log.warn(`[previews] ${child.slug}: ${error}`);
  else reloadRoutes();
  if (!again) await commentLink(parent, row.app_id).catch((e) => log.warn(`[previews] ${child.slug}: ${e.message}`));
}

export function previewUrl(slug, db = getDb()) {
  const domain = process.env.CRANE_DOMAIN;
  const base = domain ? `https://${domain}` : (process.env.BASE_URL || `http://localhost:${process.env.PORT || 5001}`).replace(/\/+$/, '');
  return appUrl(db, slug, 'sandbox', { craneBase: base });
}

async function commentLink(parent, appId) {
  const row = previewOf(appId);
  if (!row?.pr_number || !getPreviewSettings(parent.id).comment_on_pr) return;
  const url = previewUrl(getApp(appId).slug);
  const body = row.status === 'live'
    ? `**Preview:** ${url}\n\nRuns commit \`${row.deployed_sha.slice(0, 8)}\`. It opens for people who have access to the app in AppCrane. To comment on the page, open it in [AppCrane](${dashboardBaseUrl()}/launch/${getApp(appId).slug}).`
    : `**Preview:** commit \`${row.wanted_sha.slice(0, 8)}\` did not start. The app owner can see why in AppCrane.${row.deployed_sha ? `\n\n${url} still runs \`${row.deployed_sha.slice(0, 8)}\`.` : ''}`;
  try {
    const id = await (deps.upsertPrComment || upsertPrComment)(parent, { prNumber: row.pr_number, commentId: row.comment_id, body });
    setPreview(appId, { comment_id: id, comment_error: null });
  } catch (e) { setPreview(appId, { comment_error: commentErrorText(e) }); }
}

/** `manages`: the reader is the app's owner or a platform admin, who alone see failure text. */
export function previewView(parent, row, { manages = false } = {}) {
  const db = getDb();
  const expires = db.prepare('SELECT datetime(?, ?) AS t').get(row.last_push_at, `+${getPreviewSettings(parent.id, db).ttl_days} days`).t;
  const asleep = db.prepare("SELECT state FROM env_sleep WHERE app_id = ? AND env = 'sandbox'").get(row.app_id)?.state === 'sleeping';
  return {
    id: row.app_id, slug: row.slug, branch: row.branch, source: row.source, status: row.status, asleep,
    // Opens whenever some commit of it runs, a newer one building or failed included.
    url: row.deployed_sha && row.status !== 'closing' ? previewUrl(row.slug, db) : null,
    commit: row.wanted_sha.slice(0, 8), deployed_commit: row.deployed_sha && row.deployed_sha !== 'stale' ? row.deployed_sha.slice(0, 8) : null,
    pr: row.pr_number ? { number: row.pr_number, title: row.pr_title, url: row.pr_url, author: row.pr_author } : null,
    created_at: row.created_at, last_push_at: row.last_push_at, expires_at: expires,
    ...(manages && { error: row.error, comment_error: row.comment_error }),
  };
}

export function listPreviews(parent, { manages = false } = {}) {
  const db = getDb();
  const unsupported = previewsUnsupported(parent);
  return {
    supported: !unsupported, unsupported_reason: unsupported,
    source: unsupported ? null : parent.source_type === 'github' ? 'github' : 'crane',
    settings: getPreviewSettings(parent.id, db),
    previews: unsupported ? [] : previewsOfParent(parent.id, db).map((r) => previewView(parent, r, { manages })),
    waiting: db.prepare("SELECT branch, created_at FROM app_preview_skips WHERE parent_id = ? AND reason = 'limit' ORDER BY created_at").all(parent.id),
    ...(manages && { sandbox_variables: db.prepare("SELECT COUNT(*) AS n FROM env_vars WHERE app_id = ? AND env = 'sandbox'").get(parent.id).n }),
  };
}

/** Delete every preview of an app about to be deleted; throws when one is left. */
export async function removeAllPreviews(parentId) {
  for (const row of previewsOfParent(parentId)) await closePreview(row, { why: 'app deleted' });
  const left = previewsOfParent(parentId);
  if (left.length) throw new AppError(`The app was not deleted: ${left.length} of its previews could not be removed yet (${left.map((r) => r.branch).join(', ')}). Try again in a few minutes.`, 409, 'PREVIEWS_REMAIN');
}

/** Finish what a restart cut off, remove expired and merged previews, and give free slots to waiting branches. */
export async function sweepPreviews({ boot = false } = {}) {
  const db = getDb();
  if (boot) db.prepare("UPDATE app_previews SET status = 'queued' WHERE status = 'building'").run();
  for (const row of db.prepare("SELECT * FROM app_previews WHERE status = 'closing'").all()) await closePreview(row, { why: 'retry' });
  for (const row of db.prepare(`SELECT p.* FROM app_previews p LEFT JOIN app_preview_settings s ON s.app_id = p.parent_id
      WHERE p.status <> 'closing' AND datetime(p.last_push_at, '+' || COALESCE(s.ttl_days, 14) || ' days') <= datetime('now')`).all()) {
    recordSkip(db, row.parent_id, row.branch, row.wanted_sha, 'expired');
    await closePreview(row, { why: 'expired' });
  }
  const parents = db.prepare('SELECT a.* FROM apps a JOIN app_preview_settings s ON s.app_id = a.id WHERE s.enabled = 1').all();
  for (const parent of parents) {
    let local = false;
    try { local = usesLocalRepo(parent); } catch (_) { continue; }
    if (!local) continue; // GitHub's come from the poller
    const { getBranchHeadSha } = await import('../localGit.js');
    for (const row of previewsOfParent(parent.id, db)) {
      if (row.status === 'closing') continue;
      try { if (await branchMerged(parent, row.wanted_sha)) await closePreview(row, { why: 'merged' }); } catch (_) { /* read again next time */ }
    }
    for (const w of db.prepare("SELECT * FROM app_preview_skips WHERE parent_id = ? AND reason = 'limit' ORDER BY created_at").all(parent.id)) {
      let tip = null;
      try { tip = await getBranchHeadSha(parent.slug, w.branch); } catch (_) { /* branch gone */ }
      if (!tip || await branchMerged(parent, tip)) { db.prepare('DELETE FROM app_preview_skips WHERE parent_id = ? AND branch = ?').run(parent.id, w.branch); continue; }
      if (ensurePreview(parent, { branch: w.branch, sha: tip, source: 'branch' }).action === 'limit') break;
    }
  }
  startPump();
}

export function startPreviewSweep() {
  const run = (o) => sweepPreviews(o).catch((e) => log.error(`[previews] sweep: ${e.message}`));
  setTimeout(() => run({ boot: true }), 45_000).unref?.();
  setInterval(() => run(), SWEEP_MS).unref?.();
}
