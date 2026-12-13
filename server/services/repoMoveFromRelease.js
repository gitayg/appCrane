/**
 * Move a GitHub-backed managed app (source_type 'managed', repo_backend NULL)
 * onto this server FROM ITS LIVE RELEASE, with no GitHub credential: for an app
 * the boot migration (repoMigration.js) cannot read, e.g. a private repo in an
 * organization that enforces SAML SSO.
 *
 * The repository is built from the code each environment runs now, with the
 * same fast-import builder the upload conversion uses (uploadConversion.js):
 * production's live release is the root commit on the app's branch, sandbox's
 * (when different) a commit on top. Every live release of a git deploy is a
 * clone with its own .git, so only the paths that clone's index tracks are kept
 * (as they are on disk), except .env* files, which stay out of a Crane-hosted
 * repository as everywhere else; the deploy's own additions (the generated
 * Dockerfile and .dockerignore, the .env and data links) are excluded. History is dropped:
 * GitHub may hold newer commits, and AppCrane cannot tell. The tip is recorded
 * as repo_migrations.import_commit so the first pull from GitHub (githubPull.js)
 * may replace it.
 *
 * Nothing is deployed and no container is touched. github_url is kept. Each
 * live deployment's commit_hash is pointed at the commit holding its release
 * (the previous value is kept in source_json), so a promote of the current
 * sandbox release still finds its commit.
 */

import { basename } from 'path';
import { rmSync } from 'fs';
import log from '../utils/logger.js';
import { logAudit } from '../middleware/audit.js';
import { scanRelease } from './uploadConversionScan.js';
import { ENVS, DEFAULT_MAX_BYTES, DEFAULT_MAX_FILES, buildRepoFromSnapshots, planEnv, runGit } from './uploadConversion.js';

export const METHOD = 'live_release';
export const STATUS = 'moved_from_release';
export const DEFAULT_TIMEOUT_MS = 5 * 60 * 1000;

export const MOVE_WARNING = 'AppCrane builds this app\'s repository on this server from the code its environments run now. ' +
  'It cannot read GitHub, so it cannot tell whether GitHub has newer code: anything on GitHub that is not deployed is not moved, ' +
  'and the commit history is not kept. The app keeps running what it runs now; nothing is deployed or restarted. ' +
  'Afterwards the app\'s owner can pull from GitHub with their own token (GitHub settings of the app); ' +
  'the first pull replaces this import with GitHub\'s branch.';

const SHA_RE = /^[0-9a-f]{40}$/;
const running = new Set();

const fail = (status, code, message, extra = {}) => Object.assign(new Error(message), { status, code, ...extra });

/** Why this app cannot be moved, or null. */
export function moveRefusal(app, lg) {
  if (!app) return fail(404, 'NOT_FOUND', 'App not found');
  if (app.source_type !== 'managed' || (app.repo_backend !== null && app.repo_backend !== undefined)) {
    return fail(409, 'NOT_ON_GITHUB', `App '${app.slug}' is not a managed app whose code is on GitHub; there is nothing to move.`);
  }
  if (lg.localRepoExists(app.slug)) {
    return fail(409, 'LOCAL_REPO_EXISTS', `A repository for '${app.slug}' already exists on this server while the app still points at GitHub; it was left untouched.`);
  }
  return null;
}

async function releaseGit(lg, releaseDir, deadline) {
  const gitDir = `${releaseDir}/.git`;
  let head;
  let listing;
  try {
    head = (await runGit(lg, gitDir, ['rev-parse', '--verify', '--end-of-options', 'HEAD^{commit}'], { deadline })).trim();
    listing = await runGit(lg, gitDir, ['ls-files', '-z'], { deadline });
  } catch (e) {
    if (e.code === 'GIT_TIMEOUT') throw e;
    throw fail(409, 'RELEASE_NOT_A_GIT_CHECKOUT', `${basename(releaseDir)} has no readable .git, so AppCrane cannot tell the app's code from what the deploy added`);
  }
  return { head: SHA_RE.test(head) ? head : null, tracked: new Set(listing.split('\0').filter(Boolean)) };
}

/**
 * The per-environment plan: which release each environment runs and the commit
 * its .git names. Throws the refusal (status/code) when nothing can be moved.
 */
export async function planMove(db, app, { localGit: lg, deadline }) {
  const plans = ENVS.map((env) => planEnv(db, app, env, { fallback: false }));
  const present = plans.filter((p) => p.releaseDir);
  if (present.length === 0) {
    throw fail(409, 'NO_LIVE_RELEASE', `Neither environment of '${app.slug}' has a live release on this server to build the repository from.`);
  }
  for (const p of present) {
    const g = await releaseGit(lg, p.releaseDir, deadline);
    p.releaseCommit = g.head;
    p.tracked = g.tracked;
  }
  return {
    present,
    missing: plans.filter((p) => !p.releaseDir).map((p) => p.env),
    warnings: plans.flatMap((p) => p.warnings),
  };
}

export function describePlan(plan) {
  return {
    envs: Object.fromEntries(plan.present.map((p) => [p.env, {
      release: basename(p.releaseDir), deployment_id: p.deploymentId, release_commit: p.releaseCommit,
    }])),
    missing: plan.missing,
  };
}

/**
 * Build, install and flip. Resolves the outcome; throws an Error with
 * status/code for a refusal or failure (nothing flipped, no repo left behind).
 */
export async function moveFromLiveRelease(db, app, { actorId = null, localGit = null, timeoutMs = DEFAULT_TIMEOUT_MS, maxBytes = DEFAULT_MAX_BYTES, maxFiles = DEFAULT_MAX_FILES } = {}) {
  const lg = localGit || await import('./localGit.js');
  const refusal = moveRefusal(app, lg);
  if (refusal) throw refusal;
  if (running.has(app.id)) throw fail(409, 'MOVE_RUNNING', `A move of '${app.slug}' is already running.`);
  const branch = lg.assertBranch(app.branch || 'main');
  running.add(app.id);
  const startedMs = Date.now();
  const deadline = startedMs + timeoutMs;
  let staging = null;
  try {
    const plan = await planMove(db, app, { localGit: lg, deadline });
    const excluded = [];
    const skipped = [];
    let budget = maxBytes;
    for (const p of plan.present) {
      p.scan = scanRelease(p.releaseDir, { maxBytes: budget, maxFiles, tracked: p.tracked });
      excluded.push(...p.scan.excluded.map((x) => ({ env: p.env, ...x })));
      skipped.push(...p.scan.skippedFiles.map((x) => ({ env: p.env, ...x })));
      if (p.scan.tooLarge) throw fail(409, 'TOO_LARGE', `${p.env} release goes past the size cap (${p.scan.tooLarge.limit})`);
      if (p.scan.entries.length === 0) throw fail(409, 'EMPTY_RELEASE', `${p.env} release holds no file its commit tracks`);
      budget -= p.scan.trackedBytes;
      p.message = `Imported from the live ${p.env} release ${basename(p.releaseDir)}\n\n` +
        (p.releaseCommit ? `It was deployed from GitHub commit ${p.releaseCommit}.\n` : '') +
        'History before this commit was not moved.\n';
    }

    staging = lg.releaseMoveStagingPath(app.slug);
    const { tip, commitByEnv } = await buildRepoFromSnapshots(lg, staging, plan.present, { deadline, branch });
    lg.installMigratedRepo(app.slug, staging);
    staging = null;

    const source = {
      branch,
      envs: Object.fromEntries(plan.present.map((p) => [p.env, {
        release: basename(p.releaseDir), deployment_id: p.deploymentId, release_commit: p.releaseCommit,
        commit: commitByEnv[p.env], previous_commit_hash: p.previousCommitHash,
      }])),
      missing: plan.missing,
      excluded_count: excluded.length,
      excluded: excluded.slice(0, 200),
      skipped,
      warnings: plan.warnings,
    };
    const finishedAt = new Date().toISOString();
    const flipped = db.transaction(() => {
      const changed = db.prepare(
        "UPDATE apps SET repo_backend = 'local', last_managed_push_sha = ? WHERE id = ? AND source_type = 'managed' AND repo_backend IS NULL",
      ).run(tip, app.id).changes;
      if (changed !== 1) return false;
      for (const p of plan.present) {
        if (p.deploymentId) db.prepare('UPDATE deployments SET commit_hash = ? WHERE id = ? AND app_id = ?').run(commitByEnv[p.env], p.deploymentId, app.id);
      }
      const attempts = db.prepare('SELECT attempts FROM repo_migrations WHERE app_id = ?').get(app.id)?.attempts || 0;
      db.prepare(`
        INSERT INTO repo_migrations (app_id, slug, status, attempts, error_code, error, refs_json, branch, started_at, finished_at, duration_ms, method, import_commit, source_json, actor_id)
        VALUES (@app_id, @slug, @status, @attempts, NULL, NULL, NULL, @branch, @started_at, @finished_at, @duration_ms, @method, @import_commit, @source_json, @actor_id)
        ON CONFLICT(app_id) DO UPDATE SET
          slug = excluded.slug, status = excluded.status, attempts = excluded.attempts, error_code = NULL, error = NULL,
          refs_json = NULL, branch = excluded.branch, started_at = excluded.started_at, finished_at = excluded.finished_at,
          duration_ms = excluded.duration_ms, method = excluded.method, import_commit = excluded.import_commit,
          source_json = excluded.source_json, actor_id = excluded.actor_id
      `).run({
        app_id: app.id, slug: app.slug, status: STATUS, attempts: attempts + 1, branch,
        started_at: new Date(startedMs).toISOString(), finished_at: finishedAt, duration_ms: Date.now() - startedMs,
        method: METHOD, import_commit: tip, source_json: JSON.stringify(source), actor_id: actorId,
      });
      return true;
    })();
    if (!flipped) {
      throw fail(409, 'MARKER_NOT_UPDATED', `The repository was built, but '${app.slug}' no longer points at GitHub; its marker was left as found. Inspect repos/${app.slug}.git.`);
    }

    logAudit(actorId, app.id, 'repo-move-from-release', {
      slug: app.slug, method: METHOD, import_commit: tip, branch, history_dropped: true,
      envs: source.envs, missing: plan.missing, excluded_count: excluded.length,
    });
    try { (await import('./githubSyncStatus.js')).invalidateGithubSyncStatus(app); } catch (_) { /* cache only */ }
    log.info(`[repo-move] ${app.slug}: moved onto this server from its live release(s) (${plan.present.map((p) => p.env).join(', ')}), import commit ${tip.slice(0, 12)}, ${excluded.length} path(s) excluded`);
    return { slug: app.slug, status: STATUS, method: METHOD, import_commit: tip, branch, ...source };
  } catch (e) {
    const code = e.code === 'GIT_TIMEOUT' ? 'TIMEOUT' : (typeof e.code === 'string' ? e.code : 'ERROR');
    try {
      logAudit(actorId, app.id, 'repo-move-from-release-failed', { slug: app.slug, error_code: code, error: String(e.message).slice(0, 500) });
    } catch (_) { /* the refusal still reaches the caller */ }
    log.warn(`[repo-move] ${app.slug}: not moved (${code}): ${e.message}`);
    throw Object.assign(e, { status: e.status || 500, code });
  } finally {
    running.delete(app.id);
    if (staging) {
      try { rmSync(staging, { recursive: true, force: true }); } catch (_) { /* removed by the next attempt */ }
    }
  }
}
