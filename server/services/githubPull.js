/**
 * Pull a Crane-hosted app's code from GitHub with the app owner's own token.
 *
 * Per app (app_github_pull): a github.com repository URL, a branch, a token
 * (encrypted like env vars; write-only: no route, tool, log line or audit row
 * ever carries it), and an automatic pull on an interval.
 *
 * The token belongs to the repository and to the person who saved it: saving
 * another repository clears it, and it is used only while that person is an
 * active owner or admin of the app (checked on every pull). Otherwise one app
 * admin could point another's token at any repository that token can read.
 *
 * A pull fetches GitHub's branch into a scratch repository next to the app's
 * (same disk, the app's objects as alternates), killed at the size git push
 * accepts (gitHttp GIT_HTTP_LIMITS.maxPushBytes) and checked against the upload
 * conversion's file limits. The app's repository gets the objects only after
 * every check passed; the scratch is removed whatever happens. The app's deploy
 * branch moves only when that loses nothing:
 *   - GitHub's tip is the local tip: nothing to do (up_to_date)
 *   - the local tip is an ancestor of GitHub's: fast-forward (fast_forwarded)
 *   - the local tip is still exactly the commit the move from the live release
 *     built (repo_migrations.import_commit): GitHub's branch replaces it
 *     (replaced_import); that import has no history GitHub could share
 *   - anything else (local commits GitHub lacks, split or unrelated histories):
 *     refused, the owners are mailed once per situation, nothing is overwritten
 * The branch moves with compare-and-swap, so a push that lands meanwhile wins.
 * A moved branch is deployed to SANDBOX only, through the push trigger
 * (deployTrigger.triggerAutoDeploys); production stays promote + approval.
 *
 * Credential handling is localGit.migrationGit's: the token travels as an
 * http.<origin>/.extraHeader through GIT_CONFIG_COUNT in the child's
 * environment, never in a URL, argv or file; redirects are refused; the git
 * environment is isolated; the process group is killed at the deadline; every
 * message is scrubbed before it leaves.
 */

import { readdirSync, renameSync, rmSync, writeFileSync } from 'fs';
import { join } from 'path';
import { getDb } from '../db.js';
import log from '../utils/logger.js';
import { logAudit } from '../middleware/audit.js';
import { encrypt, decrypt } from './encryption.js';
import { usesLocalRepo } from './managedRepo.js';
import { isAppOwnerAdminOrPlatformAdmin } from './permissions.js';
import { assertDiskHeadroom } from './hostResources.js';
import { GIT_HTTP_LIMITS } from './gitHttp.js';
import { DEFAULT_MAX_BYTES, DEFAULT_MAX_FILES } from './uploadConversion.js';
import { dirBytes } from './fetchSizeWatch.js';
import { classifyRemoteFailure, pullTokenAdvice, getGithubSyncStatus, invalidateGithubSyncStatus } from './githubSyncStatus.js';
import { envChangesBetweenArgs, namedPaths, secretEnvPathsIn } from './envFilePushGuard.js';

export const INTERVAL_BOUNDS = Object.freeze({ min: 5, max: 1440 });
export const DEFAULT_INTERVAL_MINUTES = 60;
export const PULL_TIMEOUT_MS = 2 * 60 * 1000;
export const PULL_LIMITS = Object.freeze({ fetchBytes: GIT_HTTP_LIMITS.maxPushBytes, treeBytes: DEFAULT_MAX_BYTES, treeFiles: DEFAULT_MAX_FILES });
const MAX_LISTING_BYTES = 64 * 1024 * 1024;
export const SCHEDULER_TICK_MS = 60 * 1000;

const REPO_URL_RE = /^https:\/\/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/;
const TOKEN_RE = /^[\x21-\x7e]{1,512}$/;
const SHA_RE = /^[0-9a-f]{40}$/;
// An automatic pull that fails this way is simply tried again; nobody is mailed.
const TRANSIENT = ['timeout', 'network', 'local_changed', 'disk_low'];
const running = new Set();
let testDeps = {};

export function _setGithubPullDepsForTests(overrides) {
  testDeps = overrides || {};
}

const bad = (message, code = 'VALIDATION') => Object.assign(new Error(message), { status: 400, code });

/** { url, fullName } for a github.com repository URL, else throws 400. */
export function normalizeRepoUrl(value) {
  const m = REPO_URL_RE.exec(String(value ?? '').trim());
  if (!m || ['.', '..'].includes(m[1]) || ['.', '..'].includes(m[2])) {
    throw bad('repo_url must be a github.com repository URL, like https://github.com/owner/repo');
  }
  return { url: `https://github.com/${m[1]}/${m[2]}.git`, fullName: `${m[1]}/${m[2]}`, display: `https://github.com/${m[1]}/${m[2]}` };
}

function row(db, appId) {
  return db.prepare('SELECT * FROM app_github_pull WHERE app_id = ?').get(appId) || null;
}

const sameRepo = (a, b) => !!a && !!b && normalizeRepoUrl(a).fullName.toLowerCase() === normalizeRepoUrl(b).fullName.toLowerCase();

/** Why the saved token may not be used, or null. */
function tokenHolderProblem(db, app, r) {
  if (!r?.token_encrypted) return null;
  const who = db.prepare('SELECT * FROM users WHERE id = ?').get(r.token_set_by);
  if (who?.active && isAppOwnerAdminOrPlatformAdmin(who, app)) return null;
  return `The saved GitHub token is not used: the person who saved it ${who && !who.active ? 'is deactivated' : 'is no longer an owner or admin of this app'}. Automatic pull is off. Save a token again to pull, then turn automatic pull back on.`;
}

function importCommitOf(db, appId) {
  return db.prepare("SELECT import_commit FROM repo_migrations WHERE app_id = ? AND method = 'live_release' AND status = 'moved_from_release'")
    .get(appId)?.import_commit || null;
}

function requireCraneHosted(app) {
  if (!usesLocalRepo(app)) {
    throw Object.assign(new Error(`App '${app.slug}' does not keep its code on this server, so there is nothing to pull into.`), { status: 409, code: 'NOT_CRANE_HOSTED' });
  }
}

async function localTip(lg, app, deadline) {
  try {
    const out = (await lg.migrationGit(lg.repoPath(app.slug), ['rev-parse', '--verify', '--quiet', `refs/heads/${app.branch || 'main'}^{commit}`], { deadline })).trim();
    return SHA_RE.test(out) ? out : null;
  } catch (e) {
    if (e.code === 'GIT_TIMEOUT') throw e;
    return null;
  }
}

/** What the owner sees. Never the token: only whether one is set. */
export async function getPullView(app, { check = false, refresh = false, localGit = null } = {}) {
  requireCraneHosted(app);
  const db = getDb();
  const lg = localGit || await import('./localGit.js');
  const r = row(db, app.id);
  const importCommit = importCommitOf(db, app.id);
  const tip = await localTip(lg, app, Date.now() + 15_000);
  const view = {
    repo_url: r?.repo_url || null,
    branch: r?.branch || null,
    has_token: !!r?.token_encrypted,
    token_problem: tokenHolderProblem(db, app, r),
    auto_pull: !!r?.auto_pull,
    interval_minutes: r?.interval_minutes ?? DEFAULT_INTERVAL_MINUTES,
    interval_bounds: INTERVAL_BOUNDS,
    updated_at: r?.updated_at || null,
    deploy_branch: app.branch || 'main',
    local_sha: tip,
    suggested_repo_url: app.github_url || null,
    import_commit: importCommit,
    first_pull_replaces_import: !!importCommit && tip === importCommit,
    last: r?.last_run_at ? {
      run_at: r.last_run_at, trigger: r.last_trigger, status: r.last_status, code: r.last_code, message: r.last_message,
      local_sha: r.last_local_sha, github_sha: r.last_github_sha, deployment_id: r.last_deployment_id,
    } : null,
    sync: null,
  };
  if (check && view.repo_url && view.branch && !view.token_problem) {
    const token = r.token_encrypted ? safeDecrypt(r.token_encrypted) : null;
    const repo = normalizeRepoUrl(view.repo_url);
    view.sync = await getGithubSyncStatus(app, { refresh, target: { url: testDeps.remoteUrl ? testDeps.remoteUrl(repo) : repo.url, branch: view.branch, token } });
  }
  return view;
}

function safeDecrypt(blob) {
  try { return decrypt(blob); } catch (_) { return null; }
}

/** Save the settings. body: { repo_url?, branch?, token? (string sets, null clears), auto_pull?, interval_minutes? } */
export async function savePullSettings(app, body, actorId, { localGit = null } = {}) {
  requireCraneHosted(app);
  const db = getDb();
  const lg = localGit || await import('./localGit.js');
  const cur = row(db, app.id) || {};
  const next = {
    repo_url: cur.repo_url ?? null, branch: cur.branch ?? null, token_encrypted: cur.token_encrypted ?? null,
    token_set_by: cur.token_set_by ?? null,
    auto_pull: cur.auto_pull ?? 0, interval_minutes: cur.interval_minutes ?? DEFAULT_INTERVAL_MINUTES,
  };
  let tokenChange = null;
  if (body.repo_url !== undefined) next.repo_url = body.repo_url === null || String(body.repo_url).trim() === '' ? null : normalizeRepoUrl(body.repo_url).display;
  if (body.branch !== undefined) {
    if (body.branch === null || String(body.branch).trim() === '') next.branch = null;
    else {
      try { next.branch = lg.assertBranch(String(body.branch).trim()); } catch (_) { throw bad(`branch ${JSON.stringify(String(body.branch))} is not a valid branch name`); }
    }
  }
  if (next.token_encrypted && !sameRepo(cur.repo_url, next.repo_url)) {
    Object.assign(next, { token_encrypted: null, token_set_by: null });
    tokenChange = 'cleared_repository_changed';
  }
  if (body.token !== undefined) {
    if (body.token === null) { Object.assign(next, { token_encrypted: null, token_set_by: null }); tokenChange = 'cleared'; } else {
      if (typeof body.token !== 'string' || !TOKEN_RE.test(body.token)) throw bad('token must be the token text only: 1 to 512 printable characters, no spaces');
      Object.assign(next, { token_encrypted: encrypt(body.token), token_set_by: actorId });
      tokenChange = 'set';
    }
  }
  if (body.auto_pull !== undefined) {
    if (typeof body.auto_pull !== 'boolean') throw bad('auto_pull must be true or false');
    next.auto_pull = body.auto_pull ? 1 : 0;
  }
  if (body.interval_minutes !== undefined) {
    const n = Number(body.interval_minutes);
    if (!Number.isInteger(n) || n < INTERVAL_BOUNDS.min || n > INTERVAL_BOUNDS.max) {
      throw bad(`interval_minutes must be a whole number between ${INTERVAL_BOUNDS.min} and ${INTERVAL_BOUNDS.max}`);
    }
    next.interval_minutes = n;
  }
  if (next.auto_pull && (!next.repo_url || !next.branch)) throw bad('automatic pull needs a repository URL and a branch');

  db.prepare(`
    INSERT INTO app_github_pull (app_id, repo_url, branch, token_encrypted, token_set_by, auto_pull, interval_minutes, updated_by, updated_at)
    VALUES (@app_id, @repo_url, @branch, @token_encrypted, @token_set_by, @auto_pull, @interval_minutes, @updated_by, datetime('now'))
    ON CONFLICT(app_id) DO UPDATE SET repo_url = excluded.repo_url, branch = excluded.branch,
      token_encrypted = excluded.token_encrypted, token_set_by = excluded.token_set_by, auto_pull = excluded.auto_pull,
      interval_minutes = excluded.interval_minutes, updated_by = excluded.updated_by, updated_at = excluded.updated_at
  `).run({ app_id: app.id, ...next, updated_by: actorId ?? null });
  logAudit(actorId, app.id, 'github-pull-settings', {
    slug: app.slug, repo_url: next.repo_url, branch: next.branch, auto_pull: !!next.auto_pull,
    interval_minutes: next.interval_minutes, credential_change: tokenChange,
  });
  invalidateGithubSyncStatus(app);
  return getPullView(app, { localGit: lg });
}

function refusalMessage(kind, { branch, ghBranch, repo, ahead, behind }) {
  const n = (x) => `${x} commit${x === 1 ? '' : 's'}`;
  const how = 'AppCrane does not overwrite its copy. Bring the commits into GitHub\'s branch (clone AppCrane\'s copy from the app\'s GitHub settings, merge, push to GitHub), then pull again.';
  if (kind === 'local_ahead') return `AppCrane's '${branch}' has ${n(ahead)} that ${repo} '${ghBranch}' does not (for example an automatic security patch). ${how}`;
  if (kind === 'unrelated_history') return `AppCrane's '${branch}' and ${repo} '${ghBranch}' share no history, and AppCrane's copy has changed since it was imported from the live release, so it is not replaced. ${how}`;
  return `AppCrane's '${branch}' and ${repo} '${ghBranch}' have split: AppCrane has ${n(ahead)} GitHub does not, GitHub has ${n(behind)} AppCrane does not. ${how}`;
}

async function notifyOwners(db, app, r, out) {
  const key = `${out.status}:${out.code}:${out.local_sha || ''}:${out.github_sha || ''}`;
  if (r?.last_notified_key === key) return;
  const { enqueueEmail } = await import('./emailQueue.js');
  const { appOwners } = await import('./memoryAdmissionMail.js');
  const { brandedFromText } = await import('./mail/brandedLayout.js');
  const { dashboardBaseUrl } = await import('./vulnRequests.js');
  const seen = new Set();
  for (const u of appOwners(db, app.id)) {
    const k = u.email.trim().toLowerCase();
    if (seen.has(k)) continue;
    seen.add(k);
    try {
      enqueueEmail({
        appId: app.id, to: u.email, source: 'github-pull',
        subject: `[AppCrane] ${app.slug}: pull from GitHub ${out.status === 'refused' ? 'refused' : 'failed'}`,
        text: `Hi${u.name ? ` ${u.name}` : ''},\n\nAppCrane did not pull ${app.name || app.slug} from GitHub.\n\n${out.message}\n\n` +
          'Nothing was overwritten and nothing was deployed. The app\'s GitHub settings show this status too.\n\n' +
          `You get this because you own ${app.slug}.\n`,
        html: brandedFromText({
          text: `Hi${u.name ? ` ${u.name}` : ''},\n\nAppCrane did not pull ${app.name || app.slug} from GitHub.\n\n${out.message}\n\n`
            + 'Nothing was overwritten and nothing was deployed. The app\'s GitHub settings show this status too.',
          preheader: `AppCrane did not pull ${app.slug} from GitHub. Nothing was overwritten.`,
          cta: { label: 'Open the app', url: `${dashboardBaseUrl()}/app?slug=${encodeURIComponent(app.slug)}` },
          footer: `You get this because you own ${app.slug}.`,
        }),
      });
    } catch (e) {
      log.warn(`[github-pull] mail to an owner of ${app.slug} skipped: ${e.message}`);
    }
  }
  db.prepare('UPDATE app_github_pull SET last_notified_key = ? WHERE app_id = ?').run(key, app.id);
}

const mib = (n) => `${Math.floor(n / (1024 * 1024))} MiB`;
const tooLarge = (message) => Object.assign(new Error(message), { code: 'GIT_TOO_LARGE' });

/** Throws GIT_TOO_LARGE when the commit's files are over what an uploaded app may hold. */
async function assertTreeFits(g, sha, limits) {
  const listing = await g(['ls-tree', '-r', '-l', '-z', sha], { maxOutputBytes: MAX_LISTING_BYTES });
  let files = 0;
  let bytes = 0;
  for (const line of listing.split('\0')) {
    if (!line) continue;
    files++;
    bytes += Number(line.slice(0, line.indexOf('\t')).trim().split(/\s+/)[3]) || 0;
  }
  if (files > limits.treeFiles || bytes > limits.treeBytes) {
    throw tooLarge(`its files are ${files} (${mib(bytes)}), over AppCrane's limit of ${limits.treeFiles} files and ${mib(limits.treeBytes)}`);
  }
}

/** Moves the fetched packs into the app's repository; the .idx last, as a pack without one is not read. */
function installPacks(scratch, gitDir) {
  const from = join(scratch, 'objects', 'pack');
  const names = readdirSync(from).filter((n) => /^pack-[0-9a-f]+\.(pack|rev|idx)$/.test(n));
  for (const n of names.sort((a, b) => a.endsWith('.idx') - b.endsWith('.idx'))) renameSync(join(from, n), join(gitDir, 'objects', 'pack', n));
}

async function deploySandbox(app, sha, repo, ghBranch, actorId, deps) {
  const dt = await import('./deployTrigger.js');
  const config = dt.pushConfigForApp(app.id) || { app_id: app.id, slug: app.slug };
  const branch = app.branch || 'main';
  const triggered = await (deps.triggerAutoDeploys || dt.triggerAutoDeploys)({
    config: { ...config, auto_deploy_sandbox: 1, auto_deploy_prod: 0 },
    branch, commitSha: sha.slice(0, 8), commitMessage: `Pulled from ${repo} '${ghBranch}'`,
    logDelivery: (d) => dt.recordDelivery({ appId: app.id, event: 'github-pull', deliveryId: null, payloadHash: null, sigValid: true, ...d }),
    source: dt.GITHUB_PULL_SOURCE, actorId, envs: ['sandbox'], deps: deps.deployDeps || null,
    refreshCommit: async () => ((await (await import('./managedRepo.js')).localBranchHeadSha(app, branch)).slice(0, 8)),
  });
  return triggered;
}

/**
 * One pull. Never throws for a GitHub or git problem: the outcome is recorded,
 * audited and returned. Throws 409 for an app that is not Crane-hosted, has no
 * settings, or is already pulling.
 */
export async function pullFromGithub(app, { trigger = 'manual', actorId = null, deps: callerDeps = {} } = {}) {
  requireCraneHosted(app);
  const deps = { ...testDeps, ...callerDeps };
  const db = getDb();
  const lg = deps.localGit || await import('./localGit.js');
  const r = row(db, app.id);
  if (!r?.repo_url || !r?.branch) {
    throw Object.assign(new Error('Set the GitHub repository URL and branch first.'), { status: 409, code: 'PULL_NOT_CONFIGURED' });
  }
  if (running.has(app.id)) throw Object.assign(new Error(`A pull of '${app.slug}' is already running.`), { status: 409, code: 'PULL_RUNNING' });
  running.add(app.id);

  const branch = app.branch || 'main';
  const ghBranch = r.branch;
  const repo = normalizeRepoUrl(r.repo_url);
  const url = deps.remoteUrl ? deps.remoteUrl(repo) : repo.url;
  const deadline = Date.now() + (deps.timeoutMs ?? PULL_TIMEOUT_MS);
  const gitDir = lg.repoPath(app.slug);
  const scratch = lg.pullStagingPath(app.slug);
  const tmpRef = 'refs/appcrane-pull/github';
  const limits = { ...PULL_LIMITS, ...deps.limits };
  let token = null;
  const out = { status: null, code: null, message: null, local_sha: null, github_sha: null, deployment_id: null, triggered: [] };
  const done = (status, code, message) => Object.assign(out, { status, code, message });
  let stopAuto = false;

  try {
    const holder = tokenHolderProblem(db, app, r);
    if (holder) {
      stopAuto = true;
      return done('failed', 'token_holder_lost_access', holder);
    }
    if (r.token_encrypted) {
      token = safeDecrypt(r.token_encrypted);
      if (!token) return done('failed', 'token_unreadable', 'The saved token cannot be decrypted on this server (was ENCRYPTION_KEY changed?). Save the token again.');
    }
    const net = { url, token, deadline, allowedSchemes: deps.allowedSchemes || ['https'] };
    out.local_sha = await localTip(lg, app, deadline);
    if (!out.local_sha) return done('failed', 'local_branch_missing', `AppCrane's copy has no '${branch}' branch.`);

    try {
      await (deps.assertDiskHeadroom || assertDiskHeadroom)('pull from GitHub', { need: limits.fetchBytes * running.size });
    } catch (e) {
      if (e.code === 'DISK_LOW') return done('failed', 'disk_low', e.message);
      throw e;
    }

    const g = (args, opts = {}) => lg.migrationGit(scratch, args, { deadline, ...opts });
    const objects = join(scratch, 'objects');
    rmSync(scratch, { recursive: true, force: true });
    await lg.migrationGit(null, ['init', '--bare', '--quiet', '--template=', scratch], { deadline });
    writeFileSync(join(objects, 'info', 'alternates'), `${join(gitDir, 'objects')}\n`);
    await g(['update-ref', 'refs/heads/have', out.local_sha]);

    try {
      await lg.migrationGit(scratch, [
        '-c', 'fetch.unpackLimit=1', 'fetch', '--quiet', '--no-tags', '--no-write-fetch-head', '--no-recurse-submodules', '--no-auto-gc',
        '--', url, `+refs/heads/${ghBranch}:${tmpRef}`,
      ], { ...net, watch: { dir: objects, maxBytes: limits.fetchBytes } });
      if (dirBytes(objects) > limits.fetchBytes) throw tooLarge('');
    } catch (e) {
      if (e.code === 'GIT_TOO_LARGE') {
        return done('refused', 'too_large', `${repo.fullName} '${ghBranch}' is too large to pull: AppCrane accepts at most ${mib(limits.fetchBytes)} of new data in one pull, the same as a git push. Nothing was kept.`);
      }
      if (/couldn't find remote ref/i.test(e.message)) return done('failed', 'github_branch_missing', `${repo.fullName} has no '${ghBranch}' branch.`);
      const c = classifyRemoteFailure(e.code === 'GIT_TIMEOUT' ? { gitTimeout: true } : { stderr: e.message });
      const detail = c.code === 'git_failed' ? ` (${e.message.trim().split('\n').slice(-1)[0].slice(0, 300)})` : '';
      return done('failed', c.code, (pullTokenAdvice(c.code, !!token) || c.message) + detail);
    }
    out.github_sha = (await g(['rev-parse', '--verify', '--end-of-options', `${tmpRef}^{commit}`])).trim();
    if (out.github_sha === out.local_sha) return done('up_to_date', null, `AppCrane's '${branch}' is already ${repo.fullName} '${ghBranch}'.`);

    const [ahead, behind] = (await g(['rev-list', '--left-right', '--count', `${out.local_sha}...${out.github_sha}`])).trim().split(/\s+/).map(Number);
    let status;
    if (ahead === 0) status = 'fast_forwarded';
    else if (out.local_sha === importCommitOf(db, app.id)) status = 'replaced_import';
    else {
      let related = true;
      try { await g(['merge-base', out.local_sha, out.github_sha]); } catch (e) { if (e.code === 'GIT_TIMEOUT') throw e; related = false; }
      const kind = !related ? 'unrelated_history' : behind === 0 ? 'local_ahead' : 'diverged';
      return done('refused', kind, refusalMessage(kind, { branch, ghBranch, repo: repo.fullName, ahead, behind }));
    }

    try {
      await assertTreeFits(g, out.github_sha, limits);
    } catch (e) {
      if (e.code !== 'GIT_TOO_LARGE') throw e;
      return done('refused', 'too_large', `${repo.fullName} '${ghBranch}' is too large to pull: ${e.message}. Nothing was kept.`);
    }

    const envPaths = secretEnvPathsIn(await g(envChangesBetweenArgs(out.local_sha, out.github_sha), { maxOutputBytes: MAX_LISTING_BYTES }));
    if (envPaths.length) {
      return done('refused', 'env_file', `${repo.fullName} '${ghBranch}' adds or changes .env file(s): ${namedPaths(envPaths)}. AppCrane keeps secrets out of an app's repository. `
        + 'Delete the file on GitHub, add it to .gitignore, and set its values under Manage > Env vars, then pull again. A key that was committed should be replaced: it stays in GitHub\'s history. Templates such as .env.example are accepted.');
    }

    const changed = `AppCrane's '${branch}' changed while pulling; nothing was moved. Pull again.`;
    if (await localTip(lg, app, deadline) !== out.local_sha) return done('failed', 'local_changed', changed);
    installPacks(scratch, gitDir);
    try {
      await lg.migrationGit(gitDir, ['update-ref', '-m', `pull from ${repo.fullName} ${ghBranch}`, `refs/heads/${branch}`, out.github_sha, out.local_sha], { deadline: Date.now() + 15_000 });
    } catch (e) {
      if (e.code === 'GIT_TIMEOUT') throw e;
      return done('failed', 'local_changed', changed);
    }
    db.prepare('UPDATE apps SET last_managed_push_sha = ? WHERE id = ?').run(out.github_sha, app.id);
    done(status, null, status === 'replaced_import'
      ? `Replaced the copy imported from the live release with ${repo.fullName} '${ghBranch}' (${out.github_sha.slice(0, 12)}).`
      : `Fast-forwarded '${branch}' by ${behind} commit${behind === 1 ? '' : 's'} to ${repo.fullName} '${ghBranch}' (${out.github_sha.slice(0, 12)}).`);
    try {
      out.triggered = await deploySandbox(app, out.github_sha, repo.fullName, ghBranch, actorId, deps);
      out.deployment_id = out.triggered.find((t) => t.deployment_id != null)?.deployment_id ?? null;
      if (out.triggered.some((t) => t.status === 'queued')) out.message += ' A sandbox deploy is running; this commit deploys when it ends.';
      else if (out.deployment_id) out.message += ` Deploying it to sandbox (deployment ${out.deployment_id}).`;
    } catch (e) {
      out.message += ` The sandbox deploy could not start: ${e.message}`;
    }
    return out;
  } catch (e) {
    const scrub = (s) => (token ? String(s).replaceAll(token, '[redacted]') : String(s));
    return done('failed', e.code === 'GIT_TIMEOUT' ? 'timeout' : 'git_failed', scrub(e.message).slice(0, 1000));
  } finally {
    try { rmSync(scratch, { recursive: true, force: true, maxRetries: 5 }); } catch (e) { log.warn(`[github-pull] ${app.slug}: could not remove ${scratch}: ${e.message}`); }
    running.delete(app.id);
    try {
      db.prepare(`UPDATE app_github_pull SET last_run_at = datetime('now'), last_trigger = ?, last_status = ?, last_code = ?,
        last_message = ?, last_local_sha = ?, last_github_sha = ?, last_deployment_id = ?, auto_pull = CASE WHEN ? THEN 0 ELSE auto_pull END WHERE app_id = ?`)
        .run(trigger, out.status, out.code, out.message, out.local_sha, out.github_sha, out.deployment_id, stopAuto ? 1 : 0, app.id);
      logAudit(actorId, app.id, 'github-pull', {
        slug: app.slug, trigger, outcome: out.status, code: out.code, repo: repo.fullName, branch: ghBranch,
        from: out.local_sha, to: out.github_sha, deployment_id: out.deployment_id,
      });
      const line = `[github-pull] ${app.slug} (${trigger}): ${out.status}${out.code ? ` (${out.code})` : ''} ${repo.fullName}@${ghBranch}`;
      if (out.status === 'failed' || out.status === 'refused') log.warn(line); else log.info(line);
      if (out.status === 'refused' || (out.status === 'failed' && trigger === 'auto' && !TRANSIENT.includes(out.code))) await notifyOwners(db, app, r, out);
      else if (out.status !== 'failed') db.prepare('UPDATE app_github_pull SET last_notified_key = NULL WHERE app_id = ?').run(app.id);
      invalidateGithubSyncStatus(app);
    } catch (e) {
      log.error(`[github-pull] ${app.slug}: could not record the outcome: ${e.message}`);
    }
  }
}

/** The automatic pulls due now, one app at a time. */
export async function runDuePulls({ now = Date.now(), deps = {} } = {}) {
  const db = getDb();
  const due = db.prepare("SELECT app_id, interval_minutes, last_run_at FROM app_github_pull WHERE auto_pull = 1 AND repo_url IS NOT NULL AND branch IS NOT NULL ORDER BY app_id").all()
    .filter((r) => !r.last_run_at || now - Date.parse(`${r.last_run_at.replace(' ', 'T')}Z`) >= r.interval_minutes * 60_000);
  const results = [];
  for (const d of due) {
    const app = db.prepare('SELECT * FROM apps WHERE id = ?').get(d.app_id);
    if (!app || !usesLocalRepo(app)) continue;
    try {
      results.push({ slug: app.slug, ...(await pullFromGithub(app, { trigger: 'auto', deps })) });
    } catch (e) {
      if (e.code !== 'PULL_RUNNING') log.warn(`[github-pull] ${app.slug}: automatic pull not run: ${e.message}`);
    }
  }
  return results;
}

let timer = null;
let ticking = false;
export function startGithubPullScheduler() {
  if (timer) return;
  import('./localGit.js').then((lg) => lg.removePullStaging()).catch((e) => log.warn(`[github-pull] leftovers not removed: ${e.message}`));
  timer = setInterval(async () => {
    if (ticking) return;
    ticking = true;
    try { await runDuePulls(); } catch (e) { log.warn(`[github-pull] scheduler tick failed: ${e.message}`); } finally { ticking = false; }
  }, SCHEDULER_TICK_MS);
  timer.unref?.();
}
