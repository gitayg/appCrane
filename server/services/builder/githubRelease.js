import { execFile } from 'child_process';
import { mkdtempSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join, posix } from 'path';
import { getDb } from '../../db.js';
import { AppError } from '../../utils/errors.js';
import log from '../../utils/logger.js';
import { decrypt } from '../encryption.js';
import { tokenGitEnv, scrubToken } from '../githubGitAuth.js';
import { parseGithubRepo, getInstallation, resolveGitHubCredential } from '../githubCredential.js';
import { isolatedGitArgs, isolatedGitEnv, assertRepoFilePath, LOCAL_GIT_IDENTITY } from '../localGit.js';
import { refuseEnvFilePaths } from '../envFilePushGuard.js';

// The coder on a GitHub-connected app (source_type 'github'). Its release is a
// pull request, never a push to apps.branch: the selected files are committed
// on a coder/* branch, the branch is pushed with the app's personal access
// token, a pull request into apps.branch is opened (or the open one updated),
// and THAT branch is deployed to sandbox. Production changes only when someone
// merges on GitHub. The GitHub App stays read-only (contents:read), so an app
// that signs in with it is refused.
//
// Releases stack per session: the first one cuts coder/<slug>-<session>-1 from
// the commit the workspace was cloned at, and every later one commits on top
// of that branch's current tip on GitHub and pushes it again (a fast-forward),
// so one pull request and one sandbox preview carry every release of the
// session. A branch that is gone (merged and deleted) or no longer descends
// from both the base and the last release (force-pushed) is left alone, and
// the release starts the next branch from the base commit.

export const GITHUB_APP_READ_ONLY_MESSAGE = 'This app signs in to GitHub with the AppCrane GitHub App, which is read-only: '
  + 'it cannot push a branch or open a pull request. Connect the app with a personal access token that can write to the '
  + 'repository to use the coder.';
export const NO_GITHUB_TOKEN_MESSAGE = 'This app has no GitHub personal access token, so the coder cannot push a branch or '
  + 'open a pull request. Connect the app with a personal access token that can write to the repository to use the coder.';

const SHA_RE = /^[0-9a-f]{40}$/;
const SESSION_ID_RE = /^[A-Za-z0-9][A-Za-z0-9-]{0,63}$/;
const MAX_BRANCH_ATTEMPTS = 5;
const RELEASE_MODES = new Set(['100644', '100755', '120000']);
// How far back from a stacked branch's tip its base commit is looked for.
const STACK_DEPTH = 200;

/** A GitHub-connected app: the coder releases it through a pull request. */
export function isGitHubCoderApp(app) {
  return app?.source_type === 'github' && !!app?.github_url;
}

/**
 * Why the coder cannot release on this GitHub app, from the row alone (no
 * network): { code, message } or null. The release itself re-decides with
 * resolveGitHubCredential, which is the authority.
 */
export function githubCoderRefusal(app) {
  if (getInstallation(app.id)) return { code: 'GITHUB_APP_READ_ONLY', message: GITHUB_APP_READ_ONLY_MESSAGE };
  if (!app.github_token_encrypted) return { code: 'NO_GITHUB_TOKEN', message: NO_GITHUB_TOKEN_MESSAGE };
  try {
    if (!decrypt(app.github_token_encrypted)) return { code: 'NO_GITHUB_TOKEN', message: NO_GITHUB_TOKEN_MESSAGE };
  } catch (_) {
    return { code: 'NO_GITHUB_TOKEN', message: NO_GITHUB_TOKEN_MESSAGE };
  }
  return null;
}

/** The app's PAT, or the named refusal. Never an installation token. */
export async function githubCoderToken(app) {
  let cred;
  try {
    cred = await resolveGitHubCredential(app, { patErrors: 'null' });
  } catch (err) {
    throw new AppError(GITHUB_APP_READ_ONLY_MESSAGE, 400, 'GITHUB_APP_READ_ONLY');
  }
  if (cred.source === 'installation') throw new AppError(GITHUB_APP_READ_ONLY_MESSAGE, 400, 'GITHUB_APP_READ_ONLY');
  if (cred.source !== 'pat' || !cred.token) throw new AppError(NO_GITHUB_TOKEN_MESSAGE, 400, 'NO_GITHUB_TOKEN');
  return cred.token;
}

/**
 * The app's repository URL with any user/password stripped, and its owner/repo.
 * A credential in github_url would otherwise be written into .git/config.
 */
export function cleanGithubRepo(app) {
  const parsed = parseGithubRepo(app.github_url);
  let url;
  try { url = new URL(app.github_url); } catch (_) { url = null; }
  if (!parsed || !url) {
    throw new AppError(`'${app.slug}' has a github_url that is not a GitHub repository URL.`, 400, 'BAD_REPO_URL');
  }
  url.username = '';
  url.password = '';
  url.search = '';
  url.hash = '';
  return { url: url.toString(), owner: parsed.owner, repo: parsed.repo };
}

/**
 * Host git against the app's GitHub repository, with the token only in the
 * child's environment (http.<origin>.extraHeader). No host config, no hooks;
 * the network transports the URL needs are allowed and nothing else. Error
 * text is scrubbed of the token before it leaves.
 */
export function githubHostGit(gitDir, args, { url, token, env = {}, input, timeout = 120000 } = {}) {
  const scheme = new URL(url).protocol.replace(/:$/, '');
  const allow = ['-c', `protocol.${scheme}.allow=always`];
  const childEnv = tokenGitEnv(url, token, isolatedGitEnv(env));
  return new Promise((resolveP, reject) => {
    const child = execFile('git', isolatedGitArgs(gitDir, [...allow, ...args]), { // host-git-ok: a scratch repo or a pre-mount clone, never a mounted workspace
      env: childEnv, encoding: 'buffer', maxBuffer: 256 * 1024 * 1024, timeout,
    }, (err, stdout, stderr) => {
      if (err) {
        const e = new Error(scrubToken(`git ${args[0]} failed: ${String(stderr || err.message).trim()}`, token));
        e.stderr = scrubToken(String(stderr || ''), token);
        return reject(e);
      }
      resolveP(stdout);
    });
    child.stdin.on('error', () => {});
    child.stdin.end(input === undefined ? '' : input);
  });
}

/**
 * Bring commit `sha` into `gitDir` from the app's repository. GitHub serves a
 * reachable commit by id; a server that does not is deepened along `branch`
 * instead, as the deployer does for a promote.
 */
export async function fetchGithubCommit(gitDir, sha, { url, token, branch }) {
  const remote = { url, token };
  try {
    await githubHostGit(gitDir, ['fetch', '--quiet', '--no-tags', '--depth=1', '--', url, sha], remote);
    return;
  } catch (err) {
    if (branch.startsWith('-')) throw err;
    await githubHostGit(gitDir, ['fetch', '--quiet', '--no-tags', '--depth=200', '--', url, `refs/heads/${branch}`], remote);
    await githubHostGit(gitDir, ['cat-file', '-e', `${sha}^{commit}`], remote).catch(() => { throw err; });
  }
}

function authorOf(user) {
  const name = String(user?.name || user?.username || `user ${user?.id}`).replace(/[<>\r\n]/g, '').trim() || `user ${user?.id}`;
  let email = String(user?.email || '').trim();
  if (!email || /[<>\s]/.test(email)) {
    const handle = String(user?.username || `user-${user?.id}`).toLowerCase().replace(/[^a-z0-9._-]/g, '-') || `user-${user?.id}`;
    email = `${handle}@users.noreply.invalid`;
  }
  return { name, email };
}

/**
 * Why a released symlink's target is refused from its text alone, or null.
 * Stricter than "stays under the root": no '..' segment at all, so a target
 * cannot climb out through a directory that is itself a link, and nothing
 * under .git, so a checkout cannot be pointed at its own repository metadata.
 */
export function symlinkTargetRefusal(path, target) {
  const t = String(target ?? '');
  if (!t || t === '.') return 'is empty';
  if (t.includes('\0')) return 'contains a NUL byte';
  if (t.startsWith('/')) return 'is absolute, outside the repository';
  const segs = t.split('/');
  if (segs.includes('..')) return "climbs with '..', which can reach outside the repository";
  const dir = path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : '.';
  const resolved = posix.normalize(posix.join(dir, t)).replace(/\/+$/, '') || '.';
  if (resolved === '.' || resolved === path) return 'points at the repository root or at itself';
  if (segs[0].toLowerCase() === '.git' || resolved.split('/').some((s) => s.toLowerCase() === '.git')) return 'points into .git';
  return null;
}

function validateChange(app, files, deletions) {
  if (!Array.isArray(files) || !Array.isArray(deletions) || (files.length === 0 && deletions.length === 0)) {
    throw new AppError('a release needs at least one file or deletion', 400, 'VALIDATION');
  }
  try {
    for (const f of files) {
      if (!f || typeof f.path !== 'string' || typeof f.content !== 'string') throw new Error('each file needs { path: string, content: string }');
      assertRepoFilePath(f.path);
      if (f.encoding && !['utf-8', 'base64'].includes(f.encoding)) throw new Error(`invalid encoding '${f.encoding}'`);
      if (f.mode !== undefined && !RELEASE_MODES.has(f.mode)) throw new Error(`invalid mode '${f.mode}' for '${f.path}'`);
      if (f.mode === '120000') {
        const target = f.encoding === 'base64' ? Buffer.from(f.content, 'base64').toString('utf8') : f.content;
        const why = symlinkTargetRefusal(f.path, target);
        if (why) throw new Error(`'${f.path}' is a symlink to ${JSON.stringify(target)}, which ${why}`);
      }
    }
    for (const p of deletions) {
      if (typeof p !== 'string') throw new Error('each deletion must be a repo-relative path string');
      assertRepoFilePath(p);
    }
  } catch (err) {
    throw new AppError(`${err.message}. Nothing was released.`, 400, 'RELEASE_REFUSED');
  }
  const all = [...files.map((f) => f.path), ...deletions];
  const dup = [...new Set(all.filter((p, i) => all.indexOf(p) !== i))];
  if (dup.length) throw new AppError(`path(s) named twice: ${dup.map((p) => JSON.stringify(p)).join(', ')}. Nothing was released.`, 400, 'RELEASE_REFUSED');
  refuseEnvFilePaths(app.slug, all, { github: true });
}

/** The branch number after the highest this session has used. */
function nextReleaseNumber(app, sessionId) {
  const prefix = `coder/${app.slug}-${sessionId}-`;
  let max = 0;
  for (const { branch } of getDb().prepare('SELECT branch FROM coder_github_releases WHERE app_id = ? AND session_id = ?').all(app.id, sessionId)) {
    const n = branch.startsWith(prefix) ? branch.slice(prefix.length) : '';
    if (/^\d+$/.test(n)) max = Math.max(max, Number(n));
  }
  return max + 1;
}

function lastSessionRelease(app, sessionId) {
  return getDb().prepare(`
    SELECT id, branch, commit_sha FROM coder_github_releases
    WHERE app_id = ? AND session_id = ? ORDER BY id DESC LIMIT 1
  `).get(app.id, sessionId) || null;
}

/**
 * The tip of the session's last release branch on GitHub, when the next
 * release can go on top of it: the branch still exists and its tip descends
 * from both the workspace's base commit and the commit the last release
 * pushed. null means start a new branch.
 */
async function stackableTip(gitDir, { url, token, prior, baseSha }) {
  const git = (args) => githubHostGit(gitDir, args, { url, token });
  const isAncestor = (a, b) => git(['merge-base', '--is-ancestor', a, b]).then(() => true, () => false);
  if (!SHA_RE.test(String(prior.commit_sha)) || String(prior.branch).startsWith('-')) return null;
  const ref = `refs/heads/${prior.branch}`;
  let listing;
  let tip;
  try {
    listing = (await git(['ls-remote', '--', url, ref])).toString('utf8');
    if (!listing.split('\n').some((l) => l.endsWith(`\t${ref}`))) return null;
    await git(['fetch', '--quiet', '--no-tags', `--depth=${STACK_DEPTH}`, '--', url, ref]);
    tip = (await git(['rev-parse', '--verify', 'FETCH_HEAD^{commit}'])).toString('utf8').trim();
  } catch (err) {
    throw new AppError(
      `Could not read the pull request branch ${prior.branch} from GitHub: ${err.message}. Nothing was released.`,
      502, 'BRANCH_CHECK_FAILED',
    );
  }
  if (!SHA_RE.test(tip)) return null;
  if (!(await isAncestor(baseSha, tip)) || !(await isAncestor(prior.commit_sha, tip))) return null;
  return tip;
}

/** The branch release `n` of a session is pushed to. */
export function coderReleaseBranch(slug, sessionId, n) {
  if (!SESSION_ID_RE.test(String(sessionId))) throw new AppError('session id is not usable in a branch name', 400, 'VALIDATION');
  return `coder/${slug}-${sessionId}-${n}`;
}

function prBody({ session, user, files, deletions, baseSha, baseBranch }) {
  const lines = [
    `Released from an AppCrane coder session (${session.id}) by ${authorOf(user).name}.`,
    '',
    `Cut from \`${baseBranch}\` at ${baseSha}, the commit the coder's workspace started from.`,
    'Sandbox runs this branch. Production changes only when this pull request is merged.',
    '',
    '### Files',
    ...files.map((f) => `- \`${f.path}\``),
    ...deletions.map((p) => `- \`${p}\` (deleted)`),
  ];
  return lines.join('\n');
}

async function fetchBase(gitDir, { url, token, baseSha, baseBranch }) {
  try {
    await fetchGithubCommit(gitDir, baseSha, { url, token, branch: baseBranch });
  } catch (err) {
    throw new AppError(
      `Could not fetch the workspace's base commit ${baseSha.slice(0, 12)} from GitHub: ${err.message}. Nothing was released.`,
      502, 'BASE_FETCH_FAILED',
    );
  }
}

async function commitOnParent(gitDir, { url, token, parentSha, files, deletions, message, author }) {
  const git = (args, opts = {}) => githubHostGit(gitDir, args, { url, token, ...opts });
  const text = (b) => b.toString('utf8').trim();

  if (deletions.length) {
    const listing = (await git(['ls-tree', '-r', '-z', '--full-tree', '--name-only', parentSha])).toString('utf8');
    const present = new Set(listing.split('\0').filter(Boolean));
    const missing = deletions.filter((p) => !present.has(p));
    if (missing.length) {
      throw new AppError(
        `cannot delete ${missing.map((p) => JSON.stringify(p)).join(', ')}: not in ${parentSha.slice(0, 12)}, the commit this release goes on. Nothing was released.`,
        404, 'DELETE_PATH_NOT_FOUND',
      );
    }
  }

  const blobs = [];
  for (const f of files) {
    const buf = f.encoding === 'base64' ? Buffer.from(f.content, 'base64') : Buffer.from(f.content, 'utf-8');
    blobs.push({ path: f.path, mode: f.mode || '100644', sha: text(await git(['hash-object', '-w', '--no-filters', '--stdin'], { input: buf })) });
  }

  const idxDir = mkdtempSync(join(tmpdir(), 'appcrane-coder-idx-'));
  try {
    const env = { GIT_INDEX_FILE: join(idxDir, 'index') };
    await git(['read-tree', `${parentSha}^{tree}`], { env });
    if (blobs.length) {
      await git(['update-index', '-z', '--index-info'], { env, input: blobs.map((b) => `${b.mode} blob ${b.sha}\t${b.path}\0`).join('') });
    }
    if (deletions.length) {
      await git(['update-index', '-z', '--index-info'], { env, input: deletions.map((p) => `0 ${'0'.repeat(40)}\t${p}\0`).join('') });
    }
    const tree = text(await git(['write-tree'], { env }));
    if (text(await git(['ls-tree', '-z', '--full-tree', tree])) === '') {
      throw new AppError('refusing to open a pull request that deletes every file in the repository. Nothing was released.', 422, 'EMPTY_TREE');
    }
    const identity = {
      GIT_AUTHOR_NAME: author.name,
      GIT_AUTHOR_EMAIL: author.email,
      GIT_COMMITTER_NAME: LOCAL_GIT_IDENTITY.name,
      GIT_COMMITTER_EMAIL: LOCAL_GIT_IDENTITY.email,
    };
    return text(await git(['commit-tree', '--no-gpg-sign', tree, '-p', parentSha], { env: identity, input: message }));
  } catch (err) {
    if (err instanceof AppError) throw err;
    throw new AppError(`Could not build the release commit: ${err.message}. Nothing was released.`, 500, 'COMMIT_FAILED');
  } finally {
    rmSync(idxDir, { recursive: true, force: true });
  }
}

/**
 * Branches a release in this process is pushing and has not recorded yet, as
 * `<app id>:<session id>:<branch>`. With the coder_github_releases row they
 * answer "did this session create that branch?" when its push is rejected.
 */
const branchClaims = new Set();
const claimKey = (app, sessionId, branch) => `${app.id}:${sessionId}:${branch}`;

function sessionReleasedBranch(app, sessionId, branch) {
  return !!getDb().prepare('SELECT 1 FROM coder_github_releases WHERE app_id = ? AND session_id = ? AND branch = ?')
    .get(app.id, sessionId, branch);
}

/** Another release of the session is pushing, or recorded one after `priorId`. */
function sessionMovedOn(app, sessionId, priorId) {
  const prefix = claimKey(app, sessionId, '');
  for (const key of branchClaims) if (key.startsWith(prefix)) return true;
  return !!getDb().prepare('SELECT 1 FROM coder_github_releases WHERE app_id = ? AND session_id = ? AND id > ?')
    .get(app.id, sessionId, priorId);
}

/**
 * Push a NEW release branch. A branch that already exists on GitHub is
 * someone else's (or a stale leftover) and the next number is tried; one that
 * this session created is never stepped over, because the release that pushed
 * it is the one every later release of the session stacks on.
 */
async function pushBranch(gitDir, { url, token, commit, app, sessionId, claims, priorId }) {
  if (sessionMovedOn(app, sessionId, priorId)) throw sessionBranchTaken(null);
  let n = nextReleaseNumber(app, sessionId);
  let lastErr = null;
  for (let attempt = 0; attempt < MAX_BRANCH_ATTEMPTS; attempt++, n++) {
    const branch = coderReleaseBranch(app.slug, sessionId, n);
    const key = claimKey(app, sessionId, branch);
    if (branchClaims.has(key) || sessionReleasedBranch(app, sessionId, branch)) throw sessionBranchTaken(branch);
    branchClaims.add(key);
    claims.push(key);
    try {
      await githubHostGit(gitDir, ['push', '--quiet', '--porcelain', '--', url, `${commit}:refs/heads/${branch}`], { url, token });
      return branch;
    } catch (err) {
      lastErr = err;
      if (!/rejected|already exists|non-fast-forward|fetch first/i.test(err.message)) break;
      if (sessionReleasedBranch(app, sessionId, branch)) throw sessionBranchTaken(branch);
      branchClaims.delete(key);
    }
  }
  throw new AppError(`Could not push the release branch to GitHub: ${lastErr?.message}. Nothing was released.`, 502, 'PUSH_FAILED');
}

function sessionBranchTaken(branch) {
  return new AppError(
    `Another release of this session ${branch ? `created ${branch}` : 'pushed its branch'} while this one was being prepared. Nothing was released; `
    + 'release again to add this change to that branch and its pull request.',
    409, 'RELEASE_IN_PROGRESS',
  );
}

/** A fast-forward of the session's open branch; never forced. */
async function pushStacked(gitDir, { url, token, commit, branch }) {
  try {
    await githubHostGit(gitDir, ['push', '--quiet', '--porcelain', '--', url, `${commit}:refs/heads/${branch}`], { url, token });
    return branch;
  } catch (err) {
    throw new AppError(
      `Could not add this release to ${branch} on GitHub (did the branch change while releasing?): ${err.message}. Nothing was released; release again.`,
      502, 'PUSH_FAILED',
    );
  }
}

async function startSandboxDeploy({ app, branch, commit, message, user, deps }) {
  const db = getDb();
  const deployer = deps?.deployApp ? deps : await import('../deployer.js');
  const { getPortsForSlot } = deps?.getPortsForSlot ? deps : await import('../portAllocator.js');
  const { assertNoRestoreInProgress } = await import('../managedDbRestoreGuard.js');
  assertNoRestoreInProgress(app.slug, 'sandbox');
  if (deployer.assertNoInflightDeploy) deployer.assertNoInflightDeploy(db, app.id, 'sandbox', app.slug);
  await deployer.refuseDeployForMemory({ db, app, env: 'sandbox', userId: user?.id ?? null });
  const id = db.prepare(`
    INSERT INTO deployments (app_id, env, status, commit_hash, commit_message, log, git_ref, deployed_by)
    VALUES (?, 'sandbox', 'pending', ?, ?, ?, ?, ?)
  `).run(app.id, commit, message, `Coder release: pull request branch ${branch}`, branch, user?.id ?? null).lastInsertRowid;
  const fresh = db.prepare('SELECT * FROM apps WHERE id = ?').get(app.id);
  Promise.resolve()
    .then(() => deployer.deployApp(id, fresh, 'sandbox', getPortsForSlot(fresh.slot), { ref: branch }))
    .catch((err) => log.error(`Coder release deploy #${id} of ${branch} failed: ${err.message}`));
  return Number(id);
}

/**
 * Release the selected workspace changes of a GitHub-connected app as a pull
 * request. A failure before the push throws a named AppError and leaves GitHub
 * untouched. Once the branch is pushed, a failure to open the pull request or
 * start the sandbox deploy is reported in `errors` with what did happen.
 *
 * `deps` exists for tests ({ deployApp, getPortsForSlot, assertNoInflightDeploy,
 * refuseDeployForMemory, openPullRequest }); production callers never pass it.
 */
export async function releaseToPullRequest({ app, session, user, files, deletions = [], message, deps = null }) {
  if (!isGitHubCoderApp(app)) throw new AppError(`'${app?.slug}' is not a GitHub-connected app.`, 400, 'NOT_GITHUB_APP');
  const token = await githubCoderToken(app);
  validateChange(app, files, deletions);
  const { url, owner, repo } = cleanGithubRepo(app);
  const baseBranch = app.branch || 'main';

  const { workspaceBaseCommit } = await import('./appContainer.js');
  const baseSha = workspaceBaseCommit(app.slug, session.workspace_dir);
  if (!baseSha || !SHA_RE.test(baseSha)) {
    throw new AppError(
      'AppCrane has no record of the commit this workspace was cloned at, so it cannot cut a pull request branch from it. '
      + 'Start a new coder session and release from there. Nothing was released.',
      409, 'NO_BASE_COMMIT',
    );
  }

  const author = authorOf(user);
  const scratch = mkdtempSync(join(tmpdir(), 'appcrane-coder-release-'));
  const gitDir = join(scratch, 'repo.git');
  let commit;
  let branch;
  let stackedOn = null;
  let recordId = null;
  let recordError = null;
  const claims = [];
  try {
    try {
      await githubHostGit(null, ['init', '--quiet', '--bare', '--template=', gitDir], { url, token });
    } catch (err) {
      throw new AppError(`Could not prepare the release: ${err.message}. Nothing was released.`, 500, 'COMMIT_FAILED');
    }
    await fetchBase(gitDir, { url, token, baseSha, baseBranch });
    const prior = lastSessionRelease(app, session.id);
    stackedOn = prior ? await stackableTip(gitDir, { url, token, prior, baseSha }) : null;
    commit = await commitOnParent(gitDir, { url, token, parentSha: stackedOn || baseSha, files, deletions, message, author });
    branch = stackedOn
      ? await pushStacked(gitDir, { url, token, commit, branch: prior.branch })
      : await pushBranch(gitDir, { url, token, commit, app, sessionId: session.id, claims, priorId: prior?.id ?? 0 });
    try {
      recordId = getDb().prepare(`
        INSERT INTO coder_github_releases (app_id, session_id, branch, base_sha, commit_sha, released_by)
        VALUES (?, ?, ?, ?, ?, ?)
      `).run(app.id, session.id, branch, baseSha, commit, user?.id ?? null).lastInsertRowid;
    } catch (err) {
      recordError = err;
    }
  } finally {
    for (const key of claims) branchClaims.delete(key);
    rmSync(scratch, { recursive: true, force: true });
  }

  const errors = [];
  let pr = null;
  try {
    const { openPullRequest } = deps?.openPullRequest ? deps : await import('../githubPullRequest.js');
    pr = await openPullRequest({
      owner, repo, token, head: branch, base: baseBranch,
      title: message.split('\n')[0].slice(0, 120),
      body: prBody({ session, user, files, deletions, baseSha, baseBranch }),
    });
  } catch (err) {
    errors.push({
      step: 'pull_request',
      code: err.code || 'PR_FAILED',
      message: `The branch ${branch} was pushed, but the pull request could not be opened: ${scrubToken(err.message, token)}`,
    });
  }

  let deploymentId = null;
  try {
    deploymentId = await startSandboxDeploy({ app, branch, commit, message, user, deps });
  } catch (err) {
    const code = err.code || 'DEPLOY_START_FAILED';
    errors.push({ step: 'sandbox_deploy', code, message: `The branch ${branch} was pushed, but its sandbox deploy did not start: ${scrubToken(err.message, token)}` });
  }

  try {
    if (recordError) throw recordError;
    getDb().prepare('UPDATE coder_github_releases SET pr_number = ?, pr_url = ?, deployment_id = ? WHERE id = ?')
      .run(pr?.number ?? null, pr?.html_url ?? null, deploymentId, recordId);
  } catch (err) {
    errors.push({ step: 'record', code: 'RECORD_FAILED', message: `The release was not recorded: ${err.message}` });
  }

  log.info(`Coder release: ${app.slug} ${commit.slice(0, 12)} on ${branch}${pr ? ` (PR #${pr.number})` : ''}`);
  const out = {
    kind: 'pull_request',
    branch,
    base_sha: baseSha,
    commit_sha: commit,
    pr_number: pr?.number ?? null,
    pr_url: pr?.html_url ?? null,
    deployment_id: deploymentId,
    released: files.map((f) => f.path),
    deleted: [...deletions],
    stacked: !!stackedOn,
  };
  if (pr?.reused) out.pr_reused = true;
  if (errors.length) out.errors = errors;
  return out;
}
