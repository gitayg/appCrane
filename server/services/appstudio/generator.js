import { execFileSync, spawn } from 'child_process';
import { mkdirSync, existsSync, readFileSync, rmSync, writeFileSync, chmodSync } from 'fs';
import { join, resolve } from 'path';
import { writeFileInside } from '../../utils/paths.js';
import { decrypt } from '../encryption.js';
import { tokenGitEnv, scrubToken } from '../githubGitAuth.js';
import { assertCapacity } from '../containerLimit.js';
import { withBuild } from '../buildGate.js';
import { touchStudioImage, studioImageRemoval } from './studioImageReaper.js';
import { runAgentNew } from '../llm/runAgent.js';
import { syncDeployhubVersionInWorkspace } from './workspacePush.js';
import { writeSnapshot } from '../github/snapshot.js';
import { renderOpenCommentsSection } from '../enhancementComments.js';
import { formatToolBreadcrumb } from './toolBreadcrumb.js';
import log from '../../utils/logger.js';
import { getPlatformAnthropicKey } from '../platformAnthropicKey.js';

const GEN_MODEL       = process.env.APPSTUDIO_CODER_MODEL || 'claude-sonnet-4-6';
const GEN_TIMEOUT_MS  = parseInt(process.env.APPSTUDIO_TIMEOUT_MS || '1800000', 10);
const STUDIO_IMAGE    = process.env.APPSTUDIO_IMAGE || 'appcrane-studio:latest';

/**
 * `git ls-remote --heads <url> <branch>` — returns true iff the branch
 * exists on the remote. Silent on errors (treats unreachable / auth
 * failure as "doesn't exist" so coding still attempts the normal path
 * and fails loudly via the clone instead).
 */
export function checkRemoteBranchExists(repoUrl, gitEnv, token, branch, onLog) {
  try {
    const out = execFileSync('git', ['ls-remote', '--heads', '--', repoUrl, branch], { // host-git-ok: no repository
      stdio: 'pipe', timeout: 30000, ...(gitEnv ? { env: gitEnv } : {}),
    }).toString().trim();
    return out.length > 0;
  } catch (err) {
    onLog?.(`[studio:git] ls-remote check failed (treating as no-branch): ${scrubToken(err.stderr?.toString() || err.message, token).slice(0, 120)}`);
    return false;
  }
}

/**
 * GitHub API: returns the first OPEN PR whose head ref matches `branch`,
 * or null if none open / the API call fails. Used to refuse a re-coding
 * attempt that would otherwise rewrite an active PR's history.
 */
async function checkOpenPr(app, branch, token, onLog) {
  if (!app?.github_url) return null;
  const m = app.github_url.match(/github\.com[/:]([^/]+)\/([^/]+?)(?:\.git)?$/);
  if (!m) return null;
  const [, owner, repo] = m;
  try {
    const headers = { 'Accept': 'application/vnd.github.v3+json', 'User-Agent': 'AppCrane-Coder' };
    if (token) headers.Authorization = `token ${token}`;
    const url = `https://api.github.com/repos/${owner}/${repo}/pulls?state=open&head=${owner}:${encodeURIComponent(branch)}&per_page=1`;
    const r = await fetch(url, { headers });
    if (!r.ok) return null;
    const arr = await r.json();
    return Array.isArray(arr) && arr.length ? arr[0] : null;
  } catch (err) {
    onLog?.(`[studio:git] open-PR check failed (proceeding without it): ${err.message}`);
    return null;
  }
}

/**
 * Safety net for the planner-prompt rule that says "if deployhub.json
 * exists, bump it to match package.json's version". The agent sometimes
 * forgets to touch deployhub.json even though the prompt asks for both;
 * this post-process sync rewrites deployhub.json's version field to
 * match package.json's whenever they drift.
 *
 * Skips silently when either file is missing or unreadable — never
 * throws. Failures log a non-fatal warning via onLog.
 */
// After the agent has run, the workspace is the agent's: a deployhub.json it
// replaced with a symlink would turn a host write here into a write to any
// file the AppCrane user owns. So the read-modify-write runs in a helper
// container (appstudio/workspacePush.js).
function syncDeployhubVersion(workspaceDir, onLog) {
  const moved = syncDeployhubVersionInWorkspace(workspaceDir);
  if (moved) onLog?.(`[studio] Synced deployhub.json version ${moved} (matches package.json)`);
}

function workspaceRoot() {
  return join(resolve(process.env.DATA_DIR || './data'), 'appstudio-jobs');
}

function jobDir(jobId) {
  return join(workspaceRoot(), String(jobId)); // nosemgrep: path-join-resolve-traversal — jobId is an integer from DB
}

export function cleanupWorkspace(jobId) {
  try { rmSync(jobDir(jobId), { recursive: true, force: true }); } catch (_) {}
}

const STUDIO_IMAGE_VERSION = '7'; // bump to force image rebuild (4: bash — the agent had no working shell without it; 5: ~/.claude owned by studio, uid/gid pinned; 6: Node 22, CVE-2026-111497; 7: Node 24)
// v3 (2026-05-03): rebuild to pull latest @anthropic-ai/claude-code in
// case a cached older CLI looks at a different credentials.json path
// than what AppCrane mounts. Symptom: "Not logged in · Please run /login"
// even with valid OAuth credentials uploaded.

// Build the studio Docker image when missing or outdated.
//
// Recipe lives in infra/studio.Dockerfile (checked into git so the build
// path is reviewable + re-runnable by hand via scripts/build-studio-image.sh).
// We copy the file into a scratch build context and pass STUDIO_IMAGE_VERSION
// as a build-arg so the label tracks the JS const here.
//
// Falls back to writing the recipe inline if the checked-in file is somehow
// missing — keeps dev hosts running before they pull the latest tree.
export async function ensureStudioImage(onLog) {
  // Before the inspect: the idle reaper (studioImageReaper.js) either sees this
  // touch and keeps the image, or is already removing it and we wait, then build.
  touchStudioImage();
  await studioImageRemoval();
  try {
    const info = execFileSync('docker', ['image', 'inspect', '--format', '{{index .Config.Labels "appcrane.studio.version"}}', STUDIO_IMAGE], { stdio: 'pipe', timeout: 10000 });
    if (info.toString().trim() === STUDIO_IMAGE_VERSION) { touchStudioImage(); return; }
    onLog?.('[studio] Studio image outdated, rebuilding…');
  } catch (_) {
    onLog?.('[studio] Building studio image (one-time setup, ~2 min)…');
  }

  const buildDir = join(workspaceRoot(), '_image-build');
  mkdirSync(buildDir, { recursive: true });

  // Resolve infra/studio.Dockerfile relative to this file
  // (server/services/appstudio/generator.js → ../../../infra/studio.Dockerfile)
  const checkedInDockerfile = resolve(import.meta.dirname, '..', '..', '..', 'infra', 'studio.Dockerfile');
  const buildDockerfile = join(buildDir, 'Dockerfile');
  if (existsSync(checkedInDockerfile)) {
    writeFileSync(buildDockerfile, readFileSync(checkedInDockerfile, 'utf8')); // host-read-ok: AppCrane's own infra/studio.Dockerfile
  } else {
    onLog?.('[studio] infra/studio.Dockerfile missing — using inline recipe');
    writeFileSync(buildDockerfile, [
      'ARG STUDIO_IMAGE_VERSION=7',
      'FROM node:24-alpine',
      'ARG STUDIO_IMAGE_VERSION',
      'LABEL appcrane.studio.version="${STUDIO_IMAGE_VERSION}"',
      // bash: alpine has none, and Claude Code's Bash tool spawns bash.
      'RUN apk add --no-cache git bash',
      'ARG CLAUDE_CODE_FRESH=',
      'RUN npm install -g @anthropic-ai/claude-code',
      'RUN addgroup -S -g 101 studio && adduser -S -u 100 -G studio studio \\',
      '    && mkdir -p /home/studio/.claude /workspace \\',
      '    && chown -R studio:studio /home/studio /workspace',
      'USER studio',
    ].join('\n'));
  }

  // Never beside an image prune (services/buildGate.js): this build starts the moment a deploy
  // completes, while that deploy's `docker image prune` runs, and the prune deleted the base
  // image's blobs mid-pull ("failed commit on ref ... rename ... no such file or directory").
  await withBuild(() => new Promise((res, rej) => {
    const build = spawn('docker', [
      'build',
      '--build-arg', `STUDIO_IMAGE_VERSION=${STUDIO_IMAGE_VERSION}`,
      // A new value every build, so BuildKit never reuses a cached Claude Code layer.
      '--build-arg', `CLAUDE_CODE_FRESH=${Date.now()}`,
      '-t', STUDIO_IMAGE,
      buildDir,
    ], { stdio: 'pipe' });
    // The last lines of build output travel WITH the failure. "docker build
    // failed (exit 1)" was the whole message, and it read identically whether
    // npm could not reach the registry, the disk was full, or the base image
    // pull was refused -- so the one error a user sees when the coder will not
    // start gave them nothing to act on, or to ask anyone about.
    const tail = [];
    const emit = (l) => {
      if (!l.trim()) return;
      onLog?.(`[build] ${l}`);
      tail.push(l.trim());
      if (tail.length > 12) tail.shift();
    };
    build.stdout.on('data', (c) => c.toString().split('\n').forEach(emit));
    build.stderr.on('data', (c) => c.toString().split('\n').forEach(emit));
    build.on('error', rej);
    build.on('close', (code) => {
      if (code === 0) return res();
      const why = tail.slice(-6).join('\n');
      rej(new Error(
        `Could not build the coder's agent image (docker build exited ${code}).`
        + (why ? `\nLast output:\n${why}` : ' Docker produced no output.'),
      ));
    });
  }));

  touchStudioImage();
  onLog?.('[studio] Studio image ready');
}

export async function cloneForCode(dir, app, baseBranch, branchName, onLog) {
  const workspaceDir = join(dir, 'workspace');
  mkdirSync(workspaceDir, { recursive: true });
  chmodSync(workspaceDir, 0o777); // explicit chmod — mkdirSync mode is clipped by umask

  // The token travels in the git child's environment as an http.extraHeader,
  // never in the URL: a tokenized URL lands in argv and in the workspace's
  // .git/config, and this workspace is mounted into the coding container.
  let token = null;
  let gitEnv = null;
  if (app.github_token_encrypted) {
    try {
      token = decrypt(app.github_token_encrypted);
      gitEnv = tokenGitEnv(app.github_url, token);
    } catch (_) { gitEnv = null; }
  }

  // Detect whether the branch already exists on the remote — happens when a
  // prior coder run pushed the branch and this is a re-coding attempt for
  // the same enhancement. Three cases:
  //   1. Branch exists AND has an open PR  → REFUSE. Force-pushing would
  //      rewrite the PR's history; we don't want to silently destroy review
  //      comments / approvals tied to the original commits.
  //   2. Branch exists, no open PR         → clone FROM that branch so the
  //      agent's new work goes on top of the prior commits. push then
  //      fast-forwards naturally — no force needed.
  //   3. Branch does not exist             → clone baseBranch + create the
  //      new branch (original behavior).
  // Avoids the previous bug where every re-coding attempt force-pushed and
  // wiped out the prior coder's commits (and any open PR's history).
  const remoteBranchExists = checkRemoteBranchExists(app.github_url, gitEnv, token, branchName, onLog);
  let cloneFromBranch = baseBranch;
  let isContinuation  = false;
  if (remoteBranchExists) {
    const openPr = await checkOpenPr(app, branchName, token, onLog);
    if (openPr) {
      throw new Error(
        `Branch ${branchName} already has open PR #${openPr.number} (${openPr.html_url}). ` +
        `Re-coding would overwrite the PR's history. Close or merge the PR first, ` +
        `then re-trigger coding.`,
      );
    }
    onLog?.(`[studio:git] Branch ${branchName} already exists on remote — continuing on top of prior commits`);
    cloneFromBranch = branchName;
    isContinuation  = true;
  }

  onLog?.(`[studio:git] Cloning ${app.github_url} (${cloneFromBranch})…`);
  try {
    execFileSync('git', ['clone', '--depth', '1', '--branch', cloneFromBranch, '--', app.github_url, workspaceDir], { // host-git-ok: pre-mount
      timeout: 120000, stdio: 'pipe', ...(gitEnv ? { env: gitEnv } : {}),
    });
  } catch (err) {
    throw new Error(scrubToken(err.message, token));
  }

  execFileSync('git', ['-C', workspaceDir, 'config', 'user.email', 'appstudio@appcrane.local'], { stdio: 'pipe' }); // host-git-ok: pre-mount
  execFileSync('git', ['-C', workspaceDir, 'config', 'user.name', 'AppStudio'], { stdio: 'pipe' }); // host-git-ok: pre-mount
  if (isContinuation) {
    // Already on the right branch from --branch above; nothing to create.
    onLog?.(`[studio:git] On branch ${branchName} (continuation)`);
  } else {
    onLog?.(`[studio:git] Creating branch ${branchName}…`);
    execFileSync('git', ['-C', workspaceDir, 'checkout', '-b', branchName], { stdio: 'pipe' }); // host-git-ok: pre-mount
  }

  // Make workspace fully accessible to the container's studio user.
  // chmod 777 works regardless of who runs AppCrane (no root needed) and
  // ensures directory execute bits are set so the studio user can traverse all paths.
  try { execFileSync('chmod', ['-R', '777', workspaceDir], { stdio: 'pipe' }); } catch (_) {}
  try { execFileSync('chown', ['-R', '1000:1000', workspaceDir], { stdio: 'pipe' }); } catch (_) {}

  // A cloned repo may commit CLAUDE.md as a link out of the workspace.
  writeFileInside(workspaceDir, join(workspaceDir, 'CLAUDE.md'), buildWorkspaceClaude()); // nosemgrep

  // Drop a GitHub-state snapshot into .appcrane/ before the container starts.
  // The token stays on the host. Fail-soft: snapshot errors do not block coding.
  try { await writeSnapshot(app, workspaceDir, onLog); } catch (err) {
    log.warn(`AppStudio: snapshot write failed for ${app.slug}: ${err.message}`);
  }

  onLog?.(`[studio:git] Workspace ready at host path ${workspaceDir}`);
  return workspaceDir;
}

function buildWorkspaceClaude() {
  return `# AppStudio Coder Agent — Environment Guide

## Where you are
You are running inside a Docker container as the \`studio\` user.
- Your working directory is \`/workspace\` — the full app codebase, pre-cloned from GitHub.
- You can read and write all files in \`/workspace\`.
- \`/studio/prompt.txt\` contains the full task description (already loaded as your prompt).

## Your job
Implement exactly the files described in the approved plan.
Make all changes directly in \`/workspace\`.

## When you are done
Just write your files and exit. The host handles staging, commit, push, and deploy automatically — you never need to run any git command. (Pre-v2.2.15 this prompt asked you to \`git add\`; that was wasteful — runner.js has always done that itself.)

## Version bump (required)
Always apply a patch version bump to \`package.json\` — increment the last digit of the \`version\` field (e.g. \`1.2.3\` → \`1.2.4\`). Do this even if the plan does not list it. This is mandatory for every enhancement.

## Hard constraints
- Do NOT run \`npm install\` or \`yarn\` for a full install — the host regenerates \`package-lock.json\` automatically after you finish if you modified \`package.json\`.
- Do NOT start or restart any server or process.
- Do NOT run tests.
- Do NOT push to git.
- Do NOT modify files outside the plan unless fixing a direct dependency.
- Do NOT add unrelated refactoring or "improvements".
- Do NOT modify database schemas or deploy configs unless the plan explicitly lists them.

## Git safe directory
If git warns about safe.directory, run:
\`\`\`
git config --global --add safe.directory /workspace
\`\`\`
`;
}

function buildPrompt({ plan, summary, agentContext, contextDoc, enhancementMessage, enhancementId }) {
  const testSection = plan?.test_files?.length
    ? `# Test files to write\nThe plan requires these test files (create or update each one):\n${
        plan.test_files.map(f => `- ${f.path} (${f.action}): ${f.what}`).join('\n')
      }\nFollow the testing framework and style already used in the repo.`
    : '# Tests\nNo specific test files were planned. If you can identify an appropriate test file to add coverage for your changes, create it.';

  const contextSection = contextDoc
    ? `# Codebase context\nUse this architectural overview to skip broad exploration. Read specific files directly when you need exact details.\n\n${contextDoc}\n`
    : '';

  // Open feedback comments (bugs / notes / reviews) the operator added on
  // the request since the last code attempt. Empty when nothing's open.
  const openFeedback = enhancementId ? renderOpenCommentsSection(enhancementId) : '';

  return `You are implementing an approved change to an existing application.
The codebase is already cloned into the current working directory.

${contextSection}# Project history
A GitHub state snapshot has been written to \`.appcrane/github-snapshot.md\` in
the workspace. It contains recent commits, open pull requests, open feature
requests, and recent releases. Read it if you need to understand what has
already shipped or what is in flight before changing files.

# Enhancement request
${enhancementMessage}
${openFeedback ? '\n' + openFeedback + '\n' : ''}
# Approved plan
\`\`\`json
${JSON.stringify(plan, null, 2)}
\`\`\`

# Plan summary
${summary}

${testSection}

# Per-app context from the operator
${agentContext || '(none)'}

# Rules
- Implement all files listed in files_to_change AND all files listed in test_files.
- Do NOT modify database schemas or deploy configs unless the plan explicitly lists them.
- Do NOT add unrelated refactoring or "improvements".
- Do NOT run tests, npm install, or any server — just write the files.
- Stage all changes when done — the runner will commit and push.
- Do NOT push.`;
}

// (No embedded runner.js — runAgentNew invokes claude directly inside the
// container, parses stream-json on the host, and uses container exit code
// in place of the previous /sentinel/done file.)

/**
 * Clone a specific branch from GitHub to a local dir for the build/deploy phase.
 */
export function cloneForBuild(jobId, app, branch) {
  const dir = join(workspaceRoot(), `build-${jobId}`); // nosemgrep: path-join-resolve-traversal — jobId is integer
  if (existsSync(dir)) rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });

  let token = null;
  let gitEnv = null;
  if (app.github_token_encrypted) {
    try {
      token = decrypt(app.github_token_encrypted);
      gitEnv = tokenGitEnv(app.github_url, token);
    } catch (_) { gitEnv = null; }
  }

  try {
    execFileSync('git', ['clone', '--depth', '1', '--branch', branch, '--', app.github_url, dir], { // host-git-ok: fresh build clone, never mounted into an agent
      timeout: 120000, stdio: 'pipe', ...(gitEnv ? { env: gitEnv } : {}),
    });
  } catch (err) {
    throw new Error(scrubToken(err.message, token));
  }
  log.info(`AppStudio: cloned branch ${branch} for build into ${dir}`);
  return dir;
}

/**
 * Run Claude Code inside a Docker container to implement the plan.
 * The repo is cloned on the host before the container starts — no git credentials
 * are passed into the container. When Claude Code finishes writing files it writes
 * a sentinel file; the host detects it and calls onCodingDone(workspaceDir, branchName)
 * to run git add/commit/push. Returns { branchName }.
 */
export async function generateCode({ jobId, app, enhancementId, plan, summary, agentContext, contextDoc, enhancementMessage, onLog, onCodingDone, branchName: callerBranchName }) {
  const dir = jobDir(jobId);
  if (existsSync(dir)) rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });

  await ensureStudioImage(onLog);

  // Caller (worker.js handleCode) computes a -rN suffix on retries so
  // the new attempt doesn't clash with a still-open PR pointing at the
  // previous branch — see worker.js comment on the same logic. Fall
  // back to the deterministic name when the caller didn't pass one
  // (e.g. older worker code paths).
  const branchName   = callerBranchName || `appstudio/${enhancementId}-${app.slug}`;

  // Clone the repo on the host — no credentials reach the container
  const workspaceDir = await cloneForCode(dir, app, app.branch || 'main', branchName, onLog);
  const prompt = buildPrompt({ plan, summary, agentContext, contextDoc, enhancementMessage, enhancementId });
  if (contextDoc) onLog?.(`[studio] Injected codebase context (${contextDoc.length} chars) — coder will skip orientation exploration`);

  const containerName = `appcrane-studio-${jobId}`;
  assertCapacity();
  onLog?.(`[studio] Starting container ${containerName} (git credentials stay on host)`);
  log.info(`AppStudio: running container ${containerName}`);

  // Again, right before the run: the clone above can outlast the image's idle window.
  await ensureStudioImage(onLog);
  const runner = runAgentNew({
    image:         STUDIO_IMAGE,
    containerName,
    workspaceDir,
    prompt,
    apiKey:        getPlatformAnthropicKey(),
    model:         GEN_MODEL,
    timeoutMs:     GEN_TIMEOUT_MS + 60000,
    appSlug:       app.slug,
    labels:        {
      'appcrane.container.type': 'job',
      'enhancement_id':          String(enhancementId),
    },
    memory: '2g',
    cpus:   '1',
  });

  return new Promise((resolve, reject) => {
    let timedOut = false;
    // Heartbeat: between container start and the first stream-json event,
    // there's a 30-120s gap while Claude initializes + makes its first
    // API call + the model "thinks" before any output. Without this, the
    // log goes silent and the user thinks the coder is stuck. Tick every
    // 15s with elapsed time + a short status; cancel on first real event.
    const hbStart = Date.now();
    let firstEventSeen = false;
    const hbStatus = () => {
      const sec = Math.round((Date.now() - hbStart) / 1000);
      if (sec < 30)  return `Container starting + Claude initializing… (${sec}s)`;
      if (sec < 90)  return `Waiting on Claude — model is reading the plan + repo context… (${sec}s)`;
      if (sec < 180) return `Still waiting — first tool call should appear any moment (${sec}s)`;
      return `Long wait — model may be doing extended planning (${sec}s)`;
    };
    const hb = setInterval(() => {
      if (firstEventSeen) return;
      onLog?.(`[studio:heartbeat] ${hbStatus()}`);
    }, 15000);
    const stopHb = () => { firstEventSeen = true; clearInterval(hb); };

    runner.on('system', () => stopHb()); // 'system' event fires on stream init — earliest signal
    runner.on('data', (ev) => {
      stopHb();
      if (ev.type === 'text')      onLog?.(ev.text);
      else if (ev.type === 'tool') {
        const crumb = formatToolBreadcrumb(ev);
        if (crumb) onLog?.(`[studio:tool] ${crumb}`);
      }
    });
    runner.on('result', (ev) => {
      stopHb();
      onLog?.(`[studio:result] ${ev.inputTokens + ev.outputTokens} tokens · $${(ev.costUsdCents / 100).toFixed(3)}`);
    });
    runner.on('error', (err) => {
      stopHb();
      timedOut = /timed out/i.test(err.message);
      // Best-effort container kill on timeout
      if (timedOut) {
        try { execFileSync('docker', ['stop', '-t', '5', containerName], { stdio: 'pipe', timeout: 15000 }); } catch (_) {}
      }
      reject(timedOut ? new Error('Code generation timed out') : err);
    });
    runner.on('exit', async (code) => {
      stopHb();
      if (timedOut) return; // already rejected via 'error'
      if (code !== 0) return reject(new Error(`Studio container exited with code ${code}`));
      // Container exit 0 = claude finished cleanly. This replaces the prior
      // /sentinel/done file: a clean exit IS the success signal.
      try { syncDeployhubVersion(workspaceDir, onLog); } catch (e) { onLog?.(`[studio] deployhub.json sync failed (non-fatal): ${e.message}`); }
      onLog?.('[studio] Coding complete — committing and pushing…');
      try {
        await onCodingDone?.(workspaceDir, branchName);
      } catch (err) {
        return reject(err);
      }
      resolve({ branchName });
    });

    runner.start();
  });
}
