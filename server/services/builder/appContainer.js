import { execFileSync } from 'child_process';
import { mkdirSync, chmodSync, existsSync, rmSync, readdirSync, mkdtempSync, openSync, closeSync, renameSync, writeFileSync, readFileSync, readSync } from 'fs';
import { tmpdir } from 'os';
import { join, resolve } from 'path';
import { getDb } from '../../db.js';
import { usesLocalRepo, cloneLocalRepoForDeploy } from '../managedRepo.js';
import { isEnvFilePath } from '../envFilePushGuard.js';
import { runWorkspaceGit } from './workspaceRunner.js';
import { importWorkspaceBundleSync } from '../localGit.js';
import { ensureStudioImage } from '../appstudio/generator.js';
import { writeSnapshot } from '../github/snapshot.js';
import { prepareSkillsMount } from '../skills.js';
import { prepareClaudeCredentialsMount } from '../claudeCredentials.js';
import log from '../../utils/logger.js';
import { jobStarted, trackJobSync } from '../jobHealth.js';
import { OOM_APP_FLAG } from '../oomPriority.js';
import { CPU_APP_FLAG } from '../cpuPriority.js';
import { admitContainer, reserveMemory } from '../memoryAdmission.js';
import { resolveHostGatewayAddHostSync } from '../hostGateway.js';
import { helperSandboxArgs, fitHelperArgv, releaseHelperSandboxFor } from './helperSandbox.js';
import { NPM_CACHE_MOUNT } from '../appstudio/workspacePush.js';
import { isolatedGitArgs, isolatedGitEnv } from '../localGit.js';
import { isGitHubCoderApp, githubCoderToken, cleanGithubRepo, githubHostGit, fetchGithubCommit } from './githubRelease.js';
import { restoreSavedWork } from './restoreSavedWork.js';

const STUDIO_IMAGE  = process.env.APPSTUDIO_IMAGE || 'appcrane-studio:latest';
const IDLE_EVICT_MS = parseInt(process.env.CODER_IDLE_MS || '1800000', 10); // 30 min
const SWEEP_MS      = 5 * 60 * 1000;

// slug -> AppContainer state
const containers = new Map();
// slug -> Promise (in-flight create — multiple callers wait on the same one)
const creating = new Map();
// Subscribers notified when a container is evicted: fn(slug, reason)
const evictSubs = new Set();

function rootDir() {
  return resolve(join(process.env.DATA_DIR || './data', 'app-containers'));
}
function appDir(slug) { return join(rootDir(), slug); }
function workspaceDirFor(slug) { return join(appDir(slug), 'workspace'); }

/**
 * Where Claude Code keeps conversation transcripts inside the container.
 *
 * MEASURED, not assumed, inside the real appcrane-studio image (CLI 2.1.197),
 * with HOME=/home/studio and cwd=/workspace:
 *
 *   - `claude -p --resume <uuid>` with nothing on disk        -> "No conversation
 *     found with session ID: <uuid>"
 *   - the same id planted at $HOME/.claude/sessions/<uuid>.jsonl -> still "No
 *     conversation found" (that directory holds IPC key/json files, not chats)
 *   - the same id planted at $HOME/.claude/projects/-workspace/<uuid>.jsonl ->
 *     the lookup SUCCEEDS and the CLI advances to the next stage ("Not logged
 *     in · Please run /login")
 *
 * So the transcript a `--resume` needs lives under $HOME/.claude/projects, in a
 * per-cwd subdirectory. The whole `projects` directory is mounted rather than
 * one cwd subdirectory, so the path the CLI derives from cwd never has to be
 * reproduced here.
 *
 * Nothing else in ~/.claude is mounted: credentials (already mounted) and
 * skills are the only other things AppCrane puts there, and ~/.claude.json
 * holds CLI-local preferences a fresh container is happy to rebuild.
 */
export const CONTAINER_CLAUDE_PROJECTS_DIR = '/home/studio/.claude/projects';

/**
 * Host side of that mount. Per app, because the container is per app, under
 * DATA_DIR next to the workspace — NOT inside it, or the workspace wipe below
 * would take the transcripts with it, which is the whole point.
 */
export function transcriptDirFor(slug) { return join(appDir(slug), 'claude-projects'); }

/**
 * The app's one coder conversation outlives its container: a fresh container
 * resumes the latest conversation whose transcript is still on disk, so every
 * user's session continues the same history after an idle stop, a restart or
 * a take-over. Null when there is none to resume.
 */
export function lastClaudeSessionId(slug) {
  try {
    const rows = getDb().prepare(`
      SELECT claude_session_id AS id FROM coder_sessions
      WHERE app_slug = ? AND claude_session_id IS NOT NULL
      ORDER BY last_activity_at DESC, rowid DESC LIMIT 20
    `).all(slug);
    for (const { id } of rows) {
      if (!/^[A-Za-z0-9_-]{1,128}$/.test(String(id))) continue;
      if (existsSync(join(transcriptDirFor(slug), '-workspace', `${id}.jsonl`))) return id;
    }
  } catch (_) {}
  return null;
}

/**
 * Files a user attached to coder messages, per session. Kept across restarts
 * like the transcripts, because a queued follow-up or a resumed session still
 * refers to them. Never inside the workspace: an attachment is not a change to
 * the app, and must not appear in the Changes tab or be released.
 */
export function attachmentsDirFor(slug, sessionId) { return join(appDir(slug), 'attachments', sessionId); }

/**
 * Exactly the treatment the workspace gets, for the same reason: this directory
 * holds a record of the source the agent read and wrote, so it is no less
 * sensitive than /workspace and gets no weaker containment — same per-app
 * parent under DATA_DIR (0755, owned by the AppCrane process), same 0777 on the
 * directory itself.
 *
 * The chown is to the image's studio user, pinned to 100:101 in
 * infra/studio.Dockerfile. Before v2.90.4 it was `chown -R 1000:1000`, which is
 * not that user: Claude writes its transcripts mode 0600, so every container
 * start handed the agent's own conversation to a uid it does not run as.
 * Measured on a real instance: the transcript `-rw------- node node`, the
 * agent `uid=100(studio)`, and `cat` of it refused. Every turn after that
 * resumed a conversation it could not read or extend. Recursive, so a
 * directory already re-owned by an older release is repaired on the next
 * start. Best-effort: it fails when AppCrane does not run as root, and then the
 * files are already owned by the uid the container wrote them as.
 */
export const STUDIO_UID = 100;
export const STUDIO_GID = 101;

// npm's cache for the coder container, on the host: in a tmpfs it counted
// against --memory and ran out of space. Its own dir, not AppStudio's
// (workspacePush.studioNpmCacheDir), and wiped with the workspace on evict:
// shared by the app's coder users exactly as the container itself is.
export function coderNpmCacheDirFor(slug) { return join(appDir(slug), 'npm-cache'); }

function prepareCoderNpmCacheDir(slug) {
  const dir = coderNpmCacheDirFor(slug);
  mkdirSync(dir, { recursive: true });
  chmodSync(dir, 0o777);
  try { execFileSync('chown', [`${STUDIO_UID}:${STUDIO_GID}`, dir], { stdio: 'pipe' }); } catch (_) {}
  return dir;
}

function prepareTranscriptDir(slug) {
  const dir = transcriptDirFor(slug);
  mkdirSync(dir, { recursive: true });
  chmodSync(dir, 0o777);
  try { execFileSync('chown', ['-R', `${STUDIO_UID}:${STUDIO_GID}`, dir], { stdio: 'pipe' }); } catch (_) {}
  return dir;
}

export function onEvict(fn) {
  evictSubs.add(fn);
  return () => evictSubs.delete(fn);
}

// `preserved` is additive — existing subscribers take (slug, reason) and are
// unaffected; a subscriber that wants to tell the user where their work went
// can read it.
function notifyEvict(slug, reason, preserved = null) {
  for (const fn of evictSubs) {
    try { fn(slug, reason, preserved); } catch (err) { log.warn(`appContainer evict subscriber error: ${err.message}`); }
  }
}

export function getContainer(slug) {
  const c = containers.get(slug);
  return c?.ready ? c : null;
}

/**
 * The name of the RUNNING container that mounts `workspaceDir`, or null. Git
 * in a workspace runs inside that container (builder/workspaceRunner.js), so
 * this is how gitOps finds it without being handed a slug. By name rather than
 * id because startContainer removes any same-named container first, so the name
 * is unique for as long as the in-memory record exists.
 */
export function liveContainerNameFor(workspaceDir) {
  for (const c of containers.values()) {
    if (c.ready && c.workspaceDir === workspaceDir) return containerNameFor(c.appSlug);
  }
  return null;
}

/**
 * True for a path inside the coder's workspace root (DATA_DIR/app-containers).
 * Anything there is, or was, mounted into an agent's container.
 */
export function isCoderWorkspace(dir) {
  const root = rootDir();
  const abs = resolve(String(dir));
  return abs.startsWith(`${root}/`);
}

function containerNameFor(slug) { return `appcrane-app-${slug}`; }

export function listContainers() {
  return [...containers.values()].filter(c => c.ready).map(c => ({
    slug: c.appSlug,
    containerId: c.containerId,
    workspaceDir: c.workspaceDir,
    branchName: c.branchName,
    claudeSessionId: c.claudeSessionId,
    lastActivityAt: c.lastActivityAt,
    busy: c.busy,
  }));
}

export function heartbeat(slug) {
  const c = containers.get(slug);
  if (c?.ready) c.lastActivityAt = Date.now();
}

export function setBusy(slug, busy) {
  const c = containers.get(slug);
  if (c?.ready) c.busy = !!busy;
}

export function setClaudeSessionId(slug, id) {
  const c = containers.get(slug);
  if (c?.ready && id && c.claudeSessionId !== id) c.claudeSessionId = id;
}

// A GitHub-connected app's unreleased work, saved when its workspace is evicted
// or swept on restart: one git bundle per rescue, outside the workspace. There
// is no credentialed push from a timer, so it stays on this host and the next
// workspace gets it back as a branch, agent/saved-<ts>.
export function savedWorkDirFor(slug) { return join(appDir(slug), 'saved'); }

const SAVED_BUNDLE_RE = /^(\d{10,16})-([A-Za-z0-9][A-Za-z0-9._-]*)\.bundle$/;
// A branch an earlier rescue brought into the workspace. It goes into the next
// rescue too, because its bundle is deleted once it has been imported.
const SAVED_REF_RE = /^refs\/heads\/agent\/saved-\d{10,16}$/;

// The commit a workspace was cloned at, recorded by AppCrane outside the
// workspace (the agent can rewrite every ref inside it). A GitHub release cuts
// its pull request branch from this commit.
function workspaceBaseFile(slug) { return join(appDir(slug), 'workspace-base.json'); }

export function workspaceBaseCommit(slug, workspaceDir = null) {
  try {
    const rec = JSON.parse(readFileSync(workspaceBaseFile(slug), 'utf8')); // host-read-ok: AppCrane's own record, outside the workspace
    if (workspaceDir && resolve(String(workspaceDir)) !== resolve(String(rec.workspaceDir))) return null;
    return /^[0-9a-f]{40}$/.test(rec.sha) ? rec.sha : null;
  } catch (_) {
    return null;
  }
}

function hostGitSync(dir, args, extra = []) {
  return execFileSync('git', isolatedGitArgs(null, [...extra, '-C', dir, ...args]), { // host-git-ok: pre-mount
    env: isolatedGitEnv(), stdio: ['ignore', 'pipe', 'pipe'], timeout: 300000,
  }).toString();
}

function bundlePrerequisites(file) {
  const fd = openSync(file, 'r'); // host-read-ok: a bundle in AppCrane's own saved dir, not the workspace
  try {
    const buf = Buffer.alloc(64 * 1024);
    const n = readSync(fd, buf, 0, buf.length, 0);
    const header = buf.subarray(0, n).toString('latin1').split('\n\n')[0];
    return header.split('\n').filter((l) => /^-[0-9a-f]{40}/.test(l)).map((l) => l.slice(1, 41));
  } finally {
    closeSync(fd);
  }
}

/**
 * Bring the starting user's saved bundles into a fresh workspace: its HEAD as
 * agent/saved-<ts>, and any agent/saved-* branch it carries under its own
 * name. A bundle saved from another user's session stays on disk for that user,
 * and with no starting user none is imported. Returns one entry per bundle that
 * was imported ({ file, ts, sessionId, branch, commit, prerequisites }); the
 * caller deletes those files once the workspace is in use, since from then on
 * the workspace holds the work and its own rescue saves it again.
 */
async function importSavedWork(app, workspaceDir, remote, onLog, userId) {
  const dir = savedWorkDirFor(app.slug);
  if (userId == null || !existsSync(dir)) return [];
  const ownerOf = getDb().prepare('SELECT user_id FROM coder_sessions WHERE id = ?');
  const imported = [];
  const saves = [];
  for (const name of readdirSync(dir).filter((n) => SAVED_BUNDLE_RE.test(n)).sort()) {
    const [, ts, sessionId] = SAVED_BUNDLE_RE.exec(name);
    if (String(ownerOf.get(sessionId)?.user_id ?? '') !== String(userId)) continue;
    const file = join(dir, name);
    try {
      const refspecs = [];
      let commit = null;
      for (const line of hostGitSync(workspaceDir, ['bundle', 'list-heads', file]).split('\n')) {
        const [sha, ref] = line.trim().split(/\s+/);
        if (ref === 'HEAD') { refspecs.push(`HEAD:refs/heads/agent/saved-${ts}`); commit = sha; }
        else if (SAVED_REF_RE.test(ref || '')) refspecs.push(`${ref}:${ref}`);
      }
      if (!refspecs.length) throw new Error('the bundle carries no branch to import');
      const prerequisites = bundlePrerequisites(file);
      const missing = prerequisites.filter((sha) => {
        try { hostGitSync(workspaceDir, ['cat-file', '-e', `${sha}^{commit}`]); return false; } catch (_) { return true; }
      });
      for (const sha of missing) await fetchGithubCommit(join(workspaceDir, '.git'), sha, { ...remote, branch: app.branch || 'main' });
      hostGitSync(workspaceDir, ['fetch', '--quiet', '--no-tags', '--', file, ...refspecs], ['-c', 'protocol.file.allow=always']);
      imported.push(...refspecs.map((r) => r.split(':')[1].replace(/^refs\/heads\//, '')));
      saves.push({ file, ts, sessionId, branch: `agent/saved-${ts}`, commit, prerequisites });
    } catch (err) {
      log.warn(`appContainer: could not bring saved work ${name} into ${app.slug}'s workspace (kept at ${file}): ${err.message}`);
    }
  }
  if (imported.length) onLog?.(`[appContainer:git] Unreleased work saved from earlier sessions is on ${imported.join(', ')}`);
  return saves;
}

// A GitHub-connected app: a host-side clone with the app's PAT in git's
// environment only. The origin URL git records carries no credential, and
// refs/remotes/origin/<branch> is there for the eviction rescue to bundle
// against.
async function cloneGitHubWorkspace(app, workspaceDir, onLog, userId) {
  const token = await githubCoderToken(app);
  const { url } = cleanGithubRepo(app);
  const branch = app.branch || 'main';
  if (branch.startsWith('-')) throw new Error(`refusing branch ${JSON.stringify(branch)}: it would read as a git option`);
  onLog?.(`[appContainer:git] Cloning ${url} for ${app.slug} (${branch})…`);
  await githubHostGit(null, [
    'clone', '--quiet', '--template=', '--depth', '1', '--branch', branch, '--', url, workspaceDir,
  ], { url, token });
  const sha = hostGitSync(workspaceDir, ['rev-parse', 'HEAD']).trim();
  if (!/^[0-9a-f]{40}$/.test(sha)) throw new Error(`the fresh clone of ${app.slug} has no commit at HEAD`);
  writeFileSync(workspaceBaseFile(app.slug), JSON.stringify({ workspaceDir, sha }), { mode: 0o600 });
  return importSavedWork(app, workspaceDir, { url, token }, onLog, userId);
}

/**
 * Save a leftover workspace's unreleased work the way an eviction does, then
 * remove it. If the rescue fails the workspace is moved aside (as the restart
 * sweep does), never deleted.
 */
function rescueThenRemove(slug, workspaceDir, why) {
  if (!existsSync(workspaceDir)) return null;
  let preserved;
  try {
    preserved = preserveWorkspace(slug, workspaceDir);
    if (preserved?.preserved) log.info(`appContainer: saved unreleased work for ${slug} to ${preserved.branch} (${why})`);
  } catch (err) {
    const aside = join(appDir(slug), `unsaved-workspace-${Date.now()}`);
    try { renameSync(workspaceDir, aside); } catch (_) {}
    log.error(`appContainer: could not save ${slug}'s workspace (${why}: ${err.message}); kept it at ${aside}`);
    return { preserved: false, reason: 'error', error: err.message, keptAt: aside };
  }
  try { rmSync(workspaceDir, { recursive: true, force: true }); } catch (_) {}
  return preserved;
}

async function cloneWorkspace(app, branchName, onLog, { userId = null, restoreFor = null } = {}) {
  const workspaceDir = workspaceDirFor(app.slug);
  // No workspace caching — start fresh every time the container is created,
  // but never at the cost of work a leftover workspace still holds.
  rescueThenRemove(app.slug, workspaceDir, 'before a fresh clone');
  mkdirSync(workspaceDir, { recursive: true });
  chmodSync(workspaceDir, 0o777);

  // The coder works on Crane-hosted apps and on GitHub-connected apps with a
  // personal access token. Both routes that create a container (POST
  // /api/coder/:slug/session and .../resume) run assertCodable first; this is
  // the second check, not the first.
  rmSync(workspaceBaseFile(app.slug), { force: true });
  let importedSaves = [];
  if (isGitHubCoderApp(app)) {
    importedSaves = await cloneGitHubWorkspace(app, workspaceDir, onLog, userId);
  } else if (!usesLocalRepo(app)) {
    throw new Error(`The coder works on Crane-hosted and GitHub-connected apps only, and ${app.slug} is neither.`);
  } else {
    // Crane-hosted source: the repo is a bare repo on this host, reached by
    // path. There is no remote, so there is no credential. localGit's clone runs
    // git with the host's config, hooks and credential helpers cut off, exactly
    // as a deploy clone does.
    onLog?.(`[appContainer:git] Cloning Crane-hosted repo for ${app.slug} (${app.branch || 'main'})…`);
    await cloneLocalRepoForDeploy(app, workspaceDir, app.branch || 'main');
  }

  // Host git is safe HERE and only here: the directory was just removed and
  // re-cloned by AppCrane, and no container mounts it yet (startContainer runs
  // after; a container that mounted the old directory holds the old, deleted
  // inode). Every git after the mount goes through workspaceRunner.js.
  execFileSync('git', ['-C', workspaceDir, 'config', 'user.email', 'builder@appcrane.local'], { stdio: 'pipe' }); // host-git-ok: pre-mount
  execFileSync('git', ['-C', workspaceDir, 'config', 'user.name', 'AppCrane Builder'], { stdio: 'pipe' }); // host-git-ok: pre-mount
  // Before the chmod below, not after it: run by a non-root AppCrane, the
  // checkout creates .git/refs/heads/builder/ owned by that user, mode 755,
  // and the chown that would have handed it over fails. The agent (uid 100)
  // then cannot lock its own branch, and every commit in the workspace fails
  // with "cannot lock ref 'HEAD'". Measured on Linux as uid 1001.
  try {
    execFileSync('git', ['-C', workspaceDir, 'checkout', '-B', branchName], { stdio: 'pipe' }); // host-git-ok: pre-mount
  } catch (err) {
    log.warn(`appContainer: failed to create branch ${branchName}: ${err.message}`);
  }

  // The starting user's own saved work, as uncommitted changes. Here, between
  // the clone and the chown, for the same reason as the git above: no container
  // mounts the workspace yet. It never fails the start for a save that does
  // not apply (restoreSavedWork.js).
  const restore = restoreFor == null ? null : restoreSavedWork({
    app, workspaceDir, userId: restoreFor, github: isGitHubCoderApp(app), imported: importedSaves, onLog,
  });

  try { execFileSync('chmod', ['-R', '777', workspaceDir], { stdio: 'pipe' }); } catch (_) {}
  // To the uid the agent and every workspace helper run as (STUDIO_UID, as the
  // transcripts are since v2.90.4), not 1000: the studio image calls uid 1000
  // `node`, so the agent read its whole .git/ as someone else's and told the
  // user it could not write there.
  try { execFileSync('chown', ['-R', `${STUDIO_UID}:${STUDIO_GID}`, workspaceDir], { stdio: 'pipe' }); } catch (_) {}

  return { workspaceDir, importedBundles: importedSaves.map((s) => s.file), restore };
}

// The --memory=2g below, in MB, for memory admission.
export const CODER_MEMORY_MB = 2048;

// Read-only root, as the Crew app coder has it (crewAppCoderRunner.js). The
// agent writes ~/.claude.json and ~/.claude/shell-snapshots; the
// second tmpfs keeps ~/.claude the agent's own, because Docker creates the
// missing parent of a deeper bind as root (measured: ~/.claude root 0755 on a
// home tmpfs alone, and mkdir ~/.claude/shell-snapshots denied). `exec`
// because Docker mounts a --tmpfs noexec otherwise, and scripts the agent puts
// under ~ then fail with 126. npm's cache is not in ~ but in the app's host
// cache dir (coderNpmCacheDirFor).
export const CODER_TMPFS = [
  '/tmp:rw,exec,nosuid,nodev,size=512m',
  `/home/studio:rw,exec,nosuid,nodev,size=512m,uid=${STUDIO_UID},gid=${STUDIO_GID},mode=0700`,
  `/home/studio/.claude:rw,exec,nosuid,nodev,size=128m,uid=${STUDIO_UID},gid=${STUDIO_GID},mode=0700`,
];

export async function coderRunArgs({ slug, containerName, workspaceDir, transcriptDir, credsFile = null, skillsDir = null, npmCacheDir = null }) {
  // SECURITY hardening (v1.27.34 H7): drop all caps, no-new-privs, pids-limit.
  const args = [
    'run', '-d', '--rm',
    '--name', containerName,
    '--label', 'appcrane=true',
    '--label', 'appcrane.container.type=app',
    '--label', `app.slug=${slug}`,
    ...await helperSandboxArgs({ slug, kind: 'coder', name: containerName }),
    OOM_APP_FLAG,
    CPU_APP_FLAG,
    '--memory=2g', '--memory-swap=2g', '--cpus=1',
    '--cap-drop=ALL',
    '--security-opt', 'no-new-privileges:true',
    '--pids-limit=512',
    '--read-only',
    ...CODER_TMPFS.flatMap((t) => ['--tmpfs', t]),
    // The coder's read-only AppCrane MCP endpoint (services/coderMcpKey.js).
    // A name for a route the bridge already has, the convention
    // CRANE_INTERNAL_URL uses (services/hostGateway.js): what the agent may do
    // there is decided by its per-turn key on the server, not by the network.
    '--add-host', resolveHostGatewayAddHostSync(),
    '-v', `${workspaceDir}:/workspace`,
    '-v', `${transcriptDir}:${CONTAINER_CLAUDE_PROJECTS_DIR}`,
  ];
  if (npmCacheDir) args.push('-v', `${npmCacheDir}:${NPM_CACHE_MOUNT}`, '-e', `npm_config_cache=${NPM_CACHE_MOUNT}`);
  // Mount creds at BOTH credentials.json and .credentials.json — newer
  // Claude Code releases moved to the dot-prefixed path. Mount both so a
  // CLI version bump in the studio image doesn't silently break auth.
  if (credsFile) args.push('-v', `${credsFile}:/home/studio/.claude/credentials.json`);
  if (credsFile) args.push('-v', `${credsFile}:/home/studio/.claude/.credentials.json`);
  if (skillsDir) args.push('-v', `${skillsDir}:/home/studio/.claude/skills:ro`);
  args.push(STUDIO_IMAGE, 'tail', '-f', '/dev/null');
  return fitHelperArgv(args);
}

async function startContainer(slug, workspaceDir, onLog) {
  const containerName = containerNameFor(slug);
  // Clean up any leftover container with the same name (previous AppCrane process)
  try { execFileSync('docker', ['rm', '-f', containerName], { stdio: 'pipe', timeout: 10000 }); } catch (_) {}

  const skillsMount = prepareSkillsMount(slug);
  // Per-app Claude OAuth credentials override the global API key. The
  // mount is read-write so the CLI can refresh the access token in place;
  // the credsMount.cleanup callback (registered on the container teardown
  // path below) reads the file back and updates the encrypted DB column
  // so the next container start gets the freshest tokens.
  const credsMount = prepareClaudeCredentialsMount(slug);
  // The conversation, kept on the host. Without this the transcript dies with
  // the container while coder_sessions.claude_session_id keeps pointing at it,
  // so the next `claude -p --resume <id>` fails and the model starts over
  // behind a chat log the user still sees in full.
  const transcriptDir = prepareTranscriptDir(slug);
  const args = await coderRunArgs({
    slug, containerName, workspaceDir, transcriptDir,
    credsFile: credsMount?.tmpFile || null, skillsDir: skillsMount?.dir || null,
    npmCacheDir: prepareCoderNpmCacheDir(slug),
  });

  onLog?.(`[appContainer] Starting ${containerName}…`);
  const out = execFileSync('docker', args, { stdio: 'pipe', timeout: 30000 });
  const containerId = out.toString().trim();
  onLog?.(`[appContainer] Mounted conversation transcripts at ${CONTAINER_CLAUDE_PROJECTS_DIR}`);
  if (credsMount)  onLog?.(`[appContainer] Mounted Claude OAuth credentials (per-app)`);
  if (skillsMount) onLog?.(`[appContainer] Mounted skills dir`);
  onLog?.(`[appContainer] Container ready: ${containerId.slice(0, 12)}`);
  return {
    containerId,
    skillsCleanup: skillsMount?.cleanup || null,
    credsCleanup:  credsMount?.cleanup  || null,
  };
}

/**
 * Returns the live AppContainer for `app.slug`, creating it if necessary.
 * Concurrent calls during creation share the same in-flight promise.
 */
export async function getOrCreate(app, onLog, { userId = null, restore: restoreWork = false, onRestore = null } = {}) {
  const slug = app.slug;

  // Live + healthy → return as-is
  const existing = containers.get(slug);
  if (existing?.ready) {
    try {
      execFileSync('docker', ['inspect', '--format', '{{.State.Running}}', existing.containerId], { stdio: 'pipe', timeout: 5000 });
      heartbeat(slug);
      return existing;
    } catch (_) {
      log.warn(`appContainer: ${slug} container disappeared, recreating`);
      containers.delete(slug);
      const preserved = rescueThenRemove(slug, existing.workspaceDir, 'its container vanished');
      notifyEvict(slug, 'container-vanished', preserved);
    }
  }

  // Already being created — share the in-flight promise
  if (creating.has(slug)) return creating.get(slug);

  const branchName = `builder/${slug}`;
  const promise = (async () => {
    const name = containerNameFor(slug);
    await admitContainer({
      name, memoryMb: CODER_MEMORY_MB, cpus: 1, kind: 'coder', slug, appId: app.id ?? null, userId,
      what: 'coder session', subject: `the coder for ${slug}`,
    });
    await ensureStudioImage(onLog);
    const { workspaceDir, importedBundles, restore } = await cloneWorkspace(app, branchName, onLog, { userId, restoreFor: restoreWork ? userId : null });
    try {
      await writeSnapshot(app, workspaceDir, onLog);
    } catch (err) {
      log.warn(`appContainer snapshot write failed for ${slug}: ${err.message}`);
    }

    // Again, right before the run: the clone above can outlast the image's idle window.
    await ensureStudioImage(onLog);
    const release = reserveMemory(name, CODER_MEMORY_MB * 1024 * 1024);
    let started;
    try {
      started = await startContainer(slug, workspaceDir, onLog);
    } finally {
      release();
    }
    const { containerId, skillsCleanup, credsCleanup } = started;

    const c = {
      ready: true,
      busy: false,
      appSlug: slug,
      containerId,
      workspaceDir,
      branchName,
      claudeSessionId: lastClaudeSessionId(slug),
      lastActivityAt: Date.now(),
      skillsCleanup,
      credsCleanup,
    };
    containers.set(slug, c);
    const keep = new Set(restore?.keepBundles || []);
    for (const file of importedBundles) { if (!keep.has(file)) { try { rmSync(file, { force: true }); } catch (_) {} } }
    restore?.record();
    onRestore?.(restore?.result || null);
    log.info(`appContainer: created for ${slug} (container ${containerId.slice(0, 12)}, branch ${branchName})`);
    return c;
  })();

  creating.set(slug, promise);
  try {
    return await promise;
  } finally {
    creating.delete(slug);
  }
}

// ---------------------------------------------------------------------------
// Auto-commit on evict
// ---------------------------------------------------------------------------
//
// The workspace is wiped on eviction and the container runs with --rm, so an
// idle sweep 30 minutes into a coffee break used to delete every edit the agent
// had made and the user had not released. For a Crane-hosted app the managed
// repo is right here on this host, so the work is committed to a side branch
// first. It is a SAFETY NET, not a release: it never moves the default branch,
// never deploys, and is named so that both facts are visible from the ref.

const SAFE_BRANCH_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;

/**
 * The branch one session's rescued work goes to. `agent/` prefix so a reader
 * (and `git branch --list 'agent/*'`) can tell it from `builder/<slug>` — the
 * branch the session works on — and from anything a person chose to release.
 */
export function agentPreserveBranch(userId, sessionId) {
  const u = String(userId);
  const s = String(sessionId);
  if (!SAFE_BRANCH_ID_RE.test(u) || !SAFE_BRANCH_ID_RE.test(s)) {
    throw new Error(`appContainer: refusing to build a preserve branch from ${JSON.stringify(u)}/${JSON.stringify(s)}`);
  }
  return `agent/${u}/${s}`;
}

/**
 * Refuse any branch a push would deploy.
 *
 * deployTrigger.evaluatePush deploys a push whose branch equals
 * `webhook_configs.branch_filter || apps.branch || 'main'`, and branch_filter
 * defaults to 'main'. A preserve commit landing there would ship unreleased,
 * unreviewed agent work to sandbox the moment the user stepped away — the exact
 * opposite of a safety net. So the same three-way expression is re-read here
 * and matched against, rather than 'main' being assumed.
 */
export function assertPreserveBranchSafe(branch, app) {
  if (typeof branch !== 'string' || !branch.startsWith('agent/') || branch.split('/').length !== 3) {
    throw new Error(`appContainer: refusing preserve branch ${JSON.stringify(branch)} — it must be agent/<userId>/<sessionId>`);
  }
  let filter = null;
  try { filter = getDb().prepare('SELECT branch_filter FROM webhook_configs WHERE app_id = ?').get(app?.id)?.branch_filter; } catch (_) {}
  const deployBranch = filter || app?.branch || 'main';
  if (branch === deployBranch || branch === 'main' || branch === 'master') {
    throw new Error(`appContainer: refusing preserve branch ${JSON.stringify(branch)} — a push to it would deploy ${app?.slug}`);
  }
  return branch;
}

/**
 * `core.fileMode=false` is not a preference, it is a correction for something
 * this file does two hundred lines up: cloneWorkspace runs `chmod -R 777` so
 * the container user can write, which sets the executable bit on every tracked
 * file. Measured on a freshly created workspace, before the container even
 * starts:
 *
 *     $ git diff -- README.md
 *     old mode 100644
 *     new mode 100755
 *
 * So `git status` calls every file in the repo modified, and without this a
 * preserve commit would carry a mode flip for the entire tree and "no
 * uncommitted changes" would never be true. Set per invocation rather than in
 * the workspace's config, so the only git that sees it is this one. The one
 * other reader of worktree state left sets it the same way, per invocation
 * (builder/gitOps.js: workspaceGit). The third — the GitHub ship path's own
 * helper — went with /api/agents in v2.83.0.
 *
 * The cost: a file the agent newly creates is recorded 100644 even if it made
 * it executable. A rescue commit that has to have its `chmod +x` redone is a
 * far better outcome than no rescue commit.
 */
//
// The workspace is the agent's to rewrite, .git/ included. Until v2.103.2 this
// ran host git after an allowlist check of .git/config; the check and git's own
// read were separate moments, so a swapped config could win the gap. Now the
// git itself runs in a container (builder/workspaceRunner.js) — every caller
// here is the eviction rescue, which stops the session's container first, so
// that is a throwaway helper with no network and only the workspace mounted.
// The allowlist and HARDENED_GIT_ARGS still apply inside it.
export function gitIn(dir, args, opts = {}) {
  const out = runWorkspaceGit(dir, args, opts);
  return out ? out.toString() : ''; // null when stdout went to a file descriptor
}

function stagedPaths(dir) {
  return gitIn(dir, ['diff', '--cached', '--no-ext-diff', '--no-textconv', '--name-only', '-z']).split('\0').filter(Boolean);
}

/**
 * Commit and push whatever the workspace has that the managed repo does not.
 * Returns a description of what happened; the caller logs it. Throws only on a
 * genuine git failure — evict() catches that, because eviction must complete.
 */
function preserveWorkspace(slug, workspaceDir, forSession = null) {
  if (!workspaceDir || !existsSync(join(workspaceDir, '.git'))) return { preserved: false, reason: 'no_workspace' };

  const db = getDb();
  const app = db.prepare('SELECT * FROM apps WHERE slug = ?').get(slug);
  // A GitHub-connected app's work is saved as a bundle on this host
  // (saveGitHubWorkspace): a credentialed push is not something to start from
  // a timer.
  const github = !!app && isGitHubCoderApp(app);
  if (!app || (!github && !usesLocalRepo(app))) return { preserved: false, reason: 'not_crane_hosted' };

  const session = forSession || db.prepare(`
    SELECT id, user_id FROM coder_sessions
    WHERE app_slug = ? AND workspace_dir = ?
    ORDER BY last_activity_at DESC, rowid DESC LIMIT 1
  `).get(slug, workspaceDir);
  if (!session) return { preserved: false, reason: 'no_session' };

  const branch = github ? null : assertPreserveBranchSafe(agentPreserveBranch(session.user_id, session.id), app);
  if (github && !SAFE_BRANCH_ID_RE.test(String(session.id))) throw new Error(`appContainer: refusing to save work for session ${JSON.stringify(String(session.id))}`);

  gitIn(workspaceDir, ['add', '-A']);
  let staged = stagedPaths(workspaceDir);
  // Two kinds of path never go into a preserve commit:
  //
  //  - .env*, because envFilePushGuard refuses it on every other route into
  //    this repo and it is refusing a real problem — the secret would sit in
  //    git and in every backup forever. Un-staged rather than allowed to fail
  //    the whole rescue: one file the user still has nowhere is better than all
  //    of them.
  //  - .appcrane/, because AppCrane writes it into the workspace itself
  //    (github/snapshot.js) at container creation. It is untracked in every
  //    repo that has not deliberately committed it, so without this EVERY
  //    eviction would produce a preserve commit containing nothing but
  //    AppCrane's own scaffolding — and "no changes" would never be true.
  const excluded = staged.filter((p) => isEnvFilePath(p) || p === '.appcrane' || p.startsWith('.appcrane/'));
  const skippedEnvFiles = excluded.filter(isEnvFilePath);
  if (excluded.length) {
    gitIn(workspaceDir, ['reset', '-q', '--', ...excluded]);
    staged = stagedPaths(workspaceDir);
  }

  if (staged.length) {
    gitIn(workspaceDir, ['commit', '-m',
      `wip(agent): automatic snapshot of session ${session.id}\n\n` +
      'AppCrane committed this automatically when the Builder container for ' +
      `'${slug}' was evicted, so uncommitted work was not lost. It is NOT a ` +
      'release: nothing was reviewed, built or deployed.']);
  }

  const head = gitIn(workspaceDir, ['rev-parse', 'HEAD']).trim();
  const savedRefs = github
    ? gitIn(workspaceDir, ['for-each-ref', '--format=%(objecttype) %(refname)', 'refs/heads/agent/'])
      .split('\n').map((l) => l.trim().split(' ')).filter(([t, r]) => t === 'commit' && SAVED_REF_RE.test(r || '')).map(([, r]) => r)
    : [];
  // Nothing new at all — neither an uncommitted edit nor a commit the agent made
  // itself — so there is nothing to write. An empty ref would be noise a user
  // has to read and dismiss.
  let upstream = github ? workspaceBaseCommit(slug, workspaceDir) : null;
  if (!upstream) {
    try { upstream = gitIn(workspaceDir, ['rev-parse', '--verify', '--quiet', `refs/remotes/origin/${app.branch || 'main'}^{commit}`]).trim(); } catch (_) {}
  }
  // Both come out of a repository the agent can rewrite and go back in as
  // argv (bundle create, update-ref), so they must be object names, nothing else.
  if (!/^[0-9a-f]{40}$/.test(head)) throw new Error(`workspace HEAD is not a commit id: ${JSON.stringify(head.slice(0, 80))}`);
  if (upstream && !/^[0-9a-f]{40}$/.test(upstream)) upstream = null;
  const savedAhead = savedRefs.length && upstream
    ? Number(gitIn(workspaceDir, ['rev-list', '--count', ...savedRefs, '--not', upstream]).trim()) > 0
    : savedRefs.length > 0;
  if (!staged.length && head === upstream && !savedAhead) return { preserved: false, reason: 'no_changes', skippedEnvFiles };

  // A session can be evicted more than once: it is resumed, gets a FRESH clone
  // of the deploy branch, and is evicted again. That second commit is not a
  // descendant of the first rescue, so pushing it to the same ref is a
  // non-fast-forward — which git rejects, and which --force would "fix" by
  // deleting the earlier rescue. Neither outcome is acceptable for a safety
  // net, so a rejected push moves to the next free `.N` suffix instead. Still
  // three slash-separated segments, so the deploy-branch guard applies to each.
  // Bounded: after ten rescues for one session, something is wrong and silently
  // creating refs forever is not the answer.
  //
  // The commits leave the workspace as a git BUNDLE, never as a push from it.
  // A push runs inside the workspace's git (whose config is the agent's), and
  // from a helper container it would need the managed bare repo mounted into
  // something the agent's files can steer. Instead the helper writes
  // `git bundle create - HEAD --not <upstream>` to stdout — only the new
  // commits, so a shallow clone works — straight into a file AppCrane owns,
  // and the HOST unbundles it into the bare repo by path
  // (localGit.importWorkspaceBundleSync). That host git runs in the bare repo
  // AppCrane created, with localGit's scratch environment and hooks cut off;
  // the bundle is data — objects and one ref — and git executes nothing from
  // it. Not to `origin` either: remote.origin.url is the agent's to rewrite.
  if (github) return saveGitHubWorkspace(slug, workspaceDir, session, upstream, { head, savedRefs, files: staged.length, skippedEnvFiles });
  const bundle = bundleWorkspace(workspaceDir, upstream);
  try {
    const targets = [branch, ...Array.from({ length: 9 }, (_, i) => `${branch}.${i + 2}`)];
    for (const target of targets) {
      const r = importWorkspaceBundleSync(slug, bundle.file, assertPreserveBranchSafe(target, app), head);
      if (r.ok) return { preserved: true, branch: target, commit: head, files: staged.length, skippedEnvFiles };
      // Only a ref that is already taken by unrelated history is worth another
      // ref. Anything else threw out of importWorkspaceBundleSync.
    }
    throw new Error(`every preserve branch from ${branch} to ${targets[targets.length - 1]} is already taken`);
  } finally {
    bundle.cleanup();
  }
}

/**
 * A GitHub-connected app's rescue: the same bundle (HEAD's commits the base does
 * not have, plus the agent/saved-* branches an earlier rescue brought in), kept
 * under savedWorkDirFor(slug) instead of being unbundled into a repository. The
 * next workspace fetches it as agent/saved-<ts>.
 */
function saveGitHubWorkspace(slug, workspaceDir, session, upstream, { head, savedRefs = [], files, skippedEnvFiles }) {
  const dir = savedWorkDirFor(slug);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const ts = String(Date.now());
  const final = join(dir, `${ts}-${session.id}.bundle`);
  const partial = `${final}.partial`;
  const fd = openSync(partial, 'w', 0o600); // host-read-ok: a write fd in AppCrane's own saved dir, not the workspace
  try {
    gitIn(workspaceDir, ['bundle', 'create', '-', 'HEAD', ...savedRefs, ...(upstream ? ['--not', upstream] : [])], { stdout: fd, timeout: 300000 });
  } catch (err) {
    closeSync(fd);
    rmSync(partial, { force: true });
    throw err;
  }
  closeSync(fd);
  renameSync(partial, final);
  return { preserved: true, branch: `agent/saved-${ts}`, bundle: final, commit: head, files, skippedEnvFiles };
}

/**
 * The commits HEAD has that `upstream` (the clone's origin tip — the managed
 * repo's own commit) does not, as a bundle file in a private temp dir. Without
 * an upstream the whole of HEAD is bundled; unbundling then fails on the
 * missing shallow parents, which is the right outcome for a workspace whose
 * origin ref the agent deleted.
 */
function bundleWorkspace(workspaceDir, upstream) {
  const dir = mkdtempSync(join(tmpdir(), 'appcrane-rescue-'));
  const file = join(dir, 'rescue.bundle');
  const fd = openSync(file, 'w', 0o600); // host-read-ok: a write fd in AppCrane's own mkdtemp dir, not the workspace
  try {
    gitIn(workspaceDir, ['bundle', 'create', '-', 'HEAD', ...(upstream ? ['--not', upstream] : [])], {
      stdout: fd, timeout: 300000,
    });
  } catch (err) {
    closeSync(fd);
    rmSync(dir, { recursive: true, force: true });
    throw err;
  }
  closeSync(fd);
  return { file, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

/**
 * Tear down the container for an app and delete its workspace.
 * Notifies subscribers so they can mark dependent rows.
 *
 * The transcript directory is deliberately NOT wiped — it is the session's
 * conversation, and `--resume` needs it after the container is gone.
 */
export function evict(slug, reason = 'manual', { preserved: alreadyPreserved = null } = {}) {
  const c = containers.get(slug);
  const workspaceDir = c?.workspaceDir || workspaceDirFor(slug);
  if (c) containers.delete(slug);

  if (c?.containerId) {
    try { execFileSync('docker', ['stop', '-t', '5', c.containerId], { stdio: 'pipe', timeout: 15000 }); } catch (_) {}
    try { execFileSync('docker', ['rm', '-f', c.containerId], { stdio: 'pipe', timeout: 10000 }); } catch (_) {}
  } else {
    // Nothing in memory — still kill any leftover container from a previous process
    try { execFileSync('docker', ['rm', '-f', `appcrane-app-${slug}`], { stdio: 'pipe', timeout: 10000 }); } catch (_) {}
  }
  releaseHelperSandboxFor(containerNameFor(slug));

  // After the container is stopped, so nothing inside it is writing to the
  // workspace while it is staged; before the wipe, which is the whole point.
  // Eviction runs from a 5-minute sweeper and from route handlers: a failure
  // here must never stop the container being reclaimed, so it is logged and
  // carried in the notification, never thrown.
  let preserved = { preserved: false, reason: 'skipped' };
  try {
    preserved = alreadyPreserved || preserveWorkspace(slug, workspaceDir);
    if (preserved.preserved) {
      log.info(`appContainer: ${slug} — ${preserved.files} uncommitted file(s) preserved on ${preserved.branch} (${preserved.commit.slice(0, 12)})`);
    }
    if (preserved.skippedEnvFiles?.length) {
      log.warn(`appContainer: ${slug} — left ${preserved.skippedEnvFiles.length} .env file(s) out of the preserve commit: ${preserved.skippedEnvFiles.join(', ')}`);
    }
  } catch (err) {
    log.warn(`appContainer: could not preserve ${slug}'s workspace before evicting it: ${err.message}`);
    preserved = { preserved: false, reason: 'error', error: err.message };
  }

  if (c) {
    // credsCleanup must run BEFORE skillsCleanup so the refreshed credentials
    // file (rewritten by the in-container CLI on token refresh) gets read
    // back and persisted to the encrypted DB column. Wiping the tmpdir
    // first would lose the refreshed token.
    if (c.credsCleanup)  { try { c.credsCleanup();  } catch (_) {} }
    if (c.skillsCleanup) { try { c.skillsCleanup(); } catch (_) {} }
  }
  // No workspace caching — wipe the directory so the next session re-clones fresh
  try { rmSync(workspaceDir, { recursive: true, force: true }); } catch (_) {}
  try { rmSync(workspaceBaseFile(slug), { force: true }); } catch (_) {}
  try { rmSync(coderNpmCacheDirFor(slug), { recursive: true, force: true }); } catch (_) {}
  if (c) log.info(`appContainer: evicted ${slug} (${reason})`);
  notifyEvict(slug, reason, preserved);
  return !!c;
}

/**
 * Free an app's container for another user, keeping the current holder's work.
 *
 * The rescue runs FIRST, with the container still up, and a rescue that throws
 * stops everything: nothing is stopped, wiped or paused, and the caller refuses.
 * Only once the holder's unreleased work is on agent/<userId>/<sessionId> is the
 * container evicted (which pauses their session). A plain evict() logs a failed
 * rescue and wipes anyway, because an idle sweep must always reclaim; handing a
 * colleague's workspace to someone else is not that, so it never does.
 *
 * Synchronous from the busy check to the wipe, so no turn can start in between.
 */
export function preserveThenEvict(slug, session, reason) {
  const c = containers.get(slug);
  if (c?.busy) {
    const err = new Error(`The coder for ${slug} is running a turn.`);
    err.code = 'BUILDER_BUSY';
    throw err;
  }
  const workspaceDir = c?.workspaceDir || workspaceDirFor(slug);
  const preserved = preserveWorkspace(slug, workspaceDir, session);
  evict(slug, reason, { preserved });
  return preserved;
}

jobStarted('coder-idle-sweep');
setInterval(() => trackJobSync('coder-idle-sweep', () => {
  const threshold = Date.now() - IDLE_EVICT_MS;
  for (const [slug, c] of containers) {
    if (!c.ready || c.busy) continue;
    if (c.lastActivityAt > threshold) continue;
    evict(slug, 'idle');
  }
}), SWEEP_MS).unref();

/**
 * Called once on AppCrane startup. Kills any leftover app containers from a
 * previous process and clears the on-disk workspaces (no caching across
 * restart) -- but KEEPS every app's `claude-projects` transcripts.
 *
 * Wiping the whole root was what made transcripts survive an idle eviction and
 * die on `systemctl restart appcrane`: the mount was preserved for 30 minutes
 * and then silently lost at the next deploy of AppCrane itself, so `--resume`
 * failed on an id the database still held. Transcripts are retained
 * indefinitely by decision -- there is no retention limit yet, so this
 * directory grows without bound and is a GC question to answer later, not an
 * oversight.
 */
export function recoverOrphans() {
  try {
    const out = execFileSync(
      'docker',
      ['ps', '-a', '--format', '{{.Names}}', '--filter', 'label=appcrane.container.type=app'],
      { stdio: 'pipe', timeout: 8000 }
    );
    const names = out.toString().split('\n').map(s => s.trim()).filter(Boolean);
    for (const n of names) {
      try { execFileSync('docker', ['rm', '-f', n], { stdio: 'pipe', timeout: 10000 }); } catch (_) {}
    }
    if (names.length) log.info(`appContainer: removed ${names.length} orphan container(s) on startup`);
  } catch (_) {}
  try {
    const root = rootDir();
    if (!existsSync(root)) return;
    // Per app, remove everything except the transcripts and attachments.
    for (const slug of readdirSync(root)) {
      const dir = join(root, slug);
      let entries = [];
      try { entries = readdirSync(dir); } catch (_) { continue; }
      entries.sort((a, b) => (a === 'workspace' ? -1 : b === 'workspace' ? 1 : 0));
      for (const entry of entries) {
        if (entry === 'claude-projects' || entry === 'attachments' || entry === 'saved' || entry.startsWith('unsaved-workspace-')) continue;
        // A restart must not be the one eviction that loses unreleased work: save
        // it to agent/<user>/<session> first, as an idle eviction does. If that
        // fails, keep the workspace aside rather than delete it.
        if (entry === 'workspace') {
          const ws = join(dir, entry);
          try {
            const r = preserveWorkspace(slug, ws);
            if (r?.preserved) log.info(`appContainer: saved unreleased work for ${slug} to ${r.branch} before the restart sweep`);
          } catch (err) {
            const aside = join(dir, `unsaved-workspace-${Date.now()}`);
            try { renameSync(ws, aside); } catch (_) {}
            log.error(`appContainer: could not save ${slug}'s workspace before the restart sweep (${err.message}); kept it at ${aside}`);
            continue;
          }
        }
        try { rmSync(join(dir, entry), { recursive: true, force: true }); } catch (_) {}
      }
    }
  } catch (_) {}
}
