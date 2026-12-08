import { execFileSync } from 'child_process';
import { getDb } from '../../db.js';
import { repoPath, localRepoExists, isolatedGitArgs, isolatedGitEnv } from '../localGit.js';
import log from '../../utils/logger.js';

// Saved coder work back into a fresh workspace, as uncommitted changes.
//
// An eviction (idle, restart, take-over) saves a session's unreleased work
// privately: on a Crane-hosted app as agent/<userId>/<sessionId> in the managed
// bare repo, on a GitHub-connected app as a bundle under the app's saved/ dir
// (appContainer.preserveWorkspace). This puts the newest save of the user who
// starts the session back on top of the fresh clone's HEAD, as working-tree
// changes, so the Changes tab lists them and the user's normal release commits
// them. Nothing here commits, pushes, merges or deletes a branch or a bundle.
//
// The apply is diff + `git apply --3way`: the save's changes against the commit
// it was cloned at (its base), applied to the new HEAD. The base is explicit
// (merge-base in the bare repo, or the bundle's prerequisite), so it needs no
// history in the depth-1 workspace, and it works on every git AppCrane accepts
// (2.32+; `merge-tree --write-tree --merge-base` would need 2.40). git apply is
// all or nothing; a 3-way apply that conflicts leaves markers, so any failure
// resets the workspace to the clean clone.
//
// All of it runs on the host, before any container mounts the workspace
// (cloneWorkspace calls it between the clone and the chown), the one moment
// host git is safe there. The saved commits are the agent's data: their paths
// and modes are checked before anything is written, and git runs with the
// host's config, hooks and transports cut off (localGit.isolatedGitArgs), so no
// filter, merge driver or textconv the commits name can run.

const SHA_RE = /^[0-9a-f]{40}$/;
const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;
const ZERO = '0'.repeat(40);
const RESTORABLE_MODES = new Set(['000000', '100644', '100755', '120000']);

function git(args, { gitDir = null, input } = {}) {
  return execFileSync('git', isolatedGitArgs(gitDir, args), { // host-git-ok: pre-mount workspace, or the managed bare repo AppCrane owns
    env: isolatedGitEnv(), input: input ?? '', maxBuffer: 512 * 1024 * 1024, timeout: 300000, stdio: ['pipe', 'pipe', 'pipe'],
  });
}
const text = (buf) => buf.toString('utf8').trim();
const inWorkspace = (ws, args, opts) => git(['-C', ws, ...args], opts);

function failure(reason, message) {
  const err = new Error(message);
  err.reason = reason;
  return err;
}

function unsafePath(p) {
  if (!p || p.startsWith('/') || p.includes('\\')) return true;
  return p.split('/').some((seg) => {
    const s = seg.toLowerCase().replace(/[. ]+$/, '');
    return seg === '' || seg === '.' || seg === '..' || s === '.git' || s === 'git~1';
  });
}

function sessionOwner(sessionId) {
  try {
    return getDb().prepare('SELECT user_id FROM coder_sessions WHERE id = ?').get(sessionId)?.user_id ?? null;
  } catch (_) {
    return null;
  }
}

function alreadyHandled(appId) {
  return new Set(getDb().prepare('SELECT commit_sha FROM coder_restored_work WHERE app_id = ?').all(appId).map((r) => r.commit_sha));
}

/** agent/<userId>/<sessionId>[.N] branches of this user's own sessions, newest first. */
function hostedSaves(app, userId) {
  const uid = String(userId);
  if (!SAFE_ID_RE.test(uid) || !localRepoExists(app.slug)) return [];
  const gitDir = repoPath(app.slug);
  const prefix = `refs/heads/agent/${uid}/`;
  const out = text(git(['for-each-ref', '--sort=-committerdate', '--format=%(objectname) %(objecttype) %(refname)', `refs/heads/agent/${uid}`], { gitDir }));
  const saves = [];
  for (const line of out.split('\n')) {
    const [commit, type, ref] = line.split(' ');
    if (type !== 'commit' || !SHA_RE.test(commit || '') || !ref?.startsWith(prefix)) continue;
    const seg = ref.slice(prefix.length);
    if (!SAFE_ID_RE.test(seg)) continue;
    const sessionId = [seg, seg.replace(/\.\d+$/, '')].find((s) => sessionOwner(s) !== null);
    if (!sessionId || String(sessionOwner(sessionId)) !== uid) continue;
    saves.push({ commit, source: ref.slice('refs/heads/'.length), gitDir });
  }
  return saves;
}

/** Bundles importSavedWork brought in, saved from this user's own sessions, newest first. */
function githubSaves(imported, userId, workspaceDir) {
  const gitDir = `${workspaceDir}/.git`;
  return (imported || [])
    .filter((s) => SHA_RE.test(s.commit || '') && String(sessionOwner(s.sessionId)) === String(userId))
    .sort((a, b) => Number(b.ts) - Number(a.ts))
    .map((s) => ({ commit: s.commit, source: s.branch, gitDir, file: s.file, prerequisites: s.prerequisites || [] }));
}

function baseOf(save, head, github) {
  if (!github) {
    try {
      git(['cat-file', '-e', `${head}^{commit}`], { gitDir: save.gitDir });
      const base = text(git(['merge-base', head, save.commit], { gitDir: save.gitDir }));
      if (SHA_RE.test(base)) return base;
    } catch (_) { /* reported below */ }
    throw failure('error', `${save.source} shares no history with the current code`);
  }
  const bases = save.prerequisites.filter((p) => {
    if (!SHA_RE.test(p)) return false;
    try { git(['merge-base', '--is-ancestor', p, save.commit], { gitDir: save.gitDir }); return true; } catch (_) { return false; }
  });
  if (bases.length !== 1) throw failure('error', `cannot tell which commit ${save.source} was based on`);
  return bases[0];
}

/** The save's changes against its base, refused when a path or mode is not one a workspace file can have. */
function changesOf(save, base) {
  const parts = git(['diff-tree', '-r', '-z', '--no-renames', '--no-abbrev', base, save.commit], { gitDir: save.gitDir }).toString('utf8').split('\0');
  const entries = [];
  for (let i = 0; i + 1 < parts.length; i += 2) {
    const m = /^:(\d{6}) (\d{6}) ([0-9a-f]{40}) ([0-9a-f]{40}) [ADMT]$/.exec(parts[i]);
    if (!m) throw failure('error', `${save.source} has a change AppCrane cannot read`);
    const path = parts[i + 1];
    if (!RESTORABLE_MODES.has(m[1]) || !RESTORABLE_MODES.has(m[2])) throw failure('error', `${save.source} changes ${JSON.stringify(path)}, which is not a file or a link`);
    if (unsafePath(path)) throw failure('error', `${save.source} has a path AppCrane will not write: ${JSON.stringify(path)}`);
    entries.push({ oldBlob: m[3], path });
  }
  return entries;
}

/** The old side's blobs, so the 3-way apply has them in a depth-1 clone. */
function copyBaseBlobs(save, entries, workspaceDir) {
  const blobs = [...new Set(entries.map((e) => e.oldBlob).filter((b) => b !== ZERO))];
  if (!blobs.length) return;
  const pack = git(['pack-objects', '--stdout', '-q'], { gitDir: save.gitDir, input: `${blobs.join('\n')}\n` });
  inWorkspace(workspaceDir, ['unpack-objects', '-q'], { input: pack });
}

function cleanWorkspace(workspaceDir) {
  inWorkspace(workspaceDir, ['reset', '-q', '--hard', 'HEAD']);
  inWorkspace(workspaceDir, ['clean', '-ffdxq']);
}

function applySave(save, base, entries, workspaceDir, github) {
  const patch = git(['diff-tree', '-r', '-p', '--binary', '--full-index', '--no-renames', base, save.commit], { gitDir: save.gitDir });
  try {
    if (!github) copyBaseBlobs(save, entries, workspaceDir);
    try {
      inWorkspace(workspaceDir, ['apply', '--3way', '--binary', '--whitespace=nowarn', '-'], { input: patch });
    } catch (err) {
      const why = String(err.stderr || err.message).trim().split('\n').slice(-3).join(' ');
      if (err.status === 1) throw failure('conflict', `${save.source} does not apply to the current code: ${why}`);
      throw failure('error', `git apply refused ${save.source}: ${why}`);
    }
    inWorkspace(workspaceDir, ['reset', '-q']);
    // Counted the way the Changes tab lists them (gitOps.listWorkspaceChanges):
    // against HEAD, new files included, a mode-only change not.
    return inWorkspace(workspaceDir, ['-c', 'core.fileMode=false', 'status', '--porcelain', '-z', '--untracked-files=all', '--no-renames'])
      .toString('utf8').split('\0').filter(Boolean).length;
  } catch (err) {
    cleanWorkspace(workspaceDir);
    throw err;
  }
}

/**
 * Put `userId`'s newest saved, not yet restored work into `workspaceDir`, a
 * fresh clone no container has mounted yet. Never throws for a save that does
 * not apply; throws only when a failed apply could not be cleaned up, because
 * a workspace with half the changes in it must not reach the agent.
 *
 * Returns null when there is nothing to report, or
 *   { result, keepBundles, record }
 * result:      what the session start answers with (restored_work)
 * keepBundles: saved bundle files the caller must not delete, because their
 *              work did not make it into the workspace's changes
 * record():    called once the container is up, writes coder_restored_work
 */
export function restoreSavedWork({ app, workspaceDir, userId, github = false, imported = [], onLog = null }) {
  if (userId == null || !app?.id) return null;
  let saves;
  let head;
  try {
    head = text(inWorkspace(workspaceDir, ['rev-parse', 'HEAD']));
    if (!SHA_RE.test(head)) return null;
    const handled = alreadyHandled(app.id);
    saves = (github ? githubSaves(imported, userId, workspaceDir) : hostedSaves(app, userId)).filter((s) => !handled.has(s.commit));
  } catch (err) {
    log.warn(`restoreSavedWork: could not list ${app.slug}'s saved work for user ${userId}: ${err.message}`);
    return null;
  }
  if (!saves.length) return null;

  const rows = [];
  const record = () => {
    const ins = getDb().prepare('INSERT OR IGNORE INTO coder_restored_work (app_id, commit_sha, user_id, source, outcome, files) VALUES (?,?,?,?,?,?)');
    for (const r of rows) {
      try { ins.run(app.id, r.commit, userId, r.source, r.outcome, r.files || 0); } catch (err) { log.warn(`restoreSavedWork: could not record ${r.source}: ${err.message}`); }
    }
  };

  for (let i = 0; i < saves.length; i++) {
    const save = saves[i];
    try {
      const base = baseOf(save, head, github);
      const entries = changesOf(save, base);
      const files = entries.length ? applySave(save, base, entries, workspaceDir, github) : 0;
      if (!files) {
        rows.push({ commit: save.commit, source: save.source, outcome: 'empty' });
        continue;
      }
      rows.push({ commit: save.commit, source: save.source, outcome: 'restored', files });
      const older = saves.slice(i + 1);
      for (const o of older) rows.push({ commit: o.commit, source: o.source, outcome: 'superseded' });
      onLog?.(`[appContainer:git] Restored ${files} unreleased file(s) from ${save.source} as uncommitted changes`);
      return {
        result: { restored: true, files, branch: save.source, older: older.map((o) => o.source) },
        keepBundles: [],
        record,
      };
    } catch (err) {
      if (!err.reason) {
        try { cleanWorkspace(workspaceDir); } catch (cleanErr) {
          throw new Error(`restoring ${save.source} failed (${err.message}) and the workspace could not be reset: ${cleanErr.message}`);
        }
      }
      const reason = err.reason === 'conflict' ? 'conflict' : 'error';
      log.warn(`restoreSavedWork: ${app.slug}: ${save.source} was not restored (${reason}): ${err.message}`);
      onLog?.(`[appContainer:git] Unreleased work on ${save.source} was not restored: ${reason === 'conflict' ? 'it conflicts with the current code' : err.message}. It is kept there.`);
      return {
        result: { restored: false, reason, branch: save.source, message: err.message },
        keepBundles: save.file ? [save.file] : [],
        record,
      };
    }
  }
  return rows.length ? { result: null, keepBundles: [], record } : null;
}
