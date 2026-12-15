// Gives a managed database client key to the app image's runtime uid when
// AppCrane itself is not root (dbCerts.writeClientFilesForOwner).
//
// libpq (psycopg, Ruby pg, PHP pgsql, psql) refuses a key that is not owned by
// the reading uid with mode 0600 or less, or owned by root with 0640 or less.
// A non-root AppCrane cannot chown, so before this the key was 0444 and every
// libpq client failed with "has group or world access". This runs ONE
// throwaway container of the pinned HELPER_IMAGE (never the app's image) that
// mounts only the login's client directory and chmods + chowns the named
// staged key files. Nothing from the caller reaches a shell: the script is a
// constant and owner and file names arrive as positional parameters, both
// validated here first.

import { execFile } from 'child_process';
import { promisify } from 'util';
import { HELPER_IMAGE, HELPER_LABEL } from './volumeHelper.js';
import { OOM_APP_FLAG } from './oomPriority.js';
import { CPU_APP_FLAG } from './cpuPriority.js';

const execFileAsync = promisify(execFile);

/** Where the helper sees the client directory. */
export const CLIENT_KEY_MOUNT = '/keys';

/** chown needs CHOWN; chmod of a file the helper's root does not own needs FOWNER. */
export const CLIENT_KEY_CAPS = ['CHOWN', 'FOWNER'];

/** The staged names writeClientFilesForOwner gives the key files. */
export const STAGED_KEY_NAME = /^(redis-)?client\.(key|pem)\.tmp-\d+-[0-9a-f]{12}$/;

// Run as root with CHOWN and FOWNER only: chmod then chown each staged file.
export const CLIENT_KEY_SCRIPT = [
  'o="$1"; shift',
  `cd ${CLIENT_KEY_MOUNT} || exit 3`,
  'for f in "$@"; do',
  '  chmod 0400 "./$f" || exit 4',
  '  chown "$o" "./$f" || exit 5',
  'done',
].join('\n');

// Run as the image's uid:gid with no capabilities and the directory read-only:
// what libpq checks, seen from the uid that will read the key. One line per
// file: "seen <file> <owner uid>:<mode> <1 if readable>".
export const CLIENT_KEY_VERIFY_SCRIPT = [
  `cd ${CLIENT_KEY_MOUNT} || exit 3`,
  'for f in "$@"; do',
  '  if head -c 1 "./$f" >/dev/null 2>&1; then r=1; else r=0; fi',
  '  echo "seen $f $(stat -c %u:%a "./$f") $r"',
  'done',
].join('\n');

function validate({ dir, owner, files }) {
  if (typeof dir !== 'string' || !dir.startsWith('/') || /[:,]/.test(dir)) {
    throw new Error(`client key helper: the directory must be an absolute path without ':' or ',', got ${JSON.stringify(dir)}`);
  }
  if (!owner || !Number.isInteger(owner.uid) || !Number.isInteger(owner.gid) || owner.uid < 0 || owner.gid < 0) {
    throw new Error(`client key helper: owner must be a numeric uid and gid, got ${JSON.stringify(owner)}`);
  }
  if (!Array.isArray(files) || !files.length || !files.every((f) => STAGED_KEY_NAME.test(f))) {
    throw new Error(`client key helper: bad file list ${JSON.stringify(files)}`);
  }
}

/** The chown run: root, CHOWN + FOWNER, only the client directory mounted. */
export function clientKeyHelperArgs({ dir, owner, files, image = HELPER_IMAGE }) {
  validate({ dir, owner, files });
  return [
    'run', '--rm',
    OOM_APP_FLAG,
    CPU_APP_FLAG,
    '--pull', 'never',
    '--user', '0:0',
    '--network', 'none',
    '--label', HELPER_LABEL,
    '--security-opt', 'no-new-privileges',
    '--cap-drop', 'ALL',
    ...CLIENT_KEY_CAPS.flatMap((c) => ['--cap-add', c]),
    '--read-only',
    '--pids-limit', '16',
    '--memory', '16m',
    '-v', `${dir}:${CLIENT_KEY_MOUNT}`,
    '--entrypoint', 'sh',
    image,
    '-c', CLIENT_KEY_SCRIPT, 'appcrane-client-key', `${owner.uid}:${owner.gid}`, ...files,
  ];
}

/** The check run: the image's uid:gid, no capabilities, the directory read-only. */
export function clientKeyVerifyArgs({ dir, owner, files, image = HELPER_IMAGE }) {
  validate({ dir, owner, files });
  return [
    'run', '--rm',
    OOM_APP_FLAG,
    CPU_APP_FLAG,
    '--pull', 'never',
    '--user', `${owner.uid}:${owner.gid}`,
    '--network', 'none',
    '--label', HELPER_LABEL,
    '--security-opt', 'no-new-privileges',
    '--cap-drop', 'ALL',
    '--read-only',
    '--pids-limit', '16',
    '--memory', '16m',
    '-v', `${dir}:${CLIENT_KEY_MOUNT}:ro`,
    '--entrypoint', 'sh',
    image,
    '-c', CLIENT_KEY_VERIFY_SCRIPT, 'appcrane-client-key-check', ...files,
  ];
}

const reason = (e) => String(e?.stderr || e?.message || e).trim().split('\n').filter(Boolean).slice(-1)[0]?.slice(0, 200) || 'unknown error';

/**
 * Chown the staged files, then check them as the image's uid: each must be
 * owned by that uid, mode 0400, and readable, which is libpq's condition.
 * A failed chown is not final on its own: Docker Desktop refuses chown on a
 * host bind mount (measured: "Permission denied" as root with CHOWN) but shows
 * every file as owned by the reading uid, so the check passes there. Throws
 * when the check fails; resolves { chownError } otherwise.
 */
export async function handOverClientKeys({ dir, owner, files }, { exec = execFileAsync } = {}) {
  const args = clientKeyHelperArgs({ dir, owner, files });
  const verify = clientKeyVerifyArgs({ dir, owner, files });
  try {
    await exec('docker', ['image', 'inspect', '--format', '{{.Id}}', HELPER_IMAGE], { timeout: 30000 });
  } catch (_) {
    try { await exec('docker', ['pull', HELPER_IMAGE], { timeout: 300000 }); } catch (e) { throw new Error(`helper image unavailable: ${reason(e)}`); }
  }
  let chownError = null;
  try { await exec('docker', args, { timeout: 60000 }); } catch (e) { chownError = reason(e); }
  let stdout;
  try { ({ stdout } = await exec('docker', verify, { timeout: 60000 })); } catch (e) { throw new Error(`checking the key as ${owner.uid}:${owner.gid} failed: ${reason(e)}`); }
  const want = `${owner.uid}:400 1`;
  const seen = new Map(String(stdout || '').split('\n').map((l) => l.trim().split(' ')).filter((p) => p[0] === 'seen' && p.length === 4).map((p) => [p[1], `${p[2]} ${p[3]}`]));
  const bad = files.filter((f) => seen.get(f) !== want);
  if (bad.length) {
    throw new Error(`as uid ${owner.uid} the key is ${bad.map((f) => seen.get(f) || 'unreported').join(', ')}, not owned, 0400 and readable`
      + (chownError ? `; chown: ${chownError}` : ''));
  }
  return { chownError };
}
