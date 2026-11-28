import { AppError } from '../../utils/errors.js';
import { deps } from './deps.js';

// The root helper (scripts/appcrane-app-disk.sh), installed by host hardening
// with a sudoers rule for exactly this path. Same pattern as the APPCRANE-DB
// helper: `sudo -n <path> args...`, or the path itself when AppCrane runs as root.

export const DISK_HELPER = '/usr/local/lib/appcrane/appcrane-app-disk.sh';

export const SLUG_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
export const ENVS = Object.freeze(['production', 'sandbox']);
export const MIN_IMAGE_MB = 64;
export const MAX_IMAGE_MB = 10_000_000;
// Exit 4: the helper's per-env flock is held by another run.
export const HELPER_BUSY = 4;

// convert and release copy the whole shared/ directory; the others are one
// systemctl or resize2fs call.
const LONG = new Set(['convert', 'grow', 'release']);
const LONG_MS = 60 * 60_000;
const SHORT_MS = 120_000;

export function helperInstalled() {
  const d = deps();
  return d.platform === 'linux' && d.exists(DISK_HELPER);
}

export function helperArgv(args) {
  return deps().uid === 0 ? [DISK_HELPER, args] : ['sudo', ['-n', DISK_HELPER, ...args]];
}

function checkArgs(args) {
  const [op, ...rest] = args;
  const slugs = op === 'rename' ? rest.slice(0, 2) : rest.slice(0, 1);
  const env = op === 'rename' ? rest[2] : rest[1];
  if (!slugs.every((s) => SLUG_RE.test(s)) || !ENVS.includes(env)) {
    throw new Error(`refusing to run the disk helper with ${JSON.stringify(args)}`);
  }
  if (op === 'convert' || op === 'grow') {
    const mb = Number(rest[2]);
    if (!Number.isInteger(mb) || mb < MIN_IMAGE_MB || mb > MAX_IMAGE_MB) throw new Error(`refusing an image size of ${rest[2]} MB`);
  }
}

/** { code, stdout, stderr, missing, error } of one helper run. */
export async function runHelper(args) {
  const a = args.map(String);
  checkArgs(a);
  const [cmd, argv] = helperArgv(a);
  return deps().run(cmd, argv, { timeout: LONG.has(a[0]) ? LONG_MS : SHORT_MS });
}

export function helperWhy(r) {
  const err = String(r.stderr || '').trim().split('\n').filter(Boolean).pop();
  return err || r.error || `exit ${r.code}`;
}

/** The helper's last stdout line as JSON; throws with the helper's reason on a non-zero exit. */
export async function helperJson(args) {
  const r = await runHelper(args);
  if (r.code !== 0) {
    throw Object.assign(new Error(`disk helper ${args[0]} failed: ${helperWhy(r)}`), { helperExit: r.code });
  }
  const line = String(r.stdout || '').trim().split('\n').filter(Boolean).pop();
  if (!line) return {};
  try {
    return JSON.parse(line);
  } catch {
    throw new Error(`disk helper ${args[0]} printed something other than JSON: ${line.slice(0, 200)}`);
  }
}

export function diskBusyError(app, env, op) {
  return new AppError(`${app.slug} ${env}: another disk operation${op ? ` (${op})` : ''} is running on it. Try again when it has finished.`, 409, 'DISK_BUSY');
}
