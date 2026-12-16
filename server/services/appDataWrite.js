// Writing a file into an app's /data without trusting the app's own tree
// (security audit 2026-10-06, H1).
//
// An app's /data is app-writable, so it can hold symbolic links its code
// planted. A host-side mkdir/write/rename that follows them writes wherever the
// AppCrane process can (root on a default install). Checking the path as TEXT
// does not help; checking with realpath/lstat and then writing leaves a race
// the app can win by swapping a directory for a link in between.
//
// So:
//  - container RUNNING: the bytes are streamed INTO the container with
//    `docker cp -` (a tar on stdin). Docker resolves the path inside the
//    container, where a link can only point at the container's own files.
//    Nothing on the host follows anything the app wrote.
//  - container NOT running: no app code can change the tree during the write,
//    so the host path is walked one segment at a time with lstat and any
//    symbolic link is refused; the file is created exclusively and renamed.

import { execFile } from 'child_process';
import { promisify } from 'util';
import { lstatSync, statSync, lchownSync, fchownSync, mkdirSync, mkdtempSync, openSync, writeSync, closeSync, renameSync, rmSync, realpathSync } from 'fs';
import { tmpdir } from 'os';
import { join, dirname } from 'path';
import { randomBytes } from 'crypto';
import { AppError } from '../utils/errors.js';

const run = promisify(execFile);
export const CONTAINER_DATA_PATH = '/data';

// What AppCrane creates in /data belongs to whoever owns /data, not to root:
// the app usually runs as `node` and could not write a root-owned folder
// (Supply Hub sandbox, 2026-10-24: /data/order-status was root's after an
// upload, so every save into it failed). The deployer chowns /data to the
// image's non-root USER (else 1000:1000) on each deploy; following the
// directory keeps that and an operator's own choice.
function dataOwner(root) {
  try {
    const st = statSync(root);
    return { uid: st.uid, gid: st.gid };
  } catch {
    return { uid: 1000, gid: 1000 };
  }
}

// EPERM: AppCrane is not root, so what it creates is already its own.
function chownQuiet(fn) {
  try { fn(); } catch (e) { if (e.code !== 'EPERM') throw e; }
}

/**
 * Absolute host path of `rel` under `root`, refusing any symbolic link on the
 * way (including the last segment). Missing parent directories are created
 * when `createParents` is set. `rel` must already be a clean relative path.
 */
export function confinedHostPath(root, rel, { createParents = false, owner = null } = {}) {
  const segs = String(rel).split('/').filter(Boolean);
  if (!segs.length) throw new Error('path is required');
  let cur = realpathSync(root);
  segs.forEach((seg, i) => {
    const next = join(cur, seg);
    const last = i === segs.length - 1;
    let st = null;
    try { st = lstatSync(next); } catch (e) { if (e.code !== 'ENOENT') throw e; }
    if (st?.isSymbolicLink()) {
      throw new Error(`Security: '${segs.slice(0, i + 1).join('/')}' in /data is a symbolic link; refusing to follow it`);
    }
    if (!last) {
      if (!st) {
        if (!createParents) throw new Error(`'${segs.slice(0, i + 1).join('/')}' does not exist`);
        mkdirSync(next);
        if (owner) chownQuiet(() => lchownSync(next, owner.uid, owner.gid));
      } else if (!st.isDirectory()) {
        throw new Error(`'${segs.slice(0, i + 1).join('/')}' is not a directory`);
      }
    }
    cur = next;
  });
  return cur;
}

/**
 * `rel` reaches `tar` as an argument. A segment starting with "-" would be read
 * as a tar OPTION (--checkpoint-action=exec=... runs a command on the host), so
 * it is refused outright, and tar is also given "--" before it below.
 */
function assertCleanRel(rel) {
  const segs = String(rel).split('/');
  if (!rel || segs.some(s => s === '' || s === '.' || s === '..')) throw new Error('path must be a clean relative path');
  if (segs.some(s => s.startsWith('-'))) throw new Error('path segments must not start with "-"');
  if (/[\0\n\r]/.test(rel)) throw new Error('path must not contain control characters');
}

// 'running' | 'absent' | 'stopped'. Anything Docker will not answer clearly is
// an error, never "stopped": a host-side write is only safe when no app code
// can be changing the tree, so an unreadable state fails closed (security
// review of v2.97.1).
async function containerState(name) {
  try {
    const { stdout } = await run('docker', ['inspect', '-f', '{{.State.Running}}', name], { timeout: 10000 });
    const v = stdout.trim();
    if (v === 'true') return 'running';
    if (v === 'false') return 'stopped';
    throw new Error(`unexpected docker inspect output '${v.slice(0, 40)}'`);
  } catch (e) {
    const detail = String(e.stderr || e.message || '');
    if (/no such (object|container)/i.test(detail)) return 'absent';
    throw new Error(`cannot tell whether ${name} is running, so /data is not written: ${detail.trim().split('\n')[0].slice(0, 200)}`);
  }
}

/**
 * Folders on the way to /data/<rel> that do not exist yet, as relative paths,
 * read from the host side of the bind mount. Docker creates a missing parent
 * as root unless the archive carries an entry for it, and rewrites the owner
 * and mode of an existing folder that has one, so only the missing ones get an
 * entry. A link or a non-folder on the way ends the walk: from there Docker
 * resolves the path inside the container, as before.
 */
function missingParents(root, rel) {
  const segs = rel.split('/').slice(0, -1);
  let cur = root;
  for (let i = 0; i < segs.length; i++) {
    cur = join(cur, segs[i]);
    let st = null;
    try { st = lstatSync(cur); } catch (e) { if (e.code !== 'ENOENT') throw e; }
    if (!st) return segs.slice(i).map((_, k) => segs.slice(0, i + k + 1).join('/'));
    if (!st.isDirectory()) return [];
  }
  return [];
}

/** Stream `buf` into the running container at /data/<rel> via `docker cp -`. */
async function writeIntoContainer(container, rel, buf, { owner, newDirs }) {
  const stage = mkdtempSync(join(tmpdir(), 'appcrane-cp-'));
  try {
    const file = join(stage, ...rel.split('/'));
    mkdirSync(dirname(file), { recursive: true });
    const fd = openSync(file, 'wx', 0o644);
    try { writeSync(fd, buf); } finally { closeSync(fd); }
    const { stdout: tar } = await run('tar', [
      '-C', stage, `--owner=${owner.uid}`, `--group=${owner.gid}`, '--numeric-owner', '--no-recursion',
      '-cf', '-', '--', ...newDirs, rel,
    ], { encoding: 'buffer', maxBuffer: 1024 * 1024 * 1024, timeout: 120000 });
    await new Promise((resolve, reject) => {
      const child = execFile('docker', ['cp', '-', `${container}:${CONTAINER_DATA_PATH}`], { timeout: 120000 },
        (err, _out, stderr) => (err ? reject(new Error(`docker cp failed: ${String(stderr || err.message).trim()}`)) : resolve()));
      child.stdin.end(tar);
    });
  } finally {
    rmSync(stage, { recursive: true, force: true });
  }
}

/**
 * Write `buf` to /data/<rel> of the app's `env` container. Returns
 * { via: 'container' | 'host' } so callers can report which path was taken.
 */
export async function writeAppData({ dataDir, slug, env, rel, buf, app = null }) {
  assertCleanRel(rel);
  const container = `appcrane-${slug}-${env}`;
  const root = join(dataDir, 'apps', slug, env, 'shared', 'data');
  // `app` (its row): an env on a disk image is written only with it mounted.
  if (app) await assertDataMounted(app, env);
  // Running OR stopped: docker cp works on both and resolves the path inside
  // the container (verified live: a link to /etc in a stopped container's
  // bind-mounted /data wrote the container's /etc, not the host's). Checking
  // "stopped" and then writing on the host left a race: the container can start
  // in between (commit review of v2.97.1).
  if (await containerState(container) !== 'absent') {
    try {
      await writeIntoContainer(container, rel, buf, { owner: dataOwner(root), newDirs: missingParents(root, rel) });
    } catch (e) {
      if (isDiskFull(e)) throw await diskFullError({ slug, env });
      throw e;
    }
    return { via: 'container' };
  }
  let tmp = null;
  try {
    mkdirSync(root, { recursive: true });
    const owner = dataOwner(root);
    const target = confinedHostPath(root, rel, { createParents: true, owner });
    tmp = join(dirname(target), `.appcrane-tmp-${randomBytes(8).toString('hex')}`);
    const fd = openSync(tmp, 'wx', 0o644); // exclusive: never opens an existing file or link
    try {
      writeSync(fd, buf);
      chownQuiet(() => fchownSync(fd, owner.uid, owner.gid));
    } finally { closeSync(fd); }
    renameSync(tmp, target); // rename replaces a path, it does not follow a link at the target
  } catch (e) {
    if (!isDiskFull(e)) throw e;
    // The partial file would hold on to the space the write could not get.
    if (tmp) rmSync(tmp, { force: true });
    throw await diskFullError({ slug, env });
  }
  return { via: 'host' };
}

/** A write that failed because the filesystem under it is full (ENOSPC, or a tool's message for it). */
export function isDiskFull(e) {
  return e?.code === 'ENOSPC' || /no space left on device|\bENOSPC\b/i.test(`${e?.stderr || ''} ${e?.message || ''}`);
}

/**
 * The 507 DISK_FULL error for a write into an app env's shared/ that ran out
 * of space. When the env has its own disk image, what filled is that image,
 * so the error names its hard limit; otherwise it is the server's own disk,
 * and raising a limit would not help.
 */
export async function diskFullError({ slug, env, what = 'The write' }) {
  let state = null;
  let limits = null;
  try {
    const app = await appBySlug(slug);
    if (app) {
      const disk = await import('./appDisk/index.js');
      state = await disk.diskState(app, env);
      limits = disk.getDiskLimits(app.id, env);
    }
  } catch (_) {}
  if (state?.enforced === true || state?.mounted === true) {
    const hardMb = state.image_mb ?? limits?.hard_mb ?? null;
    return new AppError(
      `${what} failed: disk full: ${slug} ${env} reached its hard limit${hardMb ? ` of ${hardMb} MB` : ''}. `
      + 'Free space in its /data, or raise the hard limit (app Resources > Disk, platform admin).',
      507, 'DISK_FULL',
    );
  }
  return new AppError(
    `${what} failed: disk full: the server's disk holding ${slug} ${env}'s /data has no space left `
    + '(no per-app hard limit is enforced on this env, so raising one would not help). Free space on the server.',
    507, 'DISK_FULL',
  );
}

async function appBySlug(slug) {
  const { getDb } = await import('../db.js');
  return getDb().prepare('SELECT * FROM apps WHERE slug = ?').get(slug) || null;
}

/**
 * Refuses (409 DISK_NOT_MOUNTED) a host-side read or write of an env's
 * shared/ while that env keeps its data on a disk image that is not mounted:
 * it would go to the empty directory underneath the mount point.
 */
export async function assertDataMounted(app, env) {
  const s = await (await import('./appDisk/index.js')).diskState(app, env);
  if (s?.state !== 'active' || s.mounted === true) return;
  throw new AppError(
    `The disk image of ${app.slug} ${env} is not mounted at its data directory, so nothing was read or written there: `
    + `it would have used the empty directory underneath.${s.reason ? ` (${s.reason})` : ''} A Restart or a deploy tries to mount it again, and does not start the app while it cannot.`,
    409, 'DISK_NOT_MOUNTED',
  );
}
