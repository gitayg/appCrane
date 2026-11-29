// Trivy reads an image from a `docker save` tar, not from the docker socket.
//
// The socket is root on the host, and the scanner used to sit on Docker's
// default bridge next to the managed database containers. Now the container
// gets the tar read-only, no socket, the isolated app network (it still needs
// outbound access for its vulnerability database), no capabilities, no new
// privileges and a read-only root with a tmpfs /tmp.
//
// Measured on aquasec/trivy:0.74.0, Docker 29.9 with the containerd image
// store: python:3.12-slim gave 267 vulnerabilities and python:3.12-bookworm
// 5316, the same set as the socket run with the same database; a cold database
// download worked under --read-only. A 1.48 GB image exported to a 387 MB tar
// there (compressed layers); the classic overlay2 store writes uncompressed
// layers, so expect a tar near the image's own size.

import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { randomBytes } from 'node:crypto';
import { mkdir, chmod, rm, readdir, stat, statfs } from 'node:fs/promises';
import { join, resolve } from 'node:path';

const execFileAsync = promisify(execFile);

export const SCAN_TAR_PATH = '/scan/image.tar';

// A tar left behind by a process that died mid-scan (no finally ran) is swept
// by the next scan once it is older than any scan can take.
const STALE_TAR_MS = 60 * 60 * 1000;

// `docker save` writes the tar 0600, which Trivy (root, --cap-drop=ALL, so no
// CAP_DAC_OVERRIDE) cannot open when AppCrane runs as a non-root user
// (install.sh runs as SUDO_USER), so the tar is made 0644. The directories stay
// 0700: dockerd resolves the bind source as root and Trivy only meets the tar
// inode, while the path is visible in `ps` to every local user, so an open
// directory would let any of them read the image. Measured on dockerd 29.10.1
// (classic store) with a non-root AppCrane: 0700 dirs + 0644 tar scanned, and a
// second user could not read the tar.
const DIR_MODE = 0o700;
const TAR_MODE = 0o644;

// The tar lands on the DATA_DIR disk next to the SQLite database. A save is
// refused unless, after it, 1 GiB stays free (a percentage would refuse every
// scan on a large disk that is merely mostly full). The image's .Size is used as the tar size: about 1.02x on the classic
// store, an overestimate on the containerd store (compressed layers).
export const MIN_FREE_BYTES = 1024 ** 3;

export class ScanTarSpaceError extends Error {
  constructor(message) { super(message); this.name = 'ScanTarSpaceError'; this.code = 'SCAN_TAR_NO_SPACE'; }
}

export class ScanTarIdentityError extends Error {
  constructor(message) { super(message); this.name = 'ScanTarIdentityError'; this.code = 'SCAN_TAR_IDENTITY'; }
}

/** Bytes that must be free before saving an image of `imageBytes` onto a filesystem of `totalBytes`. */
export function requiredFreeBytes(imageBytes) {
  return imageBytes + MIN_FREE_BYTES;
}

/** Where image tars are written while Trivy reads them. */
export function scanTarRoot() {
  return join(resolve(process.env.DATA_DIR || './data'), 'trivy-scan');
}

/** The `docker run` flags that confine one Trivy container reading `tarPath`. */
export function trivySandboxArgs(network, tarPath) {
  return [
    '--network', network,
    '--cap-drop=ALL',
    '--security-opt', 'no-new-privileges',
    '--read-only',
    '--tmpfs', '/tmp',
    '-v', `${tarPath}:${SCAN_TAR_PATH}:ro`,
  ];
}

async function sweepStale(root) {
  let names = [];
  try { names = await readdir(root); } catch { return; }
  const cutoff = Date.now() - STALE_TAR_MS;
  for (const name of names) {
    const dir = join(root, name);
    try {
      if ((await stat(dir)).mtimeMs < cutoff) await rm(dir, { recursive: true, force: true });
    } catch { /* gone already */ }
  }
}

async function localImage(ref) {
  const { stdout } = await execFileAsync('docker', ['image', 'inspect', String(ref), '--format', '{{.Id}}|{{.Size}}'], { timeout: 15000 });
  const [id, size] = String(stdout).trim().split('|');
  if (!/^sha256:[a-f0-9]{64}$/.test(id || '') || !/^\d+$/.test(size || '')) throw new Error(`docker image inspect ${ref} gave no image id and size: ${JSON.stringify(String(stdout).trim())}`);
  return { id, size: Number(size) };
}

// On the containerd store the image id is the manifest digest, not the config
// digest a tar names, so the id check applies to the classic store only.
async function onContainerdStore() {
  const { stdout } = await execFileAsync('docker', ['info', '--format', '{{json .DriverStatus}}'], { timeout: 15000 });
  return String(stdout).includes('io.containerd.snapshotter');
}

let statfsFn = statfs;
/** Test seam: fn(path) answers like fs.promises.statfs; null restores the real one. */
export function _setStatfsForTests(fn) { statfsFn = fn || statfs; }

async function ensureRoomFor(root, ref, imageBytes) {
  const fs = await statfsFn(root);
  const free = fs.bavail * fs.bsize;
  const need = requiredFreeBytes(imageBytes);
  if (free < need) {
    throw new ScanTarSpaceError(`not enough free space to export ${ref} for scanning: ${free} bytes free on ${root}, ${need} needed (image ${imageBytes} bytes plus ${MIN_FREE_BYTES} bytes kept free)`);
  }
}

/**
 * Export `ref` into a fresh directory, call fn(tarPath, network), and remove
 * the directory on every way out (success, failure, timeout). Throws when the
 * network, the directory or the export fails, ScanTarSpaceError before the save
 * when the disk would be left too full, and ScanTarIdentityError when a classic
 * store's tar does not hold the inspected image; fn's own result or throw
 * passes through.
 */
export async function withImageTar(ref, { timeoutMs }, fn) {
  const network = await (await import('./docker.js')).ensureAppNetwork();
  const root = scanTarRoot();
  await mkdir(root, { recursive: true, mode: DIR_MODE });
  await chmod(root, DIR_MODE);
  await sweepStale(root);
  const image = await localImage(ref);
  await ensureRoomFor(root, ref, image.size);
  const dir = join(root, randomBytes(16).toString('hex'));
  await mkdir(dir, { mode: DIR_MODE });
  try {
    await chmod(dir, DIR_MODE);
    const tarPath = join(dir, 'image.tar');
    await execFileAsync('docker', ['save', '-o', tarPath, String(ref)], { timeout: timeoutMs });
    await chmod(tarPath, TAR_MODE);
    if (!(await onContainerdStore())) {
      const config = await tarConfigDigest(tarPath);
      if (config !== image.id) throw new ScanTarIdentityError(`the exported tar of ${ref} holds ${config}, not the inspected image ${image.id}`);
    }
    return await fn(tarPath, network);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

/** The config digest (sha256:<hex>) of the single image in a `docker save` tar. */
export async function tarConfigDigest(tarPath) {
  const { stdout } = await execFileAsync('tar', ['-xOf', tarPath, 'manifest.json'], { timeout: 60000, maxBuffer: 4 * 1024 * 1024 });
  const manifest = JSON.parse(stdout);
  if (!Array.isArray(manifest) || manifest.length !== 1) throw new Error(`image tar holds ${Array.isArray(manifest) ? manifest.length : 'no'} images, expected 1`);
  const hex = String(manifest[0]?.Config || '').match(/([a-f0-9]{64})(\.json)?$/)?.[1];
  if (!hex) throw new Error('image tar manifest names no config digest');
  return `sha256:${hex}`;
}
