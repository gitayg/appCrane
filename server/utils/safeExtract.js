// Safe archive extraction — used by deploy.js and upload.js for app
// release uploads. Both used to call `unzip -o` / `tar -xzf` directly,
// which honored entries containing `..` or absolute paths in older
// distros' tools, allowing zip-slip / path-traversal write into any
// directory the AppCrane process could touch (including /etc and
// /root/.claude on the production host that runs as root).
//
// This helper:
//   1. Pre-scans every entry name and rejects '..', leading '/', and
//      paths whose resolved real path leaves the destination dir.
//   2. Uses adm-zip (already a dependency) for zips so we never shell
//      out to the system unzip.
//   3. For tar, passes --no-overwrite-dir / --no-same-owner /
//      --no-same-permissions and post-walks the destination to verify
//      every entry sits inside it.
//
// See feedback memory: "Always validate archive entries against
// path-traversal before extraction; never trust system unzip/tar."

import { spawn } from 'child_process';
import { createReadStream, existsSync, lstatSync, readdirSync, readlinkSync, realpathSync, rmSync, statfsSync } from 'fs';
import { createRequire } from 'module';
import { Transform } from 'stream';
import { pipeline } from 'stream/promises';
import { Worker } from 'worker_threads';
import { createGunzip } from 'zlib';
import { join, resolve, sep } from 'path';

const UNSAFE_ENTRY_RE = /(?:^|[/\\])\.\.(?:[/\\]|$)/;

// An upload is at most 200 MB, but a compressed one can hold a thousand times
// that. The limit is on what gets written, and never takes the last of the disk.
export const MAX_UNPACKED_BYTES = 2 * 1024 ** 3;
const MAX_ENTRIES = 200_000;
const TAR_TIMEOUT_MS = 5 * 60_000;

function unpackLimit(dest) {
  let room = Infinity;
  try { const s = statfsSync(dest); room = Math.floor(s.bavail * s.bsize * 0.8); } catch (_) {}
  return Math.min(MAX_UNPACKED_BYTES, room);
}

const tooBig = (max) => new Error(`archive too large: it unpacks to more than the ${max} bytes allowed here`);

/** Extract a `.zip` into destDir, off the main thread. Throws on any unsafe entry or over the size limit. */
export function safeExtractZip(zipPath, destDir, { maxBytes = unpackLimit(destDir) } = {}) {
  return new Promise((ok, ko) => {
    const w = new Worker(new URL('./unzipWorker.js', import.meta.url), { workerData: { zipPath, destDir, maxBytes } });
    w.once('message', (m) => (m.ok ? ok() : ko(new Error(m.message))));
    w.once('error', ko);
    w.once('exit', (code) => ko(new Error(`unpacking stopped unexpectedly (exit ${code})`)));
  });
}

/** The extraction itself, synchronous: utils/unzipWorker.js runs it. */
export function extractZipHere(zipPath, destDir, maxBytes) {
  const dest = resolve(destDir);
  const AdmZip = createRequire(import.meta.url)('adm-zip');
  const zip = new AdmZip(zipPath);
  const entries = zip.getEntries();
  if (entries.length > MAX_ENTRIES) throw new Error(`archive too large: ${entries.length} entries, over the ${MAX_ENTRIES} limit`);
  // The declared sizes are enough: adm-zip refuses an entry that inflates past its own.
  let declared = 0;
  for (const e of entries) {
    declared += Math.max(e.header.size, e.header.method === 0 ? e.header.compressedSize : 0);
    if (declared > maxBytes) throw tooBig(maxBytes);
    const name = e.entryName;
    if (!name || name.startsWith('/') || UNSAFE_ENTRY_RE.test(name)) {
      throw new Error(`zip-slip: refusing entry "${name}"`);
    }
    const target = resolve(join(dest, name));
    if (!target.startsWith(dest + sep) && target !== dest) {
      throw new Error(`zip-slip: entry "${name}" resolves outside ${dest}`);
    }
  }
  // CVE-2026-76845 / GHSA-vwc7-r8mq-g2x9 (CWE-59), v2.65.5. There is nothing to
  // upgrade to: the advisory's first_patched_version is null and 0.6.0 IS the
  // latest published adm-zip.
  //
  // adm-zip's Utils.writeFileTo opens the computed destination with
  // fs.openSync(path, 'w') — no O_NOFOLLOW, no lstat — so a symlink ALREADY
  // SITTING at the destination is followed and the entry is written through it,
  // outside the extraction root. The entry-name scan above cannot see that, and
  // neither could a stricter version of it: the archive entry is named
  // `config.js` and is entirely legitimate. The advisory is explicit that the
  // write happens "without any traversal sequence appearing in the archive".
  //
  // A malicious archive cannot plant the symlink itself — adm-zip never calls
  // symlinkSync, so a symlink ENTRY is written out as a regular file holding the
  // link text. The attacker needs separate write access to the destination
  // before extraction. So the defence is to refuse a destination that already
  // contains one, which also costs nothing on the normal path: callers extract
  // into a directory they created moments earlier and which is therefore empty.
  assertNoSymlinks(dest);

  // adm-zip's extractAllTo writes entries by resolved name. Pre-validation
  // above caught traversal attempts; this is the actual write phase.
  zip.extractAllTo(dest, /* overwrite */ true);

  // The same realpath sweep the tar path has always run. The zip path never had
  // one, and that asymmetry is why this class of bug had no coverage here.
  //
  // What it adds over the pre-check is the TOCTOU window: assertNoSymlinks looks
  // at the destination, and extractAllTo writes to it a moment later. An
  // attacker who can write to that directory can plant the link in between. The
  // sweep does not prevent that write, but it fails the deploy loudly instead of
  // letting it report success. test/adm-zip-symlink-destination.test.js does NOT
  // cover this line — the race is not deterministically reproducible — so it is
  // deliberate defence-in-depth, not something the suite is proving.
  assertTreeContained(dest);
}

/**
 * Refuse a destination that contains a symlink at any depth.
 *
 * Dirent.isSymbolicLink() reflects lstat, so this does not follow the link it is
 * looking for. Empty or missing directory: nothing to reject.
 */
function assertNoSymlinks(dir) {
  if (!existsSync(dir)) return;
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, e.name);
    if (e.isSymbolicLink()) {
      throw new Error(`unsafe extraction destination: "${full}" is a symlink`);
    }
    if (e.isDirectory()) assertNoSymlinks(full);
  }
}

/**
 * Extract a `.tar.gz` / `.tgz` into destDir using system tar with safety
 * flags, then walk the destination and assert every file resolves under
 * it. Throws on traversal violation; the caller is responsible for
 * cleaning up the partial extraction.
 */
export async function safeExtractTarGz(tarPath, destDir, { maxBytes = unpackLimit(destDir) } = {}) {
  const dest = resolve(destDir);
  // GNU tar 1.32+ refuses '..' members by default. Pass extra flags as
  // belt-and-suspenders for older distros / BusyBox tar.
  // Decompressed here and piped in, so the bytes are counted before tar writes them.
  const tar = spawn('tar', ['-xvf', '-', '-C', dest, '--no-overwrite-dir', '--no-same-owner', '--no-same-permissions'],
    { stdio: ['pipe', 'pipe', 'pipe'], timeout: TAR_TIMEOUT_MS });
  let stderr = '';
  tar.stderr.on('data', (d) => { if (stderr.length < 2000) stderr += d; });
  // -v names each entry as it is written (a newline in a name is escaped), so
  // an archive of millions of empty files stops too.
  let entries = 0;
  tar.stdout.on('data', (d) => {
    for (const b of d) if (b === 10) entries++;
    if (entries > MAX_ENTRIES) tar.kill('SIGKILL');
  });
  const exited = new Promise((ok, ko) => {
    tar.once('error', ko);
    tar.once('close', (code) => (code === 0 && entries <= MAX_ENTRIES ? ok() : ko(entries > MAX_ENTRIES ? new Error(`archive too large: more than ${MAX_ENTRIES} entries`) : new Error(`tar failed: ${stderr.trim() || `exit ${code}`}`))));
  });
  exited.catch(() => {});
  let total = 0;
  const count = new Transform({
    transform(chunk, _enc, cb) { total += chunk.length; cb(total > maxBytes ? tooBig(maxBytes) : null, chunk); },
  });
  try {
    await pipeline(createReadStream(tarPath), createGunzip(), count, tar.stdin);
  } catch (e) {
    // tar stops reading at the end-of-archive mark, before gzip's own end, and
    // also when it refuses the archive: its exit code tells which.
    if (e.code !== 'EPIPE' && e.code !== 'ERR_STREAM_PREMATURE_CLOSE') {
      tar.kill('SIGKILL');
      await exited.catch(() => {});
      throw e;
    }
  }
  await exited;

  // Post-walk: every file's real path must be inside dest. This catches
  // symlink shenanigans where the tar entry itself looked safe but
  // pointed at a previously-extracted symlink. A sparse member can also be far
  // larger than the bytes it took, so sizes are judged again.
  assertTreeContained(dest);
  if (treeBytes(dest) > maxBytes) throw tooBig(maxBytes);
}

/**
 * Containment must be judged in REAL-PATH space on BOTH sides.
 *
 * walkAndAssertContained realpaths each entry but was handed the raw dest as
 * its root, so wherever the destination itself sits under a symlinked path the
 * two strings can never match and every legitimate extraction is rejected. On
 * macOS that is any temp dir — /var is a symlink to /private/var — which is why
 * the tar branch's post-walk had never been exercised: it is Linux-only in
 * practice and DATA_DIR there happens to be a real path. Resolving the root
 * once here fixes the zip caller and the tar caller together.
 */
function assertTreeContained(dir) {
  const root = existsSync(dir) ? realpathSync(dir) : resolve(dir);
  walkAndAssertContained(dir, root);
}

function walkAndAssertContained(current, root) {
  if (!existsSync(current)) return;
  const entries = readdirSync(current, { withFileTypes: true });
  for (const e of entries) {
    const full = join(current, e.name);
    let real;
    try {
      real = realpathSync(full);
    } catch (_) {
      // A dangling link has no real path yet, but it is valid the moment its
      // target appears. Judge where it points: `current` is resolved once here
      // because a relative target is relative to the link's real directory.
      if (!lstatSync(full, { throwIfNoEntry: false })?.isSymbolicLink()) continue;
      real = resolve(realpathSync(current), readlinkSync(full));
    }
    if (!real.startsWith(root + sep) && real !== root) {
      throw new Error(`archive-slip: extracted entry resolves outside ${root}: ${full} -> ${real}`);
    }
    if (e.isDirectory()) walkAndAssertContained(full, root);
  }
}

function treeBytes(dir) {
  let n = 0;
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, e.name);
    if (e.isDirectory()) n += treeBytes(full);
    else if (e.isFile()) n += lstatSync(full).size;
  }
  return n;
}

const GIT_NAMES = new Set(['.git', 'git~1']);

/** Whether a file name is git's own directory (or its Windows short name). */
export function isGitMetadataName(name) {
  return GIT_NAMES.has(String(name).toLowerCase());
}

/**
 * Remove every .git below dir. An uploaded bundle has no use for one here, and
 * its configuration is the uploader's: nothing on the host may act on it.
 * Links are never followed. Returns how many were removed.
 */
export function dropGitMetadata(dir) {
  let n = 0;
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, e.name);
    if (isGitMetadataName(e.name)) { rmSync(full, { recursive: true, force: true }); n += 1; }
    else if (e.isDirectory()) n += dropGitMetadata(full);
  }
  return n;
}

/**
 * Convenience: dispatch by file extension. `.zip` → safeExtractZip,
 * `.tar.gz` / `.tgz` → safeExtractTarGz, anything else → throw.
 */
export async function safeExtract(archivePath, destDir, originalName) {
  const lower = (originalName || archivePath).toLowerCase();
  if (lower.endsWith('.zip')) return safeExtractZip(archivePath, destDir);
  if (lower.endsWith('.tar.gz') || lower.endsWith('.tgz')) return safeExtractTarGz(archivePath, destDir);
  throw new Error(`Unsupported archive type: ${originalName || archivePath}`);
}
