// The manifest walk: which folders of an app hold the manifests that count.
// One set of rules for two readers, so they cannot drift apart: the dependency
// scan (appScan.js findLockfiles) walks a release directory on disk, and
// auto-patch (autoPatch/npmProjects.js) walks the same tree in the app's git
// repository. A folder the scan reads is a folder auto-patch may patch, and no
// other.
//
// The walk is a generator: it yields the relative folder it wants listed ('' is
// the root, then 'client', 'services/api', ...) and is handed back that
// folder's entries, so a synchronous reader (readdirSync) and an asynchronous
// one (git ls-tree) drive the very same code.

// Bounds on the manifest walk, all three deliberate:
//   depth 3   — a repo root, plus e.g. services/api/go.sum. Deep enough for the
//               monorepo layouts on the box, shallow enough that a release
//               directory full of checked-in fixtures cannot turn a scan into a
//               filesystem crawl.
//   50 files  — a scan that found fifty manifests has found a vendored tree,
//               not an app. The cap keeps one pathological repo from spending
//               the OSV batch budget for the whole fleet.
//   2000 dirs — the same guard for wide trees rather than deep ones.
// Hitting a bound truncates the list, which under-reports; that is why the
// bounds are set well above any real app rather than tuned for the common case.
export const MANIFEST_MAX_DEPTH = 3;
export const MANIFEST_MAX_FILES = 50;
export const MANIFEST_MAX_DIRS = 2000;

// Directories that hold other projects' manifests rather than this app's.
// node_modules is the important one: an installed dependency ships its own
// lockfiles, and those describe ITS development tree, not what this app runs.
// Dot-directories are skipped wholesale by the walk.
export const SKIP_DIRS = new Set([
  'node_modules', 'vendor', 'dist', 'build', 'coverage', 'target',
  'venv', '__pycache__', 'site-packages',
]);

const joinRel = (dir, name) => (dir ? `${dir}/${name}` : name);

/**
 * Yields a relative folder, receives its entries as
 * [{ name, isFile: bool, isDirectory: bool }] (or null when it cannot be
 * read), and returns [{ dir, file }] for every file named in `wanted`.
 * isDirectory must be false for a symlink, so the walk cannot follow one into a
 * cycle or out of the tree.
 */
export function* manifestWalk(wanted) {
  const want = wanted instanceof Set ? wanted : new Set(wanted);
  const found = [];
  let dirsVisited = 0;
  const full = () => found.length >= MANIFEST_MAX_FILES || dirsVisited >= MANIFEST_MAX_DIRS;

  function* walk(dir, depth) {
    if (full()) return;
    dirsVisited++;
    const listed = yield dir;
    // An unreadable subdirectory is not a scan failure.
    if (!listed) return;
    const entries = [...listed].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const d of entries) {
      if (!d.isFile || !want.has(d.name)) continue;
      found.push({ dir, file: d.name });
      if (found.length >= MANIFEST_MAX_FILES) return;
    }
    if (depth >= MANIFEST_MAX_DEPTH) return;
    for (const d of entries) {
      if (!d.isDirectory) continue;
      if (d.name.startsWith('.') || SKIP_DIRS.has(d.name)) continue;
      yield* walk(joinRel(dir, d.name), depth + 1);
      if (full()) return;
    }
  }

  yield* walk('', 0);
  return found;
}

/** Drive the walk with a synchronous lister: list(relDir) -> entries | null. */
export function walkManifestsSync(list, wanted) {
  const it = manifestWalk(wanted);
  let step = it.next();
  while (!step.done) step = it.next(list(step.value));
  return step.value;
}

/** Drive the walk with an asynchronous lister: list(relDir) -> Promise<entries | null>. */
export async function walkManifests(list, wanted) {
  const it = manifestWalk(wanted);
  let step = it.next();
  while (!step.done) step = it.next(await list(step.value));
  return step.value;
}
