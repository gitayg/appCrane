// The fixed package's own dependency chain in a package-lock.json (v2/v3
// `packages` map), so a bump may move what the fix itself requires and nothing
// else. Measured with npm 11.19 on 2026-12-16: vite 8.3.4 -> 8.3.7 cannot be
// installed without moving rolldown 1.2.12 -> 1.2.19, its 16 exactly pinned
// @rolldown/binding-* packages and @oxc-project/types (=0.152.0 -> =0.156.0),
// and adding the wasm binding's own dependencies: 24 entries besides vite.
//
// Edges are resolved the way Node does from each entry's folder:
// <dir>/node_modules/<dep>, then each parent folder up to the root, never
// looking inside a bare node_modules folder; a workspace link resolves to its
// folder. dependencies, optionalDependencies and peerDependencies count for
// every entry, devDependencies for the root and workspace folders only (npm
// records no others).
//
// The chain is the set of installed entries reachable from the target's
// entries whose every dependent is the target or itself in the chain: the
// greatest such set (start from everything reachable, drop any entry with a
// dependent outside the set, repeat until nothing drops). An entry another
// package also requires, the root or a workspace included, is not in the
// chain, and neither is anything reached only through it.

export const MAX_CHAIN_MOVES = 25;

const FIELDS = ['dependencies', 'optionalDependencies', 'peerDependencies'];
const NM = 'node_modules/';
const hasOwn = (o, k) => !!o && Object.prototype.hasOwnProperty.call(o, k);

export const isTargetPath = (key, name) => key === `${NM}${name}` || key.endsWith(`/${NM}${name}`);
export const isInstalled = (key) => key.startsWith(NM) || key.includes(`/${NM}`);
/** The registry name of an entry: its `name` (an alias's real package) or the folder it is installed in. */
export const entryName = (key, entry) => (typeof entry?.name === 'string' && isInstalled(key) ? entry.name : key.slice(key.lastIndexOf(NM) + NM.length));

/** The key `dep` resolves to from the entry at `from`, or null. */
export function resolveFrom(packages, from, dep) {
  let dir = from;
  for (;;) {
    if (dir.slice(dir.lastIndexOf('/') + 1) !== 'node_modules') {
      const cand = dir ? `${dir}/${NM}${dep}` : `${NM}${dep}`;
      if (hasOwn(packages, cand)) {
        const e = packages[cand];
        return e?.link && typeof e.resolved === 'string' && hasOwn(packages, e.resolved) ? e.resolved : cand;
      }
    }
    if (!dir) return null;
    const i = dir.lastIndexOf('/');
    dir = i < 0 ? '' : dir.slice(0, i);
  }
}

/** { out, into }: key -> Set of keys it requires, and key -> Set of keys that require it. */
export function lockGraph(packages) {
  const out = new Map();
  const into = new Map();
  const add = (m, k, v) => { if (!m.has(k)) m.set(k, new Set()); m.get(k).add(v); };
  for (const [key, entry] of Object.entries(packages || {})) {
    if (!entry || typeof entry !== 'object' || entry.link) continue;
    const fields = isInstalled(key) ? FIELDS : [...FIELDS, 'devDependencies'];
    for (const f of fields) {
      for (const dep of Object.keys(entry[f] && typeof entry[f] === 'object' ? entry[f] : {})) {
        const to = resolveFrom(packages, key, dep);
        if (to === null || to === key) continue;
        add(out, key, to);
        add(into, to, key);
      }
    }
  }
  return { out, into };
}

/**
 * The chain of `name` in one lockfile's `packages`: { chain, targets, into }.
 * `chain` excludes the target's own entries.
 */
export function targetChain(packages, name) {
  const { out, into } = lockGraph(packages);
  const targets = new Set(Object.keys(packages || {}).filter((k) => k !== '' && isTargetPath(k, name)));
  const seen = new Set();
  const queue = [...targets];
  while (queue.length) {
    for (const next of out.get(queue.pop()) || []) {
      if (seen.has(next) || targets.has(next)) continue;
      seen.add(next);
      queue.push(next);
    }
  }
  const chain = new Set([...seen].filter(isInstalled));
  for (let dropped = true; dropped;) {
    dropped = false;
    for (const k of chain) {
      if ([...(into.get(k) || [])].some((d) => !chain.has(d) && !targets.has(d))) { chain.delete(k); dropped = true; }
    }
  }
  return { chain, targets, into, reachable: seen };
}

/** Who else requires `key` in that lockfile: the first dependent outside the chain, '(root)' for the root. */
export function outsideDependent(view, key) {
  const d = [...(view.into.get(key) || [])].find((x) => !view.chain.has(x) && !view.targets.has(x));
  return d === undefined ? null : d || '(root)';
}
