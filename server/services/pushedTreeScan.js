// What a push brings in, read object by object.
//
// A pushed pack is untrusted: a few hundred bytes of nested directories that
// all point at the same directory describe billions of paths. Anything that
// walks PATHS (git log or ls-tree -r with a pathspec) walks all of them, so
// the .env check walks OBJECTS: rev-list lists each new directory once however
// many paths lead to it, and each is read once.
//
// A .env entry is let through only when the repository already holds that very
// file under that very name (one that predates the rule: v2.196.0).
import { spawn } from 'child_process';
import { hardenedGitInvocation } from './localGit.js';
import { isSecretEnvFilePath } from './envFilePushGuard.js';

export const TREE_SCAN_LIMITS = Object.freeze({ timeoutMs: 120_000, maxTreeBytes: 32 * 1024 * 1024, maxFiles: 1_000_000 });
const NAMES_MS = 10_000;

function start(repo, args, env, children) {
  const inv = hardenedGitInvocation([`--git-dir=${repo}`, ...args]);
  const child = spawn('git', inv.args, { env, stdio: ['pipe', 'pipe', 'ignore'] });
  children.add(child);
  child.stdin.on('error', () => {});
  const closed = new Promise((resolve) => {
    child.on('error', () => { children.delete(child); resolve(-1); });
    child.on('close', (code) => { children.delete(child); resolve(code); });
  });
  return { child, closed };
}

const SECRET_NAME = /\.env/i;

/** The secret .env files directly in one tree object: [{ name, blob }]. */
export function secretEntriesIn(tree) {
  if (!SECRET_NAME.test(tree.toString('latin1'))) return [];
  const out = [];
  for (let i = 0; i < tree.length;) {
    const sp = tree.indexOf(0x20, i);
    const nul = tree.indexOf(0, sp);
    if (sp < 0 || nul < 0 || nul + 21 > tree.length) break;
    const mode = tree.toString('latin1', i, sp);
    const name = tree.toString('utf8', sp + 1, nul);
    // Neither a directory nor a submodule: neither holds content here.
    if (!/^0?40000$/.test(mode) && mode !== '160000' && isSecretEnvFilePath(name)) {
      out.push({ name, blob: tree.toString('hex', nul + 1, nul + 21) });
    }
    i = nul + 21;
  }
  return out;
}

/**
 * Calls onTree(sha, content) once for each directory object `revs` reach.
 * Throws when git fails, an object is too large or the time is up.
 */
async function eachTree(repo, env, revs, { children, deadline, limits, onTree }) {
  const list = start(repo, ['rev-list', '--objects', '--no-object-names', '--filter=blob:none', ...revs], env, children);
  const cat = start(repo, ['cat-file', '--batch'], env, children);
  list.child.stdin.end();
  list.child.stdout.pipe(cat.child.stdin);
  let failure = null;
  const stop = (why) => { failure ??= new Error(why); list.child.kill('SIGKILL'); cat.child.kill('SIGKILL'); };
  const timer = setTimeout(() => stop('out of time'), Math.max(1, deadline - Date.now()));
  try {
    let parts = [];   // of what is being read: a header line, or an object and its newline
    let have = 0;
    let object = null; // { sha, type, need }
    cat.child.stdout.on('data', (chunk) => {
      let off = 0;
      while (off < chunk.length && !failure) {
        if (!object) {
          const nl = chunk.indexOf(10, off);
          parts.push(chunk.subarray(off, nl < 0 ? chunk.length : nl));
          if (nl < 0) return;
          off = nl + 1;
          const m = /^([0-9a-f]{40}) (commit|tree|tag|blob) (\d+)$/.exec(Buffer.concat(parts).toString('latin1'));
          parts = [];
          if (!m) return stop('an object is missing');
          object = { sha: m[1], type: m[2], need: Number(m[3]) + 1 };
          have = 0;
          if (object.need > limits.maxTreeBytes) return stop('an object is too large');
        } else {
          const take = Math.min(object.need - have, chunk.length - off);
          if (object.type === 'tree') parts.push(chunk.subarray(off, off + take));
          have += take;
          off += take;
          if (have < object.need) return;
          const done = object;
          const content = parts;
          object = null;
          parts = [];
          if (done.type === 'tree') onTree(done.sha, Buffer.concat(content).subarray(0, done.need - 1));
        }
      }
    });
    const [a, b] = await Promise.all([list.closed, cat.closed]);
    if (failure) throw failure;
    if (a !== 0 || b !== 0) throw new Error('git could not list the objects');
  } finally {
    clearTimeout(timer);
  }
}

/** Paths of the directories in `shas`, best effort: { sha: path }. Bounded. */
async function pathsOf(repo, env, revs, shas, children) {
  const found = new Map();
  const list = start(repo, ['rev-list', '--objects', '--filter=blob:none', ...revs], env, children);
  list.child.stdin.end();
  const timer = setTimeout(() => list.child.kill('SIGKILL'), NAMES_MS);
  let tail = '';
  list.child.stdout.on('data', (d) => {
    const lines = (tail + d).split('\n');
    tail = lines.pop().slice(0, 64 * 1024);
    for (const line of lines) if (shas.has(line.slice(0, 40)) && !found.has(line.slice(0, 40))) found.set(line.slice(0, 40), line.slice(41));
    if (found.size === shas.size) list.child.kill('SIGKILL');
  });
  await list.closed;
  clearTimeout(timer);
  return found;
}

/**
 * The secret .env files the pushed `tips` bring in, as paths. pushEnv sees the
 * quarantined objects, repoEnv only what the repository held before the push.
 */
export async function secretEnvFilesInPush({ repo, tips, pushEnv, repoEnv, children, limits = TREE_SCAN_LIMITS }) {
  const deadline = Date.now() + limits.timeoutMs;
  const revs = [...new Set(tips), '--not', '--all'];
  const found = new Map(); // tree -> [{ name, blob }]
  await eachTree(repo, pushEnv, revs, { children, deadline, limits, onTree: (sha, content) => {
    const hits = secretEntriesIn(content);
    if (hits.length) found.set(sha, hits);
  } });
  if (!found.size) return [];
  const known = new Set();
  await eachTree(repo, repoEnv, ['--all'], { children, deadline, limits, onTree: (_sha, content) => {
    for (const e of secretEntriesIn(content)) known.add(`${e.blob} ${e.name}`);
  } });
  for (const [sha, hits] of found) {
    const fresh = hits.filter((e) => !known.has(`${e.blob} ${e.name}`));
    if (fresh.length) found.set(sha, fresh); else found.delete(sha);
  }
  if (!found.size) return [];
  const dirs = await pathsOf(repo, pushEnv, revs, new Set(found.keys()), children);
  const paths = new Set();
  for (const [sha, hits] of found) for (const e of hits) paths.add(dirs.get(sha) ? `${dirs.get(sha)}/${e.name}` : e.name);
  return [...paths];
}

/** Whether a checkout of `tip` would write more than limits.maxFiles files. */
export async function hasTooManyFiles({ repo, tip, env, children, limits = TREE_SCAN_LIMITS }) {
  const ls = start(repo, ['ls-tree', '-r', '-z', '--name-only', tip], env, children);
  ls.child.stdin.end();
  let files = 0;
  let over = false;
  const stop = () => { over = true; ls.child.kill('SIGKILL'); };
  const timer = setTimeout(stop, limits.timeoutMs);
  ls.child.stdout.on('data', (d) => {
    for (let i = d.indexOf(0); i >= 0; i = d.indexOf(0, i + 1)) files++;
    if (files > limits.maxFiles && !over) stop();
  });
  const code = await ls.closed;
  clearTimeout(timer);
  return over || code !== 0;
}
