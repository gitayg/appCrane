// Which npm projects of an app lock the vulnerable version, and may each one
// be bumped? An app is often a server at the root and a frontend in client/,
// each with its own package-lock.json; the dependency scan reads both
// (manifestWalk.js), so auto-patch looks in the same folders.
//
// Every folder that locks the version is patched in one commit, or none is:
// the first guardrail a folder fails refuses the whole run, naming the folder.

import { walkManifests } from '../manifestWalk.js';
import { dependencyMode, NPM_REGISTRY } from './npmBump.js';
import { workspacePatterns, workspaceMember } from './workspaceMatch.js';
import { classifySpec, PLAIN_VERSION } from './depSpec.js';

const LOCK = 'package-lock.json';
const OTHER_TOOLING = ['yarn.lock', 'pnpm-lock.yaml', 'npm-shrinkwrap.json', '.npmrc'];

const at = (dir, file) => (dir ? `${dir}/${file}` : file);
const where = (dir) => (dir ? `${dir}/` : 'the repository root');

// A file that is empty or only whitespace configures nothing: absent, as before.
const present = (text) => typeof text === 'string' && text.trim() !== '';

const DEP_SECTIONS = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'];
const LOCAL_RESOLVED = /^(?:file:|link:|\.{1,2}(?:\/|$)|\/)/;

/**
 * The first dependency of `kind` npm could not resolve inside the helper,
 * which sees package.json and package-lock.json alone and reaches only the
 * public registry: 'local' (a path on the app's own disk) or 'remote' (git, a
 * hosted shorthand, a tarball URL, any resolved URL off registry.npmjs.org).
 * Every entry counts, not only the vulnerable one: npm re-reads the whole tree.
 * Returns 'name (spec) in path' or null.
 */
function unreachableDependency(kind, pkg, lock, pkgPath, lockPath) {
  for (const sec of DEP_SECTIONS) {
    for (const [dep, spec] of Object.entries(pkg?.[sec] || {})) {
      if (typeof spec === 'string' && classifySpec(spec) === kind) return `${dep} (${spec}) in ${pkgPath}`;
    }
  }
  for (const [key, v] of Object.entries(lock?.packages || {})) {
    if (key === '') continue;
    if (kind === 'local') {
      if (v?.link === true) return `${key} (a link to ${v.resolved ?? 'a local folder'}) in ${lockPath}`;
      if (!key.includes('node_modules/')) return `${key} (a local folder package) in ${lockPath}`;
      if (typeof v?.resolved === 'string' && LOCAL_RESOLVED.test(v.resolved)) return `${key} (${v.resolved}) in ${lockPath}`;
    } else if (typeof v?.resolved === 'string' && !LOCAL_RESOLVED.test(v.resolved) && !v.resolved.startsWith(NPM_REGISTRY)) {
      return `${key} (${v.resolved}) in ${lockPath}`;
    }
  }
  const legacy = (deps, path) => {
    for (const [dep, v] of Object.entries(deps || {})) {
      const version = typeof v?.version === 'string' ? v.version : '';
      const resolved = typeof v?.resolved === 'string' ? v.resolved : '';
      if (kind === 'local' && (LOCAL_RESOLVED.test(version) || LOCAL_RESOLVED.test(resolved))) return `${path}${dep} (${version || resolved}) in ${lockPath}`;
      if (kind === 'remote' && !LOCAL_RESOLVED.test(version) && !LOCAL_RESOLVED.test(resolved)
        && ((version && !PLAIN_VERSION.test(version)) || (resolved && !resolved.startsWith(NPM_REGISTRY)))) return `${path}${dep} (${resolved || version}) in ${lockPath}`;
      const inner = legacy(v?.dependencies, `${path}${dep} > `);
      if (inner) return inner;
    }
    return null;
  };
  return legacy(lock?.dependencies, '');
}

/** Each folder above `dir`, root first: 'a/b/c' -> ['', 'a', 'a/b']. */
function ancestors(dir) {
  const parts = dir.split('/');
  return parts.map((_, i) => parts.slice(0, i).join('/'));
}

/**
 * @param {object} o
 * @param {(dir: string) => Promise<Array|null>} o.list  one folder of the branch tip
 * @param {(path: string) => Promise<string|null>} o.read  a file's text, null when missing
 * @returns {Promise<{ ok: true, projects: Array, checked: string[] } | { ok: false, reason: string, checked: string[] }>}
 *   projects: [{ dir, lockPath, pkgPath, pkgText, lockText, mode }]
 */
export async function lockingNpmProjects({ list, read, name, version }) {
  const dirs = (await walkManifests(list, [LOCK])).map((f) => f.dir);
  const checked = dirs.map((d) => at(d, LOCK));
  const no = (reason) => ({ ok: false, reason, checked });
  if (!dirs.length) return no(`the repository has no ${LOCK} in the folders the dependency scan reads (the root and up to 3 levels of subfolders, not node_modules, dist, build and the like).`);

  const locking = [];
  for (const dir of dirs) {
    const lockPath = at(dir, LOCK);
    const lockText = await read(lockPath);
    if (lockText == null) continue;
    let lock;
    try { lock = JSON.parse(lockText); } catch (e) { return no(`${lockPath} is not valid JSON (${e.message}).`); }
    const vulnerable = Object.entries(lock?.packages || {})
      .filter(([k, v]) => (k === `node_modules/${name}` || k.endsWith(`/node_modules/${name}`)) && v?.version === version);
    if (vulnerable.length) locking.push({ dir, lockPath, lockText, lock, vulnerable });
  }
  if (!locking.length) return no(`${name}@${version} is not in any ${LOCK} of the repository (checked ${checked.join(', ')}).`);

  // npm reads the project's own .npmrc, but a root one is kept as a refusal for
  // every folder: an app that configures a registry there means it.
  if (present(await read('.npmrc'))) return no('the repository root has .npmrc; only a plain package-lock.json against the public registry is auto-patched.');

  const projects = [];
  for (const p of locking) {
    const pkgPath = at(p.dir, 'package.json');
    const pkgText = await read(pkgPath);
    if (pkgText == null) return no(`${where(p.dir)} has ${LOCK} but no package.json.`);
    for (const other of OTHER_TOOLING) {
      if (present(await read(at(p.dir, other)))) return no(`${where(p.dir)} has ${other}; only a plain package-lock.json against the public registry is auto-patched.`);
    }
    let pkg;
    try { pkg = JSON.parse(pkgText); } catch (e) { return no(`${pkgPath} is not valid JSON (${e.message}).`); }
    if (pkg?.workspaces) return no(`${where(p.dir)} uses npm workspaces (${pkgPath}), which are not auto-patched.`);
    if (p.dir) {
      for (const up of ancestors(p.dir)) {
        const text = await read(at(up, 'package.json'));
        if (text == null) continue;
        let upPkg;
        try { upPkg = JSON.parse(text); } catch (e) { return no(`${at(up, 'package.json')} is not valid JSON (${e.message}).`); }
        if (!upPkg?.workspaces) continue;
        const upJson = at(up, 'package.json');
        const patterns = workspacePatterns(upPkg.workspaces);
        if (!patterns) return no(`${upJson} has a workspaces field auto-patch cannot read, so it cannot tell whether ${p.dir}/ is a member; a person must apply this fix.`);
        const m = workspaceMember(patterns, up ? p.dir.slice(up.length + 1) : p.dir);
        if (m.unsupported) return no(`${upJson} has the workspace pattern ${JSON.stringify(m.unsupported)}, which auto-patch does not understand, so it cannot tell whether ${p.dir}/ is a member; a person must apply this fix.`);
        if (m.member) return no(`${p.dir}/ is a member of the npm workspace declared in ${upJson} (pattern ${JSON.stringify(m.pattern)}); workspaces are not auto-patched.`);
      }
    }
    const local = unreachableDependency('local', pkg, p.lock, pkgPath, p.lockPath);
    if (local) return no(`${where(p.dir)} depends on a local path: ${local}. The npm helper sees only package.json and package-lock.json, so a person must apply this fix.`);
    if (p.vulnerable.some(([, v]) => typeof v.resolved === 'string' && !v.resolved.startsWith(NPM_REGISTRY))) {
      return no(`${name} in ${p.lockPath} resolves from a registry other than the public npm registry.`);
    }
    const remote = unreachableDependency('remote', pkg, p.lock, pkgPath, p.lockPath);
    if (remote) return no(`${where(p.dir)} depends on a package from outside the public npm registry: ${remote}. The npm helper can reach only registry.npmjs.org, so a person must apply this fix.`);
    const mode = dependencyMode(pkg, name);
    if (!mode) return no(`${name} is declared in more than one dependency section or only as a peer dependency in ${pkgPath}.`);
    projects.push({ dir: p.dir, lockPath: p.lockPath, pkgPath, pkgText, lockText: p.lockText, mode });
  }
  return { ok: true, projects, checked };
}
