// Which npm projects of an app lock the vulnerable version, and may each one
// be bumped? An app is often a server at the root and a frontend in client/,
// each with its own package-lock.json; the dependency scan reads both
// (manifestWalk.js), so auto-patch looks in the same folders.
//
// Every folder that locks the version is patched in one commit, or none is:
// the first guardrail a folder fails refuses the whole run, naming the folder.
//
// An npm workspace root is one project: its package-lock.json covers every
// member, so a member's package.json goes to the helper with the root's, and a
// member that declares the package has its range bumped there. A lockfile
// inside a member is not one npm reads, so it is never patched on its own.

import { walkManifests } from '../manifestWalk.js';
import { dependencyMode, pinnedExactly, validMember, NPM_REGISTRY } from './npmBump.js';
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
function unreachableDependency(kind, pkg, lock, pkgPath, lockPath, workspaceKeys = new Set()) {
  for (const sec of DEP_SECTIONS) {
    for (const [dep, spec] of Object.entries(pkg?.[sec] || {})) {
      if (typeof spec === 'string' && classifySpec(spec) === kind) return `${dep} (${spec}) in ${pkgPath}`;
    }
  }
  for (const [key, v] of Object.entries(lock?.packages || {})) {
    if (key === '' || workspaceKeys.has(key)) continue;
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

const isModulesKey = (k) => k.startsWith('node_modules/') || k.includes('/node_modules/');

/**
 * The members of the workspace rooted at p.dir, as its lockfile records them,
 * with each member's package.json, and the lockfile keys that are the
 * workspace itself (member folders and the links npm makes to them).
 * @returns {Promise<{ members: Array<{ rel, path, text, pkg }>, keys: Set<string> } | { reason: string }>}
 */
async function workspaceOf({ p, pkg, pkgPath, read }) {
  const patterns = workspacePatterns(pkg.workspaces);
  if (!patterns) return { reason: `${pkgPath} has a workspaces field auto-patch cannot read; a person must apply this fix.` };
  const bad = workspaceMember(patterns, '');
  if (bad.unsupported) return { reason: `${pkgPath} has the workspace pattern ${JSON.stringify(bad.unsupported)}, which auto-patch does not understand; a person must apply this fix.` };
  const recorded = p.lock?.packages?.['']?.workspaces;
  if (!p.lock?.packages || !same(workspacePatterns(recorded), patterns)) {
    return { reason: `${where(p.dir)} uses npm workspaces (${pkgPath}), but ${p.lockPath} was not written for them (its root entry lists ${JSON.stringify(recorded ?? null)}); a person must run npm install there first.` };
  }
  const keys = new Set();
  const members = [];
  for (const key of Object.keys(p.lock.packages)) {
    if (key === '' || isModulesKey(key)) continue;
    // A folder package outside the workspace patterns is a local dependency:
    // left to the local-path refusal.
    if (!workspaceMember(patterns, key).member) continue;
    if (!validMember(key)) return { reason: `${p.lockPath} has the workspace member ${JSON.stringify(key)}, whose path auto-patch does not accept; a person must apply this fix.` };
    const path = at(p.dir, `${key}/package.json`);
    const text = await read(path);
    if (text == null) return { reason: `${key}/ is a workspace member in ${p.lockPath} but the repository has no ${path}; a person must run npm install there first.` };
    let mpkg;
    try { mpkg = JSON.parse(text); } catch (e) { return { reason: `${path} is not valid JSON (${e.message}).` }; }
    keys.add(key);
    members.push({ rel: key, path, text, pkg: mpkg });
  }
  for (const [key, v] of Object.entries(p.lock.packages)) {
    if (v?.link === true && keys.has(v.resolved)) keys.add(key);
  }
  return { members, keys };
}

function same(a, b) {
  return JSON.stringify(a) === JSON.stringify(b);
}

/**
 * The lockfile entry npm resolves `name` to from the folder `rel` (relative to
 * the lockfile's folder, '' for its root): rel/node_modules/name, then each
 * parent's node_modules, as Node's resolution walks up.
 */
function resolvedFrom(packages, rel, name) {
  const parts = rel ? rel.split('/') : [];
  for (let i = parts.length; i >= 0; i--) {
    const key = [...parts.slice(0, i), 'node_modules', name].join('/');
    if (packages?.[key]) return packages[key];
  }
  return null;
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
    let ws = null;
    if (pkg?.workspaces) {
      ws = await workspaceOf({ p, pkg, pkgPath, read });
      if (ws.reason) return no(ws.reason);
    }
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
        if (m.member) return no(`${p.dir}/ is a member of the npm workspace declared in ${upJson} (pattern ${JSON.stringify(m.pattern)}); npm installs it from ${at(up, LOCK)} and never reads ${p.lockPath}, so a person must decide what to do with that lockfile.`);
      }
    }
    const wsKeys = ws?.keys || new Set();
    const local = unreachableDependency('local', pkg, p.lock, pkgPath, p.lockPath, wsKeys)
      || (ws?.members || []).map((m) => unreachableDependency('local', m.pkg, null, m.path, p.lockPath)).find(Boolean);
    if (local) return no(`${where(p.dir)} depends on a local path: ${local}. The npm helper sees only package.json and package-lock.json, so a person must apply this fix.`);
    if (p.vulnerable.some(([, v]) => typeof v.resolved === 'string' && !v.resolved.startsWith(NPM_REGISTRY))) {
      return no(`${name} in ${p.lockPath} resolves from a registry other than the public npm registry.`);
    }
    const remote = unreachableDependency('remote', pkg, p.lock, pkgPath, p.lockPath, wsKeys)
      || (ws?.members || []).map((m) => unreachableDependency('remote', m.pkg, null, m.path, p.lockPath)).find(Boolean);
    if (remote) return no(`${where(p.dir)} depends on a package from outside the public npm registry: ${remote}. The npm helper can reach only registry.npmjs.org, so a person must apply this fix.`);
    // A package.json that declares `name` but resolves it to another copy (a
    // member on nanoid ^5 while postcss brings in the vulnerable nanoid 3) does
    // not declare the vulnerable one: bumping its range would replace its own
    // copy. That copy is then moved as a scoped transitive one (npmBump.js).
    const declaresVulnerable = (rel) => resolvedFrom(p.lock?.packages, rel, name)?.version === version;
    let mode = dependencyMode(pkg, name);
    if (!mode) return no(`${name} is declared in more than one dependency section or only as a peer dependency in ${pkgPath}.`);
    const rootDeclares = mode === 'direct';
    if (mode === 'direct' && !declaresVulnerable('')) mode = 'scoped';
    if (!ws) {
      projects.push({ dir: p.dir, lockPath: p.lockPath, pkgPath, pkgText, lockText: p.lockText, mode });
      continue;
    }
    const declarers = mode === 'direct' ? [''] : [];
    let declaredElsewhere = rootDeclares && mode !== 'direct';
    for (const m of ws.members) {
      const mm = dependencyMode(m.pkg, name);
      if (!mm) return no(`${name} is declared in more than one dependency section or only as a peer dependency in ${m.path}.`);
      if (mm !== 'direct') continue;
      if (declaresVulnerable(m.rel)) declarers.push(m.rel);
      else declaredElsewhere = true;
    }
    const pins = declarers.map((d) => pinnedExactly(d === '' ? pkg : ws.members.find((m) => m.rel === d).pkg, name));
    if (pins.some(Boolean) && !pins.every(Boolean)) {
      return no(`${name} is pinned to an exact version in some package.json files of the workspace in ${where(p.dir)} and given a range in others; npm saves one style per run, so a person must apply this fix.`);
    }
    if (declarers.some((d) => d !== '') && typeof pkg?.overrides?.[name] === 'string' && !pkg.overrides[name].startsWith('$')) {
      return no(`${pkgPath} overrides ${name} while a workspace member declares it; a person must update that override.`);
    }
    projects.push({
      dir: p.dir, lockPath: p.lockPath, pkgPath, pkgText, lockText: p.lockText,
      mode: declarers.length ? 'direct' : declaredElsewhere ? 'scoped' : 'transitive',
      workspace: { members: ws.members.map(({ rel, path, text }) => ({ rel, path, text })), declarers },
    });
  }
  return { ok: true, projects, checked };
}
