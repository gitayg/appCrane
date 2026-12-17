// The npm bump: npm's own resolver, in a confined helper container, then a
// diff of the lockfile that refuses anything but the one package moving and
// what that package alone requires (its chain, npmChain.js), at most 25
// entries; the worker then holds each moved chain version to the same
// cooldown and advisory check as the fix (chainVet.js).
//
// Measured with npm 10 before this was written:
//   direct dependency:     `npm install --package-lock-only <name>@<fixed>`
//                          changes the package's range in package.json and in
//                          the lockfile root, and its node_modules entry. Kept.
//   transitive dependency: the same command adds <name> to package.json; the
//                          original package.json is put back and a second
//                          `npm install --package-lock-only` drops the root edge
//                          and keeps node_modules/<name> at the fixed version,
//                          because a locked version that satisfies every
//                          dependent's range is left where it is. Net change:
//                          version, resolved and integrity of that one entry.
//
// No lifecycle script runs (--ignore-scripts and --package-lock-only extract no
// tarball). The container sees only package.json and package-lock.json: no
// .npmrc, no token, no other file of the app. The registry is the public npm
// registry, set explicitly; an app whose lockfile resolves the package from
// anywhere else is refused before this runs. Its network is an --internal
// Docker network whose only way out is a proxy that tunnels to
// registry.npmjs.org:443 and nothing else (egress.js); if that cannot be set
// up, nothing runs. The image is pinned by digest, not by tag.
//
// A top-level `overrides[name]` string (measured with npm 10.9 in the helper
// image and npm 11.19, 2026-12-06): `npm install <name>@<fixed>` fails with
// EOVERRIDE whenever the override differs from the spec on the command line,
// and rewriting the override to "^<fixed>" first still fails (the
// command-line spec "<fixed>" differs from it). Direct: the override is the
// "$<name>" reference for the npm run, then written as the final spec on the
// host, which npm accepts against the new lockfile unchanged. Transitive: npm
// 10 cannot resolve "$<name>" before the package is a direct dependency, so the
// first install runs without the override, and the restored package.json
// carries the final spec (the old one would pin an exact old version back).
// An object-form override is refused for a person.
//
// npm workspaces (measured with npm 11.19, 2026-12-13): one package-lock.json at
// the workspace root covers every member. The helper gets the root
// package.json, every member's package.json at its own path, and that one
// lockfile. A dependency declared by members is bumped with
// `npm install --package-lock-only <name>@<fixed> --workspace=<member>...`
// (plus --include-workspace-root when the root declares it too), which changes
// the range in those members' package.json and in their lockfile entries, and
// the package's node_modules entry. A transitive one runs exactly as above at
// the root: the restored root package.json drops the edge again.

import { execFile, execFileSync } from 'child_process';
import { mkdtempSync, writeFileSync, readFileSync, rmSync, chmodSync, mkdirSync } from 'fs';
import { join, resolve } from 'path';
import { randomBytes } from 'crypto';
import { OOM_APP_FLAG } from '../oomPriority.js';
import { CPU_BUILD_FLAG } from '../cpuPriority.js';
import { startEgressProxy } from './egress.js';
import { targetChain, outsideDependent, isTargetPath, isInstalled, entryName, MAX_CHAIN_MOVES } from './npmChain.js';

export const NPM_REGISTRY = 'https://registry.npmjs.org/';
// node:24-slim's multi-arch index (npm 11.21.3), resolved 2026-12-14 from
// registry-1.docker.io (Docker-Content-Digest). Bump it deliberately; never a
// bare tag. npm 11, not 10: npm 11 records `libc` on platform packages and npm
// 10.9 drops it on every install, so an npm 11 lockfile (tiny-barons) showed 18
// unrelated entries moving on each bump. npm 11 adds no libc to a lockfile npm
// 10 wrote (measured the same day), so older lockfiles are unaffected.
export const NPM_HELPER_IMAGE = 'node:24-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8';
export const NPM_HELPER_LABEL = 'appcrane.container.type=auto-patch';
export const NPM_HELPER_MEMORY_MB = 1024;
const TIMEOUT_MS = 180_000;
const NAME_RE = /^(?:@[a-z0-9][a-z0-9._~-]*\/)?[a-z0-9][a-z0-9._~-]*$/i;
const VERSION_RE = /^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.+-]+)?$/;
const OVERRIDE_RANGE_RE = /^[0-9A-Za-z.^~<>=|*+ -]+$/;
// A workspace member's folder relative to the workspace root: plain segments,
// never '.', '..' or an absolute path. It becomes a path in the scratch folder
// and a --workspace argument.
const MEMBER_RE = /^[A-Za-z0-9_@~][A-Za-z0-9._@~-]*(?:\/[A-Za-z0-9_@~][A-Za-z0-9._@~-]*)*$/;
export const validMember = (rel) => typeof rel === 'string' && MEMBER_RE.test(rel) && !rel.split('/').some((s) => s === '.' || s === '..');

// Scoped (measured with npm 11.19 and 11.21, 2026-12-14): a transitive copy
// whose name the project also declares at another version (tiny-barons: a
// member on nanoid ^5, nanoid 3.3.12 from postcss). Adding <name>@<fixed> at
// the root replaces the declared copy, and after package.json is restored npm
// re-resolves the nested one to the newest match, not <fixed>. Instead the
// work package.json carries a temporary override "<name>@<vulnerable>":
// "<fixed>", npm installs, the original package.json is put back and npm
// installs again; the locked <fixed> satisfies its dependents' ranges and
// stays. Net change: that one entry. An app that already overrides <name> in
// any form is refused for a person.
const SCRIPT = [
  'set -eu',
  'cd /work',
  'NAME="$1"; VERSION="$2"; MODE="$3"; SAVE="$4"; shift 4',
  'EXACT=""; if [ "$SAVE" = exact ]; then EXACT=--save-exact; fi',
  'if [ "$MODE" = scoped ]; then',
  '  npm install --package-lock-only --ignore-scripts --no-audit --no-fund',
  'else',
  '  npm install --package-lock-only --ignore-scripts --no-audit --no-fund $EXACT "$NAME@$VERSION" "$@"',
  'fi',
  'if [ "$MODE" != direct ]; then',
  '  cp /work/orig/package.json /work/package.json',
  '  npm install --package-lock-only --ignore-scripts --no-audit --no-fund',
  'fi',
].join('\n');

export function assertBumpTarget(name, version) {
  if (typeof name !== 'string' || !NAME_RE.test(name)) throw new Error(`refusing to bump an npm package named ${JSON.stringify(name)}`);
  if (typeof version !== 'string' || !VERSION_RE.test(version)) throw new Error(`refusing to bump to version ${JSON.stringify(version)}`);
}

/** The docker argv. Asserted by the tests: confinement must not drift. */
export function npmHelperArgs({ workDir, name, version, mode, containerName, network, proxyUrl, save = 'prefix', workspaces = [] }) {
  assertBumpTarget(name, version);
  if (typeof network !== 'string' || !network) throw new Error('the npm helper needs its internal network');
  if (typeof proxyUrl !== 'string' || !/^http:\/\/[a-z0-9-]+:[0-9]+$/.test(proxyUrl)) throw new Error('the npm helper needs its egress proxy');
  if (!['direct', 'transitive', 'scoped'].includes(mode)) throw new Error(`unknown bump mode ${mode}`);
  if (!['exact', 'prefix'].includes(save)) throw new Error(`unknown save style ${save}`);
  if (typeof workDir !== 'string' || !workDir.startsWith('/') || workDir.includes(':')) throw new Error('workDir must be an absolute path without ":"');
  const wsFlags = workspaceFlags(workspaces);
  if (wsFlags.length && mode !== 'direct') throw new Error('workspace flags are only for a direct dependency');
  return [
    'run', '--rm',
    '--name', containerName,
    '--label', NPM_HELPER_LABEL,
    '--network', network,
    OOM_APP_FLAG,
    CPU_BUILD_FLAG,
    '--pull', 'missing',
    '--user', '1000:1000',
    '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges',
    '--pids-limit', '256',
    '--memory', `${NPM_HELPER_MEMORY_MB}m`,
    '--cpus', '1',
    '--read-only',
    '--tmpfs', '/tmp:rw,nosuid,size=512m',
    '-v', `${workDir}:/work`,
    '-e', 'HOME=/tmp',
    '-e', 'npm_config_cache=/tmp/.npm',
    '-e', `npm_config_registry=${NPM_REGISTRY}`,
    '-e', `npm_config_https_proxy=${proxyUrl}`,
    '-e', `npm_config_proxy=${proxyUrl}`,
    '-e', 'npm_config_noproxy=',
    '-e', 'npm_config_userconfig=/tmp/no-user-npmrc',
    '-e', 'npm_config_globalconfig=/tmp/no-global-npmrc',
    '-e', 'npm_config_ignore_scripts=true',
    '-e', 'npm_config_update_notifier=false',
    '--entrypoint', 'sh',
    NPM_HELPER_IMAGE,
    '-c', SCRIPT, 'appcrane-auto-patch', name, version, mode, save, ...wsFlags,
  ];
}

/**
 * The npm flags that save the bump into the workspaces that declare it: one
 * --workspace=<member> each, and --include-workspace-root for '' (the root).
 * Only the root declaring it needs no flag at all.
 */
export function workspaceFlags(declarers) {
  if (!Array.isArray(declarers)) throw new Error('workspaces must be a list');
  const members = declarers.filter((d) => d !== '');
  for (const m of members) if (!validMember(m)) throw new Error(`refusing the workspace ${JSON.stringify(m)}`);
  if (!members.length) return [];
  return [...members.map((m) => `--workspace=${m}`), ...(declarers.includes('') ? ['--include-workspace-root'] : [])];
}

/**
 * Why the helper failed, in words an app owner may read: the note and the
 * e-mail carry it. Never err.message, which is the whole docker command line,
 * host scratch path included.
 */
export function helperFailure(err, stderr) {
  if (err?.killed || err?.signal) return `the npm helper timed out after ${TIMEOUT_MS / 1000}s`;
  const tail = String(stderr || '').trim().split('\n').slice(-8).join('\n');
  return tail || `the npm helper exited with code ${err?.code ?? 'unknown'} and no output`;
}

function scratchRoot() {
  const root = resolve(join(process.env.DATA_DIR || './data', 'tmp', 'auto-patch'));
  mkdirSync(root, { recursive: true });
  return root;
}

/**
 * What the helper gets: the save style, the package.json npm runs on, the one
 * put back in transitive mode, and how the package.json npm wrote is finished.
 */
export function prepareNpmBump({ packageJson, name, version, mode, workspace = null, from = null }) {
  const pkg = JSON.parse(packageJson);
  if (mode === 'scoped') {
    assertBumpTarget(name, version);
    if (typeof from !== 'string' || !VERSION_RE.test(from)) throw new Error(`a scoped bump needs the vulnerable version of ${name}`);
    if (Object.keys(pkg?.overrides || {}).some((k) => k === name || k.startsWith(`${name}@`))) {
      throw new Error(`package.json already overrides ${name} while the project also declares it at another version; a person must apply this fix`);
    }
    return { save: 'prefix', workspaces: [], work: withOverride(packageJson, `${name}@${from}`, version), orig: packageJson, finish: (written) => written };
  }
  const save = mode === 'direct' && workspaceSave(pkg, name, workspace) === 'exact' ? 'exact' : 'prefix';
  if (workspace && mode === 'direct' && workspace.declarers.some((d) => d !== '') && rewritable(pkg, name)) {
    throw new Error(`the workspace root package.json overrides ${name} while a workspace member declares it; a person must update that override`);
  }
  const override = overrideRewrite(pkg, name, version, mode, save);
  return {
    save,
    workspaces: workspace && mode === 'direct' ? workspace.declarers : [],
    work: override ? withOverride(packageJson, name, override.during) : packageJson,
    orig: override ? withOverride(packageJson, name, override.final) : packageJson,
    finish: (written) => (override && mode === 'direct' ? withOverride(written, name, override.final) : written),
  };
}

/**
 * 'exact' when every package.json that declares `name` pins it to one version,
 * 'prefix' when none does; null when they disagree (npm has one save style
 * per run). Without a workspace, that is the one package.json.
 */
export function workspaceSave(rootPkg, name, workspace) {
  if (!workspace) return pinnedExactly(rootPkg, name) ? 'exact' : 'prefix';
  const pins = workspace.declarers.map((d) => {
    const pkg = d === '' ? rootPkg : JSON.parse(workspace.members.find((m) => m.rel === d)?.text ?? 'null');
    return pinnedExactly(pkg, name);
  });
  if (pins.every(Boolean) && pins.length) return 'exact';
  if (pins.some(Boolean)) return null;
  return 'prefix';
}

/**
 * Run the bump. Returns { packageJson, packageLock } as the bytes npm wrote.
 * In a workspace (`workspace`: { members: [{ rel, path, text }], declarers }
 * from npmProjects.js) also `members` ({ rel: text }) and `manifests`, the
 * member package.json files that changed: [{ path, before, content }].
 * Throws with the helper's stderr tail on failure.
 */
export async function runNpmBump({ packageJson, packageLock, name, version, mode, workspace = null, from = null }) {
  const prep = prepareNpmBump({ packageJson, name, version, mode, workspace, from });
  const save = prep.save;
  const workDir = mkdtempSync(join(scratchRoot(), 'bump-'));
  const containerName = `appcrane-auto-patch-${randomBytes(6).toString('hex')}`;
  let proxy = null;
  try {
    proxy = await startEgressProxy({ image: NPM_HELPER_IMAGE, scratch: scratchRoot() });
    mkdirSync(join(workDir, 'orig'));
    writeFileSync(join(workDir, 'package.json'), prep.work);
    writeFileSync(join(workDir, 'package-lock.json'), packageLock);
    writeFileSync(join(workDir, 'orig', 'package.json'), prep.orig);
    chmodSync(workDir, 0o777);
    for (const f of ['package.json', 'package-lock.json']) chmodSync(join(workDir, f), 0o666);
    writeMembers(workDir, workspace);
    const args = npmHelperArgs({ workDir, name, version, mode, containerName, network: proxy.network, proxyUrl: proxy.url, save, workspaces: prep.workspaces });
    await new Promise((res, rej) => {
      execFile('docker', args, { timeout: TIMEOUT_MS, maxBuffer: 8 * 1024 * 1024 }, (err, _stdout, stderr) => {
        if (!err) return res();
        try { execFileSync('docker', ['rm', '-f', containerName], { stdio: 'ignore', timeout: 15_000 }); } catch (_) {}
        rej(new Error(`npm could not resolve ${name}@${version}: ${helperFailure(err, stderr)}`));
      });
    });
    return {
      packageJson: prep.finish(readFileSync(join(workDir, 'package.json'), 'utf8')),
      packageLock: readFileSync(join(workDir, 'package-lock.json'), 'utf8'),
      ...readMembers(workDir, workspace),
    };
  } finally {
    if (proxy) await proxy.stop();
    rmSync(workDir, { recursive: true, force: true });
  }
}

/** Each member's package.json at its folder under `workDir`, writable by the helper. */
export function writeMembers(workDir, workspace) {
  for (const m of workspace?.members || []) {
    if (!validMember(m.rel)) throw new Error(`refusing the workspace ${JSON.stringify(m.rel)}`);
    const parts = m.rel.split('/');
    for (let i = 1; i <= parts.length; i++) {
      const d = join(workDir, ...parts.slice(0, i));
      mkdirSync(d, { recursive: true });
      chmodSync(d, 0o777);
    }
    const f = join(workDir, ...parts, 'package.json');
    writeFileSync(f, m.text);
    chmodSync(f, 0o666);
  }
}

/**
 * What npm left in each member's package.json: { members, manifests }, where
 * manifests are the declaring members whose file changed (nothing without a
 * workspace). verifyNpmBump checks every member, declaring or not.
 */
export function readMembers(workDir, workspace) {
  if (!workspace) return {};
  const members = {};
  const manifests = [];
  for (const m of workspace.members) {
    const content = readFileSync(join(workDir, ...m.rel.split('/'), 'package.json'), 'utf8');
    members[m.rel] = content;
    if (content !== m.text && workspace.declarers.includes(m.rel)) manifests.push({ path: m.path, before: m.text, content });
  }
  return { members, manifests };
}

const SECTIONS = ['dependencies', 'devDependencies', 'optionalDependencies'];

const hasOwn = (o, k) => !!o && typeof o === 'object' && Object.prototype.hasOwnProperty.call(o, k);

/**
 * The top-level `overrides[name]` to rewrite around the npm run, or null when
 * there is none to touch (absent, or the "$name" reference, which follows the
 * dependency by itself). `during` is what npm sees (undefined: no override);
 * `final` is what the app keeps: the spec npm writes for the dependency in
 * direct mode (exact when the dependency is pinned, else ^version), and in
 * transitive mode exact when the override was an exact version, else
 * ^version. Throws on an object form or a non-range string (alias, URL,
 * path): a person decides those.
 */
export function overrideRewrite(pkg, name, version, mode, save = 'prefix') {
  if (!hasOwn(pkg?.overrides, name)) return null;
  const cur = pkg.overrides[name];
  if (cur && typeof cur === 'object') throw new Error(`package.json overrides ${name} with a nested object; a person must update that override`);
  if (typeof cur !== 'string') throw new Error(`package.json overrides ${name} with ${JSON.stringify(cur)}; a person must update that override`);
  if (cur.startsWith('$')) return null;
  if (!OVERRIDE_RANGE_RE.test(cur)) throw new Error(`package.json overrides ${name} with ${JSON.stringify(cur)}, which is not a version range; a person must update that override`);
  const exact = mode === 'direct' ? save === 'exact' : VERSION_RE.test(cur.trim());
  return { during: mode === 'direct' ? `$${name}` : undefined, final: exact ? version : `^${version}` };
}

/** package.json text with overrides[name] set (undefined removes it), keeping its indent and line ends. */
export function withOverride(text, name, value) {
  const pkg = JSON.parse(text);
  (pkg.overrides ||= {})[name] = value;
  const indent = text.match(/^\{\r?\n([ \t]+)/)?.[1] ?? 2;
  const nl = text.includes('\r\n') ? '\r\n' : '\n';
  const out = JSON.stringify(pkg, null, indent).replace(/\n/g, nl);
  return /\r?\n$/.test(text) ? out + nl : out;
}

function withoutOverride(pkg, name) {
  if (!hasOwn(pkg?.overrides, name)) return pkg;
  const { [name]: _drop, ...rest } = pkg.overrides;
  return { ...pkg, overrides: rest };
}

// A plain range string that runNpmBump rewrites (not the "$name" reference).
const rewritable = (pkg, name) => hasOwn(pkg?.overrides, name) && typeof pkg.overrides[name] === 'string' && !pkg.overrides[name].startsWith('$');

function stable(v) {
  if (Array.isArray(v)) return `[${v.map(stable).join(',')}]`;
  if (v && typeof v === 'object') return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${stable(v[k])}`).join(',')}}`;
  return JSON.stringify(v);
}
const same = (a, b) => stable(a) === stable(b);

/**
 * Is `name` declared as one exact version ("4.7.6", not "^4.7.6")? Then the
 * bump keeps it exact: npm's default save-prefix would otherwise loosen the
 * owner's pin to a range.
 */
export function pinnedExactly(pkg, name) {
  const sec = SECTIONS.find((s) => pkg?.[s] && Object.prototype.hasOwnProperty.call(pkg[s], name));
  return !!sec && VERSION_RE.test(String(pkg[sec][name]));
}

/** 'direct', 'transitive', or null when npm cannot be asked about it safely. */
export function dependencyMode(pkg, name) {
  const inSections = SECTIONS.filter((s) => pkg?.[s] && Object.prototype.hasOwnProperty.call(pkg[s], name));
  if (inSections.length > 1) return null;
  if (inSections.length === 1) return 'direct';
  if (pkg?.peerDependencies && Object.prototype.hasOwnProperty.call(pkg.peerDependencies, name)) return null;
  return 'transitive';
}

function withoutTarget(obj, name) {
  const out = {};
  for (const s of Object.keys(obj || {})) {
    if (SECTIONS.includes(s) && obj[s] && typeof obj[s] === 'object') {
      const { [name]: _drop, ...rest } = obj[s];
      out[s] = rest;
    } else {
      out[s] = obj[s];
    }
  }
  return out;
}

function sectionOf(obj, name) {
  return SECTIONS.find((s) => obj?.[s] && Object.prototype.hasOwnProperty.call(obj[s], name)) || null;
}

// The lockfile v2 `dependencies` tree mirrors node_modules: "a > b" is
// node_modules/a/node_modules/b. A node whose packages entry is an accepted
// chain move (`allowed`) may differ the same way.
function compareLegacy(before, after, name, path, problems, allowed = new Set(), at = '') {
  const keys = new Set([...Object.keys(before || {}), ...Object.keys(after || {})]);
  for (const k of keys) {
    const b = before?.[k];
    const a = after?.[k];
    const here = `${path}${k}`;
    const key = `${at ? `${at}/` : ''}node_modules/${k}`;
    if (k === name) continue;
    if (allowed.has(key)) { compareLegacy(b?.dependencies || {}, a?.dependencies || {}, name, `${here} > `, problems, allowed, key); continue; }
    if (!b || !a) { problems.push(`${here} was ${b ? 'removed' : 'added'}`); continue; }
    const { dependencies: bd, ...bRest } = b;
    const { dependencies: ad, ...aRest } = a;
    if (!same(bRest, aRest)) problems.push(`${here} changed`);
    compareLegacy(bd || {}, ad || {}, name, `${here} > `, problems, allowed, key);
  }
}

/**
 * The entries outside the target and the declarers that moved, sorted into
 * the target's own chain (`moved`, each { key, name, from, to }) and the rest
 * (problems). A chain entry that is added or changed must be in the chain of
 * the after lockfile; one that is removed or changed, in the chain of the
 * before lockfile (npmChain.js): so every package that requires it, before
 * and after, is the target or in its chain.
 */
function chainMoves(bp, ap, others, name, problems) {
  const moved = [];
  if (!others.length) return moved;
  const views = { before: targetChain(bp, name), after: targetChain(ap, name) };
  for (const { key, b, a } of others) {
    const what = !b ? 'was added' : !a ? 'was removed' : 'changed';
    const outside = (!isInstalled(key) ? 'the root or a workspace' : null)
      || (a && !views.after.chain.has(key) ? outsideDependent(views.after, key) || 'not required by it' : null)
      || (b && !views.before.chain.has(key) ? outsideDependent(views.before, key) || 'not required by it' : null);
    if (outside) {
      const why = outside === 'not required by it' || outside === 'the root or a workspace' ? '' : ` (also required by ${outside})`;
      problems.push(`${key || '(root)'} ${what}: outside ${name}'s dependencies${why}`);
      continue;
    }
    if (a && (a.link || (typeof a.resolved === 'string' && !a.resolved.startsWith(NPM_REGISTRY)))) {
      problems.push(`${key} resolves outside the public registry`);
      continue;
    }
    moved.push({ key, name: entryName(key, a || b), from: b?.version ?? null, to: a?.version ?? null });
  }
  if (moved.length > MAX_CHAIN_MOVES) problems.push(`the fix moves ${moved.length} of ${name}'s dependencies; more than ${MAX_CHAIN_MOVES} goes to a person`);
  return moved;
}

/** What may differ in a package.json that declares `name`: its range there, and nothing else. */
function declarerProblems(bPkg, aPkg, name, toVersion, label, ovMoved) {
  const problems = [];
  const sec = sectionOf(bPkg, name);
  if (!sec || sectionOf(aPkg, name) !== sec) problems.push(`${name} moved out of ${label} ${sec || 'dependencies'}`);
  const strip = (p) => withoutTarget(ovMoved ? withoutOverride(p, name) : p, name);
  if (!same(strip(bPkg), strip(aPkg))) problems.push(`${label} changed beyond the range of ${name}`);
  if (ovMoved && sec && aPkg?.overrides?.[name] !== aPkg?.[sec]?.[name]) problems.push(`the override of ${name} is ${JSON.stringify(aPkg?.overrides?.[name])}, not the dependency's ${JSON.stringify(aPkg?.[sec]?.[name])}`);
  if (sec && pinnedExactly(bPkg, name) && aPkg?.[sec]?.[name] !== toVersion) problems.push(`${name} was pinned to an exact version and is now ${JSON.stringify(aPkg?.[sec]?.[name])}, not ${toVersion}`);
  return problems;
}

/**
 * Accept the bump only if nothing but `name` and its own dependency chain
 * moved (chainMoves: at most MAX_CHAIN_MOVES entries, each from the public
 * registry; the caller vets each moved version's age and advisories). With `workspace` (as for
 * runNpmBump), `after.members` holds every member's package.json after npm: a
 * member that declares `name` may change only that range, any other member not
 * at all, and the lockfile entries of the declaring packages ('' for the root,
 * the member's folder otherwise) only in that range.
 * @returns {{ ok: boolean, problems: string[], changed: string[], moved: Array<{ key: string, name: string, from: string|null, to: string|null }> }}
 */
export function verifyNpmBump({ before, after, name, fromVersion, toVersion, mode, workspace = null }) {
  const problems = [];
  let bPkg, aPkg, bLock, aLock;
  try {
    bPkg = JSON.parse(before.packageJson); aPkg = JSON.parse(after.packageJson);
    bLock = JSON.parse(before.packageLock); aLock = JSON.parse(after.packageLock);
  } catch (e) {
    return { ok: false, problems: [`a manifest is not valid JSON: ${e.message}`], changed: [], moved: [] };
  }

  const ovMoved = rewritable(bPkg, name);
  // The packages whose declared range may move: the root alone outside a
  // workspace, the declaring ones inside it.
  const declarers = mode !== 'direct' ? [] : workspace ? workspace.declarers : [''];
  const rootMode = declarers.includes('') ? 'direct' : 'transitive';
  if (workspace && mode === 'direct' && !declarers.length) problems.push(`no package.json of the workspace declares ${name}`);
  if (rootMode === 'transitive') {
    if (before.packageJson !== after.packageJson) {
      const want = ovMoved && VERSION_RE.test(bPkg.overrides[name].trim()) ? toVersion : `^${toVersion}`;
      const onlyOverride = ovMoved && mode === 'transitive' && aPkg?.overrides?.[name] === want && same(withoutOverride(bPkg, name), withoutOverride(aPkg, name));
      if (!onlyOverride) problems.push(mode !== 'direct' ? 'package.json changed for a transitive dependency' : `the workspace root package.json changed, but it does not declare ${name}`);
    }
  } else {
    problems.push(...declarerProblems(bPkg, aPkg, name, toVersion, 'package.json', ovMoved));
  }
  for (const m of workspace?.members || []) {
    const label = m.path || `${m.rel}/package.json`;
    const text = after.members?.[m.rel];
    if (typeof text !== 'string') { problems.push(`${label} is missing after the bump`); continue; }
    let bm, am;
    try { bm = JSON.parse(m.text); am = JSON.parse(text); } catch (e) { problems.push(`${label} is not valid JSON: ${e.message}`); continue; }
    if (declarers.includes(m.rel)) problems.push(...declarerProblems(bm, am, name, toVersion, label, false));
    else if (!same(bm, am)) problems.push(`${label} changed, but it does not declare ${name}`);
  }

  const { packages: bp = {}, dependencies: bd, ...bTop } = bLock;
  const { packages: ap = {}, dependencies: ad, ...aTop } = aLock;
  if (!same(bTop, aTop)) problems.push('package-lock.json top-level fields changed (lockfileVersion, name or requires)');

  const changed = [];
  const others = [];
  for (const key of new Set([...Object.keys(bp), ...Object.keys(ap)])) {
    const b = bp[key];
    const a = ap[key];
    if (key !== '' && isTargetPath(key, name)) {
      if (!b || !a) { problems.push(`${key} was ${b ? 'removed' : 'added'}`); continue; }
      if (!same(b, a)) changed.push(key);
      continue;
    }
    if (declarers.includes(key)) {
      if (!b || !a) { problems.push(`${key || '(root)'} was ${b ? 'removed' : 'added'}`); continue; }
      if (!same(withoutTarget(b, name), withoutTarget(a, name))) problems.push(key === '' ? 'the lockfile root changed beyond the range of ' + name : `the lockfile entry of the workspace ${key} changed beyond the range of ${name}`);
      continue;
    }
    if (!b || !a || !same(b, a)) others.push({ key, b, a });
  }
  const moved = chainMoves(bp, ap, others, name, problems);
  if (bd || ad) compareLegacy(bd || {}, ad || {}, name, '', problems, new Set(moved.map((m) => m.key)));

  const targets = Object.entries(ap).filter(([k]) => k !== '' && isTargetPath(k, name));
  if (targets.some(([, v]) => v.version === fromVersion)) problems.push(`${name}@${fromVersion} is still in the lockfile`);
  if (!targets.some(([, v]) => v.version === toVersion)) problems.push(`${name}@${toVersion} is not in the lockfile`);
  for (const k of changed) {
    if (ap[k].version !== toVersion) problems.push(`${k} moved to ${ap[k].version}, not ${toVersion}`);
    if (typeof ap[k].resolved === 'string' && !ap[k].resolved.startsWith(NPM_REGISTRY)) problems.push(`${k} resolves outside the public registry`);
  }
  if (changed.length === 0) problems.push('nothing changed');
  return { ok: problems.length === 0, problems, changed, moved };
}
