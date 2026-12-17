import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'child_process';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync, existsSync } from 'fs';
import { tmpdir } from 'os';
import { join, dirname } from 'path';

// npm workspaces: one package-lock.json at the workspace root covers every
// member. The repositories here are built by real npm against the public
// registry (as test/auto-patch-npm-overrides.test.js does), read by
// lockingNpmProjects the way the worker reads a branch, bumped by the helper's
// own script with the host's npm, and checked by verifyNpmBump. The docker
// variant runs runNpmBump itself (AUTO_PATCH_LIVE_DOCKER=1).

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-auto-patch-ws-'));
const { lockingNpmProjects } = await import('../server/services/autoPatch/npmProjects.js');
const { prepareNpmBump, npmHelperArgs, verifyNpmBump, writeMembers, readMembers, workspaceFlags } = await import('../server/services/autoPatch/npmBump.js');
const egress = await import('../server/services/autoPatch/egress.js');

const pj = (o) => JSON.stringify(o, null, 2) + '\n';
const npm = (dir, ...args) => execFileSync('npm', ['install', '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund', ...args], { cwd: dir, encoding: 'utf8', stdio: 'pipe' });

function writeTree(root, files) {
  for (const [rel, o] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), typeof o === 'string' ? o : pj(o));
  }
}

/** A repository whose lock holds the old versions: lock with `pinned`, then write `loose` and lock again. */
function repo(pinned, loose = pinned) {
  const root = mkdtempSync(join(tmpdir(), 'crane-ws-repo-'));
  writeTree(root, pinned);
  npm(root);
  writeTree(root, loose);
  npm(root);
  return root;
}

const reader = (root) => ({
  list: async (dir) => {
    try { return readdirSync(join(root, dir), { withFileTypes: true }).map((d) => ({ name: d.name, isFile: d.isFile(), isDirectory: d.isDirectory() })); } catch { return null; }
  },
  read: async (path) => (existsSync(join(root, path)) ? readFileSync(join(root, path), 'utf8') : null),
});

// runNpmBump without docker: the same files, the helper's own script and argv, host npm.
function bump(p, name, version, from = null) {
  const prep = prepareNpmBump({ packageJson: p.pkgText, name, version, mode: p.mode, workspace: p.workspace, from });
  const work = mkdtempSync(join(tmpdir(), 'crane-ws-work-'));
  mkdirSync(join(work, 'orig'));
  writeFileSync(join(work, 'package.json'), prep.work);
  writeFileSync(join(work, 'package-lock.json'), p.lockText);
  writeFileSync(join(work, 'orig', 'package.json'), prep.orig);
  writeMembers(work, p.workspace);
  const args = npmHelperArgs({ workDir: '/work', name, version, mode: p.mode, containerName: 'c', network: egress.INTERNAL_NETWORK, proxyUrl: 'http://p:3128', save: prep.save, workspaces: prep.workspaces });
  const c = args.indexOf('-c');
  const script = args[c + 1].replaceAll('/work', work);
  try {
    execFileSync('sh', ['-c', script, ...args.slice(c + 2)], { cwd: work, encoding: 'utf8', stdio: 'pipe' });
  } catch (e) {
    assert.fail(`helper script failed:\n${e.stderr}`);
  }
  return {
    packageJson: prep.finish(readFileSync(join(work, 'package.json'), 'utf8')),
    packageLock: readFileSync(join(work, 'package-lock.json'), 'utf8'),
    ...readMembers(work, p.workspace),
  };
}

// What the worker commits: the lock, the root package.json (direct mode) and the changed members.
function commit(root, p, after) {
  writeFileSync(join(root, p.lockPath), after.packageLock);
  if (p.mode === 'direct') writeFileSync(join(root, p.pkgPath), after.packageJson);
  for (const m of after.manifests || []) writeFileSync(join(root, m.path), m.content);
}

const locked = (lockText) => {
  const out = {};
  for (const [k, v] of Object.entries(JSON.parse(lockText).packages)) if (k.includes('node_modules/minimist')) out[k] = v.version;
  return out;
};

async function project(root, name, version) {
  const found = await lockingNpmProjects({ ...reader(root), name, version });
  assert.equal(found.ok, true, found.reason);
  assert.equal(found.projects.length, 1);
  return found.projects[0];
}

async function bumpAndCheck(root, { name = 'minimist', from = '1.2.5', to = '1.2.6' } = {}) {
  const p = await project(root, name, from);
  const before = { packageJson: p.pkgText, packageLock: p.lockText };
  const after = bump(p, name, to, from);
  const v = verifyNpmBump({ before, after, name, fromVersion: from, toVersion: to, mode: p.mode, workspace: p.workspace });
  assert.deepEqual(v.problems, []);
  commit(root, p, after);
  // The committed tree is what npm would write itself: a plain install moves nothing.
  const lockBefore = readFileSync(join(root, 'package-lock.json'), 'utf8');
  npm(root);
  assert.equal(readFileSync(join(root, 'package-lock.json'), 'utf8'), lockBefore, 'a plain npm install moved the committed lockfile');
  return { p, after, v };
}

const WS = { name: 'root', version: '1.0.0', workspaces: ['packages/*'] };

test('live npm (host): a member that declares the package has its range bumped, the root lock is rewritten, nothing else moves', { timeout: 180_000 }, async () => {
  const root = repo(
    { 'package.json': WS, 'packages/a/package.json': { name: 'a', version: '1.0.0', dependencies: { minimist: '1.2.5' } }, 'packages/b/package.json': { name: 'b', version: '1.0.0', dependencies: { ms: '2.1.3' } } },
    { 'packages/a/package.json': { name: 'a', version: '1.0.0', dependencies: { minimist: '^1.2.5' } } },
  );
  const { p, after, v } = await bumpAndCheck(root);
  assert.equal(p.lockPath, 'package-lock.json');
  assert.equal(p.mode, 'direct');
  assert.deepEqual(p.workspace.declarers, ['packages/a']);
  assert.deepEqual(after.manifests.map((m) => m.path), ['packages/a/package.json']);
  assert.equal(JSON.parse(readFileSync(join(root, 'packages/a/package.json'), 'utf8')).dependencies.minimist, '^1.2.6');
  assert.equal(after.packageJson, p.pkgText, 'the root package.json does not declare it and is unchanged');
  assert.deepEqual(locked(after.packageLock), { 'node_modules/minimist': '1.2.6' });
  assert.deepEqual(v.changed, ['node_modules/minimist']);
});

test('live npm (host): a transitive dependency of a member is bumped in the root lock only', { timeout: 180_000 }, async () => {
  const root = repo(
    { 'package.json': WS, 'packages/b/package.json': { name: 'b', version: '1.0.0', dependencies: { mkdirp: '0.5.5', minimist: '1.2.5' } } },
    { 'packages/b/package.json': { name: 'b', version: '1.0.0', dependencies: { mkdirp: '0.5.5' } } },
  );
  const { p, after } = await bumpAndCheck(root);
  assert.equal(p.mode, 'transitive');
  assert.deepEqual(p.workspace.declarers, []);
  assert.deepEqual(after.manifests, []);
  assert.equal(after.packageJson, p.pkgText);
  assert.deepEqual(locked(after.packageLock), { 'node_modules/minimist': '1.2.6' });
});

test('live npm (host): the root and two members declare it; all three ranges move, exact pins stay exact', { timeout: 180_000 }, async () => {
  const pinned = {
    'package.json': { ...WS, dependencies: { minimist: '1.2.5' } },
    'packages/a/package.json': { name: 'a', version: '1.0.0', dependencies: { minimist: '1.2.5' } },
    'packages/b/package.json': { name: 'b', version: '1.0.0', devDependencies: { minimist: '1.2.5' } },
    'packages/c/package.json': { name: 'c', version: '1.0.0', dependencies: { ms: '2.1.3' } },
  };
  const root = repo(pinned);
  const { p, after } = await bumpAndCheck(root);
  assert.deepEqual(p.workspace.declarers, ['', 'packages/a', 'packages/b']);
  assert.equal(JSON.parse(after.packageJson).dependencies.minimist, '1.2.6');
  assert.deepEqual(after.manifests.map((m) => m.path).sort(), ['packages/a/package.json', 'packages/b/package.json']);
  assert.equal(JSON.parse(after.members['packages/a']).dependencies.minimist, '1.2.6');
  assert.equal(JSON.parse(after.members['packages/b']).devDependencies.minimist, '1.2.6');
  assert.equal(after.members['packages/c'], readFileSync(join(root, 'packages/c/package.json'), 'utf8'));
});

test('live npm (host): a workspace in a subfolder maps to that folder\'s lock, with member paths under it', { timeout: 180_000 }, async () => {
  const root = mkdtempSync(join(tmpdir(), 'crane-ws-sub-'));
  writeTree(root, { 'package.json': { name: 'outer', version: '1.0.0' } });
  npm(root);
  const app = repo(
    { 'package.json': WS, 'packages/a/package.json': { name: 'a', version: '1.0.0', dependencies: { minimist: '1.2.5' } } },
    { 'packages/a/package.json': { name: 'a', version: '1.0.0', dependencies: { minimist: '^1.2.5' } } },
  );
  execFileSync('cp', ['-R', app, join(root, 'app')]);
  const p = await project(root, 'minimist', '1.2.5');
  assert.equal(p.lockPath, 'app/package-lock.json');
  assert.deepEqual(p.workspace.members.map((m) => m.path), ['app/packages/a/package.json']);
  const after = bump(p, 'minimist', '1.2.6');
  assert.deepEqual(after.manifests.map((m) => m.path), ['app/packages/a/package.json']);
  assert.deepEqual(verifyNpmBump({ before: { packageJson: p.pkgText, packageLock: p.lockText }, after, name: 'minimist', fromVersion: '1.2.5', toVersion: '1.2.6', mode: p.mode, workspace: p.workspace }).problems, []);
});

test('live npm (helper container): a member\'s direct dependency (AUTO_PATCH_LIVE_DOCKER=1)', { skip: process.env.AUTO_PATCH_LIVE_DOCKER !== '1', timeout: 300_000 }, async () => {
  const { runNpmBump } = await import('../server/services/autoPatch/npmBump.js');
  const root = repo(
    { 'package.json': WS, 'packages/a/package.json': { name: 'a', version: '1.0.0', dependencies: { minimist: '1.2.5' } }, 'packages/b/package.json': { name: 'b', version: '1.0.0', dependencies: { mkdirp: '0.5.5' } } },
    { 'packages/a/package.json': { name: 'a', version: '1.0.0', dependencies: { minimist: '^1.2.5' } } },
  );
  const p = await project(root, 'minimist', '1.2.5');
  const after = await runNpmBump({ packageJson: p.pkgText, packageLock: p.lockText, name: 'minimist', version: '1.2.6', mode: p.mode, workspace: p.workspace });
  const v = verifyNpmBump({ before: { packageJson: p.pkgText, packageLock: p.lockText }, after, name: 'minimist', fromVersion: '1.2.5', toVersion: '1.2.6', mode: p.mode, workspace: p.workspace });
  assert.deepEqual(v.problems, []);
  assert.deepEqual(after.manifests.map((m) => m.path), ['packages/a/package.json']);
  assert.deepEqual(locked(after.packageLock), { 'node_modules/minimist': '1.2.6' });
});

test('live npm (helper container): the root and two members pinned exactly, and a transitive one (AUTO_PATCH_LIVE_DOCKER=1)', { skip: process.env.AUTO_PATCH_LIVE_DOCKER !== '1', timeout: 300_000 }, async () => {
  const { runNpmBump } = await import('../server/services/autoPatch/npmBump.js');
  const run = async (root) => {
    const p = await project(root, 'minimist', '1.2.5');
    const after = await runNpmBump({ packageJson: p.pkgText, packageLock: p.lockText, name: 'minimist', version: '1.2.6', mode: p.mode, workspace: p.workspace });
    assert.deepEqual(verifyNpmBump({ before: { packageJson: p.pkgText, packageLock: p.lockText }, after, name: 'minimist', fromVersion: '1.2.5', toVersion: '1.2.6', mode: p.mode, workspace: p.workspace }).problems, []);
    return after;
  };
  const multi = await run(repo({
    'package.json': { ...WS, dependencies: { minimist: '1.2.5' } },
    'packages/a/package.json': { name: 'a', version: '1.0.0', dependencies: { minimist: '1.2.5' } },
    'packages/b/package.json': { name: 'b', version: '1.0.0', devDependencies: { minimist: '1.2.5' } },
  }));
  assert.equal(JSON.parse(multi.packageJson).dependencies.minimist, '1.2.6');
  assert.deepEqual(multi.manifests.map((m) => JSON.parse(m.content)).map((o) => (o.dependencies || o.devDependencies).minimist), ['1.2.6', '1.2.6']);
  const trans = await run(repo(
    { 'package.json': WS, 'packages/b/package.json': { name: 'b', version: '1.0.0', dependencies: { mkdirp: '0.5.5', minimist: '1.2.5' } } },
    { 'packages/b/package.json': { name: 'b', version: '1.0.0', dependencies: { mkdirp: '0.5.5' } } },
  ));
  assert.deepEqual(trans.manifests, []);
  assert.deepEqual(locked(trans.packageLock), { 'node_modules/minimist': '1.2.6' });
});

// ---- verifyNpmBump on a workspace: what may not move --------------------------

const lockOf = (v, aRange, extra = {}) => pj({
  name: 'root', version: '1.0.0', lockfileVersion: 3, requires: true,
  packages: {
    '': { name: 'root', version: '1.0.0', workspaces: ['packages/*'] },
    'node_modules/a': { resolved: 'packages/a', link: true },
    'node_modules/b': { resolved: 'packages/b', link: true },
    'node_modules/minimist': { version: v, resolved: `https://registry.npmjs.org/minimist/-/minimist-${v}.tgz` },
    'packages/a': { name: 'a', version: '1.0.0', dependencies: { minimist: aRange } },
    'packages/b': { name: 'b', version: '1.0.0', ...extra },
  },
});
const aPkg = (r) => pj({ name: 'a', version: '1.0.0', dependencies: { minimist: r } });
const bPkg = pj({ name: 'b', version: '1.0.0' });
const workspace = { members: [{ rel: 'packages/a', path: 'packages/a/package.json', text: aPkg('^1.2.5') }, { rel: 'packages/b', path: 'packages/b/package.json', text: bPkg }], declarers: ['packages/a'] };
const vBefore = { packageJson: pj(WS), packageLock: lockOf('1.2.5', '^1.2.5') };
const vAfter = { packageJson: pj(WS), packageLock: lockOf('1.2.6', '^1.2.6'), members: { 'packages/a': aPkg('^1.2.6'), 'packages/b': bPkg } };
const vArgs = { before: vBefore, name: 'minimist', fromVersion: '1.2.5', toVersion: '1.2.6', mode: 'direct', workspace };

test('verifyNpmBump (workspace): the declaring member\'s range and lock entry may move', () => {
  assert.deepEqual(verifyNpmBump({ ...vArgs, after: vAfter }).problems, []);
});

test('verifyNpmBump (workspace): refused when a member that does not declare it changed', () => {
  const after = { ...vAfter, members: { ...vAfter.members, 'packages/b': pj({ name: 'b', version: '1.0.1' }) } };
  assert.ok(verifyNpmBump({ ...vArgs, after }).problems.includes('packages/b/package.json changed, but it does not declare minimist'));
});

test('verifyNpmBump (workspace): refused when the declaring member changed beyond the range', () => {
  const after = { ...vAfter, members: { ...vAfter.members, 'packages/a': pj({ name: 'a', version: '1.0.0', dependencies: { minimist: '^1.2.6', ms: '2.1.3' } }) } };
  assert.ok(verifyNpmBump({ ...vArgs, after }).problems.includes('packages/a/package.json changed beyond the range of minimist'));
});

test('verifyNpmBump (workspace): refused when a lock entry of a member that does not declare it moved', () => {
  const after = { ...vAfter, packageLock: lockOf('1.2.6', '^1.2.6', { dependencies: { ms: '2.1.3' } }) };
  assert.ok(verifyNpmBump({ ...vArgs, after }).problems.includes('packages/b changed: outside minimist\'s dependencies'));
});

test('verifyNpmBump (workspace): refused when the root package.json moved though it does not declare it', () => {
  const after = { ...vAfter, packageJson: pj({ ...WS, dependencies: { minimist: '^1.2.6' } }) };
  assert.ok(verifyNpmBump({ ...vArgs, after }).problems.includes('the workspace root package.json changed, but it does not declare minimist'));
});

test('verifyNpmBump (workspace): refused when a member is missing after the bump', () => {
  const after = { ...vAfter, members: { 'packages/a': aPkg('^1.2.6') } };
  assert.ok(verifyNpmBump({ ...vArgs, after }).problems.includes('packages/b/package.json is missing after the bump'));
});

test('workspaceFlags: one --workspace per declaring member, the root by --include-workspace-root, nothing unsafe', () => {
  assert.deepEqual(workspaceFlags(['']), []);
  assert.deepEqual(workspaceFlags(['packages/a']), ['--workspace=packages/a']);
  assert.deepEqual(workspaceFlags(['', 'packages/a', '@scope/x']), ['--workspace=packages/a', '--workspace=@scope/x', '--include-workspace-root']);
  for (const bad of ['../x', 'a/../../b', '/abs', '--x', 'a b', 'a;b', '.', 'a/./b']) assert.throws(() => workspaceFlags([bad]), /refusing the workspace/, bad);
  const NET = { network: egress.INTERNAL_NETWORK, proxyUrl: 'http://p:3128' };
  const args = npmHelperArgs({ workDir: '/x', name: 'minimist', version: '1.2.6', mode: 'direct', containerName: 'c', ...NET, workspaces: ['packages/a'] });
  assert.deepEqual(args.slice(-5), ['minimist', '1.2.6', 'direct', 'prefix', '--workspace=packages/a']);
  assert.throws(() => npmHelperArgs({ workDir: '/x', name: 'minimist', version: '1.2.6', mode: 'transitive', containerName: 'c', ...NET, workspaces: ['packages/a'] }), /only for a direct/);
});

// ---- lockingNpmProjects on a workspace: what is still refused -----------------

function memRepo(files) {
  const root = mkdtempSync(join(tmpdir(), 'crane-ws-mem-'));
  writeTree(root, files);
  return reader(root);
}
const wsLock = (extra = {}, rootEntry = { name: 'root', version: '1.0.0', workspaces: ['packages/*'] }) => ({
  name: 'root', version: '1.0.0', lockfileVersion: 3, requires: true,
  packages: {
    '': rootEntry,
    'node_modules/a': { resolved: 'packages/a', link: true },
    'node_modules/minimist': { version: '1.2.5', resolved: 'https://registry.npmjs.org/minimist/-/minimist-1.2.5.tgz' },
    'packages/a': { name: 'a', version: '1.0.0', dependencies: { minimist: '^1.2.5' } },
    ...extra,
  },
});
const base = () => ({
  'package.json': WS,
  'package-lock.json': wsLock(),
  'packages/a/package.json': { name: 'a', version: '1.0.0', dependencies: { minimist: '^1.2.5' } },
});
const find = (files) => lockingNpmProjects({ ...memRepo(files), name: 'minimist', version: '1.2.5' });

test('lockingNpmProjects: a workspace root is a project; its member and the member\'s link are not local paths', async () => {
  const r = await find(base());
  assert.equal(r.ok, true, r.reason);
  assert.deepEqual(r.projects[0].workspace, { members: [{ rel: 'packages/a', path: 'packages/a/package.json', text: pj({ name: 'a', version: '1.0.0', dependencies: { minimist: '^1.2.5' } }) }], declarers: ['packages/a'] });
  assert.equal(r.projects[0].mode, 'direct');
});

for (const [what, edit, re] of [
  ['a workspaces field of another shape', (f) => { f['package.json'] = { ...WS, workspaces: 'packages/*' }; }, /^package\.json has a workspaces field auto-patch cannot read/],
  ['an unsupported workspace pattern', (f) => { f['package.json'] = { ...WS, workspaces: ['{apps,libs}/*'] }; }, /^package\.json has the workspace pattern "\{apps,libs\}\/\*", which auto-patch does not understand/],
  ['a lockfile not written for the workspaces', (f) => { f['package-lock.json'] = wsLock({}, { name: 'root', version: '1.0.0' }); }, /^the repository root uses npm workspaces \(package\.json\), but package-lock\.json was not written for them/],
  ['a member without package.json', (f) => { delete f['packages/a/package.json']; }, /^packages\/a\/ is a workspace member in package-lock\.json but the repository has no packages\/a\/package\.json/],
  ['a member depending on a local path', (f) => { f['packages/a/package.json'] = { name: 'a', dependencies: { minimist: '^1.2.5', x: 'file:../x' } }; }, /^the repository root depends on a local path: x \(file:\.\.\/x\) in packages\/a\/package\.json/],
  ['a member depending on git', (f) => { f['packages/a/package.json'] = { name: 'a', dependencies: { minimist: '^1.2.5', x: 'github:u/x' } }; }, /depends on a package from outside the public npm registry: x \(github:u\/x\) in packages\/a\/package\.json/],
  ['a folder package outside the patterns', (f) => { f['package-lock.json'] = wsLock({ 'tools/x': { name: 'x' }, 'node_modules/x': { resolved: 'tools/x', link: true } }); }, /depends on a local path: tools\/x \(a local folder package\) in package-lock\.json/],
  ['a member declaring it twice', (f) => { f['packages/a/package.json'] = { name: 'a', dependencies: { minimist: '^1.2.5' }, devDependencies: { minimist: '^1.2.5' } }; }, /^minimist is declared in more than one dependency section or only as a peer dependency in packages\/a\/package\.json/],
  ['exact and range pins mixed', (f) => { f['package.json'] = { ...WS, dependencies: { minimist: '1.2.5' } }; }, /pinned to an exact version in some package\.json files of the workspace/],
  ['a root override while a member declares it', (f) => { f['package.json'] = { ...WS, overrides: { minimist: '^1.2.5' } }; }, /^package\.json overrides minimist while a workspace member declares it/],
]) {
  test(`lockingNpmProjects refuses a workspace with ${what}`, async () => {
    const f = base();
    edit(f);
    const r = await find(f);
    assert.equal(r.ok, false);
    assert.match(r.reason, re);
  });
}

test('lockingNpmProjects: a lockfile inside a workspace member is never patched on its own', async () => {
  const f = base();
  f['package-lock.json'] = wsLock({ 'node_modules/minimist': { version: '1.2.6', resolved: 'https://registry.npmjs.org/minimist/-/minimist-1.2.6.tgz' } });
  f['packages/a/package-lock.json'] = { name: 'a', lockfileVersion: 3, requires: true, packages: { '': { name: 'a', dependencies: { minimist: '^1.2.5' } }, 'node_modules/minimist': { version: '1.2.5', resolved: 'https://registry.npmjs.org/minimist/-/minimist-1.2.5.tgz' } } };
  const r = await find(f);
  assert.equal(r.ok, false);
  assert.match(r.reason, /^packages\/a\/ is a member of the npm workspace declared in package\.json \(pattern "packages\/\*"\); npm installs it from package-lock\.json and never reads packages\/a\/package-lock\.json/);
});

// tiny-barons, 2026-12-14: packages/server declares nanoid ^5 while the
// vulnerable nanoid 3 came in through postcss. Counting the server as a
// declarer ran `npm install nanoid@3.3.18 --workspace=packages/server`, which
// would have downgraded its nanoid 5. A package.json declares the vulnerable
// copy only when npm resolves its name to that copy.
// A workspace member on another major (tiny-barons: packages/server on nanoid
// ^5, nanoid 3.3.12 hoisted for postcss). Measured 2026-12-14 with npm 11.19:
// on tiny-barons' own lockfile the scoped override moves only nanoid; on this
// smaller workspace npm 11 with --package-lock-only keeps the locked copy
// whatever the override says (with or without `resolved`), so what is pinned
// here is the outcome that matters: planned as scoped, refused, and the
// member's own major left alone.
function anotherMajorRepo() {
  const root = repo(
    { 'package.json': WS, 'packages/b/package.json': { name: 'b', version: '1.0.0', dependencies: { mkdirp: '0.5.5', minimist: '1.2.5' } }, 'packages/z/package.json': { name: 'z', version: '1.0.0', dependencies: { minimist: '^0.2.1' } } },
    { 'packages/b/package.json': { name: 'b', version: '1.0.0', dependencies: { mkdirp: '0.5.5' } } },
  );
  const lockOf = () => Object.fromEntries(Object.entries(JSON.parse(readFileSync(join(root, 'package-lock.json'), 'utf8')).packages).filter(([k]) => k.endsWith('node_modules/minimist')).map(([k, v]) => [k, v.version]));
  assert.deepEqual(lockOf(), { 'node_modules/minimist': '1.2.5', 'packages/z/node_modules/minimist': '0.2.4' });
  return { root, lockOf };
}

test('live npm (host): when npm keeps the locked copy, the scoped bump is refused and the member keeps its major', { timeout: 180_000 }, async () => {
  const { root } = anotherMajorRepo();
  const member = readFileSync(join(root, 'packages/z/package.json'), 'utf8');
  const p = await project(root, 'minimist', '1.2.5');
  assert.equal(p.mode, 'scoped');
  const after = bump(p, 'minimist', '1.2.6', '1.2.5');
  const v = verifyNpmBump({ before: { packageJson: p.pkgText, packageLock: p.lockText }, after, name: 'minimist', fromVersion: '1.2.5', toVersion: '1.2.6', mode: p.mode, workspace: p.workspace });
  assert.equal(v.ok, false);
  assert.ok(v.problems.includes('nothing changed'), v.problems.join('; '));
  assert.deepEqual(after.manifests || [], []);
  assert.deepEqual(p.workspace.declarers, []);
  assert.equal(readFileSync(join(root, 'packages/z/package.json'), 'utf8'), member);
});

test('live npm (host): a plain project that declares another major keeps it; the nested vulnerable copy is bumped through a scoped override', { timeout: 180_000 }, async () => {
  const root = repo(
    { 'package.json': { name: 'r', version: '1.0.0', dependencies: { mkdirp: '0.5.5', minimist: '^0.2.1' }, overrides: { mkdirp: { minimist: '1.2.5' } } } },
    { 'package.json': { name: 'r', version: '1.0.0', dependencies: { mkdirp: '0.5.5', minimist: '^0.2.1' } } },
  );
  assert.deepEqual(Object.values(locked(readFileSync(join(root, 'package-lock.json'), 'utf8'))).sort(), ['0.2.4', '1.2.5']);
  const { p } = await bumpAndCheck(root);
  assert.equal(p.mode, 'scoped');
  assert.deepEqual(Object.values(locked(readFileSync(join(root, 'package-lock.json'), 'utf8'))).sort(), ['0.2.4', '1.2.6']);
});
