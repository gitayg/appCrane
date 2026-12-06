import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'child_process';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// An app that lists the vulnerable package in `overrides` as well: npm refuses
// `npm install <name>@<fixed>` with EOVERRIDE unless the override is handled.
// The live tests run the helper's own script with the host's npm against the
// public registry, the way the container runs it.

process.env.DATA_DIR = mkdtempSync(join(tmpdir(), 'crane-auto-patch-ovr-'));
const { overrideRewrite, withOverride, prepareNpmBump, npmHelperArgs, verifyNpmBump } = await import('../server/services/autoPatch/npmBump.js');
const egress = await import('../server/services/autoPatch/egress.js');

const pj = (o) => JSON.stringify(o, null, 2) + '\n';

test('overrideRewrite: string overrides get the spec the bump writes; references and absence are left alone', () => {
  const pkg = (dep, ov) => ({ dependencies: dep === undefined ? {} : { minimatch: dep }, overrides: ov === undefined ? {} : { minimatch: ov } });
  assert.deepEqual(overrideRewrite(pkg('^11.0.9', '^11.0.9'), 'minimatch', '11.0.10', 'direct', 'prefix'), { during: '$minimatch', final: '^11.0.10' });
  assert.deepEqual(overrideRewrite(pkg('11.0.9', '11.0.9'), 'minimatch', '11.0.10', 'direct', 'exact'), { during: '$minimatch', final: '11.0.10' });
  assert.deepEqual(overrideRewrite(pkg(undefined, '5.0.12'), 'minimatch', '5.0.13', 'transitive'), { during: undefined, final: '5.0.13' });
  assert.deepEqual(overrideRewrite(pkg(undefined, '~5.0.12'), 'minimatch', '5.0.13', 'transitive'), { during: undefined, final: '^5.0.13' });
  assert.equal(overrideRewrite(pkg('^11.0.9', '$minimatch'), 'minimatch', '11.0.10', 'direct', 'prefix'), null);
  assert.equal(overrideRewrite(pkg('^11.0.9'), 'minimatch', '11.0.10', 'direct', 'prefix'), null);
  assert.equal(overrideRewrite({ dependencies: { minimatch: '^11.0.9' } }, 'minimatch', '11.0.10', 'direct', 'prefix'), null);
  assert.equal(overrideRewrite({ overrides: { glob: { minimatch: '11.0.9' } } }, 'minimatch', '11.0.10', 'transitive'), null);
});

test('overrideRewrite refuses an object-form or non-range override for a person', () => {
  assert.throws(() => overrideRewrite({ overrides: { minimatch: { '.': '11.0.9', 'brace-expansion': '5.0.12' } } }, 'minimatch', '11.0.10', 'transitive'), /nested object; a person must update/);
  assert.throws(() => overrideRewrite({ overrides: { minimatch: 'npm:other@1.0.0' } }, 'minimatch', '11.0.10', 'transitive'), /not a version range/);
  assert.throws(() => overrideRewrite({ overrides: { minimatch: 'github:x/y' } }, 'minimatch', '11.0.10', 'transitive'), /not a version range/);
});

test('withOverride keeps indent, line ends and key order', () => {
  const tabs = '{\n\t"name": "a",\n\t"overrides": {\n\t\t"x": "1.0.0"\n\t}\n}\n';
  assert.equal(withOverride(tabs, 'x', '^1.0.1'), '{\n\t"name": "a",\n\t"overrides": {\n\t\t"x": "^1.0.1"\n\t}\n}\n');
  const crlf = '{\r\n  "overrides": {\r\n    "x": "1.0.0"\r\n  },\r\n  "name": "a"\r\n}\r\n';
  assert.equal(withOverride(crlf, 'x', '1.0.1'), '{\r\n  "overrides": {\r\n    "x": "1.0.1"\r\n  },\r\n  "name": "a"\r\n}\r\n');
});

test('verifyNpmBump: only the override of the target may move with it', () => {
  const lockOf = (v) => pj({ name: 'r', lockfileVersion: 3, requires: true, packages: { '': { name: 'r', dependencies: { minimatch: '^' + v } }, 'node_modules/minimatch': { version: v, resolved: `https://registry.npmjs.org/minimatch/-/minimatch-${v}.tgz` } } });
  const before = { packageJson: pj({ name: 'r', dependencies: { minimatch: '^11.0.9' }, overrides: { minimatch: '^11.0.9' } }), packageLock: lockOf('11.0.9') };
  const ok = { packageJson: pj({ name: 'r', dependencies: { minimatch: '^11.0.10' }, overrides: { minimatch: '^11.0.10' } }), packageLock: lockOf('11.0.10') };
  const args = { before, name: 'minimatch', fromVersion: '11.0.9', toVersion: '11.0.10', mode: 'direct' };
  assert.deepEqual(verifyNpmBump({ ...args, after: ok }).problems, []);
  const stale = { ...ok, packageJson: pj({ name: 'r', dependencies: { minimatch: '^11.0.10' }, overrides: { minimatch: '^11.0.9' } }) };
  assert.ok(verifyNpmBump({ ...args, after: stale }).problems.some((p) => p.includes('the override of minimatch')));
  const other = { ...ok, packageJson: pj({ name: 'r', dependencies: { minimatch: '^11.0.10' }, overrides: { minimatch: '^11.0.10', glob: '1.0.0' } }) };
  assert.ok(verifyNpmBump({ ...args, after: other }).problems.some((p) => p.includes('package.json changed beyond')));

  const tLock = (v) => pj({ name: 'r', lockfileVersion: 3, requires: true, packages: { '': { name: 'r' }, 'node_modules/minimatch': { version: v, resolved: `https://registry.npmjs.org/minimatch/-/minimatch-${v}.tgz` } } });
  const tBefore = { packageJson: pj({ name: 'r', overrides: { minimatch: '11.0.9' } }), packageLock: tLock('11.0.9') };
  const tArgs = { ...args, before: tBefore, mode: 'transitive' };
  assert.deepEqual(verifyNpmBump({ ...tArgs, after: { packageJson: pj({ name: 'r', overrides: { minimatch: '11.0.10' } }), packageLock: tLock('11.0.10') } }).problems, []);
  assert.ok(verifyNpmBump({ ...tArgs, after: { packageJson: pj({ name: 'r', overrides: { minimatch: '^11.0.10' } }), packageLock: tLock('11.0.10') } }).problems.includes('package.json changed for a transitive dependency'));
  assert.ok(verifyNpmBump({ ...tArgs, after: { packageJson: pj({ name: 'r', version: '2', overrides: { minimatch: '11.0.10' } }), packageLock: tLock('11.0.10') } }).problems.includes('package.json changed for a transitive dependency'));
});

// ---- live: the helper script with real npm --------------------------------

const npm = (dir, ...args) => execFileSync('npm', ['install', '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund', ...args], { cwd: dir, encoding: 'utf8', stdio: 'pipe' });

// A project locked at an older version: lock with exact pins, then loosen.
function project(pinned, loose) {
  const dir = mkdtempSync(join(tmpdir(), 'crane-ovr-proj-'));
  writeFileSync(join(dir, 'package.json'), pj(pinned));
  npm(dir);
  writeFileSync(join(dir, 'package.json'), pj(loose));
  npm(dir);
  return { packageJson: readFileSync(join(dir, 'package.json'), 'utf8'), packageLock: readFileSync(join(dir, 'package-lock.json'), 'utf8') };
}

// runNpmBump without docker: the same files, the helper's own script, host npm.
function bump({ packageJson, packageLock }, name, version, mode) {
  const prep = prepareNpmBump({ packageJson, name, version, mode });
  const work = mkdtempSync(join(tmpdir(), 'crane-ovr-work-'));
  mkdirSync(join(work, 'orig'));
  writeFileSync(join(work, 'package.json'), prep.work);
  writeFileSync(join(work, 'package-lock.json'), packageLock);
  writeFileSync(join(work, 'orig', 'package.json'), prep.orig);
  const args = npmHelperArgs({ workDir: '/work', name, version, mode, containerName: 'c', network: egress.INTERNAL_NETWORK, proxyUrl: 'http://p:3128', save: prep.save });
  const script = args[args.indexOf('-c') + 1].replaceAll('/work', work);
  try {
    execFileSync('sh', ['-c', script, 'appcrane-auto-patch', name, version, mode, prep.save], { cwd: work, encoding: 'utf8', stdio: 'pipe' });
  } catch (e) {
    assert.fail(`helper script failed:\n${e.stderr}`);
  }
  const after = { packageJson: prep.finish(readFileSync(join(work, 'package.json'), 'utf8')), packageLock: readFileSync(join(work, 'package-lock.json'), 'utf8') };
  // npm accepts the finished package.json against the new lockfile as is.
  writeFileSync(join(work, 'package.json'), after.packageJson);
  npm(work);
  assert.equal(readFileSync(join(work, 'package-lock.json'), 'utf8'), after.packageLock, 'a plain npm install moved the lockfile');
  return after;
}


const locked = (lock, name) => JSON.parse(lock).packages[`node_modules/${name}`]?.version;

const CASES = [
  {
    what: 'direct dependency with a matching ^ override (the EOVERRIDE repro)',
    pinned: { name: 'r', version: '1.0.0', dependencies: { minimatch: '11.0.9' }, overrides: { minimatch: '11.0.9' } },
    loose: { name: 'r', version: '1.0.0', dependencies: { minimatch: '^11.0.9' }, overrides: { minimatch: '^11.0.9' } },
    name: 'minimatch', from: '11.0.9', to: '11.0.10', mode: 'direct', dep: '^11.0.10', override: '^11.0.10',
  },
  {
    what: 'direct dependency pinned exactly with an exact override',
    pinned: { name: 'r', version: '1.0.0', dependencies: { minimatch: '11.0.9' }, overrides: { minimatch: '11.0.9' } },
    name: 'minimatch', from: '11.0.9', to: '11.0.10', mode: 'direct', dep: '11.0.10', override: '11.0.10',
  },
  {
    what: 'transitive dependency with an exact override does not pin the old version back',
    pinned: { name: 'r', version: '1.0.0', dependencies: { minimatch: '11.0.9' }, overrides: { 'brace-expansion': '5.0.12' } },
    name: 'brace-expansion', from: '5.0.12', to: '5.0.13', mode: 'transitive', dep: undefined, override: '5.0.13',
  },
  {
    what: 'transitive dependency with a ^ override',
    pinned: { name: 'r', version: '1.0.0', dependencies: { minimatch: '11.0.9' }, overrides: { 'brace-expansion': '5.0.12' } },
    loose: { name: 'r', version: '1.0.0', dependencies: { minimatch: '11.0.9' }, overrides: { 'brace-expansion': '^5.0.12' } },
    name: 'brace-expansion', from: '5.0.12', to: '5.0.13', mode: 'transitive', dep: undefined, override: '^5.0.13',
  },
];

function check(c, before, after) {
  assert.equal(locked(after.packageLock, c.name), c.to);
  const pkg = JSON.parse(after.packageJson);
  assert.equal(pkg.dependencies[c.name], c.dep);
  assert.equal(pkg.overrides[c.name], c.override);
  const v = verifyNpmBump({ before, after, name: c.name, fromVersion: c.from, toVersion: c.to, mode: c.mode });
  assert.deepEqual(v.problems, []);
  assert.deepEqual(v.changed, [`node_modules/${c.name}`]);
}

for (const c of CASES) {
  test(`live npm (host): ${c.what}`, { timeout: 120_000 }, () => {
    const before = project(c.pinned, c.loose || c.pinned);
    assert.equal(locked(before.packageLock, c.name), c.from);
    check(c, before, bump(before, c.name, c.to, c.mode));
  });
  // The helper image's npm (10.x) differs from the host's: npm 10 cannot
  // resolve a "$name" override for a package that is not yet a direct dependency.
  test(`live npm (helper container): ${c.what} (AUTO_PATCH_LIVE_DOCKER=1)`, { skip: process.env.AUTO_PATCH_LIVE_DOCKER !== '1', timeout: 300_000 }, async () => {
    const { runNpmBump } = await import('../server/services/autoPatch/npmBump.js');
    const before = project(c.pinned, c.loose || c.pinned);
    check(c, before, await runNpmBump({ ...before, name: c.name, version: c.to, mode: c.mode }));
  });
}
