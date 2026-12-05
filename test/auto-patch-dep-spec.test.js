import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'child_process';
import { realpathSync, existsSync } from 'fs';
import { createRequire } from 'module';
import { resolve } from 'path';

// classifySpec against npm's own classifier, npm-package-arg, loaded from the
// npm on this machine (it ships inside npm; AppCrane does not depend on it).
// The rule: whatever npm would not fetch from the registry, classifySpec must
// not call 'registry'. Skipped when no npm is on PATH.

const { classifySpec } = await import('../server/services/autoPatch/depSpec.js');

function loadNpa() {
  try {
    const cli = realpathSync(execFileSync('which', ['npm']).toString().trim());
    const dir = resolve(cli, '..', '..', 'node_modules', 'npm-package-arg');
    return existsSync(dir) ? createRequire(import.meta.url)(dir) : null;
  } catch { return null; }
}
const npa = loadNpa();

const SPECS = [
  '', '*', 'latest', 'next', 'beta-2', '1.2.3', 'v1.2.3', '^1.2.3', '~1.2.3', '~', '>=1.0.0 <2', '1.x || >=2.5.0', '1.2.3 - 2.3.4', '1.2.3-rc.1', '1.2.3+build.5', 'x', 'X',
  'npm:lodash@^4.17.21', 'npm:@scope/pkg@1.0.0', 'npm:lodash', 'npm:lodash@github:a/b', 'npm:lodash@x.tgz', 'npm:lodash@a/b', 'npm:lodash@latest',
  'user/repo', 'user/repo#v1.0.0', 'github:user/repo', 'gitlab:user/repo', 'bitbucket:user/repo', 'gist:abc123',
  'git://github.com/a/b.git', 'git+ssh://git@github.com/a/b.git', 'git+https://github.com/a/b.git#semver:^1', 'git+file:///tmp/repo', 'git@github.com:a/b.git',
  'https://example.com/pkg.tgz', 'http://example.com/pkg.tar.gz', 'https://example.com/pkg',
  'file:../shared', 'file:vendor/x.tgz', '../shared', './shared', '/abs/path', '~/x', 'link:../x', 'vendor/x.tgz', 'x.tgz', 'x.tar',
  '#abc', 'x@1', 'a b', 'tag%', '>= 1.2.3', '1.2.3 2', '^1 || ^2', '<1.0.0-0', 'latest next', '1.2', '=1.2.3', '1.2.3.4', 'workspace:*', 'portal:../x', 'C:\\x',
];

const npmVerdict = (spec) => {
  let r;
  try { r = npa.resolve('pkg', spec); } catch (e) { return `error (${e.code})`; }
  if (['range', 'version', 'tag'].includes(r.type)) return 'registry';
  if (r.type === 'alias') return ['range', 'version', 'tag'].includes(r.subSpec?.type) ? 'registry' : `alias of ${r.subSpec?.type}`;
  if (r.type === 'directory' || r.type === 'file') return 'local';
  return 'remote';
};

test('classifySpec never calls registry what npm-package-arg would not fetch from the registry', { skip: !npa && 'npm-package-arg not found next to npm' }, () => {
  const rows = SPECS.map((s) => ({ spec: s, npm: npmVerdict(s), ours: classifySpec(s) }));
  console.log(rows.map((r) => `${JSON.stringify(r.spec).padEnd(44)} npm=${r.npm.padEnd(26)} ours=${r.ours}${(r.npm === 'registry') !== (r.ours === 'registry') ? '   <-- differs' : ''}`).join('\n'));
  for (const r of rows) {
    if (r.npm !== 'registry') assert.notEqual(r.ours, 'registry', `${JSON.stringify(r.spec)}: npm says ${r.npm}`);
    else assert.equal(r.ours, 'registry', `${JSON.stringify(r.spec)}: npm fetches it from the registry, so refusing it would be needless`);
  }
});

test('classifySpec: the fixed table, without npm', () => {
  for (const s of ['^1.2.3', 'latest', '*', '', '1.x || >=2.5.0', 'npm:lodash@^4']) assert.equal(classifySpec(s), 'registry', s);
  for (const s of ['user/repo', 'github:a/b', 'git+ssh://git@x/y.git', 'https://x/y.tgz', 'abc#def', 'x@1', 'npm:lodash@github:a/b']) assert.equal(classifySpec(s), 'remote', s);
  for (const s of ['file:../a', '../a', './a', '/a', 'link:../a', '~/a', 'x.tgz']) assert.equal(classifySpec(s), 'local', s);
});
