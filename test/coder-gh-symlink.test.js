import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, symlinkSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// A GitHub release carries a workspace symlink as a symlink (mode 120000). Its
// target is checked twice: from the text alone (no empty/'.' target, no NUL,
// nothing absolute, no '..' segment at all, nothing under .git), and against
// the workspace (no component of the link's directory or of the path it names
// may itself be a symlink, so a released link is never the first hop of a
// chain).

const ROOT = mkdtempSync(join(tmpdir(), 'crane-ghsymlink-'));
process.env.DATA_DIR = ROOT;
process.env.ENCRYPTION_KEY = '7'.repeat(64);
process.env.LOG_LEVEL = 'error';

const { symlinkTargetRefusal } = await import('../server/services/builder/githubRelease.js');
const { symlinkChainRefusal } = await import('../server/services/builder/gitOps.js');

after(() => rmSync(ROOT, { recursive: true, force: true }));

test('a target is refused from its text: empty, ".", NUL, absolute, any "..", .git', () => {
  const refused = [
    ['l', '', /empty/],
    ['l', '.', /empty/],
    ['l', 'a\0b', /NUL/],
    ['l', '/etc/passwd', /absolute/],
    ['l', '../outside', /'\.\.'/],
    ['sub/l', '../a.js', /'\.\.'/],
    ['l', 'src/../a.js', /'\.\.'/],
    ['l', 'src/..', /'\.\.'/],
    ['l', '.git/config', /\.git/],
    ['l', '.GIT/hooks/pre-commit', /\.git/],
    ['l', '.git', /\.git/],
    ['sub/l', '.git', /\.git/],
    ['l', 'vendor/.git/config', /\.git/],
    ['l', './', /root or at itself/],
    ['l', 'l', /root or at itself/],
  ];
  for (const [path, target, why] of refused) {
    const r = symlinkTargetRefusal(path, target);
    assert.ok(r, `${path} -> ${JSON.stringify(target)} was allowed`);
    assert.match(r, why, `${path} -> ${JSON.stringify(target)}: ${r}`);
  }
  for (const [path, target] of [['l', 'src/a.js'], ['l', './src/a.js'], ['docs/l', 'guide.md'], ['l', '.github/workflows/ci.yml'], ['l', 'gitx']]) {
    assert.equal(symlinkTargetRefusal(path, target), null, `${path} -> ${target}`);
  }
});

test('a link is refused when its directory or the path it names goes through a symlink in the workspace', () => {
  const ws = join(ROOT, 'ws');
  mkdirSync(join(ws, 'real', 'deep'), { recursive: true });
  writeFileSync(join(ws, 'real', 'f'), 'f\n');
  writeFileSync(join(ws, 'real', 'deep', 'g'), 'g\n');
  symlinkSync('real', join(ws, 'hop'));
  symlinkSync('/etc', join(ws, 'out'));
  symlinkSync('f', join(ws, 'real', 'f-link'));

  assert.match(symlinkChainRefusal(ws, 'l', 'hop/f'), /"hop", itself a symlink/);
  assert.match(symlinkChainRefusal(ws, 'l', 'hop'), /"hop", itself a symlink/);
  assert.match(symlinkChainRefusal(ws, 'l', 'out/passwd'), /"out", itself a symlink/);
  assert.match(symlinkChainRefusal(ws, 'l', 'real/f-link'), /"real\/f-link", itself a symlink/);
  assert.match(symlinkChainRefusal(ws, 'hop/l', 'f'), /sits under "hop"/);
  assert.match(symlinkChainRefusal(ws, 'real/l', 'deep/../f-link'), /"real\/f-link"/);

  assert.equal(symlinkChainRefusal(ws, 'l', 'real/f'), null);
  assert.equal(symlinkChainRefusal(ws, 'real/l', 'deep/g'), null);
  assert.equal(symlinkChainRefusal(ws, 'l', 'real/deep'), null);
  assert.equal(symlinkChainRefusal(ws, 'l', 'not-yet/there'), null);
  assert.equal(symlinkChainRefusal(ws, 'l', 'real/f/below-a-file'), null);
});
