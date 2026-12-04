import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'child_process';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, symlinkSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// workspaceMatch.js against npm itself. Each case builds a real tree, asks npm
// for its workspace members (`npm install --package-lock-only --offline`: the
// lockfile lists every member as a non-node_modules key; nothing is fetched,
// no package has a dependency) and compares that with workspaceMember for
// every folder. Skipped when npm is not on PATH.

const { workspaceMember, workspacePatterns } = await import('../server/services/autoPatch/workspaceMatch.js');

let npmOk = false;
try { execFileSync('npm', ['--version'], { stdio: 'ignore' }); npmOk = true; } catch { npmOk = false; }

// [name, workspaces, folders with a package.json, folders without one, symlinks [link, target]]
const CASES = [
  ['literal', ['client'], ['client', 'server'], [], []],
  ['star', ['packages/*'], ['packages/a', 'packages/b/c', 'client'], [], []],
  ['star partial', ['packages/a*'], ['packages/ab', 'packages/ba'], [], []],
  ['globstar', ['packages/**'], ['packages', 'packages/a', 'packages/b/c', 'client'], [], []],
  ['nested star', ['apps/*/ui'], ['apps/web/ui', 'apps/web', 'apps/web/ui/x'], [], []],
  ['trailing slash', ['client/'], ['client', 'client/sub'], [], []],
  ['dot-slash prefix', ['./client'], ['client', 'server'], [], []],
  ['trailing /**', ['apps/**'], ['apps', 'apps/x', 'apps/x/y', 'tools'], [], []],
  ['middle **', ['a/**/c'], ['a/c', 'a/b/c', 'a/b/d'], [], []],
  ['root **', ['**'], ['a', 'a/b'], [], []],
  ['dot-folder under star', ['packages/*'], ['packages/.hidden', 'packages/vis'], [], []],
  ['dot-folder under globstar', ['**'], ['.hidden', 'vis', 'vis/.inner'], [], []],
  ['member without package.json', ['packages/*'], ['packages/a'], ['packages/nopkg'], []],
  ['symlinked folder', ['packages/*'], ['packages/a', 'elsewhere'], [], [['packages/link', '../elsewhere']]],
  ['{ packages } form', { packages: ['packages/*'] }, ['packages/a', 'client'], [], []],
  ['two patterns', ['client', 'packages/*'], ['client', 'packages/a', 'server'], [], []],
  ['negation', ['packages/*', '!packages/b'], ['packages/a', 'packages/b'], [], []],
  ['braces', ['{apps,libs}/*'], ['apps/a', 'libs/b', 'tools/c'], [], []],
];

function npmMembers(root) {
  execFileSync('npm', ['install', '--package-lock-only', '--offline', '--ignore-scripts', '--no-audit', '--no-fund'], { cwd: root, stdio: 'pipe' });
  const lock = JSON.parse(readFileSync(join(root, 'package-lock.json'), 'utf8'));
  return new Set(Object.keys(lock.packages).filter((k) => k && !k.startsWith('node_modules/') && !k.includes('/node_modules/')));
}

test('workspaceMember agrees with npm on every folder, or refuses', { skip: !npmOk && 'npm not on PATH', timeout: 300_000 }, () => {
  const rows = [];
  for (const [name, workspaces, withPkg, withoutPkg, links] of CASES) {
    const root = mkdtempSync(join(tmpdir(), 'ws-npm-'));
    writeFileSync(join(root, 'package.json'), JSON.stringify({ name: 'root', version: '1.0.0', workspaces }));
    for (const d of withPkg) { mkdirSync(join(root, d), { recursive: true }); writeFileSync(join(root, d, 'package.json'), JSON.stringify({ name: `p-${d.replace(/[/.]/g, '-')}`, version: '1.0.0' })); }
    for (const d of withoutPkg) { mkdirSync(join(root, d), { recursive: true }); writeFileSync(join(root, d, 'index.js'), ''); }
    for (const [link, target] of links) symlinkSync(target, join(root, link));
    let members;
    try { members = npmMembers(root); } catch (e) { members = `npm error: ${String(e.stderr || e.message).trim().split('\n').pop()}`; }
    const patterns = workspacePatterns(workspaces);
    for (const folder of [...withPkg, ...withoutPkg, ...links.map(([l]) => l)]) {
      const npm = typeof members === 'string' ? members : members.has(folder) ? 'member' : 'not a member';
      const m = workspaceMember(patterns, folder);
      const ours = m.unsupported ? 'refuse (unsupported)' : m.member ? 'member' : 'not a member';
      // A folder without a package.json, or reached through a symlink, is never
      // offered to the matcher: auto-patch refuses the first, and its walk
      // (git ls-tree, like readdir) never descends into the second.
      const offered = withPkg.includes(folder);
      const ok = !offered || ours === npm || ours.startsWith('refuse');
      rows.push({ name, workspaces: JSON.stringify(workspaces), folder, npm, ours, offered, ok });
    }
  }
  console.log(rows.map((r) => `${r.name.padEnd(28)} ${r.workspaces.padEnd(34)} ${r.folder.padEnd(16)} npm=${r.npm.padEnd(14)} ours=${r.ours}${r.offered ? '' : '  (never offered)'}${r.ok ? '' : '   <-- DISAGREES'}`).join('\n'));
  assert.deepEqual(rows.filter((r) => !r.ok).map((r) => `${r.name}: ${r.folder}`), []);
});
