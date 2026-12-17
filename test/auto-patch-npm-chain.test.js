import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'fs';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';

// A fix may move what the fixed package alone requires (its chain), and
// nothing else. The vite-chain fixtures are real npm 11.19 output
// (2026-12-16): a project on vite 8.3.4 with rolldown 1.2.12 locked, then
// `npm install --package-lock-only vite@8.3.7`. vite 8.3.7 requires rolldown
// ~1.2.18, which pins its 16 @rolldown/binding-* packages and
// @oxc-project/types exactly, so 24 entries move besides vite.

const FIX = join(dirname(fileURLToPath(import.meta.url)), 'fixtures', 'auto-patch');
const read = (f) => readFileSync(join(FIX, f), 'utf8');
const { verifyNpmBump } = await import('../server/services/autoPatch/npmBump.js');
const { targetChain, resolveFrom, MAX_CHAIN_MOVES } = await import('../server/services/autoPatch/npmChain.js');
const { vetChain } = await import('../server/services/autoPatch/chainVet.js');

const before = { packageJson: read('vite-chain.before.package.json'), packageLock: read('vite-chain.before.package-lock.json') };
const after = { packageJson: read('vite-chain.after.package.json'), packageLock: read('vite-chain.after.package-lock.json') };
const ARGS = { before, after, name: 'vite', fromVersion: '8.3.4', toVersion: '8.3.7', mode: 'direct' };
const pj = (o) => JSON.stringify(o, null, 2) + '\n';
const edit = (text, fn) => { const o = JSON.parse(text); fn(o); return pj(o); };
const both = (fn) => ({ before: { ...before, packageLock: edit(before.packageLock, fn) }, after: { ...after, packageLock: edit(after.packageLock, fn) } });
const reg = (n, v) => `https://registry.npmjs.org/${n}/-/${n.split('/').pop()}-${v}.tgz`;

test('the real vite 8.3.4 -> 8.3.7 bump is accepted, with rolldown, its bindings and oxc types listed as moved', () => {
  const v = verifyNpmBump(ARGS);
  assert.deepEqual(v.problems, []);
  assert.equal(v.ok, true);
  assert.deepEqual(v.changed, ['node_modules/vite']);
  assert.equal(v.moved.length, 24);
  const by = Object.fromEntries(v.moved.map((m) => [m.name, `${m.from} -> ${m.to}`]));
  assert.equal(by.rolldown, '1.2.12 -> 1.2.19');
  assert.equal(by['@oxc-project/types'], '0.152.0 -> 0.156.0');
  assert.equal(by['@rolldown/binding-darwin-arm64'], '1.2.12 -> 1.2.19');
  assert.equal(by['@rolldown/binding-wasm32-wasi'], 'null -> 1.2.19', 'added entries are listed with no from');
  assert.equal(by.tslib, 'null -> 2.9.1');
  assert.equal(by.picomatch, undefined, 'picomatch did not move');
});

test('chain: picomatch is required by vite and by the root, so it is not in vite\'s chain', () => {
  const { chain } = targetChain(JSON.parse(after.packageLock).packages, 'vite');
  assert.ok(chain.has('node_modules/rolldown'));
  assert.ok(chain.has('node_modules/@rolldown/binding-linux-x64-gnu'));
  assert.ok(!chain.has('node_modules/picomatch'));
});

test('refused: a root dependency outside vite\'s dependencies moved, with the new wording', () => {
  const lock = (v) => (l) => {
    l.packages[''].dependencies['left-pad'] = '^1.0.0';
    l.packages['node_modules/left-pad'] = { version: v, resolved: reg('left-pad', v), license: 'WTFPL' };
  };
  const b = edit(before.packageLock, lock('1.2.0'));
  const a = edit(after.packageLock, lock('1.3.0'));
  const v = verifyNpmBump({ ...ARGS, before: { ...before, packageLock: b }, after: { ...after, packageLock: a } });
  assert.equal(v.ok, false);
  assert.ok(v.problems.includes('node_modules/left-pad changed: outside vite\'s dependencies (also required by (root))'), v.problems.join('\n'));
  assert.ok(!v.problems.some((p) => /unrelated dependency/.test(p)));
});

test('refused: a package vite requires that the root requires too (picomatch) moved', () => {
  const a = edit(after.packageLock, (l) => { l.packages['node_modules/picomatch'].version = '4.0.99'; });
  const v = verifyNpmBump({ ...ARGS, after: { ...after, packageLock: a } });
  assert.equal(v.ok, false);
  assert.ok(v.problems.includes('node_modules/picomatch changed: outside vite\'s dependencies (also required by (root))'), v.problems.join('\n'));
});

test('refused: rolldown is also required by another package, so it and everything under it is outside the chain', () => {
  const s = both((l) => {
    l.packages[''].dependencies['other-tool'] = '^2.0.0';
    l.packages['node_modules/other-tool'] = { version: '2.0.0', resolved: reg('other-tool', '2.0.0'), dependencies: { rolldown: '^1.2.0' } };
  });
  const v = verifyNpmBump({ ...ARGS, ...s });
  assert.equal(v.ok, false);
  assert.ok(v.problems.includes('node_modules/rolldown changed: outside vite\'s dependencies (also required by node_modules/other-tool)'), v.problems.join('\n'));
  assert.ok(v.problems.includes('node_modules/@oxc-project/types changed: outside vite\'s dependencies (also required by node_modules/rolldown)'), v.problems.join('\n'));
});

test('refused: an extraneous entry nothing requires was added', () => {
  const a = edit(after.packageLock, (l) => { l.packages['node_modules/stray'] = { version: '1.0.0', resolved: reg('stray', '1.0.0') }; });
  const v = verifyNpmBump({ ...ARGS, after: { ...after, packageLock: a } });
  assert.ok(v.problems.includes('node_modules/stray was added: outside vite\'s dependencies'), v.problems.join('\n'));
});

test('refused: a chain package resolved from outside the public registry', () => {
  const a = edit(after.packageLock, (l) => { l.packages['node_modules/rolldown'].resolved = 'https://registry.example.invalid/rolldown-1.2.19.tgz'; });
  const v = verifyNpmBump({ ...ARGS, after: { ...after, packageLock: a } });
  assert.ok(v.problems.includes('node_modules/rolldown resolves outside the public registry'), v.problems.join('\n'));
});

// 24 entries move in the real case; extra optional bindings of rolldown make 25 and 26.
const extraBindings = (n) => (l) => {
  for (let i = 0; i < n; i++) {
    const name = `@rolldown/binding-extra-${i}`;
    l.packages['node_modules/rolldown'].optionalDependencies[name] = '1.2.19';
    l.packages[`node_modules/${name}`] = { version: '1.2.19', resolved: reg(name, '1.2.19'), optional: true, dev: true };
  }
};

test(`cap: ${MAX_CHAIN_MOVES} moved chain entries are accepted, ${MAX_CHAIN_MOVES + 1} go to a person`, () => {
  const ok = verifyNpmBump({ ...ARGS, after: { ...after, packageLock: edit(after.packageLock, extraBindings(1)) } });
  assert.deepEqual(ok.problems, []);
  assert.equal(ok.moved.length, 25);
  const over = verifyNpmBump({ ...ARGS, after: { ...after, packageLock: edit(after.packageLock, extraBindings(2)) } });
  assert.equal(over.ok, false);
  assert.deepEqual(over.problems, ['the fix moves 26 of vite\'s dependencies; more than 25 goes to a person']);
});

test('removed: an entry only rolldown required before is dropped and listed; one the root also required is refused', () => {
  const withOld = (rootToo) => (l) => {
    l.packages['node_modules/rolldown'].dependencies['old-helper'] = '^1.0.0';
    if (rootToo) l.packages[''].dependencies['old-helper'] = '^1.0.0';
    l.packages['node_modules/old-helper'] = { version: '1.0.0', resolved: reg('old-helper', '1.0.0'), dev: true };
  };
  const ok = verifyNpmBump({ ...ARGS, before: { ...before, packageLock: edit(before.packageLock, withOld(false)) } });
  assert.deepEqual(ok.problems, []);
  assert.deepEqual(ok.moved.find((m) => m.name === 'old-helper'), { key: 'node_modules/old-helper', name: 'old-helper', from: '1.0.0', to: null });

  const b = edit(before.packageLock, withOld(true));
  const a = edit(after.packageLock, (l) => { l.packages[''].dependencies['old-helper'] = '^1.0.0'; });
  const bad = verifyNpmBump({ ...ARGS, before: { ...before, packageLock: b }, after: { ...after, packageLock: a } });
  assert.ok(bad.problems.includes('node_modules/old-helper was removed: outside vite\'s dependencies (also required by (root))'), bad.problems.join('\n'));
});

test('the rest stays as strict: vite still locked at 8.3.4 somewhere, or package.json beyond its range, is refused', () => {
  const nested = both((l) => {
    l.packages[''].dependencies['old-plugin'] = '^1.0.0';
    l.packages['node_modules/old-plugin'] = { version: '1.0.0', resolved: reg('old-plugin', '1.0.0'), dependencies: { vite: '8.3.4' } };
    l.packages['node_modules/old-plugin/node_modules/vite'] = { version: '8.3.4', resolved: reg('vite', '8.3.4') };
  });
  assert.ok(verifyNpmBump({ ...ARGS, ...nested }).problems.includes('vite@8.3.4 is still in the lockfile'));
  const pkg = { ...after, packageJson: edit(after.packageJson, (p) => { p.dependencies.picomatch = '^4.0.7'; }) };
  assert.ok(verifyNpmBump({ ...ARGS, after: pkg }).problems.includes('package.json changed beyond the range of vite'));
});

test('lockfile v2: the legacy dependencies tree may move only where the chain moved', () => {
  const legacy = (l) => {
    l.lockfileVersion = 2;
    l.dependencies = {};
    for (const [k, e] of Object.entries(l.packages)) if (k.startsWith('node_modules/') && !k.slice(13).includes('node_modules/')) l.dependencies[k.slice(13)] = { version: e.version, dev: e.dev };
  };
  const b = edit(before.packageLock, legacy);
  const a = edit(after.packageLock, legacy);
  assert.deepEqual(verifyNpmBump({ ...ARGS, before: { ...before, packageLock: b }, after: { ...after, packageLock: a } }).problems, []);
  const a2 = edit(a, (l) => { l.dependencies.picomatch.version = '4.0.99'; });
  assert.ok(verifyNpmBump({ ...ARGS, before: { ...before, packageLock: b }, after: { ...after, packageLock: a2 } }).problems.includes('picomatch changed'));
});

// A workspace: member packages/a declares vite; packages/b is another member.
function workspaceCase(bRequiresRolldown) {
  const toWs = (lockText, viteRange) => edit(lockText, (l) => {
    l.packages[''] = { name: 'client', version: '1.0.0', workspaces: ['packages/*'], dependencies: { picomatch: '^4.0.2' } };
    l.packages['node_modules/a'] = { resolved: 'packages/a', link: true };
    l.packages['node_modules/b'] = { resolved: 'packages/b', link: true };
    l.packages['packages/a'] = { name: 'a', version: '1.0.0', devDependencies: { vite: viteRange } };
    l.packages['packages/b'] = { name: 'b', version: '1.0.0', ...(bRequiresRolldown ? { dependencies: { rolldown: '^1.2.0' } } : {}) };
  });
  const root = pj({ name: 'client', version: '1.0.0', private: true, workspaces: ['packages/*'], dependencies: { picomatch: '^4.0.2' } });
  const aPkg = (r) => pj({ name: 'a', version: '1.0.0', devDependencies: { vite: r } });
  const bPkg = pj({ name: 'b', version: '1.0.0', ...(bRequiresRolldown ? { dependencies: { rolldown: '^1.2.0' } } : {}) });
  const workspace = { members: [{ rel: 'packages/a', path: 'packages/a/package.json', text: aPkg('^8.3.4') }, { rel: 'packages/b', path: 'packages/b/package.json', text: bPkg }], declarers: ['packages/a'] };
  return {
    ...ARGS, workspace,
    before: { packageJson: root, packageLock: toWs(before.packageLock, '^8.3.4') },
    after: { packageJson: root, packageLock: toWs(after.packageLock, '^8.3.7'), members: { 'packages/a': aPkg('^8.3.7'), 'packages/b': bPkg } },
  };
}

test('workspace: the declaring member\'s vite bump moves vite\'s chain in the root lock and is accepted', () => {
  const v = verifyNpmBump(workspaceCase(false));
  assert.deepEqual(v.problems, []);
  assert.equal(v.moved.length, 24);
});

test('workspace: another member requires rolldown too, so the chain may not move', () => {
  const v = verifyNpmBump(workspaceCase(true));
  assert.equal(v.ok, false);
  assert.ok(v.problems.includes('node_modules/rolldown changed: outside vite\'s dependencies (also required by packages/b)'), v.problems.join('\n'));
});

test('transitive mode: a chain under a transitive target counts the same way', () => {
  // vite reached only through a root dependency "kit": the root package.json does not change.
  const viaKit = (lockText, viteRange) => edit(lockText, (l) => {
    l.packages[''] = { name: 'client', version: '1.0.0', dependencies: { picomatch: '^4.0.2', kit: '^1.0.0' } };
    l.packages['node_modules/kit'] = { version: '1.0.0', resolved: reg('kit', '1.0.0'), dependencies: { vite: viteRange } };
  });
  const pkg = pj({ name: 'client', version: '1.0.0', private: true, dependencies: { picomatch: '^4.0.2', kit: '^1.0.0' } });
  const v = verifyNpmBump({
    ...ARGS, mode: 'transitive',
    before: { packageJson: pkg, packageLock: viaKit(before.packageLock, '^8.3.4') },
    after: { packageJson: pkg, packageLock: viaKit(after.packageLock, '^8.3.4') },
  });
  assert.deepEqual(v.problems, []);
  assert.equal(v.moved.length, 24);
});

test('resolveFrom: nested copy first, then each parent folder, never inside a bare node_modules', () => {
  const p = { 'node_modules/a': {}, 'node_modules/a/node_modules/b': {}, 'node_modules/b': {}, 'node_modules/c': {}, 'packages/w': {}, 'node_modules/w': { link: true, resolved: 'packages/w' } };
  assert.equal(resolveFrom(p, 'node_modules/a', 'b'), 'node_modules/a/node_modules/b');
  assert.equal(resolveFrom(p, 'node_modules/a/node_modules/b', 'c'), 'node_modules/c');
  assert.equal(resolveFrom(p, 'packages/w', 'b'), 'node_modules/b');
  assert.equal(resolveFrom(p, '', 'w'), 'packages/w', 'a workspace link resolves to its folder');
  assert.equal(resolveFrom(p, 'node_modules/a', 'zzz'), null);
});

// ---- vetChain: each moved version passes the fixed version's checks ----------

const H = 3600_000;
const NOW = Date.parse('2026-12-16T12:00:00Z');
const MOVED = [
  { name: 'rolldown', from: '1.2.12', to: '1.2.19' },
  { name: '@oxc-project/types', from: '0.152.0', to: '0.156.0' },
  { name: 'old-helper', from: '1.0.0', to: null },
];
const vet = (o = {}) => vetChain({
  target: 'vite@8.3.7', moved: MOVED, cooldownMs: 24 * H, now: NOW,
  queryOsv: async (pkgs) => { o.asked = pkgs; return o.osv || { ok: true, findings: [] }; },
  versionInfo: async (name, version) => {
    (o.info ||= []).push(`${name}@${version}`);
    if (o.throwFor === name) throw o.error;
    return { published: new Date(NOW - (o.ago?.[name] ?? 48) * H) };
  },
});

test('vetChain: every added or changed version is asked about once, removed ones are not; all clear passes', async () => {
  const o = {};
  assert.deepEqual(await vet(o), { ok: true });
  assert.deepEqual(o.asked, [{ name: 'rolldown', version: '1.2.19' }, { name: '@oxc-project/types', version: '0.156.0' }]);
  assert.deepEqual(o.info, ['rolldown@1.2.19', '@oxc-project/types@0.156.0']);
});

test('vetChain: a moved version inside the cooldown defers until it is past it, naming it', async () => {
  const r = await vet({ ago: { rolldown: 3 } });
  assert.equal(r.ok, false);
  assert.equal(r.kind, 'defer');
  assert.equal(r.retryAfterMs, 21 * H);
  assert.match(r.reason, /^the fix of vite@8\.3\.7 also moves rolldown@1\.2\.19 \(published 2026-12-16T09:00:00\.000Z\), inside the policy's 24h cooldown, so it is applied after 2026-12-17T09:00:00\.000Z\.$/);
});

test('vetChain: a moved version with an advisory of its own goes to a person, naming it', async () => {
  const r = await vet({ osv: { ok: true, findings: [{ name: '@oxc-project/types', version: '0.156.0', ids: ['GHSA-OXC1'] }, { name: 'rolldown', version: '1.2.12', ids: ['GHSA-OLD'] }] } });
  assert.equal(r.ok, false);
  assert.equal(r.kind, 'person');
  assert.equal(r.reason, 'the fix of vite@8.3.7 also moves @oxc-project/types@0.156.0, which has advisories of its own (GHSA-OXC1); a person must apply this fix.');
});

test('vetChain: OSV unreachable or the registry silent defers; a version not on the registry goes to a person', async () => {
  assert.equal((await vet({ osv: { ok: false, findings: [] } })).kind, 'defer');
  const silent = await vet({ throwFor: 'rolldown', error: new Error('HTTP 503') });
  assert.equal(silent.kind, 'defer');
  const gone = Object.assign(new Error('rolldown@1.2.19 is not on the npm registry (unpublished?)'), { notPublished: true });
  const r = await vet({ throwFor: 'rolldown', error: gone });
  assert.equal(r.kind, 'person');
  assert.match(r.reason, /rolldown@1\.2\.19/);
});
