import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'fs';
import { spawnSync } from 'child_process';
import { fileURLToPath } from 'url';
import { nodeProblem } from '../scripts/lib/node-check.mjs';

const read = (p) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

test('Node 24 with a loadable better-sqlite3 passes', () => {
  assert.equal(nodeProblem({ required: '24', version: '24.22.3' }), null);
  assert.equal(nodeProblem({ required: '24', version: 'v24.0.0', loadError: undefined }), null);
});

test('another major is refused in one line naming the fix', () => {
  const p = nodeProblem({ required: '24', version: '26.1.0' });
  assert.equal(p, 'AppCrane tests need Node 24 (found v26.1.0): run `nvm use` or PATH=/usr/local/bin:$PATH');
  assert.ok(nodeProblem({ required: '24', version: '22.23.5' }));
  assert.ok(nodeProblem({ required: '24', version: '240.0.0' }));
});

test('a NODE_MODULE_VERSION mismatch on Node 24 is refused with the rebuild fix', () => {
  const err = 'The module better_sqlite3.node was compiled against a different Node.js version using NODE_MODULE_VERSION 127. This version of Node.js requires NODE_MODULE_VERSION 137.';
  const p = nodeProblem({ required: '24', version: '24.22.3', loadError: err });
  assert.match(p, /npm rebuild better-sqlite3/);
  assert.doesNotMatch(p, /\n/);
});

test('the pretest check exits 0 silently under the current Node', () => {
  const out = spawnSync(process.execPath, [fileURLToPath(new URL('../scripts/check-node-version.mjs', import.meta.url))], { encoding: 'utf8' });
  assert.equal(out.status, 0, out.stderr);
  assert.equal(out.stdout + out.stderr, '');
});

test('.nvmrc, engines, the lockfile and npm pretest agree on Node 24', () => {
  assert.equal(read('.nvmrc').trim(), '24');
  const pkg = JSON.parse(read('package.json'));
  assert.equal(pkg.engines.node, '>=24 <25');
  assert.equal(JSON.parse(read('package-lock.json')).packages[''].engines.node, pkg.engines.node);
  assert.equal(pkg.scripts.pretest, 'node scripts/check-node-version.mjs');
});
