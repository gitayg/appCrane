import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, symlinkSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { validateDistConsistency } from '../server/services/distValidator.js';
import { builtDirsIn } from '../server/services/servedOutputScan.js';

// A release tree is the app's repository, and git checks committed links out
// as links. A dist/index.html linked to a host file had its references echoed
// into the deploy log, and a linked client/ made the served-output scan read a
// host directory.

const ROOT = mkdtempSync(join(tmpdir(), 'release-links-'));
test.after(() => rmSync(ROOT, { recursive: true, force: true }));

function tree(name) {
  const rel = join(ROOT, name, 'release');
  const host = join(ROOT, name, 'host');
  mkdirSync(rel, { recursive: true });
  mkdirSync(host, { recursive: true });
  return { rel, host };
}

test('a linked dist/index.html is not read', () => {
  const { rel, host } = tree('index');
  writeFileSync(join(host, 'secret.html'), '<script src="HOST-ONLY-SECRET"></script>');
  mkdirSync(join(rel, 'dist'));
  symlinkSync(join(host, 'secret.html'), join(rel, 'dist', 'index.html'));
  const r = validateDistConsistency(rel);
  assert.equal(JSON.stringify(r).includes('HOST-ONLY-SECRET'), false);
  assert.equal(r.valid, true);
});

test('a dist reached through a linked parent is not read', () => {
  const { rel, host } = tree('parent');
  mkdirSync(join(host, 'dist'));
  writeFileSync(join(host, 'dist', 'index.html'), '<script src="HOST-ONLY-SECRET"></script>');
  symlinkSync(host, join(rel, 'client'));
  const r = validateDistConsistency(rel);
  assert.equal(JSON.stringify(r).includes('HOST-ONLY-SECRET'), false);
});

test('a reference outside dist/ or through a link is an error, a real asset is fine', () => {
  const { rel, host } = tree('refs');
  writeFileSync(join(host, 'x.js'), '');
  mkdirSync(join(rel, 'dist', 'assets'), { recursive: true });
  writeFileSync(join(rel, 'dist', 'assets', 'ok.js'), '');
  symlinkSync(join(host, 'x.js'), join(rel, 'dist', 'assets', 'linked.js'));
  writeFileSync(join(rel, 'dist', 'index.html'),
    '<script src="/assets/ok.js"></script><script src="../../host/x.js"></script><script src="/assets/linked.js"></script>');
  const r = validateDistConsistency(rel);
  assert.equal(r.errors.some((e) => e.includes('"/assets/ok.js"')), false);
  assert.ok(r.errors.some((e) => e.includes('"../../host/x.js"') && e.includes('outside dist/')));
  assert.ok(r.errors.some((e) => e.includes('"/assets/linked.js"')));
});

test('builtDirsIn skips a built dir reached through a linked parent, keeps a real one', () => {
  const { rel, host } = tree('built');
  mkdirSync(join(host, 'dist'));
  symlinkSync(host, join(rel, 'client'));
  mkdirSync(join(rel, 'dist'));
  const dirs = builtDirsIn(rel);
  assert.ok(dirs.includes(join(rel, 'dist')));
  assert.equal(dirs.some((d) => d.startsWith(join(rel, 'client'))), false);
});
