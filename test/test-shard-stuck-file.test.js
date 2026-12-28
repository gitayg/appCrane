// scripts/test-shard.mjs names and stops a test file that never ends; node's own
// --test-timeout does not, and one such file once held a CI job for its full hour.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'fs';
import { join, dirname } from 'path';
import { tmpdir } from 'os';
import { fileURLToPath } from 'url';

const SCRIPT = join(dirname(fileURLToPath(import.meta.url)), '..', 'scripts', 'test-shard.mjs');
const DIR = mkdtempSync(join(tmpdir(), 'crane-shard-'));
after(() => rmSync(DIR, { recursive: true, force: true }));
writeFileSync(join(DIR, 'stuck.test.mjs'), "import { test } from 'node:test'; test('blocked', () => { while (true) {} });\n");
writeFileSync(join(DIR, 'fine.test.mjs'), "import { test } from 'node:test'; test('fine one', () => {});\n");

const run = (files) => {
  const env = { ...process.env, TEST_FILE_LIMIT_SECONDS: '3' };
  delete env.NODE_TEST_CONTEXT;
  return spawnSync(process.execPath, [SCRIPT, '--test-timeout=1000', ...files.map((f) => join(DIR, f))], { env, encoding: 'utf8', timeout: 60_000 });
};

test('a stuck file is named, stopped and fails the run; the other file still passes', () => {
  const r = run(['stuck.test.mjs', 'fine.test.mjs']);
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /STUCK TEST FILE: .*stuck\.test\.mjs still running/);
  assert.doesNotMatch(r.stderr, /STUCK TEST FILE: .*fine\.test\.mjs/);
  assert.match(r.stdout, /fine one/);
});

test('a run with no stuck file exits 0 and says nothing', () => {
  const r = run(['fine.test.mjs']);
  assert.equal(r.status, 0, r.stderr + r.stdout);
  assert.doesNotMatch(r.stderr, /STUCK/);
});
