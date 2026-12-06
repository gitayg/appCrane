import { test } from 'node:test';
import assert from 'node:assert/strict';
import { applyUnifiedDiff } from '../server/services/unifiedDiff.js';

// appcrane_managed_patch applies diffs with this. A generated diff ends with a
// newline; that final empty element is not a hunk line (2026-12-05: every
// hunk of such a diff was refused as "did not match").

const FILE = '{\n  "name": "moorai-server",\n  "version": "0.104.0",\n  "license": "Elastic-2.0",\n  "x": 1\n}\n';
const HUNK = '--- a/package.json\n+++ b/package.json\n@@ -1,4 +1,4 @@\n {\n   "name": "moorai-server",\n-  "version": "0.104.0",\n+  "version": "0.104.2",\n   "license": "Elastic-2.0",';

test('a diff ending with a newline applies', () => {
  const out = applyUnifiedDiff(FILE, `${HUNK}\n`);
  assert.equal(out, FILE.replace('0.104.0', '0.104.2'));
});

test('the same diff without the trailing newline applies too', () => {
  assert.equal(applyUnifiedDiff(FILE, HUNK), FILE.replace('0.104.0', '0.104.2'));
});

test('a real blank context line inside a hunk still counts', () => {
  const file = 'a\n\nb\nc\n';
  const diff = '@@ -1,3 +1,3 @@\n a\n\n-b\n+B\n';
  assert.equal(applyUnifiedDiff(file, diff), 'a\n\nB\nc\n');
});

test('two hunks separated by a blank line apply', () => {
  const file = 'one\ntwo\nthree\nfour\nfive\nsix\n';
  const diff = '@@ -1,2 +1,2 @@\n one\n-two\n+TWO\n\n@@ -5,2 +5,2 @@\n five\n-six\n+SIX\n';
  assert.equal(applyUnifiedDiff(file, diff), 'one\nTWO\nthree\nfour\nfive\nSIX\n');
});

test('a hunk that does not match is still refused', () => {
  assert.throws(() => applyUnifiedDiff(FILE, HUNK.replace('0.104.0", ', '0.999.0", ').replace('-  "version": "0.104.0"', '-  "version": "0.999.0"')), /did not match/);
});
