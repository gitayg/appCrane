import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'fs';
import { opensIn } from '../studio-web/src/components/appViewer/envLive.ts';

// The Applications page listed an app by its NEWEST deploy, so the app vanished
// while a deploy ran and after a failed one, although the release before it
// still answered. It now reads the server's `live`.
const env = (live, status) => ({ live, deploy: { status } });

test('an app stays listed while a deploy runs and after one fails', () => {
  for (const status of ['pending', 'building', 'deploying', 'failed']) {
    assert.equal(opensIn({ production: env(false, undefined), sandbox: env(true, status) }), 'sandbox', status);
    assert.equal(opensIn({ production: env(true, status), sandbox: env(true, 'live') }), 'production', `${status}: production still runs, so it opens production`);
    assert.equal(opensIn({ production: env(false, status), sandbox: env(false, status) }), null, `${status}: nothing runs yet`);
  }
});

test('a hidden sandbox is never what a tile opens, and an older server still works', () => {
  assert.equal(opensIn({ sandbox: env(true, 'live'), sandbox_visible: false }), null);
  assert.equal(opensIn({ production: { deploy: { status: 'live' } } }), 'production');
  assert.equal(opensIn({ production: { deploy: null }, sandbox: undefined }), null);
});

test('the page uses that rule, and says so when the list cannot load', () => {
  const src = readFileSync(new URL('../studio-web/src/components/AppPicker.tsx', import.meta.url), 'utf8');
  assert.doesNotMatch(src, /deploy\?\.status/);
  assert.doesNotMatch(src, /catch\(\(\) => \{[^}]*setApps\(\[\]\)/, 'a failed load is not an empty list');
  assert.match(src, /Could not load your apps/);
});
