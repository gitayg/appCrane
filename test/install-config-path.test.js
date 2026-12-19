// install.sh must look for the admin key where `crane init` saves it. It once
// checked ~/.appcrane/config.json for a `.key` field while the CLI writes
// ~/.cloudcrane/config.json with `api_key`, so a fresh install pointed the
// operator at a file that did not exist (cloud.appcrane.dev, 2026-12-19).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { CONFIG_FILE_DISPLAY } from '../cli/config.js';

const install = readFileSync(new URL('../install.sh', import.meta.url), 'utf8');

test('install.sh reads the config file crane init writes', () => {
  const m = install.match(/^CONFIG_FILE="\$RUN_HOME\/([^"]+)"/m);
  assert.ok(m, 'install.sh sets CONFIG_FILE under $RUN_HOME');
  assert.equal('~/' + m[1], CONFIG_FILE_DISPLAY);
});

test('install.sh checks the api_key field crane init saves', () => {
  assert.match(install, /jq -e '\.api_key\b/);
  assert.doesNotMatch(install, /jq -e \.key\b/);
});
