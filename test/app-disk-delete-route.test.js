import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const read = (p) => readFileSync(fileURLToPath(new URL(p, import.meta.url)), 'utf8');

test('the REST delete tells the caller which envs lost their disk image', () => {
  const route = read('../server/routes/apps.js');
  assert.match(route, /disk_lost: diskLost \} = await deleteApp\(req\.appRow\)/);
  assert.match(route, /\.\.\.\(diskLost\?\.length && \{ disk_lost: diskLost \}\)/);
});

test('release copies the whole image back, so it gets the long helper timeout', () => {
  const helper = read('../server/services/appDisk/helper.js');
  assert.match(helper, /const LONG = new Set\(\[[^\]]*'release'[^\]]*\]\)/);
});
