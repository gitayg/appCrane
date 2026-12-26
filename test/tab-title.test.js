import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const read = (p) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

test('the dashboard tab is titled "<host> - AppCrane", or with the customer\'s own name', () => {
  assert.match(read('studio-web/src/lib/branding.ts'), /document\.title = `\$\{window\.location\.hostname\} - \$\{b\.name \|\| 'AppCrane'\}`/);
  assert.match(read('studio-web/src/main.tsx'), /^startBranding\(\)/m, 'set before the first render');
});
