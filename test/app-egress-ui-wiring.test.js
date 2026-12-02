import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

// Per-app egress enforcement had a route (PUT /api/apps/:slug/egress) and no
// control anywhere in the UI, so an approved egress grant was never applied:
// the app kept a direct route out. The Manage page's Security tab now shows the
// state to owners and app admins and lets a platform admin switch it.

const web = (p) => readFileSync(new URL(`../studio-web/src/${p}`, import.meta.url), 'utf8');
const route = readFileSync(new URL('../server/routes/egress.js', import.meta.url), 'utf8');
const card = web('components/egress/AppEgressCard.tsx');
const tab = web('components/appManage/SecurityTab.tsx');

test('the Security tab renders the app egress card for owners, app admins and platform admins', () => {
  assert.match(tab, /import \{ AppEgressCard \} from '\.\.\/egress\/AppEgressCard'/);
  assert.match(tab, /\(canAdmin \|\| isPlatformAdmin\) && <AppEgressCard slug=\{slug\} isPlatformAdmin=\{isPlatformAdmin\}/);
});

test('the card reads and writes the route the server serves, with the body it validates', () => {
  assert.match(route, /appRouter\.get\('\/:slug\/egress'/);
  assert.match(route, /appRouter\.put\('\/:slug\/egress', requireAuth, requirePlatformAdmin/);
  assert.match(route, /setAppEnforced\(req\.appRow, req\.body\?\.enforced, req\.user\)/);
  assert.match(card, /adminApi\.get<View>\(`\/api\/apps\/\$\{slug\}\/egress`\)/);
  assert.match(card, /adminApi\.put<View>\(`\/api\/apps\/\$\{slug\}\/egress`, \{ enforced \}\)/);
});

test('only a platform admin is offered the switch, and not when the platform already enforces', () => {
  assert.match(card, /\{isPlatformAdmin && !platformWide && \(/);
});

test('the card reads the fields the view returns', () => {
  for (const f of ['platform_mode', 'app_enforced', 'enforced', 'allowed_hosts', 'recent']) {
    assert.match(route + readFileSync(new URL('../server/services/egress/policy.js', import.meta.url), 'utf8'), new RegExp(`\\b${f}\\b`), f);
    assert.match(card, new RegExp(`\\b${f}\\b`), f);
  }
});
