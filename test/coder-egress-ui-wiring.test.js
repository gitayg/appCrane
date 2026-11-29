import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

// Settings > Coder outbound access (CoderEgressCard): the dashboard door to
// /api/egress/coder and /api/egress/coder/log. tsc cannot check that the card
// sends the field the route reads, offers exactly the server's modes, reads
// the log's shape, or goes through adminApi (which answers a step-up refusal
// with the step-up dialog).

const read = (p) => readFileSync(fileURLToPath(new URL(p, import.meta.url)), 'utf8');
const card = read('../studio-web/src/components/egress/CoderEgressCard.tsx');
const settings = read('../studio-web/src/pages/Settings.tsx');
const route = read('../server/routes/egress.js');
const policy = read('../server/services/egress/helperPolicy.js');

test('the Settings page renders the card next to the container runtime card', () => {
  assert.match(settings, /import \{ CoderEgressCard \} from '\.\.\/components\/egress\/CoderEgressCard'/);
  assert.match(settings, /<ContainerRuntimeCard \/>\n\s*<CoderEgressCard \/>/);
});

test('reads the log, saves through adminApi with the field the route reads', () => {
  assert.match(card, /adminApi\.get<Log>\('\/api\/egress\/coder\/log'\)/);
  assert.match(card, /adminApi\.put<View>\('\/api\/egress\/coder', \{ mode: choice \}\)/);
  assert.match(route, /adminRouter\.put\('\/coder', requireAuth, requirePlatformAdmin, requireStepUp\('security_settings'\), \(req, res\) => \{\n\s+setCoderEgressMode\(req\.body\?\.mode, req\.user\)/);
  assert.match(route, /adminRouter\.get\('\/coder\/log', requireAuth, requirePlatformAdmin,/);
});

test('offers exactly the server\'s modes', () => {
  const server = JSON.parse(policy.match(/export const CODER_MODES = (\[[^\]]*\])/)[1].replace(/'/g, '"'));
  const ui = [...card.match(/const LABELS: Record<Mode, string> = \{([^}]*)\}/)[1].matchAll(/^\s*(\w+):/gm)].map((m) => m[1]);
  assert.deepEqual(ui, server);
  assert.match(card, /type Mode = 'off' \| 'observe' \| 'enforce'/);
});

test('reads the fields the log route returns', () => {
  for (const f of ['groups', 'destinations', 'allowed', 'refused', 'retention_days', 'max_rows', 'allowlist', 'takes_effect', 'proxy_checks', 'reachable', 'network']) {
    assert.match(card, new RegExp(`\\b${f}\\b`), `card no longer reads ${f}`);
  }
  assert.match(route, /groups\[key\] \|\|= \{ kind: r\.kind, app: r\.app \|\| null, allowed: 0, refused: 0, destinations: \[\] \}/);
  assert.match(route, /res\.json\(\{ \.\.\.coderView\(\), groups: Object\.values\(groups\), rows: rows\.length \}\)/);
  assert.match(route, /const coderView = \(\) => \(\{ \.\.\.coderEgressView\(\), proxy_checks: proxyProbeStatus\(\) \}\)/);
  assert.match(card, /view\.proxy_checks\.filter\(c => !c\.reachable\)/);
  for (const f of ['allowlist', 'retention_days', 'max_rows', 'takes_effect']) assert.match(policy, new RegExp(`\\b${f}:`));
});
