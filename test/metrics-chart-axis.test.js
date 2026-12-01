import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';

// The 24h chart's time axis started at 0 (1970), so a day of samples sat in the
// last pixel; and memory was stored in bytes under mem_mb, so the axis read
// "509817651MB" clipped to "17651MB". Both copies of the chart share one component.

const chart = readFileSync(new URL('../studio-web/src/components/appManage/MetricsChart.tsx', import.meta.url), 'utf8');
const apps = readFileSync(new URL('../studio-web/src/pages/Applications.tsx', import.meta.url), 'utf8');

test('the time axis spans the samples, not 1970 to now', () => {
  assert.doesNotMatch(chart, /Math\.min\(\.\.\.xs, 0\)/);
  assert.match(chart, /const minX = Math\.min\(\.\.\.xs\)/);
});

test('the apps list dialog uses the same chart, not its own copy', () => {
  assert.doesNotMatch(apps, /function ResourceChart\(/);
  assert.match(apps, /import \{ ResourceChart, type Series \} from '\.\.\/components\/appManage\/MetricsChart'/);
});

test('rows already stored in bytes are converted to MB once', () => {
  const f = new URL('../server/migrations/323-metrics-mem-mb.sql', import.meta.url);
  assert.ok(existsSync(f));
  assert.match(readFileSync(f, 'utf8'), /UPDATE metrics_history SET mem_mb = ROUND\(mem_mb \/ 1048576\.0, 1\)/);
});
