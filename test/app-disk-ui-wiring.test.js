import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

// Per-app disk limits in the dashboard: the Resources tab card and the
// platform card on Settings > Job Health. tsc cannot check that they call the
// routes server/routes/appDisk.js serves, send the bodies it reads, or that
// convert and old-copy go through the step-up fetch.

const read = (p) => readFileSync(fileURLToPath(new URL(p, import.meta.url)), 'utf8');
const card = read('../studio-web/src/components/appManage/DiskCard.tsx');
const tab = read('../studio-web/src/components/appManage/ResourcesTab.tsx');
const platform = read('../studio-web/src/components/AppDisksCard.tsx');
const settings = read('../studio-web/src/pages/Settings.tsx');
const route = read('../server/routes/appDisk.js');
const ops = read('../server/services/appDisk/operations.js');
const index = read('../server/index.js');
const spec = read('../server/routes/protectedSettings.js');

// The cards' pure helpers, run for real: transpiled with the dashboard's own
// TypeScript, imports dropped (the helpers use none of them).
const ts = createRequire(new URL('../studio-web/package.json', import.meta.url))('typescript');
async function helpersOf(src) {
  const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX } }).outputText
    .replace(/^import [^\n]*\n/gm, '');
  return import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`);
}
const diskCard = await helpersOf(card);
const appDisks = await helpersOf(platform);

test('the Resources tab renders the disk card with the platform-admin flag', () => {
  assert.match(tab, /import \{ DiskCard \} from '\.\/DiskCard'/);
  assert.match(tab, /<DiskCard slug=\{slug\} isPlatformAdmin=\{isPlatformAdmin\} reload=\{ctx\.reload\} onMsg=\{ctx\.onMsg\} \/>/);
});

test('the card reads both envs from the EnvView shape and saves only changed fields per env', () => {
  assert.match(card, /const base = `\/api\/apps\/\$\{encodeURIComponent\(slug\)\}\/disk`/);
  assert.match(card, /adminApi\.get<DiskView>\(base\)/);
  assert.match(card, /const d = view\.envs\?\.\[env\]/);
  assert.match(card, /adminApi\.put\(`\$\{base\}\/\$\{env\}`, change\)/);
  assert.match(card, /<LimitsEditor d=\{d\} defaults=\{view\.defaults\}/);
  assert.match(card, /placeholder=\{`default \$\{defaults\[f\]\} MB`\}/);
  assert.match(card, /value=\{v\[f\]\}/);
  assert.match(card, /const o = d\.overrides/);
  assert.match(card, /soft=\{l\.soft_mb \* MB\} hard=\{l\.hard_mb \* MB\}/);
  assert.match(card, /soft=\{l\.layer_soft_mb \* MB\} hard=\{l\.layer_hard_mb \* MB\}/);
  assert.match(card, /const problem = limitsProblem\(change, d\.limits, view!\.defaults, d\.state === 'active' \? d\.image_mb \?\? d\.limits\.hard_mb : null\)\n\s*if \(problem\) return onMsg/);
});

test('changedLimits sends only the edited fields, and an emptied field as null', () => {
  const overrides = { soft_mb: null, hard_mb: 4096, layer_soft_mb: null, layer_hard_mb: null };
  const draft = { soft_mb: '', hard_mb: '4096', layer_soft_mb: '', layer_hard_mb: '' };
  assert.deepEqual({ ...diskCard.changedLimits(overrides, draft) }, {});
  assert.deepEqual({ ...diskCard.changedLimits(overrides, { ...draft, soft_mb: '1000' }) }, { soft_mb: 1000 });
  assert.deepEqual({ ...diskCard.changedLimits(overrides, { ...draft, hard_mb: ' ' }) }, { hard_mb: null });
});

test('limitsProblem checks soft < hard on the effective values after the change', () => {
  const limits = { soft_mb: 2048, hard_mb: 5120, layer_soft_mb: 2048, layer_hard_mb: 8192 };
  const defaults = { soft_mb: 2048, hard_mb: 5120, layer_soft_mb: 2048, layer_hard_mb: 8192 };
  assert.equal(diskCard.limitsProblem({ soft_mb: 1000 }, limits, defaults), null);
  assert.match(diskCard.limitsProblem({ soft_mb: 6000 }, limits, defaults), /disk soft limit must be below/);
  assert.match(diskCard.limitsProblem({ soft_mb: 5120 }, limits, defaults), /disk soft limit must be below/);
  assert.match(diskCard.limitsProblem({ layer_soft_mb: 8192 }, limits, defaults), /layer soft limit must be below/);
  assert.match(diskCard.limitsProblem({ hard_mb: 1000 }, limits, defaults), /disk soft limit must be below/);
  assert.match(diskCard.limitsProblem({ layer_hard_mb: 2048 }, limits, defaults), /layer soft limit must be below/);
  // Clearing an override falls back to the default, so it is checked against that.
  assert.match(diskCard.limitsProblem({ hard_mb: null }, { ...limits, soft_mb: 6000, hard_mb: 8000 }, defaults), /disk soft limit must be below/);
  assert.match(diskCard.limitsProblem({ soft_mb: 1.5 }, limits, defaults), /whole number/);
  // An old inconsistent override on one pair does not block a change to the other pair.
  const broken = { ...limits, soft_mb: 6000 };
  assert.equal(diskCard.limitsProblem({ layer_soft_mb: 1000 }, broken, defaults), null);
  assert.match(diskCard.limitsProblem({ soft_mb: 5500 }, broken, defaults), /disk soft limit must be below/);
  const layerBroken = { ...limits, layer_soft_mb: 9000 };
  assert.equal(diskCard.limitsProblem({ soft_mb: 1000 }, layerBroken, defaults), null);
});

test('limitsProblem on an active env: the hard limit can grow but not be cleared or shrunk', () => {
  const limits = { soft_mb: 2048, hard_mb: 5120, layer_soft_mb: 2048, layer_hard_mb: 8192 };
  const defaults = { soft_mb: 2048, hard_mb: 8000, layer_soft_mb: 2048, layer_hard_mb: 8192 };
  assert.match(diskCard.limitsProblem({ hard_mb: null }, limits, defaults, 5120), /keeps its own hard limit; enter a larger number to grow it/);
  assert.equal(diskCard.limitsProblem({ hard_mb: null }, limits, defaults, null), null);
  assert.match(diskCard.limitsProblem({ hard_mb: 5000 }, limits, defaults, 5120), /cannot be made smaller: enter 5120 MB or more/);
  assert.equal(diskCard.limitsProblem({ hard_mb: 5120 }, limits, defaults, 5120), null);
  assert.equal(diskCard.limitsProblem({ hard_mb: 6000 }, limits, defaults, 5120), null);
  assert.equal(diskCard.limitsProblem({ soft_mb: 1000 }, limits, defaults, 5120), null);
});

test('the card polls while this tab converts or the server reports a convert', () => {
  const view = (p, s) => ({ envs: { production: { state: p }, sandbox: { state: s } } });
  assert.equal(diskCard.isConverting(null, null), false);
  assert.equal(diskCard.isConverting(null, view('active', 'none')), false);
  assert.equal(diskCard.isConverting('sandbox', view('none', 'none')), true);
  // A convert started from another tab, or one still running after a 504 reset the local state.
  assert.equal(diskCard.isConverting(null, view('none', 'converting')), true);
  assert.equal(diskCard.isConverting(null, view('converting', 'active')), true);
  assert.match(card, /const anyConverting = isConverting\(converting, view\)/);
});

test('convert and old-copy go through archiveFetch with confirm: true', () => {
  assert.match(card, /import \{ archiveFetch \} from '\.\.\/backup\/configArchiveFetch'/);
  assert.match(card, /archiveFetch\(path, \{ method, headers: \{ 'Content-Type': 'application\/json' \}, body: JSON\.stringify\(\{ confirm: true \}\) \}\)/);
  assert.match(card, /stepUpJson\(`\$\{base\}\/\$\{env\}\/convert`, 'POST', '/);
  assert.match(card, /stepUpJson\(`\$\{base\}\/\$\{env\}\/old-copy`, 'DELETE', '/);
  assert.doesNotMatch(card, /adminApi\.(post|del)\(`\$\{base\}/);
  assert.match(card, /if \(r\.status === 401\) \{\n\s*const message = await handleUnauthorized\(r, path\)/);
});

test('convert asks first, says how long the env is stopped, and shows a polled working state', () => {
  assert.match(card, /setConfirm\(\{ env, kind: 'convert' \}\)/);
  assert.match(card, /container is stopped while its data is copied into a disk image of the hard limit's size: briefly for a small app, several minutes for gigabytes/);
  assert.match(card, /Stop and convert/);
  assert.match(card, /if \(kind === 'convert'\) setConverting\(env\)/);
  assert.match(card, /const POLL_MS = 3000/);
  assert.match(card, /anyConverting \? setVisibleInterval\(load, POLL_MS\)/);
  assert.match(card, /const working = d\.state === 'converting' \|\| converting === env/);
  assert.match(card, /<LimitsEditor [^\n]*disabled=\{busy \|\| working\}/);
  assert.match(card, /\{working && \(\s*<div className="am2-small" role="status"[^>]*>\s*Converting: the container is stopped/);
  assert.match(card, /\{!working && \(d\.state === 'none' \|\| d\.state === 'failed'\) && \(/);
  assert.match(card, /disabled=\{busy \|\| !view\.helper_installed\}/);
  assert.match(card, /disabled=\{busy \|\| working\} onClick=\{\(\) => setConfirm\(\{ env, kind: 'old-copy' \}\)\}>Delete old copy/);
});

test('a proxy timeout says the server may still be working, and what happens next for each operation', () => {
  assert.match(card, /if \(!code && \(r\.status === 502 \|\| r\.status === 504\)\) \{\n\s*throw new ApiError\(`HTTP \$\{r\.status\}: the request timed out, but the server may still be working on it\. \$\{afterTimeout\}`/);
  assert.match(card, /stepUpJson\(`\$\{base\}\/\$\{env\}\/convert`, 'POST', 'This card refreshes until it finishes\.'\)/);
  const oldCopy = card.match(/stepUpJson\(`\$\{base\}\/\$\{env\}\/old-copy`, 'DELETE', '([^']+)'\)/);
  assert.ok(oldCopy, 'old-copy passes its own timeout text');
  assert.doesNotMatch(oldCopy[1], /refreshes/, 'nothing polls after Delete old copy');
});

test('the card shows Enforced only when mounted, the reason otherwise, and admin-only controls', () => {
  assert.match(card, /const enforced = d\.enforced && d\.mounted !== false/);
  assert.match(card, /\{enforced\s*\?\s*<span[^>]*>Enforced<\/span>\s*:\s*<span[^>]*>Not enforced: \{d\.reason/);
  assert.match(card, /\{isPlatformAdmin && \(\s*<div style=\{\{ marginTop: 6 \}\}>\s*<LimitsEditor/);
  assert.match(card, /\{isPlatformAdmin && <button[^\n]*>Delete old copy<\/button>\}/);
  assert.match(card, /\{d\.old_copy \? \(/);
  assert.match(card, /case 'DISK_SHRINK_UNSUPPORTED': return '[^']+'/);
  assert.match(card, /case 'DISK_BUSY': return '[^']+'/);
});

test('a failed GET is shown, not rendered as "no disk information"', () => {
  assert.doesNotMatch(card, /no disk information/);
  assert.match(card, /else setLoadError\(errText\(e\)\)/);
  assert.match(card, /\.then\(r => \{ setHidden\(false\); setLoadError\(null\); setView\(r\) \}\)/);
  assert.match(card, /\{loadError && <div[^>]*>Could not refresh the disk limits: \{loadError\}/);
  assert.match(platform, /\.then\(v => \{ setView\(v\); setError\(null\); setDraft\(\{\}\) \}\)/);
  assert.match(platform, /\{error && <p[^>]*>Could not refresh: \{error\}/);
  assert.match(card, /Could not load the disk limits: \{loadError\}/);
  assert.match(platform, /Could not load the app disk limits: \{error\}/);
});

test('Job Health renders the platform card; defaults are read from defaults.* and written as protected settings', () => {
  assert.match(settings, /import \{ AppDisksCard \} from '\.\.\/components\/AppDisksCard'/);
  assert.match(settings, /panel\('jobs', <><ServerCapacity \/><AppDisksCard \/>/);
  assert.match(platform, /const PATH = '\/api\/platform\/app-disks'/);
  assert.match(platform, /adminApi\.put\(`\/api\/settings\/protected\/\$\{key\}`, \{ value \}\)/);
  assert.match(platform, /const cur = view\.defaults\?\.\[field\]/);
  assert.match(platform, /checked=\{view\.defaults\?\.auto_new === true\}/);
  assert.match(platform, /const rows = view\.rows \|\| \[\]/);
  assert.match(platform, /view\.hard_committed_bytes > free/);
  assert.match(platform, /const free = view\.host\?\.free_bytes \?\? null/);
  const pairs = [['soft_mb', 'app_disk_soft_mb'], ['hard_mb', 'app_disk_hard_mb'], ['layer_soft_mb', 'app_layer_soft_mb'], ['layer_hard_mb', 'app_layer_hard_mb']];
  assert.deepEqual(appDisks.DEFAULT_KEYS.map((k) => [k.field, k.key]), pairs);
  assert.match(platform, /const AUTO_NEW = 'app_disk_auto_new'/);
  assert.match(platform, /const problem = defaultProblem\(field, Number\(raw\), view!\.defaults\)\n\s*if \(problem\) return setMsg/);
});

test('defaultProblem refuses a soft default at or above the hard default, and the reverse', () => {
  const defaults = { soft_mb: 2048, hard_mb: 5120, layer_soft_mb: 2048, layer_hard_mb: 8192 };
  assert.equal(appDisks.defaultProblem('soft_mb', 4000, defaults), null);
  assert.match(appDisks.defaultProblem('soft_mb', 5120, defaults), /soft limit must be below the hard limit \(5120 MB\)/);
  // The disk hard default is left to the server: an unset soft default follows it
  // down, and the view cannot tell a set soft default from a derived one.
  assert.equal(appDisks.defaultProblem('hard_mb', 2048, defaults), null);
  assert.equal(appDisks.defaultProblem('hard_mb', 1024, defaults), null);
  assert.match(spec, /app_disk_hard_mb: below\([^\n]*storedDefault\(db, 'app_disk_soft_mb'\)/);
  assert.match(appDisks.defaultProblem('layer_soft_mb', 9000, defaults), /soft limit must be below/);
  assert.equal(appDisks.defaultProblem('layer_hard_mb', 9000, defaults), null);
  // Each layer default is checked against the other layer default, not the disk one.
  assert.equal(appDisks.defaultProblem('layer_soft_mb', 6000, defaults), null);
  assert.match(appDisks.defaultProblem('layer_hard_mb', 2000, defaults), /hard limit must be above the soft limit \(2048 MB\)/);
  assert.match(appDisks.defaultProblem('layer_hard_mb', 2048, { ...defaults, soft_mb: 1000 }), /above the soft limit \(2048 MB\)/);
  assert.equal(appDisks.defaultProblem('layer_hard_mb', 2048, { ...defaults, layer_soft_mb: 1000 }), null);
  assert.match(appDisks.defaultProblem('hard_mb', Number.NaN, defaults), /whole number/);
});

test('the routes serve the paths the cards call and read the fields they send', () => {
  assert.match(index, /app\.use\('\/api\/apps', \(await import\('\.\/routes\/appDisk\.js'\)\)\.appRouter\)/);
  assert.match(index, /app\.use\('\/api\/platform', \(await import\('\.\/routes\/appDisk\.js'\)\)\.platformRouter\)/);
  assert.match(route, /appRouter\.get\('\/:slug\/disk',/);
  assert.match(route, /appRouter\.put\('\/:slug\/disk\/:env',[^\n]*\n[^\n]*\n\s*res\.json\(await setEnvLimits\(req\.appRow, req\.params\.env, req\.body/);
  assert.match(route, /appRouter\.post\('\/:slug\/disk\/:env\/convert',[^\n]*requireConfirm/);
  assert.match(route, /appRouter\.delete\('\/:slug\/disk\/:env\/old-copy',[^\n]*requireConfirm/);
  assert.match(route, /platformRouter\.get\('\/app-disks',/);
  assert.match(route, /if \(req\.body\?\.confirm !== true\)/);
  for (const field of ['soft_mb', 'hard_mb', 'layer_soft_mb', 'layer_hard_mb']) {
    assert.match(ops, new RegExp(`^\\s*${field}: \\[`, 'm'), `setEnvLimits no longer accepts ${field}`);
  }
  for (const key of ['app_disk_soft_mb', 'app_disk_hard_mb', 'app_layer_soft_mb', 'app_layer_hard_mb', 'app_disk_auto_new']) {
    assert.match(spec, new RegExp(`\\b${key}:`), `${key} is not a protected setting`);
  }
});

test('the usage bars get the 24 h peaks and the sweep time from the EnvView; a live image reading shows no age', () => {
  assert.match(card, /peak=\{d\.peak_used_bytes\} peakAt=\{d\.peak_used_at\} measuredAt=\{d\.state === 'active' && d\.mounted \? null : d\.measured_at\}/);
  assert.match(card, /peak=\{d\.peak_layer_bytes\} peakAt=\{d\.peak_layer_at\} measuredAt=\{d\.measured_at\}/);
  assert.match(card, /`peak \$\{fmtBytes\(peak!\)\} at \$\{hhmm\(peakAt!\)\} \(24 h\)`/);
  assert.match(card, /left: `calc\(\$\{Math\.min\(100, peak! \/ top \* 100\)\}% - 3px\)`/, 'the peak tick is not on the bar');
  assert.match(card, /const top = Math\.max\(hard \|\| 0, used, soft \|\| 0, showPeak \? peak! : 0, 1\)/);
});

test('peakAboveNow shows a peak only when meaningfully above now; measuredAgo words the sweep age', () => {
  const MB = 1048576;
  assert.equal(diskCard.peakAboveNow(12e3, 3649e6), true, 'the agentix case: 12 KB now, 3.6 GB peak');
  assert.equal(diskCard.peakAboveNow(1000 * MB, 1050 * MB), false, '5% above now is noise');
  assert.equal(diskCard.peakAboveNow(1000 * MB, 1200 * MB), true);
  assert.equal(diskCard.peakAboveNow(100, 100 + MB / 2), false, 'under 1 MB above a tiny value is noise');
  assert.equal(diskCard.peakAboveNow(null, 5 * MB), true);
  assert.equal(diskCard.peakAboveNow(5 * MB, null), false);
  const now = Date.parse('2026-12-14T20:40:00Z');
  assert.equal(diskCard.measuredAgo(null, now), null);
  assert.equal(diskCard.measuredAgo('2026-12-14T20:39:40Z', now), 'just now');
  assert.equal(diskCard.measuredAgo('2026-12-14T20:27:00Z', now), '13 min ago');
  assert.equal(diskCard.measuredAgo('2026-12-14T15:40:00Z', now), '5 h ago');
});
