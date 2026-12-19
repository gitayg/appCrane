import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'fs';
import { join } from 'path';
import { fileURLToPath } from 'url';

// The dashboard on phones and tablets (v2.186.0). Before it, sixteen of 116
// page views measured at 390px and 768px were wider than the screen, almost
// all from a table, a long code value or a fixed-width field widening the
// whole page. These checks keep the pieces that fixed it in place:
//
// - the viewport meta (without it a phone renders the desktop layout zoomed
//   out; with user-scalable=no nobody can zoom);
// - every <table> sits in a horizontal scroller (TableScroll, or a wrapper
//   class whose CSS sets overflow-x: auto), so a wide table scrolls inside its
//   card instead of widening the page;
// - one narrow breakpoint (900px) shared by the drawer CSS and Layout.tsx.

const SRC = fileURLToPath(new URL('../studio-web/src/', import.meta.url));
const read = (p) => readFileSync(join(SRC, p), 'utf8');

function tsxFiles(dir = SRC, out = []) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) tsxFiles(p, out);
    else if (p.endsWith('.tsx')) out.push(p);
  }
  return out;
}

// Wrapper classes that scroll sideways; each must say so in a stylesheet.
const SCROLL_CLASSES = ['table-scroll', 'am2-table-wrap', 'apps-table-wrap', 'users-table-wrap', 'req-table-wrap'];

test('index.html has a viewport meta that lets people zoom', () => {
  const html = readFileSync(new URL('../studio-web/index.html', import.meta.url), 'utf8');
  const m = html.match(/<meta\s+name="viewport"\s+content="([^"]+)"/);
  assert.ok(m, 'studio-web/index.html needs <meta name="viewport">');
  assert.match(m[1], /width=device-width/);
  assert.match(m[1], /initial-scale=1/);
  assert.doesNotMatch(m[1], /user-scalable\s*=\s*(no|0)/);
  assert.doesNotMatch(m[1], /maximum-scale\s*=\s*1(\.0)?\b/);
});

test('every scroll wrapper class sets overflow-x: auto in a stylesheet', () => {
  const css = ['admin.css', 'responsive.css', 'components/appManage/appManage.css'].map(read).join('\n');
  for (const cls of SCROLL_CLASSES) {
    const re = new RegExp(`\\.${cls}\\s*\\{[^}]*overflow-x:\\s*auto`);
    assert.match(css, re, `.${cls} must set overflow-x: auto`);
  }
  assert.match(read('components/governance/parts.tsx'), /export const tableWrap = \{ overflowX: 'auto'/);
});

test('every <table> in the SPA sits directly in a horizontal scroller', () => {
  const okTag = new RegExp(
    `^<TableScroll\\b|overflowX:\\s*'auto'|\\btableWrap\\b|className="[^"]*\\b(${SCROLL_CLASSES.join('|')})\\b`,
  );
  const bad = [];
  for (const f of tsxFiles()) {
    const s = readFileSync(f, 'utf8');
    for (const m of s.matchAll(/<table[\s>]/g)) {
      const before = s.slice(0, m.index);
      const gt = before.lastIndexOf('>');
      const lt = before.lastIndexOf('<', gt);
      const parent = before.slice(lt, gt + 1);
      const direct = /^\s*$/.test(before.slice(gt + 1)) && !parent.startsWith('</') && !parent.endsWith('/>');
      if (!direct || !okTag.test(parent)) {
        const line = before.split('\n').length;
        bad.push(`${f.slice(SRC.length)}:${line}`);
      }
    }
  }
  assert.deepEqual(bad, [], 'wrap these tables in <TableScroll> (components/TableScroll.tsx):\n' + bad.join('\n'));
});

test('the drawer breakpoint is 900px everywhere, and responsive.css loads last', () => {
  assert.match(read('components/Layout.tsx'), /const NARROW_QUERY = '\(max-width: 900px\)'/);
  assert.match(read('admin.css'), /@media \(max-width: 900px\) \{\s*\.admin-layout \{ flex-direction: column; \}/);
  assert.match(read('responsive.css'), /@media \(max-width: 900px\) \{[\s\S]*\.persistent-app-tabs \{ top:/);
  const main = read('main.tsx');
  const order = ["import './admin.css'", "import './styles.css'", "import './responsive.css'"].map((l) => main.indexOf(l));
  assert.ok(order.every((i) => i >= 0) && order[0] < order[1] && order[1] < order[2], 'main.tsx imports admin.css, styles.css, then responsive.css');
});
