import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

// Every INSERT INTO apps in server/ either answers to the free app limit
// (services/appLimit.js assertMayCreateApp, called right before the insert with
// no await in between) or is listed below as exempt with a reason. A new insert
// path fails here until it is one or the other.

const ROOT = fileURLToPath(new URL('..', import.meta.url));

const GATED = {
  'server/routes/apps.js': 1,           // POST /api/apps
  'server/services/mcpTools.js': 2,     // appcrane_create_app, appcrane_create_managed_app (adopt goes through the latter)
};
const EXEMPT = {
  'server/services/previews/index.js': 'a preview is a temporary copy of an app that is already counted; appLimitStatus leaves previews out and max_active bounds them',
  'server/services/reconcile.js': 're-registers apps whose containers are already running: recovery of existing apps, not a new one',
};

const INSERT_RE = /INSERT\s+(?:OR\s+\w+\s+)?INTO\s+["`]?apps["`]?\s*\(/gi;

function jsFiles(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    if (name === 'node_modules') continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...jsFiles(p));
    else if (/\.(c|m)?js$/.test(name)) out.push(p);
  }
  return out;
}

function sites() {
  const found = {};
  for (const f of jsFiles(join(ROOT, 'server'))) {
    const src = readFileSync(f, 'utf8');
    const idx = [...src.matchAll(INSERT_RE)].map((m) => m.index);
    if (idx.length) found[relative(ROOT, f)] = { src, idx };
  }
  return found;
}

const lineOf = (src, i) => src.slice(0, i).split('\n').length;

test('every INSERT INTO apps in server/ is gated or exempt with a reason', () => {
  const found = sites();
  const unlisted = Object.keys(found).filter((f) => !(f in GATED) && !(f in EXEMPT));
  assert.deepEqual(unlisted, [], `new INSERT INTO apps site(s): call assertMayCreateApp(db, user) right before the insert and list the file in GATED, or list it in EXEMPT with a reason: ${unlisted.join(', ')}`);
  for (const [f, reason] of Object.entries(EXEMPT)) {
    assert.ok(found[f], `${f} is listed as exempt but has no INSERT INTO apps; remove the stale entry`);
    assert.ok(reason.length > 20, `${f}: give a reason`);
  }
});

test('each gated insert is preceded by assertMayCreateApp with no await in between', () => {
  const found = sites();
  for (const [f, n] of Object.entries(GATED)) {
    assert.ok(found[f], `${f} is listed as gated but has no INSERT INTO apps`);
    const { src, idx } = found[f];
    assert.equal(idx.length, n, `${f}: expected ${n} INSERT INTO apps site(s), found ${idx.length}; update GATED`);
    for (const i of idx) {
      const before = src.slice(0, i);
      const check = before.lastIndexOf('assertMayCreateApp(db');
      assert.ok(check >= 0, `${f}:${lineOf(src, i)}: no assertMayCreateApp(db, user) before this INSERT INTO apps`);
      // v2.182.0: the creator goes in too, or the per-person quota (apps_per_user_limit) is skipped.
      assert.match(src.slice(check, check + 60), /^assertMayCreateApp\(db, (req\.)?user\)/,
        `${f}:${lineOf(src, i)}: pass the creating user, assertMayCreateApp(db, user), so the per-person quota applies`);
      const between = src.slice(check, i).replace(/\/\/[^\n]*/g, '');
      assert.ok(!/\bawait\b/.test(between), `${f}:${lineOf(src, i)}: an await sits between assertMayCreateApp and the insert`);
      assert.ok(between.split('\n').length <= 4, `${f}:${lineOf(src, i)}: assertMayCreateApp(db, user) must sit right before the INSERT INTO apps (line ${lineOf(src, check)})`);
    }
  }
});

test('the exempt file does not call the gate, and appLimit is imported where it is used', () => {
  const found = sites();
  assert.ok(!found['server/services/reconcile.js'].src.includes('assertMayCreateApp'));
  for (const f of Object.keys(GATED)) assert.match(found[f].src, /import \{ assertMayCreateApp \} from '[./]+(services\/)?appLimit\.js'/);
});
