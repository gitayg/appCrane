import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync, existsSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { ROOT, overlayPaths } from './pro-overlay.js';

// AppCrane Pro overlay files (the .gitignore block) are absent from a public
// checkout. A static import of one from public code would stop the server
// booting (or the SPA building) without the Pro package, so public code
// reaches them only through the Pro registry (server/pro/index.js) or, in the
// SPA, import.meta.glob (studio-web/src/components/pro/proSlot.tsx). Outside
// tests, a dynamic import() of an overlay path by its literal name is refused
// too: it bypasses the registry's stub.

const OVERLAY = new Set(overlayPaths());
const DIRS = ['server', 'studio-web/src', 'cli', 'scripts', 'test', 'packages', 'bin'];
const EXT = /\.(m?js|tsx?)$/;

function walk(dir) {
  if (!existsSync(dir)) return [];
  return readdirSync(dir).flatMap((e) => {
    if (e === 'node_modules' || e.startsWith('.')) return [];
    const p = join(dir, e);
    return statSync(p).isDirectory() ? walk(p) : (EXT.test(p) ? [p] : []);
  });
}

function target(file, spec) {
  if (!spec.startsWith('.')) return null;
  const base = relative(ROOT, resolve(dirname(file), spec));
  for (const c of [base, `${base}.tsx`, `${base}.ts`, `${base}.js`]) if (OVERLAY.has(c)) return c;
  return null;
}

const STATIC = /^\s*(?:import|export)\b[^'"`;]*?\bfrom\s*['"]([^'"]+)['"]|^\s*import\s*['"]([^'"]+)['"]/gm;
const DYNAMIC = /\bimport\(\s*['"]([^'"]+)['"]\s*\)/g;

function offenders(files = DIRS.flatMap((d) => walk(join(ROOT, d)))) {
  const out = [];
  for (const file of files) {
    const rel = relative(ROOT, file);
    if (OVERLAY.has(rel)) continue;
    const text = readFileSync(file, 'utf8');
    for (const m of text.matchAll(STATIC)) {
      const t = target(file, m[1] || m[2]);
      if (t) out.push(`${rel}: static import of ${t}`);
    }
    if (rel.startsWith('test/')) continue;
    for (const m of text.matchAll(DYNAMIC)) {
      const t = target(file, m[1]);
      if (t) out.push(`${rel}: import('${m[1]}') bypasses the Pro registry`);
    }
  }
  return out;
}

test('the overlay block lists files, not globs or directories', () => {
  assert.ok(OVERLAY.size > 0);
  for (const p of OVERLAY) assert.match(p, /^[\w./-]+\.(m?js|tsx?|json)$/, p);
  for (const f of ['audit_streams', 'gvisor', 'egress', 'coder']) assert.ok(OVERLAY.has(`server/pro/features/${f}.js`), `the ${f} entry module is an overlay file`);
});

test('no public file imports an AppCrane Pro overlay file', () => {
  assert.deepEqual(offenders(), []);
});

test('the check sees a static import and a literal dynamic import of an overlay path', () => {
  const probe = join(ROOT, 'server', 'services', '__probe__.js');
  const STATIC_SRC = "import { deliverSink } from './siem/delivery.js';\n";
  const DYN_SRC = "const m = await import('../routes/siem.js');\n";
  const found = [];
  for (const [src, kind] of [[STATIC_SRC, 'static'], [DYN_SRC, 'dynamic']]) {
    for (const m of src.matchAll(kind === 'static' ? STATIC : DYNAMIC)) {
      const t = target(probe, m[1] || m[2]);
      if (t) found.push(t);
    }
  }
  assert.deepEqual(found, ['server/services/siem/delivery.js', 'server/routes/siem.js']);
});
