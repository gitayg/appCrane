import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'fs';
import { tmpdir } from 'os';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';
import { spawnSync } from 'child_process';
import { checkRouteAuthz, prefixCovers } from '../scripts/check-route-authz.mjs';

// scripts/check-route-authz.mjs is the per-app authorization watchdog (CI and
// the pre-commit hook run it with --strict). Each fixture below is one way a
// route can take an app identifier; the ones named fail* must be reported and
// the pass* ones must not. Up to v2.157.0 the check missed every fail* case
// except fail01, fail08 and fail17, and reported pass04 and pass05. Up to
// v2.158.6 it also missed fail29-fail44 (paths through constants, templates
// and loops, factory / namespace / cross-file mounts, unmounted routers,
// unreadable paths, router aliases, a renamed Router import, :sourceSlug,
// a mount prefix imported from another module or not readable at all). Up to
// v2.159.0 it did not follow proRouter() mounts into the AppCrane Pro overlay
// (fail45, pass46b), so with the overlay installed every Pro route file was an
// unmounted router checked at its bare path.

const SCRIPT = join(dirname(fileURLToPath(import.meta.url)), '..', 'scripts', 'check-route-authz.mjs');
const HEAD = `import { Router } from 'express';
import { requireAuth, requireAppAccess, requireAppUser, requireAdmin, requirePlatformAdmin } from '../middleware/auth.js';
const router = Router();
`;
const route = (body) => `${HEAD}${body}\nexport default router;\n`;

const FIXTURES = {
  'fail01_requireAuth_only.js': route(`router.get('/:slug/x', requireAuth, (req, res) => res.json({}));`),
  'pass02_router_use_slug.js': route(`router.use('/:slug', requireAppAccess);
router.get('/:slug/x', requireAuth, (req, res) => res.json({}));`),
  'pass03_guard_array_inline.js': route(`router.get('/:slug/x', [requireAuth, requireAppAccess], (req, res) => res.json({}));`),
  'pass04_guard_array_const.js': route(`const appGuards = [requireAuth, requireAppUser];
router.get('/:slug/x', appGuards, (req, res) => res.json({}));`),
  'pass05_renamed_import.js': `import { Router } from 'express';
import { requireAuth, requireAppAccess as appGuard } from '../middleware/auth.js';
const router = Router();
router.get('/:slug/x', requireAuth, appGuard, (req, res) => res.json({}));
export default router;
`,
  'fail06_route_chain.js': route(`router.route('/:slug/x').get(requireAuth, (req, res) => res.json({}));`),
  'fail07_param_app.js': route(`router.get('/:app/x', requireAuth, (req, res) => res.json({}));`),
  'fail08_param_appSlug.js': route(`router.get('/:appSlug/x', requireAuth, (req, res) => res.json({}));`),
  'fail09_param_appId.js': route(`router.get('/by-id/:appId', requireAuth, (req, res) => res.json({}));`),
  'fail10_double_quoted.js': route(`router.get("/:slug/x", requireAuth, (req, res) => res.json({}));`),
  'fail11_template_literal.js': route('router.get(`/:slug/x`, requireAuth, (req, res) => res.json({}));'),
  'fail12_named_router_var.js': `import { Router } from 'express';
import { requireAuth } from '../middleware/auth.js';
export const appRouter = Router();
appRouter.get('/:slug/x', requireAuth, (req, res) => res.json({}));
`,
  'fail13_path_scoped_use_elsewhere.js': route(`router.use('/settings', requireAuth, requirePlatformAdmin);
router.get('/:slug/x', requireAuth, (req, res) => res.json({}));`),
  'fail14_marker_in_comment.js': route(`router.get('/:slug/x', requireAuth, (req, res) => {
  // TODO: add requireAppAccess here
  res.json({});
});`),
  'fail15_guard_after_handler.js': route(`function handler(req, res) { res.json({}); }
router.get('/:slug/x', requireAuth, handler, requireAppAccess);`),
  'fail16_router_all.js': route(`router.all('/:slug/x', requireAuth, (req, res) => res.json({}));`),
  'fail17_multiline_decl.js': route(`router.get(
  '/:slug/x',
  requireAuth,
  (req, res) => res.json({}),
);`),
  'pass18_platform_admin.js': route(`router.get('/:slug/x', requireAuth, requirePlatformAdmin, (req, res) => res.json({}));`),
  'fail19_id_app_table_no_check.js': route(`router.post('/promotion-requests/:id/approve', requireAuth, (req, res) => {
  const row = db.prepare('SELECT * FROM promotion_requests WHERE id = ?').get(req.params.id);
  res.json(row);
});`),
  // An ownership check in the handler does not pass an :id route by itself:
  // it needs an ID_ALLOWLIST entry (the test below adds one).
  'fail20_id_with_handler_check.js': route(`router.post('/promotion-requests/:id/reject', requireAuth, (req, res) => {
  const row = db.prepare('SELECT * FROM promotion_requests WHERE id = ?').get(req.params.id);
  const app = getAppForUser(row.app_id, req.user);
  res.json(row);
});`),
  'pass20b_id_platform_admin.js': route(`router.post('/promotion-requests/:id/force', requireAuth, requirePlatformAdmin, (req, res) => {
  res.json(db.prepare('SELECT * FROM promotion_requests WHERE id = ?').get(req.params.id));
});`),
  'pass20c_id_not_app_table.js': route(`router.delete('/me/things/:id', requireAuth, (req, res) => {
  res.json(db.prepare('SELECT * FROM user_things WHERE id = ? AND user_id = ?').get(req.params.id, req.user.id));
});`),
  'pass21_pathless_use.js': route(`router.use(requireAuth, requireAppAccess);
router.get('/:slug/x', (req, res) => res.json({}));`),
  'fail22_use_mounts_subrouter_unguarded.js': route(`const sub = Router();
sub.get('/x', requireAuth, (req, res) => res.json({}));
router.use('/:slug', sub);`),
  'pass22b_use_mounts_subrouter_guarded.js': route(`const sub = Router();
sub.get('/x', requireAuth, (req, res) => res.json({}));
router.use('/:slug', requireAppAccess, sub);`),
  'fail23_mounted_under_slug.js': `import { Router } from 'express';
import { requireAuth } from '../middleware/auth.js';
const router = Router({ mergeParams: true });
router.get('/x', requireAuth, (req, res) => res.json({}));
export default router;
`,
  'pass24_mounted_under_slug_guarded_at_mount.js': `import { Router } from 'express';
import { requireAuth } from '../middleware/auth.js';
const router = Router({ mergeParams: true });
router.get('/x', requireAuth, (req, res) => res.json({}));
export default router;
`,
  'pass25_handler_ownership_check.js': route(`router.get('/:slug/x', requireAuth, (req, res) => {
  const ok = getDb().prepare('SELECT 1 FROM app_users WHERE app_id = ? AND user_id = ?').get(1, req.user.id);
  res.json({ ok });
});`),
  'pass26_local_helper.js': route(`function loadApp(slug, user) {
  const row = getDb().prepare('SELECT 1 FROM app_user_roles WHERE user_id = ?').get(user.id);
  if (!row) throw new Error('403');
}
router.get('/:slug/x', requireAuth, (req, res) => { loadApp(req.params.slug, req.user); res.json({}); });`),
  'fail27_use_after_route.js': route(`router.get('/:slug/x', requireAuth, (req, res) => res.json({}));
router.use('/:slug', requireAppAccess);`),
  'pass28_regex_with_quote.js': route(`const SLUG = /^[a-z0-9'(]+$/;
router.get('/:slug/x', requireAuth, requireAppAccess, (req, res) => res.json({ ok: SLUG.test('a') }));`),
  // v2.158.7: paths, routers and mounts the check used to skip in silence.
  'fail29_path_const.js': route(`const P = '/:slug/x';
router.get(P, requireAuth, (req, res) => res.json({}));`),
  'fail30_template_const.js': route('const BASE = \'/:slug\';\nrouter.get(`${BASE}/x`, requireAuth, (req, res) => res.json({}));'),
  'fail31_factory_router.js': `import { Router } from 'express';
import { requireAuth } from '../middleware/auth.js';
export function createFactoryRouter() {
  const r = Router({ mergeParams: true });
  r.get('/x', requireAuth, (req, res) => res.json({}));
  return r;
}
export default createFactoryRouter();
`,
  'fail32_namespace_mount.js': `import { Router } from 'express';
import { requireAuth } from '../middleware/auth.js';
export const nsRouter = Router({ mergeParams: true });
nsRouter.get('/x', requireAuth, (req, res) => res.json({}));
`,
  'pass33a_cross_file_parent.js': `import { Router } from 'express';
import child from './fail33b_cross_file_child.js';
const router = Router();
router.use('/:slug', child);
export default router;
`,
  'fail33b_cross_file_child.js': `import { Router } from 'express';
import { requireAuth } from '../middleware/auth.js';
const router = Router({ mergeParams: true });
router.get('/x', requireAuth, (req, res) => res.json({}));
export default router;
`,
  'pass34a_cross_file_parent_guarded.js': `import { Router } from 'express';
import { requireAppAccess } from '../middleware/auth.js';
import * as kids from './pass34b_cross_file_child.js';
const router = Router();
router.use('/:slug', requireAppAccess, kids.childRouter);
export default router;
`,
  'pass34b_cross_file_child.js': `import { Router } from 'express';
import { requireAuth } from '../middleware/auth.js';
export const childRouter = Router({ mergeParams: true });
childRouter.get('/x', requireAuth, (req, res) => res.json({}));
`,
  'fail35_unmounted_router.js': `import { Router } from 'express';
import { requireAuth } from '../middleware/auth.js';
export const lostRouter = Router();
lostRouter.get('/x', requireAuth, (req, res) => res.json({}));
`,
  'fail36_unreadable_path.js': route(`router.get(pathFor('x'), requireAuth, (req, res) => res.json({}));`),
  'fail37_router_alias.js': route(`const r2 = router;
r2.get('/:slug/x', requireAuth, (req, res) => res.json({}));`),
  'fail38_renamed_router_ctor.js': `import { Router as makeRouter } from 'express';
import { requireAuth } from '../middleware/auth.js';
const router = makeRouter();
router.get('/:slug/x', requireAuth, (req, res) => res.json({}));
export default router;
`,
  'fail39_param_source_slug.js': route(`router.post('/copy/:sourceSlug', requireAuth, (req, res) => res.json({}));`),
  'fail40_loop_paths.js': route(`for (const p of ['/:slug/a', '/:slug/b']) router.get(p, requireAuth, (req, res) => res.json({}));`),
  'pass41_loop_paths_guarded.js': route(`for (const p of ['/:slug/a', '/:slug/b']) router.get(p, requireAuth, requireAppAccess, (req, res) => res.json({}));`),
  'fail43_imported_const_prefix.js': `import { Router } from 'express';
import { requireAuth } from '../middleware/auth.js';
import { APP_PREFIX } from '../services/paths.js';
const router = Router();
const sub = Router({ mergeParams: true });
sub.get('/x', requireAuth, (req, res) => res.json({}));
router.use(APP_PREFIX, sub);
export default router;
`,
  'fail44_unknown_const_prefix.js': `import { Router } from 'express';
import { requireAuth } from '../middleware/auth.js';
import { MISSING_PREFIX } from '../services/nowhere.js';
const router = Router();
const sub = Router({ mergeParams: true });
sub.get('/x', requireAuth, (req, res) => res.json({}));
router.use(MISSING_PREFIX, sub);
export default router;
`,
  // AppCrane Pro: mounted through proRouter(feature, name), which the overlay
  // entry module server/pro/features/<feature>.js (PRO_ENTRY below) exports.
  'fail45_pro_router.js': `import { Router } from 'express';
import { requireAuth } from '../middleware/auth.js';
const router = Router();
router.get('/:slug/pro', requireAuth, (req, res) => res.json({}));
export default router;
`,
  'pass46a_pro_mount_in_route_file.js': `import { Router } from 'express';
import { requireAppAccess } from '../middleware/auth.js';
import { proRouter as pr } from '../pro/index.js';
const router = Router();
router.use('/:slug/lazy', requireAppAccess, pr('demo', 'lazyRouter'));
export default router;
`,
  'pass46b_pro_lazy_child.js': `import { Router } from 'express';
import { requireAuth } from '../middleware/auth.js';
const router = Router({ mergeParams: true });
router.get('/x', requireAuth, (req, res) => res.json({}));
export default router;
`,
  'pass42_alias_use_guard.js': route(`const r2 = router;
router.use(requireAppAccess);
r2.get('/:slug/x', requireAuth, (req, res) => res.json({}));`),
};

// Fixtures mounted in a particular way below; every other one is mounted at
// '/' so its own path is the path checked (an unmounted router is a finding).
const SPECIAL = new Set([
  'fail23_mounted_under_slug.js', 'pass24_mounted_under_slug_guarded_at_mount.js', 'fail31_factory_router.js',
  'fail32_namespace_mount.js', 'fail33b_cross_file_child.js', 'pass34b_cross_file_child.js', 'fail35_unmounted_router.js',
  'fail45_pro_router.js', 'pass46b_pro_lazy_child.js',
]);
const PRO_ENTRY = `import demo from '../../routes/fail45_pro_router.js';
function lazy(load) {
  const get = async () => (await load()).default;
  return (req, res, next) => { get().then((r) => r(req, res, next), next); };
}
const routes = { kid: () => import('../../routes/pass46b_pro_lazy_child.js') };
export const lazyRouter = lazy(routes.kid);
export const directRouter = lazy(() => import('../../routes/pass46b_pro_lazy_child.js'));
export { demo as demoRouter };
`;
const plain = Object.entries(FIXTURES).filter(([n]) => !SPECIAL.has(n));
const INDEX = `import express from 'express';
import mounted from './routes/fail23_mounted_under_slug.js';
import factory from './routes/fail31_factory_router.js';
import { requireAppAccess } from './middleware/auth.js';
import { getSync, proRouter } from './pro/index.js';
${plain.map(([n, src], k) => {
    const named = /export const (\w+) = Router/.exec(src);
    return named ? `import { ${named[1]} as m${k} } from './routes/${n}';` : `import m${k} from './routes/${n}';`;
  }).join('\n')}
const app = express();
app.set('trust proxy', 1);
app.get('trust proxy');
app.use('/api/apps/:slug/thing', mounted);
app.use('/api/apps/:slug/other', requireAppAccess, (await import('./routes/pass24_mounted_under_slug_guarded_at_mount.js')).default);
app.use('/api/apps/:slug/factory', factory);
const ns = await import('./routes/fail32_namespace_mount.js');
app.use('/api/apps/:slug/ns', ns.nsRouter);
app.use('/api/apps', proRouter('demo', 'demoRouter'));
app.use('/api/direct/:slug', requireAppAccess, (await import('./pro/index.js')).proRouter('demo', 'directRouter'));
app.use('/api/absent', proRouter('absent', 'someRouter'));
app.use('/api/absent2', (await import('./pro/index.js')).proRouter('absent', 'otherRouter'));
app.use('/api/broken', proRouter('demo', 'missingRouter'));
${plain.map((_, k) => `app.use('/', m${k});`).join('\n')}
app.get('/api/apps/:slug/icon', (req, res) => res.end());
`;

function tree() {
  const root = mkdtempSync(join(tmpdir(), 'crane-route-authz-'));
  mkdirSync(join(root, 'server', 'routes'), { recursive: true });
  mkdirSync(join(root, 'server', 'migrations'), { recursive: true });
  mkdirSync(join(root, 'scripts'), { recursive: true });
  for (const [name, src] of Object.entries(FIXTURES)) writeFileSync(join(root, 'server', 'routes', name), src);
  writeFileSync(join(root, 'server', 'index.js'), INDEX);
  mkdirSync(join(root, 'server', 'services'), { recursive: true });
  writeFileSync(join(root, 'server', 'services', 'paths.js'), "export const APP_PREFIX = '/:slug';\n");
  mkdirSync(join(root, 'server', 'pro', 'features'), { recursive: true });
  writeFileSync(join(root, 'server', 'pro', 'features', 'demo.js'), PRO_ENTRY);
  writeFileSync(join(root, 'server', 'migrations', '001-test.sql'), `CREATE TABLE promotion_requests (
  id INTEGER PRIMARY KEY,
  app_id INTEGER NOT NULL
);
CREATE TABLE user_things (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL
);
`);
  return root;
}

const ROOT = tree();
const files = (list) => [...new Set(list.map(f => f.file.split('/').pop()))].sort();

test('every fail* fixture is reported and no pass* fixture is', () => {
  const { findings, idFindings, unmounted = [], unreadable = [] } = checkRouteAuthz({ root: ROOT, allowlist: {}, idAllowlist: {} });
  const reported = files([...findings, ...idFindings, ...unmounted, ...unreadable]);
  const expected = [...Object.keys(FIXTURES).filter(n => n.startsWith('fail')), 'index.js'].sort();
  assert.deepEqual(reported, expected);
});

test('an :id route on an app-scoped table is reported until it is allowlisted with a reason', () => {
  const before = checkRouteAuthz({ root: ROOT, allowlist: {}, idAllowlist: {} });
  assert.deepEqual(before.idFindings.map(f => f.key).sort(), [
    'fail19_id_app_table_no_check.js POST /promotion-requests/:id/approve',
    'fail20_id_with_handler_check.js POST /promotion-requests/:id/reject',
  ]);
  assert.equal(before.idFindings[0].table, 'promotion_requests');
  const after = checkRouteAuthz({
    root: ROOT, allowlist: {},
    idAllowlist: { 'fail20_id_with_handler_check.js POST /promotion-requests/:id/reject': 'getAppForUser on the loaded row' },
  });
  assert.deepEqual(after.idFindings.map(f => f.key), ['fail19_id_app_table_no_check.js POST /promotion-requests/:id/approve']);
});

test('a route mounted from server/index.js is checked at its full path', () => {
  const { findings } = checkRouteAuthz({ root: ROOT, allowlist: {}, idAllowlist: {} });
  const mounted = findings.find(f => f.file.endsWith('fail23_mounted_under_slug.js'));
  assert.equal(mounted.path, '/api/apps/:slug/thing/x');
  assert.ok(findings.some(f => f.file === 'server/index.js' && f.key === 'index.js GET /api/apps/:slug/icon'));
  assert.ok(!findings.some(f => f.key.startsWith('index.js GET trust')), 'app.get(setting) is not a route');
});

test('an allowlist entry silences its route; one that matches nothing is reported as stale', () => {
  const { findings, staleAllowlist } = checkRouteAuthz({
    root: ROOT,
    allowlist: { 'fail01_requireAuth_only.js GET /:slug/x': 'test', 'gone.js GET /:slug/nothing': 'test' },
    idAllowlist: {},
  });
  assert.ok(!findings.some(f => f.key === 'fail01_requireAuth_only.js GET /:slug/x'));
  assert.deepEqual(staleAllowlist, ['gone.js GET /:slug/nothing']);
});

test('an entry for an AppCrane Pro overlay route that is not installed is not stale; a missing public file still is', () => {
  const root = tree();
  writeFileSync(join(root, '.gitignore'), 'node_modules/\n\n# AppCrane Pro overlay\n# comment\n/server/routes/proOnly.js\n\n/server/routes/afterBlock.js\n');
  const { staleAllowlist } = checkRouteAuthz({
    root,
    allowlist: { 'proOnly.js GET /:slug/x': 'test', 'afterBlock.js GET /:slug/x': 'test', 'gone.js GET /:slug/x': 'test' },
    idAllowlist: {},
  });
  assert.deepEqual(staleAllowlist, ['afterBlock.js GET /:slug/x', 'gone.js GET /:slug/x']);
});

test('factory, namespace and cross-file mounts are checked at their full path; unmounted and unreadable are named', () => {
  const { findings, unmounted, unreadable } = checkRouteAuthz({ root: ROOT, allowlist: {}, idAllowlist: {} });
  const pathOf = (file) => findings.filter(f => f.file.endsWith(file)).map(f => f.path).sort();
  assert.deepEqual(pathOf('fail31_factory_router.js'), ['/api/apps/:slug/factory/x']);
  assert.deepEqual(pathOf('fail32_namespace_mount.js'), ['/api/apps/:slug/ns/x']);
  assert.deepEqual(pathOf('fail33b_cross_file_child.js'), ['/:slug/x']);
  assert.deepEqual(pathOf('fail29_path_const.js'), ['/:slug/x']);
  assert.deepEqual(pathOf('fail30_template_const.js'), ['/:slug/x']);
  assert.deepEqual(pathOf('fail40_loop_paths.js'), ['/:slug/a', '/:slug/b']);
  assert.deepEqual(unmounted.map(u => u.key), ['fail35_unmounted_router.js router lostRouter']);
  assert.deepEqual(pathOf('fail43_imported_const_prefix.js'), ['/:slug/x']);
  assert.deepEqual(unreadable.map(u => `${u.file.split('/').pop()} ${u.arg}`).sort(),
    ["fail36_unreadable_path.js pathFor('x')", 'fail44_unknown_const_prefix.js use(MISSING_PREFIX, ...)',
      "index.js server/pro/features/demo.js exports no 'missingRouter'"]);
});

test('a proRouter() mount reaches the route file the Pro entry module exports, with its prefix and guards', () => {
  const { findings, routes, unmounted } = checkRouteAuthz({ root: ROOT, allowlist: {}, idAllowlist: {} });
  assert.deepEqual(findings.filter(f => f.file.endsWith('fail45_pro_router.js')).map(f => f.path), ['/api/apps/:slug/pro']);
  const lazy = routes.filter(r => r.file === 'pass46b_pro_lazy_child.js').map(r => `${r.full} ${r.guard}`).sort();
  assert.deepEqual(lazy, ['/:slug/lazy/x mount', '/api/direct/:slug/x mount']);
  assert.ok(!unmounted.some(u => /fail45|pass46/.test(u.key)));
});

test('a proRouter() mount whose Pro entry module is not installed resolves to nothing and is no error', () => {
  const root = tree();
  for (const f of ['pro/features/demo.js', 'routes/fail45_pro_router.js', 'routes/pass46b_pro_lazy_child.js']) rmSync(join(root, 'server', f));
  const { findings, unmounted, unreadable, routes } = checkRouteAuthz({ root, allowlist: {}, idAllowlist: {} });
  assert.ok(!routes.some(r => /fail45|pass46b/.test(r.file)));
  assert.ok(!unreadable.some(u => /pro|demo|absent/.test(u.arg)), JSON.stringify(unreadable));
  assert.ok(!unmounted.some(u => /pass46/.test(u.key)));
  assert.ok(!findings.some(f => /pass46/.test(f.file)));
});

test('use() prefixes cover by express prefix rules', () => {
  assert.equal(prefixCovers('/', '/:slug/x'), true);
  assert.equal(prefixCovers('/:slug', '/:slug/x'), true);
  assert.equal(prefixCovers('/:slug', '/apps/x'), true);
  assert.equal(prefixCovers('/settings', '/:slug/x'), false);
  assert.equal(prefixCovers('/a/b', '/a'), false);
});

test('--strict exits 1 on the fixture tree and the real tree passes', () => {
  const bad = spawnSync(process.execPath, [SCRIPT, '--strict', '--root', ROOT], { encoding: 'utf8' });
  assert.equal(bad.status, 1, bad.stderr);
  assert.match(bad.stderr, /fail01_requireAuth_only\.js GET \/:slug\/x/);
  assert.match(bad.stderr, /:id routes on an app-scoped table/);
  const real = spawnSync(process.execPath, [SCRIPT, '--strict'], { encoding: 'utf8' });
  assert.equal(real.status, 0, real.stderr);
  assert.match(real.stdout, /\[check-route-authz\] OK/);
});
