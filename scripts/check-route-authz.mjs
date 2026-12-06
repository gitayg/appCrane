#!/usr/bin/env node
/**
 * Watchdog: every app-scoped route must enforce per-app authorization.
 *
 * Why this exists: missing per-tenant authorization on `:slug`-style routes
 * (IDOR / cross-tenant access) is one of the two bug classes behind the 2026
 * disclosure wave against self-hosted PaaS products — Coolify and Dokploy
 * between them published 130 advisories, 55 of them critical, dominated by
 * this and by shell injection (see check-shell-injection.mjs). `requireAuth`
 * alone is NOT enough: it proves *a* user, not that this user may touch THIS
 * app. See the "Per-app authz on per-app resources" feedback memory.
 *
 * What is scanned: every router in server/routes/*.js (any variable created
 * with Router(), not only one named `router`; `Router` imported under another
 * name and `const r2 = router` aliases included) and the routes declared on
 * `app` in server/index.js. Each route's full path is its mount prefix plus its
 * own path. Mounts are traced from server/index.js (an imported router, a
 * namespace import's member, `(await import(..)).name`), through route files
 * that import another route file's router and use() it, and through in-file
 * `router.use(path, subRouter)`; a factory export (`export default createX()`)
 * names the router its local factory returns. A `proRouter('feature', 'name')`
 * mount (AppCrane Pro) is followed into server/pro/features/<feature>.js, read
 * from disk, to the route file whose router that entry module exports; with no
 * entry module (overlay not installed) it mounts nothing. Paths are read from '...', "..."
 * or `...` literals, file-level string constants (and `${CONST}` inside a
 * template), `export const` strings imported from a relative module, and
 * `for (const p of [..literals..])` loops; `router.route(path).get()` chains
 * and router.all included. Comments are stripped before anything is matched,
 * so a guard name in a comment counts for nothing.
 *
 * Silence is not a pass: a router with routes that no mount reaches, a route
 * path that is not readable (a call, a regex, an unknown variable), an
 * UPPER_CASE mount prefix that cannot be resolved and a proRouter() mount whose
 * installed entry module's export cannot be traced are each reported.
 *
 * A route is app-scoped if its full path has an app identifier param
 * (APP_PARAMS: :slug, :appSlug, :app, :appId, ...). It is guarded when ANY of:
 *   1. a guard middleware before its handler: a name in APP_GUARDS (followed
 *      through `import { x as y }` renames, `const g = [..]` arrays and inline
 *      arrays), or an inline/local middleware whose body does an ownership check
 *   2. a `use(...)` carrying such a guard, on the same router (or a parent the
 *      router is mounted through), declared BEFORE the route, whose path prefix
 *      covers the route's path (`use('/settings', guard)` covers nothing under
 *      `/:slug`)
 *   3. an explicit ownership check inside the handler itself (IN_HANDLER_MARKERS,
 *      or a call to a file-local helper that does one; ask.js does this)
 *
 * A route whose only identifier is a row id (`/promotion-requests/:id`) is
 * app-scoped when its handler's own SQL reads or writes an app-scoped table
 * (one with an app_id / app_slug column in server/migrations). Such a route
 * must carry a route-level guard (1 or 2 above; in practice platform admin),
 * or an ID_ALLOWLIST entry naming where the handler checks the LOADED ROW's
 * app. An ownership marker in the handler is NOT enough on its own here:
 * whether it is applied to the row's app, or to something else, takes a human
 * to read, so the reason is written down once rather than inferred.
 *
 * Every exception is an ALLOWLIST / ID_ALLOWLIST entry with its reason. An entry
 * that matches no route is itself a finding, so the lists cannot rot.
 *
 * NOT covered (needs a human or a test): an `:id` route whose SQL lives in a
 * service or in a helper the handler calls (only the handler's own text is
 * read); a guarded `/:slug/x/:id` route whose handler loads the id without
 * `AND app_id = ?` (guard checks app A, row belongs to app B); guards that are
 * factories (`requireX('y')`: reported, so they need a name in APP_GUARDS);
 * a guard applied conditionally (`cond ? next() : requireAppAccess(..)` counts
 * as a guard); an ownership marker that is only mentioned (in a string, or a
 * call whose result is ignored); routes whose app comes from the Host header
 * (the /__appcrane widgets) rather than a path param; a `${expr}` in a path
 * that is not a known constant (read as literal text).
 *
 * Exit 0 always, unless --strict, which exits 1 on findings. Same contract as
 * check-role-patterns.sh so it can be wired into the pre-commit hook and CI.
 * `--root <dir>` scans another tree laid out the same way (used by the test).
 */
import { readdirSync, readFileSync, existsSync } from 'fs';
import { join, dirname, resolve } from 'path';
import { fileURLToPath, pathToFileURL } from 'url';

// Middleware that establishes the caller may act on THIS app (or is a
// platform-wide admin, which is allowed everywhere by design).
export const APP_GUARDS = [
  'requireAppAccess', 'requireAppUser', 'requireAdmin', 'requirePlatformAdmin',
];

// Evidence of an ownership/access check performed inside the handler itself.
export const IN_HANDLER_MARKERS = [
  'requireAppAccess', 'getAppForUser', 'roleForUserOnApp', 'userHasAppPermission',
  'FROM app_users', 'FROM app_user_roles', 'isAppAdmin', 'appForServiceToken',
  'requireDomainAdmin',
  // An explicit platform-admin-only gate inside the handler is also
  // sufficient: a platform admin is authorized on every app by design. (This
  // matched role !== 'admin' until the global admin role was retired, v2.98.0.)
  "role !== 'platform_admin'", 'role !== "platform_admin"',
];

// Route params that name an app. requireAppAccess/requireAppUser read
// req.params.slug only, so a route using one of the others must check access
// in the handler (or be renamed to :slug). `repo` is an app's git repository
// (routes/gitHttp.js).
export const APP_PARAMS = ['slug', 'appSlug', 'app', 'appId', 'app_id', 'app_slug', 'appName', 'repo'];
// Any other param that reads as an app identifier: ends in Slug / _slug
// (`:sourceSlug`, `:target_slug`), or starts with app followed by a capital
// or _ (`:appKey`, `:app_name`). `:targetApp` and `:apple` do not match.
export const APP_PARAM_RE = /^(?:[a-z]\w*Slug|\w+_slug|app(?:[A-Z_]\w*)?)$/;
export const isAppParam = (p) => APP_PARAMS.includes(p) || APP_PARAM_RE.test(p);

// Routes that are intentionally unguarded, with the reason they're safe.
// Keep this list short and justified — every entry is a deliberate exception.
// Key: `<file> <METHOD> <path as written in the file>`.
export const ALLOWLIST = {
  'webhooks.js POST /:token':
    'GitHub webhook — authenticated by an unguessable token + HMAC signature, not a user session',
  'apps.js POST /:slug/deployment-key':
    'Retired in v2.6.0 — returns 410 GONE unconditionally, touches no data',
  'apps.js POST /:slug/deployment-key/recycle':
    'Retired in v2.6.0 — returns 410 GONE unconditionally, touches no data',
  'ask.js GET /sessions/:appSlug':
    'Query is scoped `WHERE app_slug = ? AND user_id = ?` — returns only the caller\'s own sessions',
  'index.js GET /api/apps/:slug/icon':
    'Public by design: the sign-in page and the app topbar show the icon before anyone is signed in. '
    + 'The slug must match ^[a-z0-9][a-z0-9-]*$ and only DATA_DIR/apps/<slug>/icon.<ext> is served '
    + '(SVG under a sandbox CSP); no app data or metadata.',
  'appMcp.js GET /oauth-protected-resource/api/mcp/apps/:slug':
    'RFC 9728 protected-resource metadata: an OAuth client reads it BEFORE it has a token, so it '
    + 'must be unauthenticated. Returns the resource URL, issuer and scopes only: no app name, and the same answer whether or not the app exists; '
    + 'every call that touches the app itself goes through the authenticated MCP front door.',
  'catalog.js GET /:slug/versions':
    'The :slug is a CATALOGUE slug (a curated public project like `odoo`), not an AppCrane app '
    + 'slug — there is no per-app permission that could apply, because the catalogue is identical '
    + 'for every user. The router is behind requireAuth (catalog.js:30), and findEntry() matches '
    + 'the slug against the shipped manifest by exact equality and 404s before any network call, '
    + 'so a caller-supplied slug can never reach an outbound URL.',
};

// `:id`-only routes on an app-scoped table whose handler checks the loaded
// row's app itself. Key: `<file> <METHOD> <path>`. Say WHERE the check is.
export const ID_ALLOWLIST = {
  'appstudio.js POST /:id/approve-plan': 'isAppAdmin(req.user.id, enh.app_slug) or platform_admin, on the loaded row',
  'appstudio.js POST /:id/plan-feedback': 'ensureAppAccessForEnh(req, enh) on the loaded row, then owner/platform admin',
  'appstudio.js POST /:id/redo': 'isAppAdmin(req.user.id, enh.app_slug) or platform_admin, on the loaded row',
  'appstudio.js POST /:id/recode': 'isAppAdmin(req.user.id, enh.app_slug) or platform_admin, on the loaded row',
  'appstudio.js POST /:id/mark-done': 'isAppAdmin(req.user.id, enh.app_slug) or platform_admin, on the loaded row',
  'appstudio.js POST /:id/approve-sandbox': 'isAppAdmin(req.user.id, enh.app_slug) or platform_admin, on the loaded row',
  'appstudio.js POST /:id/reject': 'isAppAdmin(req.user.id, enh.app_slug) or platform_admin, on the loaded row',
  'appstudio.js GET /:id/trace': 'ensureAppAccessForEnh(req, enh) on the loaded row',
  'appstudio.js GET /:id': 'ensureAppAccessForEnh(req, enh) on the loaded row',
  'ask.js GET /session/:sessionId': 'session.user_id must be the caller (or platform_admin): a per-user row',
  'enhancements.js PUT /:id/bucket': 'app_user_roles admin/owner on the row\'s app_slug (or platform_admin); request.ship for shipped',
  'enhancements.js POST /:id/delete': 'row.user_id must be the caller (or platform_admin): the submitter deletes their own request',
  'enhancements.js GET /:id': 'canViewRequest(): submitter, or member of the row\'s app with request.view_app; else 404',
  'identity.js GET /preview-as/:userId': 'platform_admin only (checked on the Bearer session in the handler); :userId is a user, not an app row',
  'plan.js GET /:enhancementId/stream': 'getEnhancement(id, user): row.user_id must be the caller (or platform_admin)',
  'plan.js POST /:enhancementId/feedback': 'getEnhancement(id, user) (own row), then isAppOwnerOrPlatformAdmin on the row\'s app',
  'plan.js POST /:enhancementId/build': 'getEnhancement(id, user) (own row); only app admin/platform_admin queues the build',
  'plan.js GET /job/:jobId': 'job joined to its enhancement; er.user_id must be the caller (or platform_admin)',
  'scim.js DELETE /Users/:id': 'requireScimToken (the IdP\'s provisioning token); :id is a user, deleting that user\'s own sessions',
  'userMcpKeys.js POST /me/mcp-keys/:id/rotate': 'WHERE id = ? AND user_id = ?: the caller\'s own key',
  'userMcpKeys.js DELETE /me/mcp-keys/:id': 'WHERE id = ? AND user_id = ?: the caller\'s own key',
};

const METHODS = ['get', 'post', 'put', 'patch', 'delete', 'all', 'options', 'head'];
const REGEX_PREV = new Set(['', ...'(,=:[!&|?{};+-*%<>~^'.split('')]);
const REGEX_KEYWORDS = /(?:^|[^\w$])(?:return|typeof|case|do|else|in|of|void|yield|await|delete|throw|new)$/;

/**
 * Blank comments (keeping offsets and newlines) and build a "skeleton" in
 * which the inside of every string, template chunk and regex literal is
 * replaced by `x`, so structure (parens, commas, braces, keywords) can be
 * matched on the skeleton and literal text read from `code` at the same offset.
 */
export function lex(src) {
  const code = src.split('');
  const skel = src.split('');
  const n = src.length;
  const tplStack = []; // brace depth at which each open `${` returns to its template
  let depth = 0;
  let i = 0;
  let lastSig = '';
  let lastWordEnd = -1;
  const blank = (a, b, keepNl = true) => {
    for (let k = a; k < b; k++) {
      if (keepNl && src[k] === '\n') continue;
      code[k] = ' '; skel[k] = ' ';
    }
  };
  const fill = (a, b) => { for (let k = a; k < b; k++) if (src[k] !== '\n') skel[k] = 'x'; };
  const readTemplate = (start) => { // start is just after ` or }
    let k = start;
    while (k < n) {
      if (src[k] === '\\') { k += 2; continue; }
      if (src[k] === '`') { fill(start, k); return { end: k + 1, open: false }; }
      if (src[k] === '$' && src[k + 1] === '{') { fill(start, k); return { end: k + 2, open: true }; }
      k++;
    }
    fill(start, n);
    return { end: n, open: false };
  };
  while (i < n) {
    const c = src[i];
    const d = src[i + 1];
    if (c === '/' && d === '/') {
      const e = src.indexOf('\n', i); const end = e === -1 ? n : e;
      blank(i, end); i = end; continue;
    }
    if (c === '/' && d === '*') {
      const e = src.indexOf('*/', i + 2); const end = e === -1 ? n : e + 2;
      blank(i, end); i = end; continue;
    }
    if (c === '\'' || c === '"') {
      let k = i + 1;
      while (k < n && src[k] !== c && src[k] !== '\n') { if (src[k] === '\\') k++; k++; }
      fill(i + 1, k); i = k + 1; lastSig = c; continue;
    }
    if (c === '`') {
      const r = readTemplate(i + 1);
      if (r.open) { tplStack.push(depth); depth++; }
      i = r.end; lastSig = '`'; continue;
    }
    if (c === '/') {
      const prevWord = src.slice(Math.max(0, lastWordEnd - 10), lastWordEnd);
      const isRegex = REGEX_PREV.has(lastSig) || (lastWordEnd === i - countWs(src, i) && REGEX_KEYWORDS.test(prevWord));
      if (isRegex) {
        let k = i + 1; let inClass = false;
        while (k < n && src[k] !== '\n') {
          if (src[k] === '\\') { k += 2; continue; }
          if (src[k] === '[') inClass = true;
          else if (src[k] === ']') inClass = false;
          else if (src[k] === '/' && !inClass) break;
          k++;
        }
        fill(i + 1, k); k++;
        while (k < n && /[a-z]/.test(src[k])) k++;
        i = k; lastSig = '/x'; continue;
      }
    }
    if (c === '{') depth++;
    if (c === '}') {
      depth--;
      if (tplStack.length && tplStack[tplStack.length - 1] === depth) {
        tplStack.pop();
        const r = readTemplate(i + 1);
        if (r.open) { tplStack.push(depth); depth++; }
        i = r.end; lastSig = '`'; continue;
      }
    }
    if (/[\w$]/.test(c)) {
      let k = i; while (k < n && /[\w$]/.test(src[k])) k++;
      lastSig = 'w'; lastWordEnd = k; i = k; continue;
    }
    if (!/\s/.test(c)) lastSig = c;
    i++;
  }
  return { code: code.join(''), skel: skel.join('') };
}

function countWs(src, i) { let k = i; while (k > 0 && /\s/.test(src[k - 1])) k--; return i - k; }

/** Given skel[open] === '(' or '[' or '{', return the close index and top-level comma offsets. */
export function matchClose(skel, open) {
  const pairs = { '(': ')', '[': ']', '{': '}' };
  const stack = [pairs[skel[open]]];
  const commas = [];
  for (let k = open + 1; k < skel.length; k++) {
    const c = skel[k];
    if (c === '(' || c === '[' || c === '{') stack.push(pairs[c]);
    else if (c === ')' || c === ']' || c === '}') {
      stack.pop();
      if (stack.length === 0) return { close: k, commas };
    } else if (c === ',' && stack.length === 1) commas.push(k);
  }
  return { close: skel.length, commas };
}

/** Split the argument list of the call whose `(` is at `open` into {start,end} ranges. */
function args(skel, open) {
  const { close, commas } = matchClose(skel, open);
  const bounds = [open, ...commas, close];
  const out = [];
  for (let k = 0; k < bounds.length - 1; k++) {
    const s = bounds[k] + 1; const e = bounds[k + 1];
    if (skel.slice(s, e).trim()) out.push({ start: s, end: e });
  }
  return { list: out, close };
}

const text = (f, r) => f.code.slice(r.start, r.end).trim();
const shape = (f, r) => f.skel.slice(r.start, r.end).trim();

/** A string-literal argument's value, or null when the argument is not a literal. */
function literal(f, r) {
  const s = text(f, r);
  const m = /^(['"`])([\s\S]*)\1$/.exec(s);
  return m ? m[2] : null;
}

function paramsOf(path) { return [...path.matchAll(/:([A-Za-z_]\w*)/g)].map(m => m[1]); }

/** Does a `use(prefix)` cover a route path? Express prefix match, `:param` matches any segment. */
export function prefixCovers(prefix, path) {
  const ps = prefix.split('/').filter(Boolean);
  const rs = path.split('/').filter(Boolean);
  if (ps.length > rs.length) return false;
  return ps.every((seg, k) => seg.startsWith(':') || seg === rs[k]);
}

function joinPath(a, b) { return (a.replace(/\/$/, '') + '/' + b.replace(/^\//, '')).replace(/\/+$/, '') || '/'; }

/** Parse one source file: imports, routers, uses, routes, local arrays and helpers. */
export function parseFile(name, src, { appVar = null, readModule = null } = {}) {
  const f = { name, ...lex(src) };
  const { skel, code } = f;

  // import { a as b } — b resolves to a.
  f.alias = {};
  for (const m of code.matchAll(/import\s*\{([^}]*)\}\s*from/g)) {
    for (const part of m[1].split(',')) {
      const [orig, local] = part.split(/\s+as\s+/).map(s => s.trim());
      if (orig) f.alias[local || orig] = orig;
    }
  }

  // Router variables. In server/index.js the express app itself is one.
  // `Router` may be imported under another name (import { Router as R }).
  f.routers = new Set();
  f.routerAt = {};
  const routerCtors = ['Router', ...Object.entries(f.alias).filter(([, o]) => o === 'Router').map(([l]) => l)];
  const ctorRe = new RegExp(`(?:const|let|var)\\s+([\\w$]+)\\s*=\\s*(?:new\\s+)?(?:express\\s*\\.\\s*)?(?:${[...new Set(routerCtors)].join('|')})\\s*\\(`, 'g');
  for (const m of skel.matchAll(ctorRe)) { f.routers.add(m[1]); f.routerAt[m[1]] = m.index; }
  if (appVar) f.routers.add(appVar);
  // `const r2 = router;` makes r2 the same router.
  f.routerAlias = {};
  for (const m of skel.matchAll(/(?:const|let|var)\s+([\w$]+)\s*=\s*([\w$]+)\s*;/g)) {
    if (f.routers.has(m[2]) && !f.routers.has(m[1])) { f.routers.add(m[1]); f.routerAlias[m[1]] = m[2]; }
  }

  // `const NAME = '/literal'` string constants, so a path or mount prefix
  // written through one is read instead of skipped.
  f.consts = {};
  for (const m of code.matchAll(/(?:const|let|var)\s+([\w$]+)\s*=\s*(?:'([^'\\\n]*)'|"([^"\\\n]*)"|`([^`$\\]*)`)\s*[;\n]/g)) {
    f.consts[m[1]] = m[2] ?? m[3] ?? m[4];
  }
  // ...and string constants imported from another module
  // (`import { RESERVED_APP_PATH } from '../services/appOrigin.js'`).
  if (readModule) {
    for (const m of code.matchAll(/import\s*\{([^}]*)\}\s*from\s*['"](\.{1,2}\/[^'"]+\.js)['"]/g)) {
      const other = readModule(m[2]);
      if (!other) continue;
      const exported = {};
      for (const e of lex(other).code.matchAll(/export\s+const\s+([\w$]+)\s*=\s*(?:'([^'\\\n]*)'|"([^"\\\n]*)"|`([^`$\\]*)`)\s*[;\n]/g)) {
        exported[e[1]] = e[2] ?? e[3] ?? e[4];
      }
      for (const part of m[1].split(',')) {
        const [orig, local] = part.split(/\s+as\s+/).map(x => x.trim());
        if (orig && Object.hasOwn(exported, orig)) f.consts[local || orig] = exported[orig];
      }
    }
  }

  // `for (const p of ['/a', '/b'])` loop variables over literal arrays: a
  // route registered in such a loop is read once per element.
  f.loopVars = {};
  for (const m of skel.matchAll(/for\s*\(\s*(?:const|let|var)\s+([\w$]+)\s+of\s*\[/g)) {
    const { list } = argsBracket(skel, m.index + m[0].length - 1);
    const vals = list.map(x => literal(f, x));
    if (vals.length && vals.every(v => v !== null)) f.loopVars[m[1]] = vals;
  }

  // Routers imported from other route files: name -> { file, exp } (exp '*'
  // for a namespace, whose members are read as ns.member).
  f.routeImports = {};
  const dirRe = '\\.\\/(?:routes\\/)?';
  for (const m of code.matchAll(new RegExp(`import\\s+(?:([\\w$]+)\\s*,?\\s*)?(?:\\{([^}]*)\\}|\\*\\s*as\\s+([\\w$]+))?\\s*from\\s*['"]${dirRe}([\\w.-]+\\.js)['"]`, 'g'))) {
    if (m[1]) f.routeImports[m[1]] = { file: m[4], exp: 'default' };
    if (m[3]) f.routeImports[m[3]] = { file: m[4], exp: '*' };
    if (m[2]) for (const part of m[2].split(',')) {
      const [orig, local] = part.split(/\s+as\s+/).map(x => x.trim());
      if (orig) f.routeImports[local || orig] = { file: m[4], exp: orig };
    }
  }
  for (const m of code.matchAll(new RegExp(`(?:const|let|var)\\s+([\\w$]+)\\s*=\\s*await\\s+import\\(\\s*['"]${dirRe}([\\w.-]+\\.js)['"]\\s*\\)`, 'g'))) {
    f.routeImports[m[1]] = { file: m[2], exp: '*' };
  }

  // `proRouter` imported from the AppCrane Pro registry (server/pro/index.js),
  // under any local name.
  f.proRouterNames = new Set();
  for (const m of code.matchAll(/import\s*\{([^}]*)\}\s*from\s*['"]((?:\.{1,2}\/)+(?:[\w.-]+\/)*pro\/index\.js)['"]/g)) {
    for (const part of m[1].split(',')) {
      const [orig, local] = part.split(/\s+as\s+/).map(x => x.trim());
      if (orig === 'proRouter') f.proRouterNames.add(local || orig);
    }
  }

  // Local `const x = [...]` arrays (middleware bundles).
  f.arrays = {};
  for (const m of skel.matchAll(/(?:const|let|var)\s+([\w$]+)\s*=\s*\[/g)) {
    const open = m.index + m[0].length - 1;
    const { list } = argsBracket(skel, open);
    f.arrays[m[1]] = list;
  }

  // Local functions (declarations and `const x = (..) =>` / `function`), with bodies.
  f.funcs = {};
  for (const m of skel.matchAll(/(?:async\s+)?function\s*\*?\s*([\w$]+)\s*\(/g)) {
    const { close } = matchClose(skel, m.index + m[0].length - 1);
    const b = skel.indexOf('{', close);
    if (b === -1) continue;
    f.funcs[m[1]] = { start: m.index, end: matchClose(skel, b).close + 1 };
  }
  for (const m of skel.matchAll(/(?:const|let|var)\s+([\w$]+)\s*=\s*(?:async\s*)?(?:\(([^()]*)\)|([\w$]+))\s*=>\s*/g)) {
    const at = m.index + m[0].length;
    const end = skel[at] === '{' ? matchClose(skel, at).close + 1 : endOfExpr(skel, at);
    f.funcs[m[1]] = { start: m.index, end };
  }

  // Calls on a router: use, route(...).verb chains, and verbs.
  f.uses = [];
  f.routes = [];
  f.unreadable = [];
  const recv = [...f.routers].map(r => r.replace(/\$/g, '\\$')).join('|');
  if (!recv) return f;
  const callRe = new RegExp(`(?<![\\w$.])(${recv})\\s*\\.\\s*(use|route|${METHODS.join('|')})\\s*\\(`, 'g');
  for (const m of skel.matchAll(callRe)) {
    const [, written, verb] = m;
    const router = f.routerAlias[written] || written;
    const open = m.index + m[0].length - 1;
    const { list, close } = args(skel, open);
    const line = src.slice(0, m.index).split('\n').length;
    if (verb === 'use') {
      let first = list[0] && literal(f, list[0]);
      let unknownPrefix = null;
      if (list[0] && first == null) {
        const id = text(f, list[0]);
        if (Object.hasOwn(f.consts, id)) first = f.consts[id];
        // An UPPER_CASE name in the path position is a path constant this
        // check could not read; a router mounted behind it has no known prefix.
        else if (/^[A-Z][A-Z0-9_]*$/.test(id)) unknownPrefix = id;
      }
      if (first != null && first.includes('${')) first = substConsts(f, first);
      const rest = first !== null && first !== undefined ? list.slice(1) : list;
      f.uses.push({ router, at: m.index, prefix: first ?? '', mws: rest, line, unknownPrefix });
      continue;
    }
    if (verb === 'route') {
      const rp = list[0] && pathsOf(f, list[0]);
      if (!rp) { if (list[0]) f.unreadable.push({ router, line, arg: text(f, list[0]) }); continue; }
      const path = rp[0];
      // .get(...).post(...) chained after route(path)
      let k = close + 1;
      for (;;) {
        const cm = /^\s*\.\s*([a-z]+)\s*\(/.exec(skel.slice(k));
        if (!cm || !METHODS.includes(cm[1])) break;
        const o = k + cm[0].length - 1;
        const a = args(skel, o);
        f.routes.push({ router, at: m.index, method: cm[1], path, mws: a.list.slice(0, -1), handler: a.list[a.list.length - 1], line });
        k = a.close + 1;
      }
      continue;
    }
    if (!list.length) continue;
    const paths = pathsOf(f, list[0]);
    if (list.length < 2) continue; // app.get('trust proxy'), map.get(key), ...
    if (!paths) {
      // A string that is not a path is a setting (app.get('etag', fn) does not
      // exist, but app.set does); anything else is a path we could not read.
      if (literal(f, list[0]) === null) f.unreadable.push({ router, line, arg: text(f, list[0]) });
      continue;
    }
    for (const path of paths) {
      f.routes.push({ router, at: m.index, method: verb, path, mws: list.slice(1, -1), handler: list[list.length - 1], line });
    }
  }
  return f;
}

function argsBracket(skel, open) {
  const { close, commas } = matchClose(skel, open);
  const bounds = [open, ...commas, close];
  const list = [];
  for (let k = 0; k < bounds.length - 1; k++) {
    const s = bounds[k] + 1; const e = bounds[k + 1];
    if (skel.slice(s, e).trim()) list.push({ start: s, end: e });
  }
  return { list, close };
}

function endOfExpr(skel, at) {
  for (let k = at; k < skel.length; k++) {
    const c = skel[k];
    if (c === '(' || c === '[' || c === '{') { k = matchClose(skel, k).close; continue; }
    if (c === ';' || c === '\n' || c === ')' || c === ']' || c === '}' || c === ',') return k;
  }
  return skel.length;
}

/** A route's first argument as a list of paths (string literal or array of them), else null. */
function pathsOf(f, r) {
  let one = literal(f, r);
  if (one === null) {
    const id = text(f, r);
    if (Object.hasOwn(f.consts, id)) one = f.consts[id];
  }
  if (one !== null && one.includes('${')) one = substConsts(f, one);
  if (one !== null) return one.startsWith('/') ? [one] : null;
  const loop = f.loopVars[text(f, r)];
  if (loop) return loop.every(v => v.startsWith('/')) ? loop : null;
  const s = shape(f, r);
  if (s.startsWith('[')) {
    const { list } = argsBracket(f.skel, r.start + f.skel.slice(r.start).indexOf('['));
    const vals = list.map(x => { const t = text(f, x); return Object.hasOwn(f.consts, t) ? f.consts[t] : literal(f, x); });
    if (vals.length && vals.every(v => v !== null && v.startsWith('/'))) return vals;
  }
  return null;
}

/** `${NAME}` in a template path replaced by the file's string constant NAME, when it has one. */
function substConsts(f, s) {
  return s.replace(/\$\{\s*([\w$]+)\s*\}/g, (all, id) => (Object.hasOwn(f.consts, id) ? f.consts[id] : all));
}

/** Does this code (comments stripped, strings kept) carry an ownership check? */
function hasMarker(body, helpers) {
  return IN_HANDLER_MARKERS.some(mk => body.includes(mk))
    || helpers.some(fn => new RegExp(`(?<![\\w$.])${fn.replace(/\$/g, '\\$')}\\s*\\(`).test(body));
}

/**
 * Names of file-local functions whose body performs an ownership check or calls
 * a guard. A call to one of these inside a handler counts as authorization.
 */
function localHelpers(f) {
  const out = [];
  let grew = true;
  while (grew) {
    grew = false;
    for (const [name, r] of Object.entries(f.funcs)) {
      if (out.includes(name)) continue;
      const body = f.code.slice(r.start, r.end);
      const guardCall = APP_GUARDS.some(g => new RegExp(`(?<![\\w$.])${g}\\s*\\(`).test(body));
      if (hasMarker(body, out) || guardCall) { out.push(name); grew = true; }
    }
  }
  return out;
}

/** Is a middleware argument (identifier, array, inline function, spread) a per-app guard? */
function isGuard(f, r, helpers, seen = new Set()) {
  const s = shape(f, r);
  const t = text(f, r);
  if (s.startsWith('...')) return isGuard(f, { start: r.start + f.skel.slice(r.start).indexOf('...') + 3, end: r.end }, helpers, seen);
  if (s.startsWith('[')) {
    const { list } = argsBracket(f.skel, r.start + f.skel.slice(r.start).indexOf('['));
    return list.some(x => isGuard(f, x, helpers, seen));
  }
  const id = /^([\w$]+(?:\s*\.\s*[\w$]+)*)$/.exec(t);
  if (id) {
    const last = id[1].split('.').pop().trim();
    const resolved = f.alias[last] || last;
    if (APP_GUARDS.includes(resolved)) return true;
    if (seen.has(last)) return false;
    seen.add(last);
    if (f.arrays[last]) return f.arrays[last].some(x => isGuard(f, x, helpers, seen));
    return helpers.includes(last);
  }
  // Inline middleware: (req, res, next) => { ...ownership check... }
  if (/^(?:async\s*)?(?:function\b|\([^)]*\)\s*=>|[\w$]+\s*=>)/.test(s)) return hasMarker(t, helpers);
  return false;
}

/**
 * The route-file router a `use()` argument names, or null: an imported router
 * (`import x from './routes/f.js'`, `{ a as b }`), a namespace member
 * (`import * as ns` / `const ns = await import(...)`, then `ns.name`), or
 * `(await import('./routes/f.js')).name`.
 */
function mountTarget(f, t, pro = null) {
  const proCall = proRouterCall(f, t);
  if (proCall) {
    if (proCall.error) return { error: proCall.error };
    return pro ? pro(proCall.feature, proCall.name) : { absent: true };
  }
  const dyn = /^\(\s*await\s+import\(\s*['"]\.\/(?:routes\/)?([\w.-]+\.js)['"]\s*\)\s*\)\s*\.\s*([\w$]+)$/.exec(t);
  if (dyn) return { file: dyn[1], exp: dyn[2] };
  const member = /^([\w$]+)\s*\.\s*([\w$]+)$/.exec(t);
  if (member && f.routeImports[member[1]]?.exp === '*') return { file: f.routeImports[member[1]].file, exp: member[2] };
  const imp = f.routeImports[t];
  return imp && imp.exp !== '*' ? imp : null;
}

/**
 * `proRouter('feature', 'name')` (imported from server/pro/index.js) or
 * `(await import('./pro/index.js')).proRouter('feature', 'name')`: the router
 * the AppCrane Pro overlay's entry module for that feature exports as `name`.
 * Returns { feature, name }, { error } for a call this check cannot read, or null.
 */
function proRouterCall(f, t) {
  const argRe = '\\(\\s*([\'"])(\\w+)\\1\\s*,\\s*([\'"])([\\w$]+)\\3\\s*\\)';
  const dyn = new RegExp(`^\\(\\s*await\\s+import\\(\\s*['"](?:\\.{1,2}\\/)+(?:[\\w.-]+\\/)*pro\\/index\\.js['"]\\s*\\)\\s*\\)\\s*\\.\\s*proRouter\\s*${argRe}$`).exec(t);
  if (dyn) return { feature: dyn[2], name: dyn[4] };
  const call = /^([\w$]+)\s*\(/.exec(t);
  if (call && f.proRouterNames.has(call[1])) {
    const m = new RegExp(`^[\\w$]+\\s*${argRe}$`).exec(t);
    return m ? { feature: m[2], name: m[4] } : { error: t };
  }
  if (/(?<![\w$])proRouter\s*\(/.test(t)) return { error: t };
  return null;
}

/**
 * Resolve a proRouter(feature, name) mount against the overlay entry module
 * server/pro/features/<feature>.js, parsed from disk (never imported). Returns
 * { file, exp } for the route file and the export the router is, { absent }
 * when the entry module is not installed (the stub answers 402, no routes), or
 * { error } when it is installed and the export cannot be traced.
 */
export function proResolver(root) {
  const routesDir = resolve(root, 'server', 'routes');
  const cache = new Map();
  const parseEntry = (feature) => {
    const path = join(root, 'server', 'pro', 'features', `${feature}.js`);
    if (!/^\w+$/.test(feature) || !existsSync(path)) return null;
    const src = readFileSync(path, 'utf8');
    const e = { path, ...lex(src) };
    // Imports: local -> { spec, exp }.
    e.imports = {};
    for (const m of e.code.matchAll(/import\s+(?:([\w$]+)\s*,?\s*)?(?:\{([^}]*)\})?\s*from\s*['"]([^'"]+)['"]/g)) {
      if (m[1]) e.imports[m[1]] = { spec: m[3], exp: 'default' };
      if (m[2]) for (const part of m[2].split(',')) {
        const [orig, local] = part.split(/\s+as\s+/).map(x => x.trim());
        if (orig) e.imports[local || orig] = { spec: m[3], exp: orig };
      }
    }
    // Loader tables: `const routes = { coder: () => import('../../routes/coder.js') }`.
    e.loaders = {};
    for (const m of e.skel.matchAll(/(?:const|let|var)\s+([\w$]+)\s*=\s*\{/g)) {
      const open = m.index + m[0].length - 1;
      const body = e.code.slice(open, matchClose(e.skel, open).close);
      for (const l of body.matchAll(/([\w$]+)\s*:\s*(?:async\s*)?\(\s*\)\s*=>\s*import\(\s*['"]([^'"]+)['"]\s*\)/g)) e.loaders[`${m[1]}.${l[1]}`] = l[2];
    }
    // Local functions, for `lazyRouter(load)` wrappers.
    e.funcs = {};
    for (const m of e.skel.matchAll(/function\s+([\w$]+)\s*\(/g)) {
      const { close } = matchClose(e.skel, m.index + m[0].length - 1);
      const b = e.skel.indexOf('{', close);
      if (b !== -1) e.funcs[m[1]] = e.code.slice(m.index, matchClose(e.skel, b).close + 1);
    }
    return e;
  };
  const routeFile = (e, spec, exp) => {
    const file = resolve(dirname(e.path), spec);
    if (dirname(file) !== routesDir) return { error: `${spec} is not a server/routes file` };
    if (!existsSync(file)) return { error: `${spec} is not installed` };
    return { file: file.slice(routesDir.length + 1), exp };
  };
  const fromLocal = (e, local) => {
    const imp = e.imports[local];
    if (imp && imp.spec.startsWith('.')) return routeFile(e, imp.spec, imp.exp);
    return null;
  };
  return (feature, name) => {
    const key = `${feature}.${name}`;
    if (cache.has(key)) return cache.get(key);
    if (!cache.has(feature)) cache.set(feature, parseEntry(feature));
    const e = cache.get(feature);
    let out;
    if (!e) out = { absent: true };
    else {
      const where = `server/pro/features/${feature}.js`;
      for (const m of e.code.matchAll(/export\s*\{([^}]*)\}/g)) {
        for (const part of m[1].split(',')) {
          const [local, exp] = part.split(/\s+as\s+/).map(x => x.trim());
          if ((exp || local) === name) out = fromLocal(e, local) || { error: `${where}: export ${name} is not an imported route file's router` };
        }
      }
      const c = new RegExp(`export\\s+(?:const|let|var)\\s+${name.replace(/\$/g, '\\$')}\\s*=\\s*`).exec(e.skel);
      if (!out && c) {
        const at = c.index + c[0].length;
        const init = e.code.slice(at, endOfExpr(e.skel, at)).trim();
        const wrap = /^([\w$]+)\s*\(([\s\S]*)\)$/.exec(init);
        if (/^[\w$]+$/.test(init)) out = fromLocal(e, init);
        else if (wrap && e.funcs[wrap[1]] && /\.\s*default\b/.test(e.funcs[wrap[1]])) {
          // lazyRouter(load): the router is the default export of the module `load` imports.
          const direct = /^\s*(?:async\s*)?\(\s*\)\s*=>\s*import\(\s*['"]([^'"]+)['"]\s*\)\s*$/.exec(wrap[2]);
          const spec = direct ? direct[1] : e.loaders[wrap[2].replace(/\s+/g, '')];
          if (spec) out = routeFile(e, spec, 'default');
        }
        out ||= { error: `${where}: export ${name} = ${init.slice(0, 60)} is not a router this check can trace` };
      }
      out ||= { error: `${where} exports no '${name}'` };
    }
    cache.set(key, out);
    return out;
  };
}

/**
 * Mount table from server/index.js: route file -> list of { prefix, export }.
 * Matches `app.use('/p', X)` for every form mountTarget() reads.
 */
export function parseMounts(indexSrc, { readModule = null, pro = null } = {}) {
  const f = parseFile('index.js', indexSrc, { appVar: 'app', readModule });
  const mounts = [];
  const unresolved = [];
  for (const u of f.uses) {
    if (u.router !== 'app') continue;
    for (const mw of u.mws) {
      const target = mountTarget(f, text(f, mw), pro);
      if (target?.error) unresolved.push({ line: u.line, arg: target.error });
      if (target?.file) {
        const guarded = u.mws.slice(0, u.mws.indexOf(mw)).some(x => isGuard(f, x, localHelpers(f)));
        mounts.push({ ...target, prefix: u.prefix || '/', guarded, line: u.line });
      }
    }
  }
  return { mounts, unresolved, index: f };
}

/**
 * Which router variable does `export default X` / `export const X` / `export { X as y }`
 * name? A factory export (`export default createXRouter()`, `export const r = makeR()`)
 * names the router the local factory function returns.
 */
function exportedRouters(f) {
  const out = {};
  for (const r of f.routers) {
    if (new RegExp(`export\\s+(?:const|let|var)\\s+${r.replace(/\$/g, '\\$')}\\b`).test(f.skel)) out[r] = r;
  }
  const d = /export\s+default\s+([\w$]+)\s*;?/.exec(f.skel);
  if (d && f.routers.has(d[1])) out.default = d[1];
  for (const m of f.code.matchAll(/export\s*\{([^}]*)\}/g)) {
    for (const part of m[1].split(',')) {
      const [local, exp] = part.split(/\s+as\s+/).map(s => s.trim());
      if (f.routers.has(local)) out[exp || local] = local;
    }
  }
  const factoryRouter = (fn) => {
    const r = f.funcs[fn];
    if (!r) return null;
    const inside = [...f.routers].filter(x => f.routerAt[x] > r.start && f.routerAt[x] < r.end);
    const body = f.skel.slice(r.start, r.end);
    return inside.find(x => new RegExp(`return\\s+${x.replace(/\$/g, '\\$')}\\b`).test(body)) || inside[0] || null;
  };
  const fd = /export\s+default\s+([\w$]+)\s*\(/.exec(f.skel);
  if (fd && factoryRouter(fd[1])) out.default = factoryRouter(fd[1]);
  for (const m of f.skel.matchAll(/export\s+(?:const|let|var)\s+([\w$]+)\s*=\s*([\w$]+)\s*\(/g)) {
    const r = factoryRouter(m[2]);
    if (r) out[m[1]] = r;
  }
  return out;
}

/**
 * Scan a tree. Returns { findings, staleAllowlist, routes } where each finding
 * is { file, line, key, path }.
 */
/** Tables with an app_id / app_slug column, from server/migrations/*.sql. */
export function appScopedTables(root) {
  const dir = join(root, 'server', 'migrations');
  const out = new Set();
  if (!existsSync(dir)) return out;
  for (const file of readdirSync(dir).filter(x => x.endsWith('.sql'))) {
    const sql = readFileSync(join(dir, file), 'utf8');
    for (const m of sql.matchAll(/CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?["`]?(\w+)["`]?\s*\(([\s\S]*?)\n\s*\)\s*;/gi)) {
      if (/\bapp_(?:id|slug)\b/.test(m[2])) out.add(m[1]);
    }
    for (const m of sql.matchAll(/ALTER\s+TABLE\s+["`]?(\w+)["`]?\s+ADD\s+(?:COLUMN\s+)?app_(?:id|slug)\b/gi)) out.add(m[1]);
  }
  return out;
}

const ID_PARAM = /^(?:id|[a-z]\w*Id|[a-z]\w*_id)$/;

export function checkRouteAuthz({ root, allowlist = ALLOWLIST, idAllowlist = ID_ALLOWLIST } = {}) {
  const tables = [...appScopedTables(root)];
  const tableRe = tables.length
    ? new RegExp(`\\b(?:FROM|JOIN|UPDATE|INTO)\\s+["\`]?(${tables.join('|')})\\b`, 'i')
    : null;
  const routesDir = join(root, 'server', 'routes');
  const indexPath = join(root, 'server', 'index.js');
  const indexSrc = existsSync(indexPath) ? readFileSync(indexPath, 'utf8') : '';
  const reader = (dir) => (spec) => {
    const path = resolve(dir, spec);
    return existsSync(path) ? readFileSync(path, 'utf8') : null;
  };
  const pro = proResolver(root);
  const { mounts, unresolved, index } = parseMounts(indexSrc, { readModule: reader(join(root, 'server')), pro });

  const files = readdirSync(routesDir).filter(x => x.endsWith('.js')).sort();
  const parsed = files.map(file => {
    const src = readFileSync(join(routesDir, file), 'utf8');
    return { file, src, f: parseFile(file, src, { readModule: reader(routesDir) }) };
  });
  if (indexSrc) parsed.push({ file: 'index.js', src: indexSrc, f: index, isIndex: true });

  const findings = [];
  const idFindings = [];
  const unmounted = [];
  const unreadable = unresolved.map(u => ({ file: 'server/index.js', ...u }));
  const proUnresolved = new Map();
  const seenKeys = new Set();
  const all = [];

  // Mounts reaching each route file: from server/index.js, then from any route
  // file that imports another's router and use()s it, resolved until stable.
  const ext = {};                 // file -> [{ exp, prefix, guarded }]
  const addExt = (file, m) => {
    const list = (ext[file] ||= []);
    if (list.some(x => x.exp === m.exp && x.prefix === m.prefix && x.guarded === m.guarded)) return false;
    list.push(m);
    return true;
  };
  for (const m of mounts) addExt(m.file, { exp: m.exp, prefix: m.prefix, guarded: m.guarded });
  for (const p of parsed) {
    p.helpers = localHelpers(p.f);
    p.exported = p.isIndex ? {} : exportedRouters(p.f);
  }

  // Each router's prefixes: [{ prefix, guarded, reached }]. `reached` is
  // false for the fallback a router gets when nothing mounts it.
  const prefixesOf = ({ file, f, isIndex, helpers, exported }) => {
    const prefixes = {};
    for (const r of f.routers) prefixes[r] = [];
    if (isIndex) prefixes.app = [{ prefix: '', guarded: false, reached: true }];
    for (const [exp, r] of Object.entries(exported)) {
      for (const m of (ext[file] || []).filter(x => x.exp === exp)) prefixes[r].push({ prefix: m.prefix, guarded: m.guarded, reached: true });
    }
    for (const [alias, r] of Object.entries(f.routerAlias)) prefixes[alias] = prefixes[r];
    // In-file sub-router mounts, resolved outer to inner until stable. A router
    // reached only through an in-file `use(path, sub)` inherits that path and
    // the guards before it.
    for (let pass = 0; pass < 5; pass++) {
      for (const u of f.uses) {
        for (let k = 0; k < u.mws.length; k++) {
          const name = text(f, u.mws[k]);
          if (!f.routers.has(name) || name === u.router || f.routerAlias[name] === u.router) continue;
          const before = u.mws.slice(0, k).some(x => isGuard(f, x, helpers));
          const parentGuardedAt = (path) => guardedByUse(f, helpers, u.router, u.at, path);
          for (const p of prefixes[u.router].length ? prefixes[u.router] : [{ prefix: '', guarded: false, reached: false }]) {
            const prefix = joinPath(p.prefix, u.prefix || '/');
            if (prefixes[name].some(x => x.prefix === prefix && x.reached === p.reached)) continue;
            prefixes[name].push({ prefix, guarded: p.guarded || before || parentGuardedAt(u.prefix || '/'), reached: p.reached });
          }
        }
      }
    }
    return prefixes;
  };

  for (let pass = 0, grew = true; grew && pass < 10; pass++) {
    grew = false;
    for (const p of parsed) {
      if (p.isIndex) continue;
      const prefixes = prefixesOf(p);
      for (const u of p.f.uses) {
        for (let k = 0; k < u.mws.length; k++) {
          const target = mountTarget(p.f, text(p.f, u.mws[k]), pro);
          if (target?.error) proUnresolved.set(`${p.file}:${u.line}`, { file: `server/routes/${p.file}`, line: u.line, arg: target.error });
          if (!target?.file) continue;
          const before = u.mws.slice(0, k).some(x => isGuard(p.f, x, p.helpers));
          const parentGuarded = guardedByUse(p.f, p.helpers, u.router, u.at, u.prefix || '/');
          for (const par of prefixes[u.router] || []) {
            if (!par.reached) continue;
            const m = { exp: target.exp, prefix: joinPath(par.prefix, u.prefix || '/'), guarded: par.guarded || before || parentGuarded };
            if (addExt(target.file, m)) grew = true;
          }
        }
      }
    }
  }

  for (const p of parsed) {
    const { file, f, isIndex, helpers } = p;
    const prefixes = prefixesOf(p);
    const shownFile = isIndex ? 'server/index.js' : `server/routes/${file}`;
    for (const u of f.unreadable) unreadable.push({ file: shownFile, line: u.line, arg: u.arg });
    for (const u of f.uses) {
      if (!u.unknownPrefix) continue;
      const mountsRouter = u.mws.some(x => { const t = text(f, x); return f.routers.has(t) || mountTarget(f, t, pro); });
      if (mountsRouter) unreadable.push({ file: shownFile, line: u.line, arg: `use(${u.unknownPrefix}, ...)` });
    }
    if (!isIndex) {
      for (const r of f.routers) {
        if (f.routerAlias[r] || !f.routes.some(x => x.router === r || f.routerAlias[x.router] === r)) continue;
        if (prefixes[r].some(x => x.reached)) continue;
        const at = f.routerAt[r] ?? 0;
        unmounted.push({ file: shownFile, line: f.code.slice(0, at).split('\n').length, router: r, key: `${file} router ${r}` });
      }
    }

    for (const r of f.routes) {
      const key = `${file} ${r.method.toUpperCase()} ${r.path}`;
      const mountList = prefixes[r.router]?.some(x => x.reached) ? prefixes[r.router].filter(x => x.reached)
        : prefixes[r.router]?.length ? prefixes[r.router] : [{ prefix: '', guarded: false }];
      for (const mount of mountList) {
        const full = joinPath(mount.prefix, r.path);
        const appScoped = paramsOf(full).some(isAppParam);
        const inline = r.mws.some(x => isGuard(f, x, helpers));
        const viaUse = guardedByUse(f, helpers, r.router, r.at, r.path);
        const handlerSrc = handlerBody(f, r.handler);
        const inHandler = hasMarker(handlerSrc, helpers);
        const guard = inline ? 'inline' : viaUse ? 'use' : mount.guarded ? 'mount' : inHandler ? 'handler' : null;
        all.push({ file, line: r.line, key, full, appScoped, guard, handlerSrc });
        if (!appScoped) {
          const idParam = paramsOf(full).some(p => ID_PARAM.test(p));
          const table = idParam && tableRe && tableRe.exec(handlerSrc);
          if (!table) continue;
          if (idAllowlist[key]) { seenKeys.add(key); continue; }
          if (guard && guard !== 'handler') continue;
          idFindings.push({ file: isIndex ? 'server/index.js' : `server/routes/${file}`, line: r.line, key, path: full, table: table[1] });
          continue;
        }
        if (allowlist[key]) { seenKeys.add(key); continue; }
        if (!guard) {
          findings.push({ file: isIndex ? 'server/index.js' : `server/routes/${file}`, line: r.line, key, path: full });
        }
      }
    }
  }

  unreadable.push(...proUnresolved.values());
  const absentPro = absentOverlayRoutes(root);
  const staleAllowlist = [...Object.keys(allowlist), ...Object.keys(idAllowlist)]
    .filter(k => !seenKeys.has(k) && !all.some(a => a.key === k) && !absentPro.has(k.split(' ')[0]));
  // De-duplicate (a router mounted twice yields the same finding twice).
  const dedupe = (l) => [...new Map(l.map(x => [`${x.file}:${x.line}:${x.key}:${x.path}`, x])).values()];
  return {
    findings: dedupe(findings), idFindings: dedupe(idFindings), staleAllowlist, routes: all, tables,
    unmounted, unreadable,
  };
}

/**
 * Route files of the AppCrane Pro overlay (the .gitignore block "# AppCrane Pro
 * overlay") that are not installed in this tree. Their entries are checked
 * when the overlay is installed, and are not stale without it.
 */
function absentOverlayRoutes(root) {
  const gi = join(root, '.gitignore');
  if (!existsSync(gi)) return new Set();
  const lines = readFileSync(gi, 'utf8').split('\n');
  const start = lines.findIndex(l => l.startsWith('# AppCrane Pro overlay'));
  if (start < 0) return new Set();
  const out = new Set();
  for (const l of lines.slice(start + 1)) {
    if (!l.trim()) break;
    const m = /^\/server\/routes\/([^/]+\.js)$/.exec(l.trim());
    if (m && !existsSync(join(root, 'server', 'routes', m[1]))) out.add(m[1]);
  }
  return out;
}

/** A route is guarded by a `use(...)` on its router declared before it whose prefix covers its path. */
function guardedByUse(f, helpers, router, at, path) {
  return f.uses.some(u => u.router === router && u.at < at
    && prefixCovers(u.prefix || '/', path)
    && u.mws.some(x => isGuard(f, x, helpers)));
}

/** The handler's source: an inline function, or the body of the local function it names. */
function handlerBody(f, h) {
  if (!h) return '';
  const t = text(f, h);
  const id = /^([\w$]+)$/.exec(t);
  if (id) return f.funcs[id[1]] ? f.code.slice(f.funcs[id[1]].start, f.funcs[id[1]].end) : '';
  return t;
}

function main() {
  const argv = process.argv.slice(2);
  const STRICT = argv.includes('--strict');
  const ri = argv.indexOf('--root');
  const root = ri !== -1 ? resolve(argv[ri + 1]) : join(dirname(fileURLToPath(import.meta.url)), '..');
  const { findings, idFindings, staleAllowlist, unmounted, unreadable } = checkRouteAuthz({ root });

  if (!findings.length && !idFindings.length && !staleAllowlist.length && !unmounted.length && !unreadable.length) {
    console.log('[check-route-authz] OK — every app-scoped route enforces per-app authorization.');
    process.exit(0);
  }
  if (findings.length) {
    console.error('[check-route-authz] App-scoped routes with no per-app authorization:\n');
    for (const x of findings) {
      const shown = x.path !== x.key.split(' ').slice(2).join(' ') ? `  (mounted as ${x.path})` : '';
      console.error(`  ${x.file}:${x.line}  ${x.key}${shown}`);
    }
    console.error(`
${findings.length} route(s) take an app identifier but never check the caller may
access THAT app. requireAuth alone is not sufficient — it proves a valid user,
not an authorized one. Fix by adding requireAppAccess/requireAppUser to the
route, or an explicit ownership check in the handler. If the route is
deliberately public, add it to ALLOWLIST in this script with a reason.`);
  }
  if (idFindings.length) {
    console.error('\n[check-route-authz] :id routes on an app-scoped table with no route-level guard:\n');
    for (const x of idFindings) console.error(`  ${x.file}:${x.line}  ${x.key}  (table ${x.table})`);
    console.error(`
${idFindings.length} route(s) load a row of an app-scoped table by id. Either gate
the route (requirePlatformAdmin, or move it under /:slug with requireAppAccess
and load the row WHERE id = ? AND app_id = ?), or check the loaded row's app in
the handler AND add the route to ID_ALLOWLIST in this script saying where.`);
  }
  if (unmounted.length) {
    console.error('\n[check-route-authz] Routers with routes that no mount could be traced to:\n');
    for (const x of unmounted) console.error(`  ${x.file}:${x.line}  ${x.key}`);
    console.error(`
${unmounted.length} router(s) are never mounted in a way this check reads, so their
routes were checked at their bare path, without the mount's prefix (which may
hold :slug) or the mount's guards. Mount them from server/index.js or from a
route file with app.use / router.use and a literal (or const) prefix, export
them as a router variable or a local factory call, or remove them.`);
  }
  if (unreadable.length) {
    console.error('\n[check-route-authz] Routes whose path could not be read:\n');
    for (const x of unreadable) console.error(`  ${x.file}:${x.line}  ${x.arg}`);
    console.error(`
${unreadable.length} route(s) take a path that is not a string literal, an array of
them, or a file-level string constant, so whether it names an app is unknown.
Write the path as a literal.`);
  }
  if (staleAllowlist.length) {
    console.error('\n[check-route-authz] ALLOWLIST entries that match no route (remove or fix the key):');
    for (const k of staleAllowlist) console.error(`  ${k}`);
  }
  process.exit(STRICT ? 1 : 0);
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) main();
