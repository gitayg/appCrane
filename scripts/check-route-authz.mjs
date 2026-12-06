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
 * with Router(), not only one named `router`) and the routes declared on
 * `app` in server/index.js. Each route's full path is its mount prefix from
 * server/index.js (or an in-file `router.use(path, subRouter)`) plus its own
 * path, read from '...', "..." or `...` literals, `router.route(path).get()`
 * chains and router.all included. Comments are stripped before anything is
 * matched, so a guard name in a comment counts for nothing.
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
 * `AND app_id = ?` (guard checks app A, row belongs to app B); routers built in
 * a loop or a helper function; guards that are factories (`requireX('y')`).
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
// in the handler (or be renamed to :slug).
export const APP_PARAMS = ['slug', 'appSlug', 'app', 'appId', 'app_id', 'app_slug', 'appName'];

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
export function parseFile(name, src, { appVar = null } = {}) {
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
  f.routers = new Set();
  for (const m of skel.matchAll(/(?:const|let|var)\s+([\w$]+)\s*=\s*(?:express\s*\.\s*)?Router\s*\(/g)) f.routers.add(m[1]);
  if (appVar) f.routers.add(appVar);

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
  const recv = [...f.routers].map(r => r.replace(/\$/g, '\\$')).join('|');
  if (!recv) return f;
  const callRe = new RegExp(`(?<![\\w$.])(${recv})\\s*\\.\\s*(use|route|${METHODS.join('|')})\\s*\\(`, 'g');
  for (const m of skel.matchAll(callRe)) {
    const [, router, verb] = m;
    const open = m.index + m[0].length - 1;
    const { list, close } = args(skel, open);
    const line = src.slice(0, m.index).split('\n').length;
    if (verb === 'use') {
      const first = list[0] && literal(f, list[0]);
      const rest = first !== null && first !== undefined ? list.slice(1) : list;
      f.uses.push({ router, at: m.index, prefix: first ?? '', mws: rest, line });
      continue;
    }
    if (verb === 'route') {
      const path = list[0] && literal(f, list[0]);
      if (path == null) continue;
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
    if (!paths) continue; // app.get('trust proxy'), map.get(key), ...
    if (list.length < 2) continue;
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
  const one = literal(f, r);
  if (one !== null) return one.startsWith('/') ? [one] : null;
  const s = shape(f, r);
  if (s.startsWith('[')) {
    const { list } = argsBracket(f.skel, r.start + f.skel.slice(r.start).indexOf('['));
    const vals = list.map(x => literal(f, x));
    if (vals.length && vals.every(v => v !== null && v.startsWith('/'))) return vals;
  }
  return null;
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
 * Mount table from server/index.js: route file -> list of { prefix, export }.
 * Matches `app.use('/p', X)` where X is an imported router or
 * `(await import('./routes/f.js')).name`.
 */
export function parseMounts(indexSrc) {
  const f = parseFile('index.js', indexSrc, { appVar: 'app' });
  const imports = {};
  for (const m of f.code.matchAll(/import\s+([\w$]+)?\s*,?\s*(?:\{([^}]*)\})?\s*from\s*['"]\.\/routes\/([\w.-]+)['"]/g)) {
    if (m[1]) imports[m[1]] = { file: m[3], exp: 'default' };
    if (m[2]) for (const part of m[2].split(',')) {
      const [orig, local] = part.split(/\s+as\s+/).map(s => s.trim());
      if (orig) imports[local || orig] = { file: m[3], exp: orig === 'default' ? 'default' : orig };
    }
  }
  const mounts = [];
  for (const u of f.uses) {
    if (u.router !== 'app') continue;
    for (const mw of u.mws) {
      const t = text(f, mw);
      const dyn = /^\(\s*await\s+import\(\s*['"]\.\/routes\/([\w.-]+)['"]\s*\)\s*\)\s*\.\s*([\w$]+)$/.exec(t);
      const target = dyn ? { file: dyn[1], exp: dyn[2] } : imports[t];
      if (target) {
        const guarded = u.mws.slice(0, u.mws.indexOf(mw)).some(x => isGuard(f, x, localHelpers(f)));
        mounts.push({ ...target, prefix: u.prefix || '/', guarded, line: u.line });
      }
    }
  }
  return { mounts, index: f };
}

/** Which router variable does `export default X` / `export const X` / `export { X as y }` name? */
function exportedRouters(f, src) {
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
  const { mounts, index } = parseMounts(indexSrc);

  const files = readdirSync(routesDir).filter(x => x.endsWith('.js')).sort();
  const parsed = files.map(file => {
    const src = readFileSync(join(routesDir, file), 'utf8');
    return { file, src, f: parseFile(file, src) };
  });
  if (indexSrc) parsed.push({ file: 'index.js', src: indexSrc, f: index, isIndex: true });

  const findings = [];
  const idFindings = [];
  const seenKeys = new Set();
  const all = [];

  for (const { file, src, f, isIndex } of parsed) {
    const helpers = localHelpers(f);
    const exported = isIndex ? {} : exportedRouters(f, src);

    // Mount prefixes for each router of this file. A router reached only
    // through an in-file `use(path, sub)` inherits that path and the guards
    // before it; one mounted from index.js gets the index prefix.
    const prefixes = {};          // router -> [{ prefix, guarded }]
    for (const r of f.routers) prefixes[r] = [];
    if (isIndex) prefixes.app = [{ prefix: '', guarded: false }];
    for (const [exp, r] of Object.entries(exported)) {
      for (const m of mounts.filter(x => x.file === file && x.exp === exp)) prefixes[r].push({ prefix: m.prefix, guarded: m.guarded });
    }
    // In-file sub-router mounts, resolved outer to inner until stable.
    for (let pass = 0; pass < 5; pass++) {
      for (const u of f.uses) {
        for (let k = 0; k < u.mws.length; k++) {
          const name = text(f, u.mws[k]);
          if (!f.routers.has(name) || name === u.router) continue;
          const before = u.mws.slice(0, k).some(x => isGuard(f, x, helpers));
          const parentGuardedAt = (path) => guardedByUse(f, helpers, u.router, u.at, path);
          for (const p of prefixes[u.router].length ? prefixes[u.router] : [{ prefix: '', guarded: false }]) {
            const prefix = joinPath(p.prefix, u.prefix || '/');
            if (prefixes[name].some(x => x.prefix === prefix)) continue;
            prefixes[name].push({ prefix, guarded: p.guarded || before || parentGuardedAt(u.prefix || '/') });
          }
        }
      }
    }

    for (const r of f.routes) {
      const key = `${file} ${r.method.toUpperCase()} ${r.path}`;
      const mountList = prefixes[r.router]?.length ? prefixes[r.router] : [{ prefix: '', guarded: false }];
      for (const mount of mountList) {
        const full = joinPath(mount.prefix, r.path);
        const appScoped = paramsOf(full).some(p => APP_PARAMS.includes(p));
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

  const absentPro = absentOverlayRoutes(root);
  const staleAllowlist = [...Object.keys(allowlist), ...Object.keys(idAllowlist)]
    .filter(k => !seenKeys.has(k) && !all.some(a => a.key === k) && !absentPro.has(k.split(' ')[0]));
  // De-duplicate (a router mounted twice yields the same finding twice).
  const dedupe = (l) => [...new Map(l.map(x => [`${x.file}:${x.line}:${x.key}:${x.path}`, x])).values()];
  return { findings: dedupe(findings), idFindings: dedupe(idFindings), staleAllowlist, routes: all, tables };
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
  const { findings, idFindings, staleAllowlist } = checkRouteAuthz({ root });

  if (findings.length === 0 && idFindings.length === 0 && staleAllowlist.length === 0) {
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
  if (staleAllowlist.length) {
    console.error('\n[check-route-authz] ALLOWLIST entries that match no route (remove or fix the key):');
    for (const k of staleAllowlist) console.error(`  ${k}`);
  }
  process.exit(STRICT ? 1 : 0);
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) main();
