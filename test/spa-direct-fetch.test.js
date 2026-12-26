import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'fs';
import { join, relative } from 'path';
import { fileURLToPath } from 'url';

// v2.189.1: an expired dashboard session must send the person to sign in, on
// every page, not leave the shell up with empty pages.
//
// Reported by the owner: after the session expired they could still click from
// page to page. Two holes:
//
// 1. useAuth's isAuthed is "a token is in localStorage". Nothing asked the
//    server, so the shell rendered for a dead session.
// 2. The 401 rule (sessionExpiry.ts) ran only for requests through adminApi's
//    req(). Pages that called fetch() directly, and swallowed or hid the error,
//    never reached it, so their page simply rendered empty.
//
// Fixed by SessionWatch (a probe on load, on every page change and on tab
// focus, throttled) and by sessionFetch(), the raw-Response helper that applies
// the same 401 rule. This file fails on a direct fetch() that is not on the
// allowlist below, each entry with the reason its 401 must not bounce.

const SRC = fileURLToPath(new URL('../studio-web/src', import.meta.url));

function walk(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...walk(p));
    else if (/\.(ts|tsx)$/.test(name)) out.push(p);
  }
  return out;
}

// file -> [count of direct fetch calls, why their 401 is not a lapsed session]
const ALLOWED = {
  'adminApi.ts': [1, 'req() itself: runs step-up, then handleUnauthorized'],
  'sessionExpiry.ts': [2, 'the probe and sessionFetch: they are the 401 handler'],
  'components/Login.tsx': [4, 'the sign-in screen: public config and the login routes, whose 401 is a wrong password'],
  'components/SetupPassword.tsx': [1, 'the sign-in screen: the one-time link routes, no session involved'],
  'components/useGuestSignInLink.ts': [1, 'the sign-in screen: public /guest/in-use, no session involved'],
  'components/ChangePasswordCard.tsx': [1, 'public /api/auth/oidc|saml/config reads, no session involved'],
  'components/mfa/IdleSessionGuard.tsx': [1, 'sign-out: a refused logout is already signed out'],
  'hooks/useAuth.ts': [1, 'sign-out fallback: a refused logout is already signed out'],
  'AdminApp.tsx': [2, 'refresh-cookie and the landing check: a refused token must leave the sign-in screen in place without navigating (embedded frame); SessionWatch bounces it on the dashboard'],
  'components/appManage/AccessTab.tsx': [1, '/api/enhancements/owned takes only a signed-in session: an API-key dashboard gets a 401 there with a working session'],
  'components/backup/configArchiveFetch.ts': [1, 'archiveFetch: runs step-up, then handleUnauthorized itself (checked below)'],
  'pages/Catalog.tsx': [1, 'its 401 is sent again through adminApi.post, which runs step-up and handleUnauthorized'],
  'lib/branding.ts': [1, 'public /api/branding, read by the sign-in page before anyone has signed in'],
  'lib/clientErrors.ts': [1, 'error reporting: must never navigate or recurse'],
  'utils/popupSignIn.ts': [1, 'the sign-in popup asks whether sign-in finished; a 401 there means not yet'],
  'components/selfUpdateFlow.ts': [1, 'public /api/info while the server restarts'],
  'pages/Docs.tsx': [1, 'example code inside a docs string, not a call'],
};

// A call to fetch itself: not sessionFetch(, not deps.fetch( / this.fetch(.
// window.fetch( and globalThis.fetch( count as direct.
const DIRECT = /(?:(?<![A-Za-z0-9_$.])|(?<=\b(?:window|globalThis|self)\.))fetch\(/g;

function directFetchCounts() {
  const counts = {};
  for (const file of walk(SRC)) {
    const rel = relative(SRC, file).split('\\').join('/');
    const code = readFileSync(file, 'utf8')
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .replace(/(^|\s)\/\/.*$/gm, '$1');
    const n = (code.match(DIRECT) || []).length;
    if (n) counts[rel] = n;
  }
  return counts;
}

test('no direct fetch() outside the allowlist: session-gated calls go through sessionFetch or adminApi', () => {
  const counts = directFetchCounts();
  const bad = [];
  for (const [file, n] of Object.entries(counts)) {
    const allowed = ALLOWED[file]?.[0] ?? 0;
    if (n > allowed) bad.push(`${file}: ${n} direct fetch() call(s), ${allowed} allowed`);
  }
  assert.deepEqual(bad, [],
    'a direct fetch() to a session-gated /api route skips the 401 handler, so an expired session renders an ' +
    'empty page instead of going to sign in. Use sessionFetch() (sessionExpiry.ts) or adminApi; if the 401 ' +
    'really is not a lapsed session, add the file to ALLOWED here with the reason.');
});

test('the allowlist has no stale entries', () => {
  const counts = directFetchCounts();
  const stale = Object.entries(ALLOWED)
    .filter(([file, [n]]) => (counts[file] || 0) !== n)
    .map(([file, [n]]) => `${file}: allows ${n}, has ${counts[file] || 0}`);
  assert.deepEqual(stale, [], 'tighten ALLOWED to what the file really has');
});

test('every EventSource has a way to the 401 handler', () => {
  // EventSource reports no status code. A file that opens one must ask
  // sessionStillValid() when it fails, or an expired session hangs silently.
  for (const file of walk(SRC)) {
    const src = readFileSync(file, 'utf8');
    if (!/new EventSource\(/.test(src)) continue;
    assert.match(src, /sessionStillValid\(\)/, `${relative(SRC, file)} opens an EventSource without probing the session on error`);
  }
});

test('the archive download keeps step-up and then applies the 401 rule', () => {
  const src = readFileSync(join(SRC, 'components/backup/configArchiveFetch.ts'), 'utf8');
  const stepUp = src.indexOf('requestStepUp(hint)');
  const bounce = src.indexOf('handleUnauthorized(r, path)');
  assert.ok(stepUp > 0 && bounce > stepUp,
    'STEP_UP_REQUIRED must be answered first; only another 401 means the session is gone');
});

test('the dashboard checks the session inside the router, around every page', () => {
  const app = readFileSync(join(SRC, 'AdminApp.tsx'), 'utf8');
  const watch = readFileSync(join(SRC, 'components/SessionWatch.tsx'), 'utf8');
  assert.match(app, /<BrowserRouter>[\s\S]*<SessionWatch>[\s\S]*<Routes>[\s\S]*<PersistentAppTabs \/>[\s\S]*<\/SessionWatch>[\s\S]*<\/BrowserRouter>/,
    'SessionWatch must wrap the routes and the app tabs, inside BrowserRouter (it reads useLocation)');
  assert.match(watch, /location\.pathname, location\.search, location\.hash\]/,
    'the check must run on every page change, Settings tabs (#hash) included');
  assert.match(watch, /visibilitychange/);
  assert.match(watch, /'focus'/);
  assert.match(watch, /verified \? <>\{children\}<\/> : null/,
    'pages must not render before the first answer, or an expired session flashes an empty shell');
});

// ---------------------------------------------------------------------------
// Behaviour, with a fake fetch and a fake browser
// ---------------------------------------------------------------------------

const replaced = [];
const store = new Map();
globalThis.window = {
  location: {
    origin: 'https://crane.example.test',
    pathname: '/settings', search: '', hash: '#users',
    replace: (u) => replaced.push(u),
  },
};
globalThis.localStorage = {
  getItem: (k) => (store.has(k) ? store.get(k) : null),
  setItem: (k, v) => store.set(k, String(v)),
  removeItem: (k) => store.delete(k),
};

const expiry = await import('../studio-web/src/sessionExpiry.ts');
const {
  createSessionChecker, sessionFetch, sessionStillValid, __resetSessionExpiryLatch,
  SESSION_PROBE_PATH, SESSION_RECHECK_MS, NON_SESSION_401_PATHS,
} = expiry;

const realFetch = globalThis.fetch;
function withFetch(respond) {
  const calls = [];
  globalThis.fetch = async (url, init) => { calls.push({ url, init }); return respond(url, init); };
  return calls;
}
function json(status, body) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}
function reset() {
  __resetSessionExpiryLatch();
  replaced.length = 0;
  store.clear();
  store.set('cc_identity_token', 'tok_live_session');
}

test('the probe asks a requireAuth route that the 401 rule covers', () => {
  assert.equal(SESSION_PROBE_PATH, '/api/auth/me');
  assert.ok(!NON_SESSION_401_PATHS.some((p) => SESSION_PROBE_PATH.startsWith(p)),
    'a probe on an excluded route could never bounce');
  const routes = readFileSync(new URL('../server/routes/auth.js', import.meta.url), 'utf8');
  assert.match(routes, /router\.get\('\/me', requireAuth,/,
    'GET /api/auth/me must keep requireAuth: it is what answers 401 for an expired session');
  assert.equal(SESSION_RECHECK_MS, 15_000);
});

test('load always probes; an expired session bounces to sign-in with the page kept', async () => {
  reset();
  const calls = withFetch(() => json(401, { error: { code: 'UNAUTHORIZED', message: 'Invalid or expired session' } }));
  try {
    const ok = await createSessionChecker().check();
    assert.equal(ok, false);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, '/api/auth/me');
    assert.equal(calls[0].init.headers.Authorization, 'Bearer tok_live_session');
    assert.deepEqual(replaced, ['/applications?redirect=%2Fsettings']);
    assert.equal(store.has('cc_identity_token'), false, 'the dead credential is dropped');
  } finally { globalThis.fetch = realFetch; }
});

test('navigation is throttled: one probe per interval, in-flight probes shared, load forced', async () => {
  reset();
  let t = 1_000_000;
  let release;
  const calls = withFetch(() => new Promise((r) => { release = () => r(json(200, { user: { id: 1 } })); }));
  try {
    const c = createSessionChecker({ now: () => t });
    const a = c.check();
    const b = c.check(); // a second page change while the first probe is out
    assert.equal(calls.length, 1, 'a probe in flight is shared, not repeated');
    release();
    assert.equal(await a, true);
    assert.equal(await b, true);

    t += 5_000;
    assert.equal(await c.check(), true);
    assert.equal(calls.length, 1, 'quick clicking through pages must not send a request per click');

    t += SESSION_RECHECK_MS;
    const d = c.check();
    release();
    assert.equal(await d, true);
    assert.equal(calls.length, 2, 'after the interval the next page change asks again');

    const e = c.check(true);
    release();
    await e;
    assert.equal(calls.length, 3, 'force probes inside the interval');
    assert.deepEqual(replaced, []);
  } finally { globalThis.fetch = realFetch; }
});

test('a session that expires between page changes is caught on the next one after the interval', async () => {
  reset();
  let t = 0;
  let status = 200;
  withFetch(() => (status === 200 ? json(200, { user: { id: 1 } }) : json(401, { error: { message: 'Token expired' } })));
  try {
    const c = createSessionChecker({ now: () => t });
    assert.equal(await c.check(), true);
    status = 401;
    t += SESSION_RECHECK_MS;
    assert.equal(await c.check(), false);
    assert.equal(replaced.length, 1);
    assert.equal(await c.check(true), false, 'after a bounce every check answers false');
    assert.equal(replaced.length, 1, 'one bounce, not one per check');
  } finally { globalThis.fetch = realFetch; }
});

test('a network failure or a 5xx never signs anyone out', async () => {
  reset();
  withFetch(() => { throw new TypeError('Failed to fetch'); });
  try {
    assert.equal(await createSessionChecker().check(), true);
    withFetch(() => json(502, {}));
    assert.equal(await createSessionChecker().check(), true);
    assert.equal(await createSessionChecker({ probe: () => Promise.reject(new Error('x')) }).check(), true);
    assert.deepEqual(replaced, []);
    assert.equal(store.get('cc_identity_token'), 'tok_live_session');
  } finally { globalThis.fetch = realFetch; }
});

test('sessionFetch bounces on a lapsed session and hands the Response back untouched', async () => {
  reset();
  withFetch(() => json(401, { error: { code: 'UNAUTHORIZED', message: 'Token expired' } }));
  try {
    const r = await sessionFetch('/api/usage/apps', { headers: {} });
    assert.equal(r.status, 401);
    assert.deepEqual(await r.json(), { error: { code: 'UNAUTHORIZED', message: 'Token expired' } }, 'body still readable');
    assert.equal(replaced.length, 1);
  } finally { globalThis.fetch = realFetch; }
});

test('sessionFetch keeps STEP_UP_REQUIRED, the login routes and other statuses away from the bounce', async () => {
  reset();
  try {
    withFetch(() => json(401, { error: { code: 'STEP_UP_REQUIRED', message: 'Confirm it is you', step_up: { mode: 'reauth' } } }));
    assert.equal((await sessionFetch('/api/settings/config/export')).status, 401);
    withFetch(() => json(401, { error: { message: 'Invalid credentials' } }));
    assert.equal((await sessionFetch('/api/identity/login', { method: 'POST' })).status, 401);
    withFetch(() => json(403, { error: { message: 'Forbidden' } }));
    assert.equal((await sessionFetch('/api/usage/apps')).status, 403);
    withFetch(() => json(200, { ok: true }));
    assert.equal((await sessionFetch('/api/usage/apps')).status, 200);
    assert.deepEqual(replaced, []);
  } finally { globalThis.fetch = realFetch; }
});

test('sessionStillValid still sends the API key when there is no identity token', async () => {
  reset();
  store.delete('cc_identity_token');
  store.set('cc_api_key', 'dhk_admin_example');
  const calls = withFetch(() => json(200, {}));
  try {
    assert.equal(await sessionStillValid(SESSION_PROBE_PATH), true);
    assert.equal(calls[0].init.headers['X-API-Key'], 'dhk_admin_example');
    assert.equal(calls[0].init.cache, 'no-store');
  } finally { globalThis.fetch = realFetch; }
});
