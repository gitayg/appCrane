import { test } from 'node:test';
import assert from 'node:assert/strict';

// Base-image digests on registries other than Docker Hub: anonymous HEAD, the
// Bearer challenge and its token, redirects, and the refusals. No network: the
// registry and DNS are stubbed with answers shaped like the ones measured on
// ghcr.io, quay.io, public.ecr.aws, registry.gitlab.com and registry.k8s.io.

const R = await import('../server/services/autoPatch/runtimeRegistry.js');
const I = await import('../server/services/autoPatch/runtimeImages.js');

const D1 = `sha256:${'ab'.repeat(32)}`;
const PUBLIC = '140.82.112.33';

const resp = (status, headers = {}, body = null) => ({
  status, ok: status >= 200 && status < 300, headers: new Headers(headers), json: async () => body,
});
const lookupOf = (map = {}) => async (host) => [{ address: map[host] || PUBLIC, family: 4 }];

function registry(routes) {
  const seen = [];
  const fetchFn = async (url, init = {}) => {
    seen.push({ method: init.method || 'GET', url, auth: init.headers?.Authorization || null, redirect: init.redirect });
    for (const [match, answer] of routes) if (match(url, init)) return typeof answer === 'function' ? answer(url, init) : answer;
    throw new Error(`unexpected request ${init.method || 'GET'} ${url}`);
  };
  return { fetchFn, seen };
}

const isHead = (prefix, withAuth) => (url, init) => init.method === 'HEAD' && url.startsWith(prefix) && Boolean(init.headers?.Authorization) === withAuth;
const isGet = (prefix) => (url, init) => (init.method || 'GET') === 'GET' && url.startsWith(prefix);

test('ghcr.io: 401 with a Bearer challenge, anonymous token from the realm, then HEAD with it', async () => {
  const { fetchFn, seen } = registry([
    [isHead('https://ghcr.io/v2/', false), resp(401, { 'www-authenticate': 'Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:acme/php:pull"' })],
    [isGet('https://ghcr.io/token'), resp(200, {}, { token: 'tkn' })],
    [isHead('https://ghcr.io/v2/', true), (url, init) => {
      assert.equal(init.headers.Authorization, 'Bearer tkn');
      assert.match(init.headers.Accept, /^application\/vnd\.oci\.image\.index\.v1\+json/);
      return resp(200, { 'docker-content-digest': D1 });
    }],
  ]);
  assert.equal(await R.currentDigest('ghcr.io/acme/php:8.3', fetchFn, { lookup: lookupOf() }), D1);
  assert.deepEqual(seen.map((s) => [s.method, s.url, s.auth]), [
    ['HEAD', 'https://ghcr.io/v2/acme/php/manifests/8.3', null],
    ['GET', 'https://ghcr.io/token?service=ghcr.io&scope=repository%3Aacme%2Fphp%3Apull', null],
    ['HEAD', 'https://ghcr.io/v2/acme/php/manifests/8.3', 'Bearer tkn'],
  ]);
  assert.ok(seen.every((s) => s.redirect === 'manual'));
});

test('quay.io-style anonymous 200: no token request', async () => {
  const { fetchFn, seen } = registry([[isHead('https://quay.io/v2/', false), resp(200, { 'docker-content-digest': D1 })]]);
  assert.equal(await R.currentDigest('quay.io/prometheus/node-exporter', fetchFn, { lookup: lookupOf() }), D1);
  assert.deepEqual(seen.map((s) => s.url), ['https://quay.io/v2/prometheus/node-exporter/manifests/latest']);
});

test('a realm on another host (gitlab) is used; the challenge scope is replaced by the repository pull scope (ECR says "aws")', async () => {
  const { fetchFn, seen } = registry([
    [isHead('https://registry.gitlab.com/v2/', false), resp(401, { 'www-authenticate': 'Bearer realm="https://gitlab.com/jwt/auth",service="container_registry",scope="aws"' })],
    [isGet('https://gitlab.com/jwt/auth'), resp(200, {}, { access_token: 'at' })],
    [isHead('https://registry.gitlab.com/v2/', true), resp(200, { 'docker-content-digest': D1 })],
  ]);
  assert.equal(await R.currentDigest('registry.gitlab.com/grp/sub/img:1', fetchFn, { lookup: lookupOf() }), D1);
  assert.equal(seen[1].url, 'https://gitlab.com/jwt/auth?service=container_registry&scope=repository%3Agrp%2Fsub%2Fimg%3Apull');
  assert.equal(seen[2].auth, 'Bearer at');
});

test('needs credentials: token endpoint 403, 401 after the token, or a Basic challenge are UnsupportedRegistry naming the registry', async () => {
  const challenge = resp(401, { 'www-authenticate': 'Bearer realm="https://ghcr.io/token",service="ghcr.io"' });
  let r = registry([[isHead('https://ghcr.io/', false), challenge], [isGet('https://ghcr.io/token'), resp(403)]]);
  await assert.rejects(R.currentDigest('ghcr.io/acme/private:1', r.fetchFn, { lookup: lookupOf() }),
    (e) => e instanceof R.UnsupportedRegistry && /ghcr\.io gives no anonymous pull token/.test(e.message) && /HTTP 403/.test(e.message));

  r = registry([[isHead('https://ghcr.io/', false), challenge], [isGet('https://ghcr.io/token'), resp(200, {}, { token: 't' })],
    [isHead('https://ghcr.io/', true), resp(401, { 'www-authenticate': 'Bearer realm="https://ghcr.io/token",error="insufficient_scope"' })]]);
  await assert.rejects(R.currentDigest('ghcr.io/acme/private:1', r.fetchFn, { lookup: lookupOf() }),
    (e) => e instanceof R.UnsupportedRegistry && /ghcr\.io refused an anonymous token/.test(e.message));

  r = registry([[isHead('https://reg.example.com/', false), resp(401, { 'www-authenticate': 'Basic realm="Registry"' })]]);
  await assert.rejects(R.currentDigest('reg.example.com/x:1', r.fetchFn, { lookup: lookupOf() }),
    (e) => e instanceof R.UnsupportedRegistry && /reg\.example\.com asks for Basic credentials/.test(e.message));
  assert.equal(r.seen.length, 1);
});

test('a realm that is not https is refused without contacting it', async () => {
  const { fetchFn, seen } = registry([[isHead('https://reg.example.com/', false), resp(401, { 'www-authenticate': 'Bearer realm="http://reg.example.com/token",service="r"' })]]);
  await assert.rejects(R.currentDigest('reg.example.com/x:1', fetchFn, { lookup: lookupOf() }),
    (e) => e instanceof R.UnsupportedRegistry && /not https/.test(e.message));
  assert.equal(seen.length, 1);
});

test('registries, realms and redirects on private addresses are refused before any request', async () => {
  let r = registry([]);
  for (const ref of ['localhost:5000/x:1', '10.1.2.3:5000/x:1', '169.254.169.254/x:1', 'reg.internal.example/x:1']) {
    await assert.rejects(R.currentDigest(ref, r.fetchFn, { lookup: lookupOf({ localhost: '127.0.0.1', 'reg.internal.example': '10.0.0.7' }) }),
      (e) => e instanceof R.UnsupportedRegistry && /private, loopback or link-local/.test(e.message), ref);
  }
  assert.equal(r.seen.length, 0);

  r = registry([[isHead('https://ghcr.io/', false), resp(401, { 'www-authenticate': 'Bearer realm="https://evil.example/token"' })]]);
  await assert.rejects(R.currentDigest('ghcr.io/acme/x:1', r.fetchFn, { lookup: lookupOf({ 'evil.example': '192.168.1.1' }) }),
    (e) => e instanceof R.UnsupportedRegistry && /evil\.example resolves to 192\.168\.1\.1/.test(e.message));
  assert.equal(r.seen.length, 1);

  r = registry([[isHead('https://registry.k8s.io/', false), resp(307, { location: 'https://metadata.example/v2/x' })]]);
  await assert.rejects(R.currentDigest('registry.k8s.io/pause:3.9', r.fetchFn, { lookup: lookupOf({ 'metadata.example': '169.254.169.254' }) }),
    (e) => e instanceof R.UnsupportedRegistry && /169\.254\.169\.254/.test(e.message));
  assert.equal(r.seen.length, 1);
});

test('registry.k8s.io-style redirect to another host is followed, without the Authorization header', async () => {
  const { fetchFn, seen } = registry([
    [isHead('https://registry.k8s.io/', false), resp(401, { 'www-authenticate': 'Bearer realm="https://registry.k8s.io/token"' })],
    [isGet('https://registry.k8s.io/token'), resp(200, {}, { token: 't' })],
    [isHead('https://registry.k8s.io/', true), resp(307, { location: 'https://us-east1-docker.pkg.dev/v2/k/pause/manifests/3.9?rid=1' })],
    [isHead('https://us-east1-docker.pkg.dev/', false), resp(200, { 'docker-content-digest': D1 })],
  ]);
  assert.equal(await R.currentDigest('registry.k8s.io/pause:3.9', fetchFn, { lookup: lookupOf() }), D1);
  assert.equal(seen.at(-1).url, 'https://us-east1-docker.pkg.dev/v2/k/pause/manifests/3.9?rid=1');
  assert.equal(seen.at(-1).auth, null);
});

test('a 5xx or a failed lookup is a plain error (retried later), not UnsupportedRegistry; a missing digest header is', async () => {
  let r = registry([[isHead('https://quay.io/', false), resp(503)]]);
  await assert.rejects(R.currentDigest('quay.io/a/b:1', r.fetchFn, { lookup: lookupOf() }),
    (e) => !(e instanceof R.UnsupportedRegistry) && /quay\.io returned HTTP 503/.test(e.message));
  await assert.rejects(R.currentDigest('quay.io/a/b:1', r.fetchFn, { lookup: async () => { throw Object.assign(new Error('x'), { code: 'ENOTFOUND' }); } }),
    (e) => !(e instanceof R.UnsupportedRegistry) && /cannot resolve quay\.io/.test(e.message));
  r = registry([[isHead('https://quay.io/', false), resp(200)]]);
  await assert.rejects(R.currentDigest('quay.io/a/b:1', r.fetchFn, { lookup: lookupOf() }),
    (e) => e instanceof R.UnsupportedRegistry && /without a sha256 Docker-Content-Digest/.test(e.message));
});

test('normalizeRef on references outside Docker Hub', () => {
  assert.deepEqual(I.normalizeRef('ghcr.io/org/img:tag'), { registry: 'ghcr.io', repo: 'org/img', tag: 'tag', digest: null });
  assert.deepEqual(I.normalizeRef('localhost:5000/x'), { registry: 'localhost:5000', repo: 'x', tag: 'latest', digest: null });
  assert.deepEqual(I.normalizeRef(`ghcr.io/org/img:1@${D1}`), { registry: 'ghcr.io', repo: 'org/img', tag: '1', digest: D1 });
  assert.deepEqual(I.normalizeRef(`quay.io/a/b@${D1}`), { registry: 'quay.io', repo: 'a/b', tag: null, digest: D1 });
  assert.deepEqual(I.normalizeRef('index.docker.io/node:22'), { registry: 'docker.io', repo: 'library/node', tag: '22', digest: null });
  assert.deepEqual(I.normalizeRef('GHCR.io/org/img:1'), { registry: 'ghcr.io', repo: 'org/img', tag: '1', digest: null });
  assert.equal(I.digestFor('ghcr.io/org/img:1', [`org/img@sha256:00`, `ghcr.io/org/img@${D1}`]), D1);
});
