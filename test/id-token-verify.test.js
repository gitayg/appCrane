import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'crypto';
import http from 'http';

// services/idTokenVerify.js: which keys and algorithms may sign an id_token,
// and which claims it must carry, against a real JWKS endpoint.

process.env.LOG_LEVEL = 'error';
const { verifyIdToken } = await import('../server/services/idTokenVerify.js');
const { clearJwksCache } = await import('../server/services/idpJwks.js');

const rsa = () => crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const A = rsa();
const B = rsa();
const EC = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const jwk = (pair, kid, extra = {}) => ({ ...pair.publicKey.export({ format: 'jwk' }), ...(kid && { kid }), ...extra });

let keys = [];
let hits = 0;
let server, base;
before(async () => {
  server = http.createServer((_req, res) => { hits++; res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify({ keys })); });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => { server.closeAllConnections?.(); server.close(); });

const NOW = Date.now();
const S = Math.floor(NOW / 1000);
const enc = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
function token(header, claims, sign) {
  const input = `${enc({ typ: 'JWT', ...header })}.${enc({ iss: 'https://idp', aud: 'crane', sub: 'u1', exp: S + 300, ...claims })}`;
  return `${input}.${sign ? sign(Buffer.from(input)).toString('base64url') : ''}`;
}
const rs = (pair) => (i) => crypto.sign('sha256', i, pair.privateKey);
const ps = (pair) => (i) => crypto.sign('sha256', i, { key: pair.privateKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 });
const check = (t) => verifyIdToken(t, { jwksUri: `${base}/jwks`, clientId: 'crane', issuer: 'https://idp', trusted: base, now: NOW });
const publish = (...k) => { keys = k; clearJwksCache(); };

test('RS256, PS256 and ES256 tokens from a published key pass', async () => {
  publish(jwk(A, 'a'), jwk(EC, 'e'));
  assert.equal((await check(token({ alg: 'RS256', kid: 'a' }, {}, rs(A)))).sub, 'u1');
  assert.equal((await check(token({ alg: 'PS256', kid: 'a' }, {}, ps(A)))).sub, 'u1');
  assert.equal((await check(token({ alg: 'ES256', kid: 'e' }, {}, (i) => crypto.sign('sha256', i, { key: EC.privateKey, dsaEncoding: 'ieee-p1363' })))).sub, 'u1');
});

test('none, HMAC and unknown algorithms are refused', async () => {
  publish(jwk(A, 'a'));
  await assert.rejects(check(token({ alg: 'none', kid: 'a' }, {})), /not accepted/);
  const pem = A.publicKey.export({ type: 'spki', format: 'pem' });
  await assert.rejects(check(token({ alg: 'HS256', kid: 'a' }, {}, (i) => crypto.createHmac('sha256', pem).update(i).digest())), /not accepted/);
  await assert.rejects(check(token({ kid: 'a' }, {}, rs(A))), /not accepted/);
  await assert.rejects(check(token({ alg: 'constructor', kid: 'a' }, {}, rs(A))), /not accepted/);
});

test('a kid the IdP does not publish is refused, after one fresh fetch', async () => {
  publish(jwk(A, 'a'), jwk(B, 'b'));
  await check(token({ alg: 'RS256', kid: 'a' }, {}, rs(A)));
  hits = 0;
  await assert.rejects(check(token({ alg: 'RS256', kid: 'zz' }, {}, rs(A))), /no RS256 signing key/);
  assert.equal(hits, 1);
  await assert.rejects(check(token({ alg: 'RS256', kid: 'b' }, {}, rs(A))), /signature verification failed/);
});

test('a key rotated in after the last fetch is found', async () => {
  publish(jwk(A, 'a'));
  await check(token({ alg: 'RS256', kid: 'a' }, {}, rs(A)));
  keys = [jwk(A, 'a'), jwk(B, 'b')];
  assert.equal((await check(token({ alg: 'RS256', kid: 'b' }, {}, rs(B)))).sub, 'u1');
});

test('without kids, any published key that fits the algorithm may match; an encryption key never does', async () => {
  publish(jwk(EC), jwk(B), jwk(A));
  assert.equal((await check(token({ alg: 'RS256' }, {}, rs(A)))).sub, 'u1');
  assert.equal((await check(token({ alg: 'RS256', kid: 'unlisted' }, {}, rs(A)))).sub, 'u1', 'the key set names no kid at all');
  publish(jwk(A, null, { use: 'enc' }));
  await assert.rejects(check(token({ alg: 'RS256' }, {}, rs(A))), /no RS256 signing key/);
});

test('claims: issuer, audience, azp, expiry and times in the future', async () => {
  publish(jwk(A, 'a'));
  const t = (claims) => check(token({ alg: 'RS256', kid: 'a' }, claims, rs(A)));
  await assert.rejects(t({ iss: 'https://other' }), /issuer mismatch/);
  await assert.rejects(t({ aud: 'someone' }), /audience/);
  await assert.rejects(t({ azp: 'someone' }), /another client/);
  await assert.rejects(t({ exp: undefined }), /no expiry/);
  await assert.rejects(t({ exp: 'never' }), /no expiry/);
  await assert.rejects(t({ exp: S - 1 }), /expired/);
  await assert.rejects(t({ iat: S + 3600 }), /iat is in the future/);
  await assert.rejects(t({ nbf: S + 3600 }), /nbf is in the future/);
  assert.equal((await t({ aud: ['x', 'crane'], azp: 'crane', iat: S + 60 })).sub, 'u1');
});
