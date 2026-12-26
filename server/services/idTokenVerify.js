// Verifies an OIDC id_token: signature first, then the claims.
//
// The algorithm comes from a fixed list, never from "whatever the header says":
// HS256 and none are not on it, so neither the client secret nor nothing at all
// can sign a token. The key must be one the IdP publishes, of the type the
// algorithm needs, and the one the token names: a kid the IdP does not publish
// is refused after one fresh fetch (services/idpJwks.js, for a key just rotated
// in). Only a token or a key set without kids falls back to trying every
// published key that fits the algorithm.

import crypto from 'crypto';
import { findSigningKey, publishedKeys } from './idpJwks.js';

const CLOCK_SKEW_S = 300;
const RSA_PSS = (hash) => ({ kty: 'RSA', hash, options: { padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: crypto.constants.RSA_PSS_SALTLEN_DIGEST } });
export const ID_TOKEN_ALGS = Object.freeze({
  RS256: { kty: 'RSA', hash: 'sha256' }, RS384: { kty: 'RSA', hash: 'sha384' }, RS512: { kty: 'RSA', hash: 'sha512' },
  PS256: RSA_PSS('sha256'), PS384: RSA_PSS('sha384'), PS512: RSA_PSS('sha512'),
  ES256: { kty: 'EC', crv: 'P-256', hash: 'sha256', options: { dsaEncoding: 'ieee-p1363' } },
  ES384: { kty: 'EC', crv: 'P-384', hash: 'sha384', options: { dsaEncoding: 'ieee-p1363' } },
});

function fits(jwk, alg, spec) {
  return jwk?.kty === spec.kty && (!spec.crv || jwk.crv === spec.crv)
    && (!jwk.alg || jwk.alg === alg) && (!jwk.use || jwk.use === 'sig');
}

function signedBy(jwk, spec, input, sig) {
  try {
    const key = crypto.createPublicKey({ key: jwk, format: 'jwk' });
    return crypto.verify(spec.hash, input, { key, ...spec.options }, sig);
  } catch { return false; }
}

const decodePart = (part) => JSON.parse(Buffer.from(part, 'base64url').toString());

/** The token's claims, or an Error saying which check failed. */
export async function verifyIdToken(idToken, { jwksUri, clientId, issuer, trusted = null, now = Date.now() }) {
  const parts = String(idToken || '').split('.');
  if (parts.length !== 3) throw new Error('Malformed id_token');
  const header = decodePart(parts[0]);
  const spec = Object.hasOwn(ID_TOKEN_ALGS, header.alg) ? ID_TOKEN_ALGS[header.alg] : null;
  if (!spec) throw new Error(`id_token is signed with ${JSON.stringify(header.alg ?? null)}, which is not accepted`);

  let keys = [];
  if (header.kid) {
    const named = await findSigningKey(jwksUri, header.kid, now, trusted);
    if (named) keys = [named];
  }
  if (!keys.length) {
    const all = await publishedKeys(jwksUri, now, trusted);
    if (!header.kid || all.every((k) => !k.kid)) keys = all;
  }
  keys = keys.filter((k) => fits(k, header.alg, spec));
  if (!keys.length) throw new Error(`The IdP publishes no ${header.alg} signing key for kid=${header.kid}`);
  const input = Buffer.from(`${parts[0]}.${parts[1]}`);
  const sig = Buffer.from(parts[2], 'base64url');
  if (!keys.some((k) => signedBy(k, spec, input, sig))) throw new Error('id_token signature verification failed');

  const claims = decodePart(parts[1]);
  const nowS = Math.floor(now / 1000);
  if (claims.iss !== issuer) throw new Error(`Token issuer mismatch: expected ${issuer}, got ${claims.iss}`);
  const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!aud.includes(clientId)) throw new Error('Token audience does not include client_id');
  // azp names the client the token was issued to. A token for several audiences
  // without it is accepted: some IdPs never send it.
  if (claims.azp !== undefined && claims.azp !== clientId) throw new Error('id_token was issued to another client (azp)');
  if (!Number.isFinite(claims.exp)) throw new Error('id_token has no expiry');
  if (claims.exp < nowS) throw new Error('id_token expired');
  for (const c of ['iat', 'nbf']) {
    if (claims[c] === undefined) continue;
    if (!Number.isFinite(claims[c]) || claims[c] > nowS + CLOCK_SKEW_S) throw new Error(`id_token ${c} is in the future`);
  }
  return claims;
}
