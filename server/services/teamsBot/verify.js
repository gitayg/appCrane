// Is this request really from Microsoft's Bot Connector, for our bot?
// The checks Microsoft lists for a bot written without its SDK: RS256 signature
// by a key it publishes, issuer, audience (our app id), validity period with
// five minutes of clock skew, the serviceUrl claim equal to the activity's, and
// the signing key endorsed for the channel the activity names. There is no
// switch to turn any of this off.

import crypto from 'crypto';

export const OPENID_URL = 'https://login.botframework.com/v1/.well-known/openidconfiguration';
const JWKS_ORIGIN = 'https://login.botframework.com';
const ISSUER = 'https://api.botframework.com';
const SKEW_S = 300;
const KEYS_TTL_MS = 12 * 3_600_000;
const REFETCH_MS = 60_000; // an unknown key id refetches at most this often

let doFetch = (...a) => fetch(...a);
let keys = { at: 0, tried: 0, map: new Map() };
export function _setVerifyFetchForTests(fn) { doFetch = fn || ((...a) => fetch(...a)); keys = { at: 0, tried: 0, map: new Map() }; }

export class NotFromTeams extends Error {}
const refuse = (why) => { throw new NotFromTeams(why); };

async function getJson(url) {
  const res = await doFetch(url, { redirect: 'error', signal: AbortSignal.timeout(10_000) });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return res.json();
}

async function loadKeys(now) {
  keys.tried = now;
  const meta = await getJson(OPENID_URL);
  if (new URL(meta.jwks_uri).origin !== JWKS_ORIGIN) throw new Error('unexpected key address');
  const { keys: list } = await getJson(meta.jwks_uri);
  const map = new Map();
  for (const k of list || []) {
    if (k.kty !== 'RSA' || !k.kid) continue;
    map.set(k.kid, { key: crypto.createPublicKey({ key: { kty: 'RSA', n: k.n, e: k.e }, format: 'jwk' }), endorsements: k.endorsements || [] });
  }
  if (map.size) keys = { at: now, tried: now, map };
}

async function keyFor(kid, now) {
  const stale = now - keys.at > KEYS_TTL_MS;
  if ((stale || !keys.map.has(kid)) && now - keys.tried > REFETCH_MS) {
    try { await loadKeys(now); } catch (e) { if (!keys.map.has(kid)) refuse(`Microsoft's signing keys could not be read: ${e.message}`); }
  }
  return keys.map.get(kid) || refuse('signed with an unknown key');
}

const part = (s) => { try { return JSON.parse(Buffer.from(s, 'base64url').toString('utf8')); } catch { return refuse('malformed token'); } };

/** Resolves when the activity is genuine; throws NotFromTeams otherwise. */
export async function verifyActivity(authorization, activity, appId, now = Date.now()) {
  const m = /^Bearer ([\w-]+)\.([\w-]+)\.([\w-]+)$/i.exec(String(authorization || ''));
  if (!m || m[0].length > 8192) refuse('no token');
  const head = part(m[1]);
  const claims = part(m[2]);
  if (head?.alg !== 'RS256' || typeof head.kid !== 'string') refuse('unexpected algorithm');
  // The claims first: a request that is not for this bot never makes us fetch keys.
  if (claims?.iss !== ISSUER) refuse('wrong issuer');
  if (claims.aud !== appId) refuse('wrong audience');
  const s = now / 1000;
  if (!(Number(claims.exp) > s - SKEW_S) || Number(claims.nbf || 0) > s + SKEW_S) refuse('token expired');
  const { key, endorsements } = await keyFor(head.kid, now);
  if (!crypto.verify('RSA-SHA256', Buffer.from(`${m[1]}.${m[2]}`), key, Buffer.from(m[3], 'base64url'))) refuse('bad signature');
  const url = claims.serviceurl ?? claims.serviceUrl;
  if (!url || url !== activity?.serviceUrl) refuse('serviceUrl does not match');
  if (activity.channelId !== 'msteams' || !endorsements.includes('msteams')) refuse('not from Teams');
}
