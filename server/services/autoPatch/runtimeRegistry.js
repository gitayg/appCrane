// What digest does a base tag point at on its registry right now?
//
// Docker Hub: the flow is the registry token spec's
// ("https://auth.docker.io/token?service=registry.docker.io&scope=repository:samalba/my-app:pull,push")
// followed by `HEAD /v2/<name>/manifests/<reference>`, whose 200 response
// carries `Docker-Content-Digest` (distribution spec). HEAD is used on purpose:
// Docker's pull-limit page says "Using GET emulates a real pull and counts
// towards the limit. Using HEAD won't." (measured: ratelimit-remaining stayed
// at 100 after the HEAD.) The Accept list asks for the multi-platform index
// first, which is the digest `docker pull` records in RepoDigests (measured:
// php:8.3-apache HEAD and RepoDigests both sha256:1b8b5b0f31cc...).
//
// Any other registry gets the same HEAD without a token first, and on a 401
// the token its `WWW-Authenticate: Bearer realm=...,service=...` challenge
// names, fetched anonymously with our own `repository:<repo>:pull` scope.
// Measured 2026-12-13 with that Accept list:
//   quay.io, mcr.microsoft.com, gcr.io   200 with Docker-Content-Digest, no token
//   ghcr.io                              401, realm https://ghcr.io/token
//   public.ecr.aws                       401, realm https://public.ecr.aws/token/, scope="aws"
//                                        (our own repository scope still yields a token that pulls)
//   registry.gitlab.com                  401, realm on another host: https://gitlab.com/jwt/auth
//   registry.k8s.io                      307 to us-east1-docker.pkg.dev, which answers 200
//   ghcr.io, image that is not public    token endpoint 403
// So a realm on a different host is normal and is allowed; what is checked is
// that the registry, the realm and every redirect are https and resolve to a
// public address. The base image comes from an app's Dockerfile, so without
// that check `FROM 169.254.169.254/x` or `FROM localhost:2019/x` would have the
// server send requests into its own network. No credentials are ever sent, so
// a foreign realm learns no more than the image name.

import { lookup as dnsLookup } from 'dns/promises';
import { isIP } from 'net';
import { normalizeRef } from './runtimeImages.js';
import { isBlockedAddress } from '../remoteFetch.js';
import { pinnedFetch } from './pinnedFetch.js';

const TIMEOUT_MS = 20_000;
const MAX_REDIRECTS = 3;
const ACCEPT = [
  'application/vnd.oci.image.index.v1+json',
  'application/vnd.docker.distribution.manifest.list.v2+json',
  'application/vnd.docker.distribution.manifest.v2+json',
  'application/vnd.oci.image.manifest.v1+json',
].join(', ');
const DIGEST_RE = /^sha256:[0-9a-f]{64}$/;

export class UnsupportedRegistry extends Error {}

/** The registry's current digest for `ref`. Throws UnsupportedRegistry when it cannot be checked without credentials. */
export async function currentDigest(ref, fetchFn = fetch, { lookup = dnsLookup } = {}) {
  const n = normalizeRef(ref);
  if (n.digest && !n.tag) throw new UnsupportedRegistry(`${ref} is pinned to a digest, so it never gets a newer image`);
  if (n.registry !== 'docker.io') return otherRegistryDigest(ref, n, fetchFn === fetch ? pinnedFetch : fetchFn, lookup);
  const tokRes = await fetchFn(`https://auth.docker.io/token?service=registry.docker.io&scope=${encodeURIComponent(`repository:${n.repo}:pull`)}`, { signal: AbortSignal.timeout(TIMEOUT_MS) });
  if (!tokRes.ok) throw new Error(`Docker Hub token request returned HTTP ${tokRes.status}`);
  const { token } = await tokRes.json();
  const res = await fetchFn(`https://registry-1.docker.io/v2/${n.repo}/manifests/${encodeURIComponent(n.tag)}`, {
    method: 'HEAD', headers: { Authorization: `Bearer ${token}`, Accept: ACCEPT }, signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (!res.ok) throw new Error(`Docker Hub returned HTTP ${res.status} for ${ref}`);
  const digest = res.headers.get('docker-content-digest');
  if (!DIGEST_RE.test(String(digest || ''))) throw new Error(`Docker Hub sent no digest for ${ref}`);
  return digest;
}

async function otherRegistryDigest(ref, n, fetchFn, lookup) {
  const reg = n.registry;
  const manifestUrl = `https://${reg}/v2/${n.repo}/manifests/${encodeURIComponent(n.tag)}`;
  const head = (token) => guardedFetch(manifestUrl, {
    method: 'HEAD', headers: { Accept: ACCEPT, ...(token ? { Authorization: `Bearer ${token}` } : {}) },
  }, reg, fetchFn, lookup);

  let res = await head(null);
  if (res.status === 401) {
    const challenge = res.headers.get('www-authenticate') || '';
    const scheme = challenge.trim().split(/\s+/)[0] || '';
    if (scheme.toLowerCase() !== 'bearer') {
      throw new UnsupportedRegistry(challenge
        ? `${reg} asks for ${scheme} credentials to read ${ref}; only registries that allow anonymous pulls are checked for a newer image`
        : `${reg} refused to read ${ref} (HTTP 401) without saying how to sign in; only registries that allow anonymous pulls are checked for a newer image`);
    }
    const params = {};
    for (const m of challenge.matchAll(/([a-z_]+)="([^"]*)"/gi)) params[m[1].toLowerCase()] = m[2];
    let tokenUrl;
    try { tokenUrl = new URL(params.realm); } catch { throw new UnsupportedRegistry(`${reg} sent a sign-in challenge with no usable realm, so ${ref} cannot be checked`); }
    if (params.service) tokenUrl.searchParams.set('service', params.service);
    tokenUrl.searchParams.set('scope', `repository:${n.repo}:pull`);
    const tokRes = await guardedFetch(tokenUrl.href, {}, reg, fetchFn, lookup);
    if (tokRes.status === 401 || tokRes.status === 403) {
      throw new UnsupportedRegistry(`${reg} gives no anonymous pull token for ${n.repo} (HTTP ${tokRes.status} from ${tokenUrl.host}): the image needs credentials or does not exist; only registries that allow anonymous pulls are checked for a newer image`);
    }
    if (!tokRes.ok) throw new Error(`${reg} token request returned HTTP ${tokRes.status}`);
    const body = await tokRes.json();
    const token = body?.token || body?.access_token;
    if (!token) throw new Error(`${reg} token service sent no token`);
    res = await head(token);
    if (res.status === 401 || res.status === 403) {
      throw new UnsupportedRegistry(`${reg} refused an anonymous token for ${ref} (HTTP ${res.status}): the image needs credentials or does not exist; only registries that allow anonymous pulls are checked for a newer image`);
    }
  } else if (res.status === 403) {
    throw new UnsupportedRegistry(`${reg} refused to read ${ref} (HTTP 403); only registries that allow anonymous pulls are checked for a newer image`);
  }
  if (!res.ok) throw new Error(`${reg} returned HTTP ${res.status} for ${ref}`);
  const digest = res.headers.get('docker-content-digest');
  if (!DIGEST_RE.test(String(digest || ''))) throw new UnsupportedRegistry(`${reg} answered for ${ref} without a sha256 Docker-Content-Digest, so its current image cannot be compared`);
  return digest;
}

// One request with redirects followed by hand, so each hop's host is checked
// before it is contacted; Authorization is dropped when a hop changes origin.
export async function guardedFetch(url, init, reg, fetchFn, lookup) {
  let cur = url;
  let headers = { ...(init.headers || {}) };
  for (let hop = 0; ; hop++) {
    const u = new URL(cur);
    if (u.protocol !== 'https:') throw new UnsupportedRegistry(`${reg} sent AppCrane to ${u.origin}, which is not https, so ${reg} is not checked for a newer image`);
    await assertPublicHost(u.hostname, reg, lookup);
    let res;
    try {
      res = await fetchFn(u.href, { ...init, headers, redirect: 'manual', signal: AbortSignal.timeout(TIMEOUT_MS) });
    } catch (e) {
      // pinnedFetch re-checks the address it connects to; a name that now
      // resolves to a private address is refused like the pre-check refuses it.
      if (e?.code === 'EBLOCKEDADDRESS') throw new UnsupportedRegistry(`${reg} is not checked for a newer image: ${e.message}, and AppCrane does not send registry requests into its own network`);
      throw e;
    }
    if (res.status < 300 || res.status >= 400 || res.status === 304) return res;
    const loc = res.headers.get('location');
    if (!loc) return res;
    if (hop >= MAX_REDIRECTS) throw new Error(`${reg} redirected more than ${MAX_REDIRECTS} times`);
    const next = new URL(loc, u);
    if (next.origin !== u.origin) { const { Authorization, ...rest } = headers; headers = rest; }
    cur = next.href;
  }
}

async function assertPublicHost(hostname, reg, lookup) {
  const host = hostname.replace(/^\[|\]$/g, '');
  let addrs;
  if (isIP(host)) addrs = [host];
  else {
    try { addrs = (await lookup(host, { all: true })).map((a) => a.address); } catch (e) { throw new Error(`cannot resolve ${host} (${e.code || e.message})`); }
    if (!addrs.length) throw new Error(`cannot resolve ${host}`);
  }
  const bad = addrs.find((a) => isBlockedAddress(a));
  if (bad) {
    throw new UnsupportedRegistry(`${reg} is not checked for a newer image: ${host} resolves to ${bad}, a private, loopback or link-local address, and AppCrane does not send registry requests into its own network`);
  }
}
