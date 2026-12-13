// The newest security release of a runtime's release line, read from the
// project's own release list. OSV's Bitnami feed lags those lists by weeks
// (measured 2026-12-12: Node 24.24.0 / 22.24.0 / 26.15.0, the December
// security release, had no Bitnami entry), so a runtime older than its line's
// latest security release is behind whether or not an advisory says so.
//
// Node: https://nodejs.org/dist/index.json, an array of
//   { version: 'v24.24.0', date, security: true|false, lts, ... }, newest first.
// PHP: https://www.php.net/releases/index.php?json&max=100&version=8, an object
//   keyed by version: { '8.3.37': { tags: ['security'], date, announcement:
//   true | { English: '/releases/8_5_12.php' }, source: [...] }, ... }.
// Both shapes measured 2026-12-12; test/fixtures/runtime-releases holds copies.
//
// A Node line is its major (24); a PHP line is its branch ('8.3'). Answers
// { version, url } or null on any failure, never throws. Documents are cached
// (1 hour, 5 minutes after a failure) so the hourly sweep reads each list once.

export const NODE_INDEX_URL = 'https://nodejs.org/dist/index.json';
export const PHP_RELEASES_URL = 'https://www.php.net/releases/index.php?json&max=100&version=8';
export const CACHE_MS = 60 * 60 * 1000;
export const FAILURE_CACHE_MS = 5 * 60 * 1000;

const shared = new Map();

function triple(v) {
  const m = String(v || '').match(/^v?(\d+)\.(\d+)\.(\d+)$/);
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

function newer(a, b) {
  for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] > b[i];
  return false;
}

export function nodeSecurityRelease(index, major) {
  let best = null;
  for (const rel of Array.isArray(index) ? index : []) {
    if (rel?.security !== true || !/^v\d+\.\d+\.\d+$/.test(rel.version)) continue;
    const p = triple(rel.version);
    if (p[0] === Number(major) && (!best || newer(p, best))) best = p;
  }
  if (!best) return null;
  const version = best.join('.');
  return { version, url: `https://nodejs.org/en/blog/release/v${version}` };
}

export function phpSecurityRelease(doc, branch) {
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return null;
  let best = null;
  for (const [v, rel] of Object.entries(doc)) {
    const p = triple(v);
    if (!p || `${p[0]}.${p[1]}` !== String(branch) || !(rel?.tags || []).includes('security')) continue;
    if (!best || newer(p, best.p)) best = { p, rel };
  }
  if (!best) return null;
  const version = best.p.join('.');
  const page = typeof best.rel.announcement === 'object' && best.rel.announcement?.English;
  return { version, url: `https://www.php.net${page || `/releases/${version.replaceAll('.', '_')}.php`}` };
}

const SOURCES = {
  node: { url: NODE_INDEX_URL, pick: nodeSecurityRelease },
  php: { url: PHP_RELEASES_URL, pick: phpSecurityRelease },
};

async function readJson(url, fetchImpl, timeoutMs) {
  try {
    const r = await fetchImpl(url, { signal: AbortSignal.timeout(timeoutMs) });
    return r.ok ? await r.json() : null;
  } catch (_) {
    return null;
  }
}

async function document(url, { fetchImpl, timeoutMs, cache, now }) {
  const hit = cache?.get(url);
  if (hit && hit.until > now()) return hit.doc;
  const doc = await readJson(url, fetchImpl, timeoutMs);
  cache?.set(url, { doc, until: now() + (doc ? CACHE_MS : FAILURE_CACHE_MS) });
  return doc;
}

/**
 * { version, url } of the newest security release on `line` of `runtime`
 * ('node' with a major, 'php' with a 'major.minor' branch), or null.
 * `cache` defaults to a process-wide one when the real fetch is used; pass
 * null for none, or a Map of your own.
 */
export async function latestSecurityRelease(runtime, line, { fetchImpl = globalThis.fetch, timeoutMs = 10000, url, cache, now = Date.now } = {}) {
  const src = SOURCES[runtime];
  if (!src) return null;
  const store = cache !== undefined ? cache : (fetchImpl === globalThis.fetch ? shared : null);
  const doc = await document(url || src.url, { fetchImpl, timeoutMs, cache: store, now });
  return doc ? src.pick(doc, line) : null;
}
