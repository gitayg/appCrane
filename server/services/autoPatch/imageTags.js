// Which tag should a prebuilt-image app move to when its image has a fixable
// advisory? (imageWorker.js)
//
// Listing: the OCI distribution API, GET /v2/<repo>/tags/list, anonymously,
// with the bearer token the registry's 401 challenge names, through
// runtimeRegistry.guardedFetch (https only, every host and redirect resolved
// to a public address, dialled through pinnedFetch at the address checked).
// Docker Hub is the same flow against registry-1.docker.io. Measured
// 2026-12-14:
//   registry-1.docker.io  401 realm https://auth.docker.io/token; the token
//                         lists all 3014 linuxserver/bookstack tags in one
//                         63 kB answer, no Link header
//   lscr.io, ghcr.io      401 realm https://ghcr.io/token; 100 tags a page by
//                         default, `?n=1000` honoured, next page in a
//                         `Link: <...?last=...&n=1000>; rel="next"` header
// Pages are followed on the same origin only, at most MAX_PAGES.
//
// Choosing (pickNewerTag), the rules:
//   1. The SHAPE must match the current tag's. A tag is split into digit runs
//      and everything else; the everything-else parts must be identical, and
//      each digit run is "short" (1-4 digits) or "long" (5 or more, a date or a
//      build stamp) in the same places. So 26.05.4 moves to 26.09.3, never to
//      26.12.20261208 (long last run) or v26.12-ls304 (other text); and
//      v26.05-ls12 moves to v26.12-ls304.
//   2. Never a moving alias or a different build: no tag with the words latest,
//      stable, edge, nightly, dev, develop, master, main, unstable, beta,
//      alpha, rc, preview, snapshot or test unless the current tag has that
//      word too, and never an architecture-specific tag (amd64-, arm64v8-,
//      -arm64, ...). Rule 1 already excludes most of them; this one holds when
//      the current tag happens to share their shape.
//   3. A tag with no digits is never a candidate (nothing to order by). Such
//      an app moves only when its own tag points at a newer image
//      (imageWorker asks currentDigest).
//   4. Calendar versions may move to any newer tag. Calendar means: the first
//      number is a year (two digits 15-99 or four digits 2000-2099) and the
//      second a month written with two digits (01-12), and at least one tag of
//      this style (the current one included) writes that month with a leading
//      zero, as 26.05.4 does; or the tag starts with one long run that is a
//      date (20261208). The leading zero is what tells 26.05 (BookStack, a
//      year and a month) from 16.4 or 16.10 (postgres, a major and a minor):
//      a semantic version never writes 16.04. Anything else is treated as
//      semantic versioning: the first number (the major) must stay the same,
//      and for a 0.x version the second too. postgres:16.4 moves to 16.6,
//      never 17.0.
//   5. Newer means greater, comparing the numbers left to right numerically.
//      The greatest candidate wins.
//   6. In a calendar version, a number past the second that is a whole date
//      (YYYYMMDD) means "this release, no patch number, built on that date":
//      it matches a short run in rule 1 and counts as patch 0, its date kept
//      last as a tie-break. linuxserver tags BookStack v26.12 26.12.20261208
//      and patches 26.09.3 (Docker Hub, measured 2026-12-14), so 26.09.3 moves
//      to 26.12.20261208, and that later to 26.12.1 (patch 1 > patch 0).

import { normalizeRef } from './runtimeImages.js';
import { guardedFetch, UnsupportedRegistry } from './runtimeRegistry.js';
import { pinnedFetch } from './pinnedFetch.js';
import { lookup as dnsLookup } from 'dns/promises';

const MAX_PAGES = 30;
const MOVING = ['latest', 'stable', 'edge', 'nightly', 'dev', 'develop', 'master', 'main', 'unstable', 'beta', 'alpha', 'rc', 'preview', 'snapshot', 'test'];
const ARCH = '(?:amd64|arm64v8|arm64|arm32v7|arm32v6|armhf|armv7|armel|i386|386|ppc64le|s390x|riscv64|x86_64|aarch64)';
const ARCH_RE = new RegExp(`(?:^${ARCH}[-_.]|[-_.]${ARCH}$)`, 'i');

/** { shape, nums, widths } for a tag: digit runs become #/## placeholders. */
export function tagShape(tag) {
  const parts = String(tag).match(/\d+|\D+/g) || [];
  const nums = [];
  const widths = [];
  const texts = [];
  const shape = parts.map((p) => {
    if (/^\d+$/.test(p)) { nums.push(Number(p)); widths.push(p.length); texts.push(p); return p.length <= 4 ? '\u0001' : '\u0002'; }
    return p;
  }).join('');
  return { shape, nums, widths, texts };
}

const DATE_RUN = /^20\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])$/;

/** Rule 6: shape and numbers of a calendar tag, a date run past the second number read as patch 0. */
export function calendarShape(tag) {
  const s = tagShape(tag);
  const dates = [];
  let k = -1;
  const shape = (String(tag).match(/\d+|\D+/g) || []).map((p) => {
    if (!/^\d+$/.test(p)) return p;
    k++;
    if (k >= 2 && DATE_RUN.test(p)) { dates.push(Number(p)); return '\u0001'; }
    return p.length <= 4 ? '\u0001' : '\u0002';
  }).join('');
  const nums = s.nums.map((n, i) => (i >= 2 && DATE_RUN.test(s.texts[i]) ? 0 : n));
  return { ...s, shape, nums: [...nums, ...dates] };
}

const words = (tag) => new Set(String(tag).toLowerCase().split(/[^a-z]+/).filter(Boolean));

const yearMonth = ({ nums, widths, texts }) => {
  if (nums.length < 2 || widths[1] !== 2 || nums[1] < 1 || nums[1] > 12) return false;
  return (widths[0] === 2 && nums[0] >= 15) || (widths[0] === 4 && nums[0] >= 2000 && nums[0] <= 2099);
};

/**
 * Is `current` a calendar version (rule 4)? `family` is the other tags of its
 * style, read for a month written with a leading zero.
 */
export function isCalendar(current, family = []) {
  const s = tagShape(current);
  if (!s.nums.length) return false;
  if (s.widths[0] >= 8 && /^20\d{2}(0[1-9]|1[0-2])/.test(s.texts[0])) return true;
  if (!yearMonth(s)) return false;
  const key = calendarShape(current).shape;
  return [current, ...family].map(String)
    .some((t) => calendarShape(t).shape === key && yearMonth(tagShape(t)) && tagShape(t).texts[1].startsWith('0'));
}

function cmpNums(a, b) {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const x = a[i] ?? -1, y = b[i] ?? -1;
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

/** Why `candidate` may not replace `current`, or null when it may (rules 1-4; rule 5 is the caller's). */
export function refuseCandidate(current, candidate, calendar = isCalendar(current)) {
  const shapeOf = calendar ? calendarShape : tagShape;
  const cur = shapeOf(current);
  const cand = shapeOf(candidate);
  if (candidate === current) return 'same tag';
  if (!cand.nums.length) return 'no version number';
  if (ARCH_RE.test(candidate)) return 'architecture-specific tag';
  const have = words(current);
  const moving = [...words(candidate)].find((w) => MOVING.includes(w) && !have.has(w));
  if (moving) return `"${moving}" tag`;
  if (cand.shape !== cur.shape) return 'different tag style';
  if (!calendar) {
    if (cand.nums[0] !== cur.nums[0]) return 'different major version';
    if (cur.nums[0] === 0 && cand.nums[1] !== cur.nums[1]) return 'different 0.x minor version';
  }
  return null;
}

/**
 * The newest tag in `tags` the current one may move to, or null.
 * @returns {{ tag: string, from: string } | null}
 */
export function pickNewerTag(current, tags) {
  if (!current) return null;
  if (!tagShape(current).nums.length) return null;
  const list = (tags || []).filter((t) => typeof t === 'string' && t);
  const key = calendarShape(current).shape;
  const calendar = isCalendar(current, list.filter((t) => calendarShape(t).shape === key));
  const shapeOf = calendar ? calendarShape : tagShape;
  const cur = shapeOf(current);
  let best = null;
  for (const t of list) {
    if (refuseCandidate(current, t, calendar)) continue;
    const n = shapeOf(t).nums;
    if (cmpNums(n, cur.nums) <= 0) continue;
    if (!best || cmpNums(n, best.nums) > 0) best = { tag: t, nums: n };
  }
  return best ? { tag: best.tag, from: current } : null;
}

/** `ref` with its tag replaced (and any digest dropped). */
export function withTag(ref, tag) {
  const s = String(ref);
  const at = s.indexOf('@');
  const base = at >= 0 ? s.slice(0, at) : s;
  const slash = base.lastIndexOf('/');
  const colon = base.lastIndexOf(':');
  const name = colon > slash ? base.slice(0, colon) : base;
  return `${name}:${tag}`;
}

function nextLink(header, origin) {
  if (!header) return null;
  const m = /<([^>]+)>\s*;\s*rel="?next"?/i.exec(header);
  if (!m) return null;
  const u = new URL(m[1], origin);
  return u.origin === origin ? u.href : null;
}

/**
 * Every tag of `ref`'s repository, read anonymously. Throws UnsupportedRegistry
 * when the registry needs credentials or is not a public address.
 */
export async function listTags(ref, { fetchFn = pinnedFetch, lookup = dnsLookup } = {}) {
  const n = normalizeRef(ref);
  const host = n.registry === 'docker.io' ? 'registry-1.docker.io' : n.registry;
  const origin = `https://${host}`;
  let token = null;
  let url = `${origin}/v2/${n.repo}/tags/list?n=1000`;
  const tags = [];
  for (let page = 0; url && page < MAX_PAGES; page++) {
    const get = () => guardedFetch(url, { method: 'GET', headers: { Accept: 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) } }, n.registry, fetchFn, lookup);
    let res = await get();
    if (res.status === 401 && !token) {
      const challenge = res.headers.get('www-authenticate') || '';
      if ((challenge.trim().split(/\s+/)[0] || '').toLowerCase() !== 'bearer') {
        throw new UnsupportedRegistry(`${n.registry} asks for credentials to list the tags of ${n.repo}; only registries that allow anonymous pulls are checked for a newer tag`);
      }
      const params = {};
      for (const m of challenge.matchAll(/([a-z_]+)="([^"]*)"/gi)) params[m[1].toLowerCase()] = m[2];
      let tokenUrl;
      try { tokenUrl = new URL(params.realm); } catch { throw new UnsupportedRegistry(`${n.registry} sent a sign-in challenge with no usable realm`); }
      if (params.service) tokenUrl.searchParams.set('service', params.service);
      tokenUrl.searchParams.set('scope', `repository:${n.repo}:pull`);
      const tokRes = await guardedFetch(tokenUrl.href, {}, n.registry, fetchFn, lookup);
      if (tokRes.status === 401 || tokRes.status === 403) throw new UnsupportedRegistry(`${n.registry} gives no anonymous pull token for ${n.repo} (HTTP ${tokRes.status})`);
      if (!tokRes.ok) throw new Error(`${n.registry} token request returned HTTP ${tokRes.status}`);
      const body = await tokRes.json();
      token = body?.token || body?.access_token;
      if (!token) throw new Error(`${n.registry} token service sent no token`);
      res = await get();
    }
    if (res.status === 401 || res.status === 403) throw new UnsupportedRegistry(`${n.registry} refused to list the tags of ${n.repo} (HTTP ${res.status})`);
    if (!res.ok) throw new Error(`${n.registry} returned HTTP ${res.status} listing the tags of ${n.repo}`);
    const body = await res.json();
    if (!Array.isArray(body?.tags)) throw new Error(`${n.registry} sent no tag list for ${n.repo}`);
    tags.push(...body.tags.filter((t) => typeof t === 'string'));
    url = nextLink(res.headers.get('link'), origin);
  }
  return tags;
}
