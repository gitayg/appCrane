// The version to ship when the lowest fixed version is deprecated on npm or has
// advisories of its own: the lowest release in the same major that is above the
// fix, not deprecated, has no advisory of its own on OSV, and is past the
// cooldown.
// The maintainer's deprecation message may name another version; it is not
// followed, because only OSV says whether that version is still vulnerable.

import { compareVersions } from '../appScan.js';

const STABLE = /^(\d+)\.\d+\.\d+$/;
const majorOf = (v) => STABLE.exec(String(v))?.[1] ?? null;

/**
 * `deprecated` is the fixed version's deprecation message or null, `advisories`
 * the OSV ids reported against it; the reason names whichever apply.
 * @returns {Promise<{ ok: true, version: string, published: Date, skipped: string[] }
 *   | { ok: false, kind: 'person'|'defer', reason: string, retryAfterMs?: number }>}
 */
export async function pickReplacementVersion({ name, fixed, deprecated, advisories = [], versions, queryOsv, cooldownMs, now, ecosystem = 'npm' }) {
  const major = majorOf(fixed);
  const why = `${name}@${fixed} ${[
    deprecated ? (ecosystem === 'npm' ? `is deprecated on npm ("${deprecated}")` : `was withdrawn on ${ecosystem} (${deprecated})`) : null,
    advisories.length ? `has advisories of its own (${advisories.join(', ')})` : null,
  ].filter(Boolean).join(' and ')}`;
  if (major === null) return { ok: false, kind: 'person', reason: `${why}; a person must choose the version.` };
  const candidates = versions
    .filter((v) => v.version !== fixed && majorOf(v.version) === major && !v.deprecated && v.published)
    .filter((v) => { try { return compareVersions(v.version, fixed) > 0; } catch { return false; } })
    .sort((a, b) => compareVersions(a.version, b.version));
  if (!candidates.length) return { ok: false, kind: 'person', reason: `${why} and no later ${major}.x release that is not deprecated exists; a person must choose the version.` };

  const q = await queryOsv(candidates.map((c) => ({ name, version: c.version, ecosystem: 'npm' })));
  if (!q.ok) return { ok: false, kind: 'defer', reason: `OSV could not be asked about the ${major}.x releases after ${name}@${fixed}; will retry` };
  const flagged = new Map();
  for (const f of q.findings) if (f.name === name) flagged.set(f.version, [...(flagged.get(f.version) || []), ...(f.ids || [])]);

  const skipped = [];
  let waiting = null;
  for (const c of candidates) {
    if (flagged.has(c.version)) { skipped.push(`${c.version} (advisories ${flagged.get(c.version).join(', ')})`); continue; }
    const readyAt = c.published.getTime() + cooldownMs;
    if (now < readyAt) {
      skipped.push(`${c.version} (published ${c.published.toISOString()}, inside the cooldown)`);
      if (!waiting || readyAt < waiting.readyAt) waiting = { version: c.version, readyAt };
      continue;
    }
    return { ok: true, version: c.version, published: c.published, skipped };
  }
  if (waiting) {
    return { ok: false, kind: 'defer', reason: `${why}; ${name}@${waiting.version} is the first clean ${major}.x release and the policy waits ${cooldownMs / 3600_000}h, so it is applied after ${new Date(waiting.readyAt).toISOString()}.`, retryAfterMs: waiting.readyAt - now };
  }
  return { ok: false, kind: 'person', reason: `${why} and every later ${major}.x release is deprecated or has advisories of its own (${skipped.slice(0, 5).join('; ')}); a person must choose the version.` };
}
