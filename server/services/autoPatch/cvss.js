// CVSS v3.0 / v3.1 base score from a vector string, per the FIRST
// specification (https://www.first.org/cvss/v3.1/specification-document,
// section 7 and Appendix A for Roundup). Returns null for anything that is not
// a complete v3 base vector, including every CVSS v4 vector: v4 scores come
// from a lookup table of macro vectors, not a formula, and are not computed
// here. The OSV records measured on 2026-12-13 that carry a v4 vector also
// carry a severity label, which classify.js reads first.

const W = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
};
const PR = { U: { N: 0.85, L: 0.62, H: 0.27 }, C: { N: 0.85, L: 0.68, H: 0.5 } };

// v3.1 Appendix A: avoids floating-point error (e.g. 4.000000000000001 -> 4.1).
const roundup31 = (x) => {
  const i = Math.round(x * 100000);
  return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
};
// v3.0 defines Roundup as the smallest one-decimal number >= x.
const roundup30 = (x) => Math.ceil(x * 10) / 10;

/** @returns {number|null} the base score, 0.0 to 10.0 */
export function cvss3BaseScore(vector) {
  const m = String(vector || '').trim().match(/^CVSS:3\.([01])\/(.+)$/);
  if (!m) return null;
  const roundup = m[1] === '1' ? roundup31 : roundup30;
  const v = {};
  for (const part of m[2].split('/')) {
    const [k, val] = part.split(':');
    if (k && val !== undefined) v[k] = val;
  }
  const av = W.AV[v.AV], ac = W.AC[v.AC], ui = W.UI[v.UI];
  const scope = v.S === 'U' || v.S === 'C' ? v.S : null;
  const pr = scope ? PR[scope][v.PR] : undefined;
  const c = W.CIA[v.C], i = W.CIA[v.I], a = W.CIA[v.A];
  if ([av, ac, ui, pr, c, i, a].some((x) => x === undefined)) return null;
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = scope === 'U' ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15;
  if (impact <= 0) return 0;
  const exploitability = 8.22 * av * ac * pr * ui;
  return scope === 'U'
    ? roundup(Math.min(impact + exploitability, 10))
    : roundup(Math.min(1.08 * (impact + exploitability), 10));
}

/** NVD qualitative rating of a CVSS v3 score. */
export function ratingOf(score) {
  if (score === null || score === undefined) return null;
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  if (score > 0) return 'low';
  return 'none';
}
