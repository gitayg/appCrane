// Is this OSV advisory a remote-code-execution advisory, or rated high or
// critical? Decides which fixes the auto-patch policy may approve without a
// person: either one is enough (`eligible`); medium and low stay with people.
//
// Input is the hydrated OSV record (/v1/vulns/<id>). The stored scan findings
// carry only {name, version, ecosystem, ids, fixed}, so the CWE ids and the
// text are read from OSV, never guessed from the finding.
//
// Two signals, either one is enough:
//   1. database_specific.cwe_ids (GitHub advisories) names a CWE whose
//      consequence is code or command execution.
//   2. summary or details says so in words ("remote code execution", "RCE",
//      "arbitrary code execution", "execute arbitrary commands", ...).
//
// Excluded unless the text says code execution:
//   CWE-1321 prototype pollution: GitHub tags hundreds of advisories with it
//            whose impact is denial of service or property injection (the
//            lodash and minimist advisories measured had no execution claim).
//   CWE-434  unrestricted upload: execution depends on how the host serves
//            the file, which the advisory rarely states.
//   CWE-74   generic injection: too broad (header, log and XSS injection).
// XSS (CWE-79), ReDoS (CWE-1333), SSRF (CWE-918) and open redirect (CWE-601)
// are never RCE by CWE.
//
// A withdrawn advisory is never RCE: OSV says "If the field is missing, then
// the entry has not been withdrawn."
//
// Severity, measured on 2026-12-13 against api.osv.dev:
//   GitHub (GHSA-jf85-cpcp-j695): database_specific.severity "CRITICAL" (also
//     "HIGH", "MODERATE", "LOW") and a top-level severity[] CVSS_V3 vector.
//   Bitnami node/php (BIT-node-2026-111497, BIT-php-2026-109618): no top-level
//     severity; database_specific.severity "Critical"/"High"/"Medium"/"Low"
//     and the vector under affected[].severity[] (CVSS_V3 or CVSS_V4).
// The label and the CVSS v3 score (cvss.js; 7.0 or more is high) are both read
// and the higher one decides, because they can disagree: GHSA-p423-j2cm-9vmq
// (PyPI cryptography) is labelled MODERATE with a v3 vector scoring 9.8. When
// they differ the text states both. A v4-only record without a label has no
// severity here, so it is not acted on for severity.

import { cvss3BaseScore, ratingOf } from './cvss.js';

export const RCE_CWES = Object.freeze([
  'CWE-77',   // command injection
  'CWE-78',   // OS command injection
  'CWE-94',   // code injection
  'CWE-95',   // eval injection
  'CWE-502',  // deserialization of untrusted data
  'CWE-917',  // expression language injection
  'CWE-1336', // template engine injection (SSTI)
]);

const RANK = ['none', 'low', 'medium', 'high', 'critical'];
const LABELS = { critical: 'critical', high: 'high', moderate: 'medium', medium: 'medium', low: 'low' };
export const HIGH_LEVELS = Object.freeze(['critical', 'high']);

function vectorsOf(record) {
  const out = [];
  for (const s of record.severity || []) if (s?.score) out.push(String(s.score));
  for (const a of record.affected || []) for (const s of a?.severity || []) if (s?.score) out.push(String(s.score));
  return out;
}

/**
 * { level: 'critical'|'high'|'medium'|'low'|'none'|null, score: number|null,
 *   source: 'label'|'cvss'|null, label: the stated level or null }.
 * `level` is the higher of the label and the v3 rating; `source` says which.
 */
export function severityOf(record) {
  const scores = vectorsOf(record || {}).map(cvss3BaseScore).filter((x) => x !== null);
  const score = scores.length ? Math.max(...scores) : null;
  const raw = record?.database_specific?.severity;
  const label = (typeof raw === 'string' && LABELS[raw.trim().toLowerCase()]) || null;
  const rating = ratingOf(score);
  if (rating && (!label || RANK.indexOf(rating) > RANK.indexOf(label))) return { level: rating, score, source: 'cvss', label };
  return { level: label, score, source: label ? 'label' : null, label };
}

/**
 * "high severity (CVSS 7.5)", "critical severity", "medium severity by its
 * label, critical by CVSS 9.8" when the two differ, or null when unknown.
 */
export function describeSeverity(sev) {
  if (!sev?.level) return null;
  const rating = ratingOf(sev.score);
  if (sev.label && rating && rating !== sev.label) return `${sev.label} severity by its label, ${rating} by CVSS ${sev.score.toFixed(1)}`;
  return `${sev.level} severity${sev.score !== null && sev.score !== undefined ? ` (CVSS ${sev.score.toFixed(1)})` : ''}`;
}

export const RCE_TEXT = Object.freeze([
  /\bremote code execution\b/i,
  /\barbitrary code execution\b/i,
  /\bcode execution\b/i,
  /\bcommand execution\b/i,
  /\bexecut(?:e|ion of) arbitrary (?:code|commands?|javascript|js|shell commands?)\b/i,
  /\bRCE\b/,
]);

/**
 * @param {object} record hydrated OSV advisory
 * @returns {{ rce: boolean, high: boolean, eligible: boolean, kind: 'rce'|'high-severity'|null,
 *   severity: { level, score, source, label }, cwe_hits: string[], text_hits: string[], withdrawn: boolean, why: string|null, reason: string }}
 */
export function classifyAdvisory(record) {
  if (!record || typeof record !== 'object') {
    return { rce: false, high: false, eligible: false, kind: null, severity: severityOf(null), cwe_hits: [], text_hits: [], withdrawn: false, why: null, reason: 'no advisory record' };
  }
  const withdrawn = typeof record.withdrawn === 'string' && record.withdrawn !== '';
  const cwes = Array.isArray(record.database_specific?.cwe_ids)
    ? record.database_specific.cwe_ids.map((c) => String(c).toUpperCase().trim())
    : [];
  const cweHits = cwes.filter((c) => RCE_CWES.includes(c));
  const text = `${record.summary || ''}\n${record.details || ''}`;
  const textHits = RCE_TEXT.filter((re) => re.test(text)).map((re) => re.source);
  const severity = severityOf(record);
  const sevText = describeSeverity(severity);
  if (withdrawn) {
    return { rce: false, high: false, eligible: false, kind: null, severity, cwe_hits: cweHits, text_hits: textHits, withdrawn, why: null, reason: `advisory withdrawn ${record.withdrawn}` };
  }
  const rce = cweHits.length > 0 || textHits.length > 0;
  const high = HIGH_LEVELS.includes(severity.level);
  const eligible = rce || high;
  const kind = rce ? 'rce' : high ? 'high-severity' : null;
  const rceWhy = [cweHits.length ? `CWE ${cweHits.join(', ')}` : null, textHits.length ? 'the advisory text says code execution' : null].filter(Boolean).join(' and ');
  const why = rce ? `remote code execution (${rceWhy})${sevText ? `, ${sevText}` : ''}` : high ? sevText : null;
  const reason = eligible
    ? why
    : `not a code-execution advisory (CWE ${cwes.join(', ') || 'none'}) and ${sevText || 'no severity stated'}: only remote code execution or high and critical severity are patched without a person`;
  return { rce, high, eligible, kind, severity, cwe_hits: cweHits, text_hits: textHits, withdrawn, why, reason };
}
