import { createHash, createHmac, timingSafeEqual } from 'crypto';
import { deriveSecret } from '../encryption.js';
import { KIND } from './wording.js';

// Signed the way the evidence pack manifest is (evidencePack/sign.js): an
// HMAC-SHA256 under a key derived from the instance ENCRYPTION_KEY. The label
// is this report's own, so a report signature can never be presented as an
// evidence pack manifest signature or the other way round. Anyone can
// recompute content_sha256; only this install (or one holding its key) can
// confirm the HMAC, through POST /api/attestation/verify.

export const KEY_LABEL = 'appcrane-attestation-report-v1';
export const ALGORITHM = 'HMAC-SHA256';
export const CANONICALIZATION = 'JSON.stringify of the report without its "signature" field, object keys sorted at every level, no whitespace, UTF-8';

/** Deterministic JSON: object keys sorted at every depth. */
export function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map((v) => canonicalJson(v === undefined ? null : v)).join(',')}]`;
  if (value && typeof value === 'object') {
    return `{${Object.keys(value).sort().filter((k) => value[k] !== undefined).map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

const body = (report) => {
  const { signature: _s, ...rest } = report;
  return Buffer.from(canonicalJson(rest), 'utf8');
};

const hmac = (bytes) => createHmac('sha256', Buffer.from(deriveSecret(KEY_LABEL), 'hex')).update(bytes).digest('hex');

export function signReport(report) {
  const bytes = body(report);
  return {
    ...report,
    signature: {
      algorithm: ALGORITHM,
      key: `derived from this install's ENCRYPTION_KEY with the label ${KEY_LABEL}`,
      canonicalization: CANONICALIZATION,
      content_sha256: createHash('sha256').update(bytes).digest('hex'),
      value: hmac(bytes),
      verify: 'Send the whole report unchanged as the JSON body of POST /api/attestation/verify on the install that produced it. '
        + 'content_sha256 can be recomputed by anyone; only an install holding the same ENCRYPTION_KEY can confirm the HMAC.',
    },
  };
}

/** { ok, signature_ok, digest_ok, generated_at, install_id, errors }. Never throws for a bad report. */
export function verifyReport(report) {
  const out = { ok: false, signature_ok: false, digest_ok: false, generated_at: null, install_id: null, errors: [] };
  if (!report || typeof report !== 'object' || Array.isArray(report)) { out.errors.push('the body is not a JSON object'); return out; }
  if (report.kind !== KIND) { out.errors.push('not an AppCrane attestation report'); return out; }
  out.generated_at = typeof report.generated_at === 'string' ? report.generated_at : null;
  out.install_id = typeof report.install_id === 'string' ? report.install_id : null;
  const sig = report.signature;
  if (!sig || typeof sig.value !== 'string') { out.errors.push('the report has no signature'); return out; }
  if (sig.algorithm !== ALGORITHM) { out.errors.push(`unknown signature algorithm ${JSON.stringify(sig.algorithm)}`); return out; }
  const bytes = body(report);
  out.digest_ok = createHash('sha256').update(bytes).digest('hex') === sig.content_sha256;
  if (!out.digest_ok) out.errors.push('content_sha256 does not match the report: the report was changed after it was signed');
  const want = Buffer.from(hmac(bytes), 'hex');
  const got = Buffer.from(/^[0-9a-f]+$/i.test(sig.value) ? sig.value : '', 'hex');
  out.signature_ok = got.length === want.length && timingSafeEqual(got, want);
  if (!out.signature_ok) out.errors.push('the signature does not match: the report was changed, or it was not produced with this install\'s key');
  out.ok = out.signature_ok && out.digest_ok;
  return out;
}
