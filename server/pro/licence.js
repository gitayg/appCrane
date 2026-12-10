import crypto from 'node:crypto';

// AppCrane Pro licence keys, verified offline.
//
// Text v1: appcrane-pro-1.<base64url(JSON payload)>.<base64url(Ed25519 signature)>
// Text v2: appcrane-pro-2.<base64url(JSON payload)>.<base64url(Ed25519 sig)>.<base64url(ML-DSA-65 sig)>
// Every signature covers the exact payload bytes (the decoded second part), so
// the JSON is never re-serialised before verifying. A v2 licence is valid only
// when both signatures verify against the two keys of ONE hybrid key entry.
// Payload: { licensee, install_id, features[], issued_at, expires_at } (ISO dates),
// optionally max_apps (positive integer: the app limit it grants; absent means
// unlimited) and trial (true on a 30-day trial).
//
// Public keys are base64 of the raw 32-byte Ed25519 key (not PEM). The owner
// adds the line printed by appcrane-pro's bin/keygen.mjs; the private half
// stays with the owner and never enters any repository or server.
export const LICENCE_PUBLIC_KEYS = ['yWUJfLlsQMdSQ3QzaB42ZL33IvaHyiYsbBk8bx9cA8M='];

// Trial keys. Their private half sits on the online trial issuer, so a licence
// one of them signed counts only as a trial: it must say trial: true, span at
// most TRIAL_MAX_DAYS from issued_at to expires_at, and it gets no grace
// period. A stolen trial key can never yield more than that.
export const TRIAL_PUBLIC_KEYS = ['AOY8bTi5IPbxKkDT3WmZw11Q4IKTnmuOU3hcT3rZkKY='];
export const TRIAL_MAX_DAYS = 31;

// Hybrid (post-quantum) keys for v2 licences: { ed25519: base64 raw 32-byte key,
// mldsa65: base64 of the ML-DSA-65 SubjectPublicKeyInfo DER }. Trial entries
// follow the trial rules above. The owner adds the public halves.
export const LICENCE_HYBRID_KEYS = [{
  ed25519: 'dao87D2DUaZyICk26qNVGI+CRbIq0aAcLQq2IJA+XCI=',
  mldsa65: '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',
}];
export const TRIAL_HYBRID_KEYS = [{
  ed25519: 'yaC1W3X5jE3P9T/zt6pJCvxsQxLIENENucRFX4nej5Y=',
  mldsa65: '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',
}];

export const GRACE_DAYS = 14;
export const LICENCE_PREFIX = 'appcrane-pro-1';
export const LICENCE_PREFIX_V2 = 'appcrane-pro-2';

export const MAX_TEXT = 16 * 1024;
const PART = /^[A-Za-z0-9_-]+$/;
const DAY_MS = 24 * 60 * 60 * 1000;
// DER header of an Ed25519 SubjectPublicKeyInfo; the raw key follows it.
const SPKI_ED25519 = Buffer.from('302a300506032b6570032100', 'hex');

/** A KeyObject for one base64 raw 32-byte Ed25519 key, or null. */
export function publicKeyFromBase64(b64) {
  try {
    const raw = Buffer.from(String(b64).trim(), 'base64');
    if (raw.length !== 32) return null;
    return crypto.createPublicKey({ key: Buffer.concat([SPKI_ED25519, raw]), format: 'der', type: 'spki' });
  } catch (_) {
    return null;
  }
}

/** A KeyObject for one base64 ML-DSA-65 SPKI DER key, or null (also when this Node lacks ML-DSA). */
export function mldsaKeyFromBase64(b64) {
  try {
    const der = Buffer.from(String(b64).trim(), 'base64');
    const k = crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
    return k.asymmetricKeyType === 'ml-dsa-65' ? k : null;
  } catch (_) {
    return null;
  }
}

let mldsaProbe;
/** Whether this Node.js can verify ML-DSA-65 (node:crypto from 24.6.0, OpenSSL >= 3.5). */
export function mldsaAvailable() {
  if (mldsaProbe === undefined) {
    try { crypto.generateKeyPairSync('ml-dsa-65'); mldsaProbe = true; } catch (_) { mldsaProbe = false; }
  }
  return mldsaProbe;
}

const invalid = (reason, extra = {}) => ({ valid: false, reason, features: [], in_grace: false, trial: false, max_apps: null, ...extra });

function parsePayload(bytes) {
  let p;
  try { p = JSON.parse(bytes.toString('utf8')); } catch (_) { return null; }
  if (!p || typeof p !== 'object' || Array.isArray(p)) return null;
  if (typeof p.licensee !== 'string' || !p.licensee.trim()) return null;
  if (typeof p.install_id !== 'string' || !p.install_id) return null;
  if (!Array.isArray(p.features) || !p.features.every((f) => typeof f === 'string')) return null;
  const issued = Date.parse(p.issued_at);
  const expires = Date.parse(p.expires_at);
  if (typeof p.issued_at !== 'string' || typeof p.expires_at !== 'string' || !Number.isFinite(issued) || !Number.isFinite(expires)) return null;
  if (expires < issued) return null;
  if (p.max_apps !== undefined && p.max_apps !== null && !(Number.isInteger(p.max_apps) && p.max_apps > 0)) return null;
  return { ...p, issuedMs: issued, expiresMs: expires };
}

const verifies = (bytes, key, sig) => {
  try { return crypto.verify(null, bytes, key, sig); } catch (_) { return false; }
};

// Raw Ed25519 key bytes of every hybrid entry, main and trial.
const hybridEd25519Raw = (lists) => lists.flatMap((list) => (Array.isArray(list) ? list : []))
  .map((e) => (e && typeof e === 'object' && publicKeyFromBase64(e.ed25519) ? Buffer.from(String(e.ed25519).trim(), 'base64') : null))
  .filter(Boolean);

// v1: one Ed25519 signature. Returns { error } or { payloadBytes, trial }.
// A key that is also the Ed25519 half of a hybrid entry never signs v1, or a
// v2 licence with its ML-DSA part cut off would pass as v1.
function checkV1(parts, publicKeys, trialKeys, hybridLists) {
  if (parts.length !== 3 || !PART.test(parts[1]) || !PART.test(parts[2])) {
    return { error: `malformed licence: expected ${LICENCE_PREFIX}.<payload>.<signature>` };
  }
  const hybridRaw = hybridEd25519Raw(hybridLists);
  const isHybrid = (b64) => { const raw = Buffer.from(String(b64).trim(), 'base64'); return hybridRaw.some((h) => h.equals(raw)); };
  const toKeys = (list) => (Array.isArray(list) ? list : []).filter((b) => !isHybrid(b)).map(publicKeyFromBase64).filter(Boolean);
  const keys = toKeys(publicKeys);
  const tkeys = toKeys(trialKeys);
  const hybridKeysInV1 = [publicKeys, trialKeys].flatMap((l) => (Array.isArray(l) ? l : [])).filter(isHybrid).map(publicKeyFromBase64).filter(Boolean);
  if (keys.length === 0 && tkeys.length === 0 && hybridKeysInV1.length === 0) return { error: 'no licence public key is configured in this AppCrane build' };

  const payloadBytes = Buffer.from(parts[1], 'base64url');
  const sig = Buffer.from(parts[2], 'base64url');
  if (sig.length !== 64) return { error: 'malformed licence: bad signature length' };
  const signedBy = (list) => list.some((k) => verifies(payloadBytes, k, sig));
  const trial = !signedBy(keys);
  if (trial && !signedBy(tkeys)) {
    if (signedBy(hybridKeysInV1)) return { error: 'signed with a hybrid (v2) key but presented as v1: a v2 licence needs both of its signatures' };
    return { error: 'signature does not match: the licence was changed or not issued for AppCrane Pro' };
  }
  return { payloadBytes, trial };
}

// v2: Ed25519 and ML-DSA-65 signatures, both from the same hybrid key entry.
function checkV2(parts, hybridKeys, trialHybridKeys, mldsaSupported) {
  if (parts.length !== 4 || !PART.test(parts[1]) || !PART.test(parts[2]) || !PART.test(parts[3])) {
    return { error: `malformed licence: expected ${LICENCE_PREFIX_V2}.<payload>.<ed25519 signature>.<ml-dsa-65 signature>` };
  }
  if (!mldsaSupported) return { error: 'this Node.js cannot verify ML-DSA-65 signatures (needs Node.js 24.6+ with OpenSSL 3.5+), so a v2 licence cannot be checked' };
  const toEntries = (list) => (Array.isArray(list) ? list : [])
    .map((e) => (e && typeof e === 'object' ? { ed: publicKeyFromBase64(e.ed25519), ml: mldsaKeyFromBase64(e.mldsa65) } : {}))
    .filter((e) => e.ed && e.ml);
  const entries = toEntries(hybridKeys);
  const tentries = toEntries(trialHybridKeys);
  if (entries.length === 0 && tentries.length === 0) return { error: 'no hybrid licence public key is configured in this AppCrane build' };

  const payloadBytes = Buffer.from(parts[1], 'base64url');
  const edSig = Buffer.from(parts[2], 'base64url');
  const mlSig = Buffer.from(parts[3], 'base64url');
  if (edSig.length !== 64) return { error: 'malformed licence: bad signature length' };
  const signedBy = (list) => list.some((e) => verifies(payloadBytes, e.ed, edSig) && verifies(payloadBytes, e.ml, mlSig));
  const trial = !signedBy(entries);
  if (trial && !signedBy(tentries)) return { error: 'signature does not match: the licence was changed or not issued for AppCrane Pro' };
  return { payloadBytes, trial };
}

/**
 * Checks a licence text (v1 or v2). Never throws and never logs the text.
 * { valid, reason?, licensee?, install_id?, features, issued_at?, expires_at?, in_grace, trial, max_apps, format? }
 */
export function verifyLicence(text, {
  publicKeys = LICENCE_PUBLIC_KEYS, trialKeys = TRIAL_PUBLIC_KEYS,
  hybridKeys = LICENCE_HYBRID_KEYS, trialHybridKeys = TRIAL_HYBRID_KEYS,
  mldsaSupported = mldsaAvailable(), installId, now = new Date(),
} = {}) {
  if (typeof text !== 'string' || !text.trim()) return invalid('no licence text');
  if (text.length > MAX_TEXT) return invalid('malformed licence: too long');
  // E-mail clients wrap a long key; no whitespace belongs in one.
  const t = text.replace(/\s+/g, '');
  const parts = t.split('.');
  let checked;
  let format;
  if (parts[0] === LICENCE_PREFIX) { format = 1; checked = checkV1(parts, publicKeys, trialKeys, [hybridKeys, trialHybridKeys]); }
  else if (parts[0] === LICENCE_PREFIX_V2) { format = 2; checked = checkV2(parts, hybridKeys, trialHybridKeys, mldsaSupported); }
  else return invalid(`malformed licence: expected ${LICENCE_PREFIX}.<payload>.<signature>`);
  if (checked.error) return invalid(checked.error);
  const { payloadBytes, trial } = checked;

  const p = parsePayload(payloadBytes);
  if (!p) return invalid('malformed licence: payload is missing a field');
  const info = { licensee: p.licensee, install_id: p.install_id, issued_at: p.issued_at, expires_at: p.expires_at };

  if (trial) {
    if (p.trial !== true) return invalid('signed with a trial key but not marked as a trial', info);
    if (p.expiresMs - p.issuedMs > TRIAL_MAX_DAYS * DAY_MS) return invalid(`a trial may last at most ${TRIAL_MAX_DAYS} days`, info);
  }

  if (typeof installId !== 'string' || !installId) return invalid('this server has no install ID to check the licence against', info);
  if (p.install_id !== installId) return invalid('issued for a different server (install ID does not match)', info);

  const nowMs = now instanceof Date ? now.getTime() : Date.parse(now);
  if (!Number.isFinite(nowMs)) return invalid('no current time to check expiry against', info);
  if (trial && nowMs > p.expiresMs) return invalid(`the trial expired on ${p.expires_at}`, info);
  const graceEnd = p.expiresMs + GRACE_DAYS * DAY_MS;
  if (nowMs > graceEnd) return invalid(`expired on ${p.expires_at}; the ${GRACE_DAYS}-day grace period has ended`, info);

  return {
    valid: true, ...info, features: [...new Set(p.features)], in_grace: nowMs > p.expiresMs,
    trial, max_apps: Number.isInteger(p.max_apps) ? p.max_apps : null, format,
  };
}
