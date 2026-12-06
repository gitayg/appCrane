import crypto from 'node:crypto';

// AppCrane Pro licence keys, verified offline.
//
// Text: appcrane-pro-1.<base64url(JSON payload)>.<base64url(Ed25519 signature)>
// The signature covers the exact payload bytes (the decoded middle part), so
// the JSON is never re-serialised before verifying.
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

export const GRACE_DAYS = 14;
export const LICENCE_PREFIX = 'appcrane-pro-1';

const MAX_TEXT = 16 * 1024;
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

/**
 * Checks a licence text. Never throws and never logs the text.
 * { valid, reason?, licensee?, install_id?, features, issued_at?, expires_at?, in_grace, trial, max_apps }
 */
export function verifyLicence(text, { publicKeys = LICENCE_PUBLIC_KEYS, trialKeys = TRIAL_PUBLIC_KEYS, installId, now = new Date() } = {}) {
  if (typeof text !== 'string' || !text.trim()) return invalid('no licence text');
  const t = text.trim();
  if (t.length > MAX_TEXT) return invalid('malformed licence: too long');
  const parts = t.split('.');
  if (parts.length !== 3 || parts[0] !== LICENCE_PREFIX || !PART.test(parts[1]) || !PART.test(parts[2])) {
    return invalid(`malformed licence: expected ${LICENCE_PREFIX}.<payload>.<signature>`);
  }
  const toKeys = (list) => (Array.isArray(list) ? list : []).map(publicKeyFromBase64).filter(Boolean);
  const keys = toKeys(publicKeys);
  const tkeys = toKeys(trialKeys);
  if (keys.length === 0 && tkeys.length === 0) return invalid('no licence public key is configured in this AppCrane build');

  const payloadBytes = Buffer.from(parts[1], 'base64url');
  const sig = Buffer.from(parts[2], 'base64url');
  if (sig.length !== 64) return invalid('malformed licence: bad signature length');
  const signedBy = (list) => list.some((k) => {
    try { return crypto.verify(null, payloadBytes, k, sig); } catch (_) { return false; }
  });
  const trial = !signedBy(keys);
  if (trial && !signedBy(tkeys)) return invalid('signature does not match: the licence was changed or not issued for AppCrane Pro');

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
    trial, max_apps: Number.isInteger(p.max_apps) ? p.max_apps : null,
  };
}
