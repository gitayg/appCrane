// HMAC key lengths and the OpenSSL FIPS provider.
//
// Under `openssl fipsinstall -pedantic` (hmac-key-check = 1) the FIPS provider
// refuses an HMAC key shorter than 112 bits: on Node 24, crypto.createHmac
// throws ERR_OSSL_INVALID_KEY_LENGTH for a 13-byte key and accepts 14 bytes
// (measured, docs/FIPS.md). Node 22 accepts short keys. A key AppCrane shares
// with a sender (a webhook secret, an S3 secret) cannot be stretched, because
// the sender computes the HMAC with that exact key, and computing it outside
// the provider would leave FIPS mode. So a short key is refused when it is set
// and reported by name when it is used; it is never worked around.

import crypto from 'crypto';
import { AppError } from '../utils/errors.js';

export const FIPS_HMAC_MIN_KEY_BYTES = 14;
export const HMAC_SECRET_MIN_CHARS = 16;
export const HMAC_SECRET_GENERATED_BYTES = 32;
export const FIPS_HMAC_REASON = 'FIPS 140-3 (NIST SP 800-131A, enforced by the OpenSSL FIPS provider) requires HMAC keys of at least 112 bits (14 bytes)';

export function hmacKeyBytes(key) {
  return Buffer.isBuffer(key) ? key.length : Buffer.byteLength(String(key ?? ''), 'utf8');
}

/** A secret AppCrane creates for HMAC use: 32 random bytes, hex. */
export function generateHmacSecret() {
  return crypto.randomBytes(HMAC_SECRET_GENERATED_BYTES).toString('hex');
}

/** True when a stored secret is long enough to keep using (16+ characters and 14+ bytes). */
export function hmacSecretLongEnough(secret) {
  return typeof secret === 'string' && secret.length >= HMAC_SECRET_MIN_CHARS && hmacKeyBytes(secret) >= FIPS_HMAC_MIN_KEY_BYTES;
}

/** The provider's refusal of a short HMAC key. */
export function isFipsKeyLengthError(e) {
  return e?.code === 'ERR_OSSL_INVALID_KEY_LENGTH';
}

/** The named error for a stored key the FIPS provider refused. `fix` says how to rotate it. */
export function shortKeyForFipsError(what, fix, code = 'WEBHOOK_SECRET_TOO_SHORT_FOR_FIPS') {
  const err = new AppError(`The ${what} is shorter than ${FIPS_HMAC_MIN_KEY_BYTES} bytes, which the FIPS provider refuses as an HMAC key: ${FIPS_HMAC_REASON}. Fix: ${fix}`, 409, code);
  err.fix = fix;
  return err;
}

/**
 * The AWS SigV4 first key is "AWS4" + secret. A provider-issued S3 secret is
 * not ours to lengthen, so outside FIPS mode any length is kept as before; in
 * FIPS mode one the provider would refuse is refused when it is saved.
 */
export function assertS3SecretUsable(secret, { fipsActive = crypto.getFips() === 1 } = {}) {
  if (fipsActive && secret && hmacKeyBytes(`AWS4${secret}`) < FIPS_HMAC_MIN_KEY_BYTES) {
    throw new AppError(`The S3 secret access key must be at least ${FIPS_HMAC_MIN_KEY_BYTES - 4} characters in FIPS mode: SigV4 uses "AWS4" + the secret as an HMAC key, and ${FIPS_HMAC_REASON}. Create a longer access key at the storage provider.`, 400, 'S3_SECRET_TOO_SHORT_FOR_FIPS');
  }
  return secret;
}
