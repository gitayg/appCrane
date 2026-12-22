// The global JSON parser runs before any route has authenticated anyone, so
// what it accepts is decided here:
//   - no compressed bodies: 50 KB of gzip inflates to 50 MB of JSON, and no
//     client of these routes compresses what it sends (git over HTTP has its
//     own raw route);
//   - SMALL_LIMIT for a request with no live credential;
//   - LARGE_LIMIT (MCP file pushes, base64 uploads) only for one whose
//     credential AppCrane knows. This is not an authorization decision: the
//     route still authenticates, and every refusal is its own.
import express from 'express';
import { getDb } from '../db.js';
import { hashApiKey } from '../services/encryption.js';
import { appForServiceToken } from '../services/appServiceToken.js';

export const SMALL_LIMIT = '1mb';
export const LARGE_LIMIT = '50mb';
const JSON_TYPES = ['application/json', 'application/scim+json'];
const NOW = "datetime('now')";

/** Does the request carry a credential that is live right now? Never throws. */
export function hasLiveCredential(req, db = getDb()) {
  const has = (sql, ...args) => !!db.prepare(sql).get(...args);
  try {
    const key = req.headers['x-api-key'];
    if (typeof key === 'string' && key) {
      const h = hashApiKey(key);
      return has(`SELECT 1 FROM users WHERE api_key_hash = ? AND active = 1
          AND (api_key_expires_at IS NULL OR datetime(api_key_expires_at) > ${NOW})`, h)
        || has(`SELECT 1 FROM user_mcp_keys k JOIN users u ON u.id = k.user_id WHERE k.key_hash = ? AND k.revoked_at IS NULL AND u.active = 1
          AND (k.expires_at IS NULL OR datetime(k.expires_at) > ${NOW})`, h);
    }
    const bearer = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '').trim();
    if (bearer) {
      const h = hashApiKey(bearer);
      return has(`SELECT 1 FROM identity_sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND u.active = 1 AND datetime(s.expires_at) > ${NOW}`, h)
        || has(`SELECT 1 FROM oauth_tokens WHERE token_hash = ? AND kind = 'access' AND revoked_at IS NULL AND datetime(expires_at) > ${NOW}`, h)
        || has("SELECT 1 FROM settings WHERE key = 'scim_token_hash' AND value = ?", h);
    }
    const service = req.headers['x-appcrane-service-token'];
    if (typeof service === 'string' && service) return !!appForServiceToken(service.trim());
  } catch (_) { /* no credential AppCrane can check: the small limit */ }
  return false;
}

export function createJsonBody({ smallLimit = SMALL_LIMIT, largeLimit = LARGE_LIMIT, isLive = hasLiveCredential } = {}) {
  const small = express.json({ limit: smallLimit, inflate: false, type: JSON_TYPES });
  const large = express.json({ limit: largeLimit, inflate: false, type: JSON_TYPES });
  const smallBytes = 1024 * 1024;
  return function jsonBody(req, res, next) {
    // A declared small body needs no lookup.
    const declared = Number(req.headers['content-length']);
    const parser = Number.isFinite(declared) && declared <= smallBytes ? small : isLive(req) ? large : small;
    return parser(req, res, next);
  };
}
