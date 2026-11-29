// Outbound control for the containers that run AI-written code or hold a
// Claude credential (migration 322): the coder, runAgentNew runs (AppStudio
// generator, planner, codebase summary), Ask, the Crew app coder and the
// AppStudio npm install. One platform setting, egress_coder_mode:
//   off      as before: no proxy, nothing logged.
//   observe  (default) the container keeps its direct route and gets the proxy
//            in HTTP(S)_PROXY; every proxied destination is logged, nothing
//            is refused. A client that ignores the proxy env is not seen.
//   enforce  no default route (the app egress anchor, container.js); the
//            proxy admits CODER_ALLOWLIST plus the app's own egress grants and
//            logs what it refuses.
// The proxy reads the mode at every connection; the route change applies at
// the container's next start.

import crypto from 'crypto';
import net from 'net';
import { getDb } from '../../db.js';
import { encrypt, decrypt, hashApiKey } from '../encryption.js';
import { AppError } from '../../utils/errors.js';
import { logAudit } from '../../middleware/audit.js';
import { isBlockedAddress } from '../remoteFetch.js';
import { allowedHosts, hostAllowed } from './policy.js';

export const CODER_MODE_KEY = 'egress_coder_mode';
export const CODER_MODES = ['off', 'observe', 'enforce'];
export const DEFAULT_CODER_MODE = 'observe';
export const HELPER_KINDS = ['coder', 'agent', 'ask', 'crew', 'npm'];
export const HELPER_TOKEN_PREFIX = 'acgh_';
export const LOG_RETENTION_DAYS = 30;
export const LOG_MAX_ROWS = 5000;

// Anthropic API and the host Claude Code refreshes an expired login at
// (platform.claude.com, measured in observe), GitHub (web, API, git over
// https, archives, release and raw downloads), the npm registry and PyPI.
// https only. Claude Code's update check (downloads.claude.ai) and telemetry
// are refused in enforce; measured: `claude -p` still answers.
export const CODER_ALLOWLIST = Object.freeze([
  'api.anthropic.com:443',
  'platform.claude.com:443',
  'github.com:443',
  'api.github.com:443',
  'codeload.github.com:443',
  'objects.githubusercontent.com:443',
  'release-assets.githubusercontent.com:443',
  'raw.githubusercontent.com:443',
  'registry.npmjs.org:443',
  'pypi.org:443',
  'files.pythonhosted.org:443',
]);

export function coderEgressMode(db = getDb()) {
  const v = db.prepare('SELECT value FROM settings WHERE key = ?').get(CODER_MODE_KEY)?.value;
  return CODER_MODES.includes(v) ? v : DEFAULT_CODER_MODE;
}

export function setCoderEgressMode(mode, user, db = getDb()) {
  if (!CODER_MODES.includes(mode)) throw new AppError(`mode must be one of ${CODER_MODES.join(', ')}`, 400, 'VALIDATION');
  const before = coderEgressMode(db);
  db.prepare(`INSERT INTO settings (key, value, updated_by, updated_at) VALUES (?, ?, ?, datetime('now'))
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = datetime('now')`).run(CODER_MODE_KEY, mode, user.id);
  logAudit(user.id, null, 'egress-coder-mode', { from: before, to: mode });
  return mode;
}

function assertKind(kind) {
  if (!HELPER_KINDS.includes(kind)) throw new Error(`unknown helper container kind ${kind}`);
}

/** The proxy token of (app, kind); appId null for a run with no app. Issued on first use. */
export function helperToken(appId, kind, db = getDb()) {
  assertKind(kind);
  const row = db.prepare('SELECT id, token_encrypted FROM helper_egress_tokens WHERE COALESCE(app_id, 0) = ? AND kind = ?').get(appId ?? 0, kind);
  if (row) { try { return decrypt(row.token_encrypted); } catch (_) { /* re-issued below */ } }
  const token = HELPER_TOKEN_PREFIX + crypto.randomBytes(32).toString('base64url');
  if (row) {
    db.prepare('UPDATE helper_egress_tokens SET token_hash = ?, token_encrypted = ?, created_at = datetime(\'now\') WHERE id = ?').run(hashApiKey(token), encrypt(token), row.id);
  } else {
    db.prepare('INSERT INTO helper_egress_tokens (app_id, kind, token_hash, token_encrypted) VALUES (?, ?, ?, ?)').run(appId ?? null, kind, hashApiKey(token), encrypt(token));
  }
  return token;
}

/** { helper: true, kind, app } (app null for a run with no app) for a presented token, or null. */
export function resolveHelperToken(token, db = getDb()) {
  if (typeof token !== 'string' || !token.startsWith(HELPER_TOKEN_PREFIX)) return null;
  const row = db.prepare('SELECT app_id, kind FROM helper_egress_tokens WHERE token_hash = ?').get(hashApiKey(token));
  if (!row) return null;
  const app = row.app_id == null ? null : db.prepare('SELECT * FROM apps WHERE id = ?').get(row.app_id);
  if (row.app_id != null && !app) return null;
  return { helper: true, kind: row.kind, app };
}

/**
 * null when the proxy may dial target for this helper, else the refusal
 * reason. isBlocked judges an address in observe (observeAddresses.js lets
 * through the private ones the container could reach itself). A name is
 * checked again on the address dialled (proxy.js) with the same judge.
 */
export function helperDecision(who, target, mode, isBlocked = isBlockedAddress) {
  if (mode !== 'enforce') {
    if (net.isIP(target.host) && isBlocked(target.host)) return 'loopback, link-local, host, Docker network or private address';
    return null;
  }
  if (net.isIP(target.host)) return 'IP address targets are refused: name the host';
  if (hostAllowed(CODER_ALLOWLIST, target.host, target.port)) return null;
  if (who.app && hostAllowed(allowedHosts(who.app.id), target.host, target.port)) return null;
  return 'not on the coder allow-list or this app\'s egress allow-list';
}

let writes = 0;

/** Count one proxied connection of a helper container. Never throws. */
export function recordHelperEgress({ kind, slug, host, port, decision, mode, reason = null }, db = getDb()) {
  try {
    db.prepare(`INSERT INTO helper_egress_log (kind, app_slug, host, port, decision, mode, reason) VALUES (?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(kind, app_slug, host, port, decision) DO UPDATE SET hits = hits + 1, mode = excluded.mode,
        reason = excluded.reason, last_seen = datetime('now')`).run(kind, slug || '', String(host).slice(0, 253), port, decision, mode, reason);
    if (++writes % 100 === 0) pruneHelperEgressLog(db);
  } catch (_) { /* the log never fails a connection */ }
}

export function pruneHelperEgressLog(db = getDb()) {
  db.prepare(`DELETE FROM helper_egress_log WHERE last_seen < datetime('now', ?)`).run(`-${LOG_RETENTION_DAYS} days`);
  db.prepare(`DELETE FROM helper_egress_log WHERE id NOT IN (SELECT id FROM helper_egress_log ORDER BY last_seen DESC, id DESC LIMIT ?)`).run(LOG_MAX_ROWS);
}

/** Logged destinations, newest first, optionally filtered by kind, app slug and decision. */
export function helperEgressLog({ kind = null, app = null, decision = null, limit = 500 } = {}, db = getDb()) {
  pruneHelperEgressLog(db);
  const where = [];
  const args = [];
  if (kind) { where.push('kind = ?'); args.push(kind); }
  if (app != null) { where.push('app_slug = ?'); args.push(app); }
  if (decision) { where.push('decision = ?'); args.push(decision); }
  const n = Math.max(1, Math.min(Number(limit) || 500, LOG_MAX_ROWS));
  return db.prepare(`SELECT kind, app_slug AS app, host, port, decision, mode, reason, hits, first_seen, last_seen
    FROM helper_egress_log ${where.length ? `WHERE ${where.join(' AND ')}` : ''} ORDER BY last_seen DESC, id DESC LIMIT ${n}`).all(...args);
}

export function coderEgressView(db = getDb()) {
  return {
    mode: coderEgressMode(db),
    modes: CODER_MODES,
    default: DEFAULT_CODER_MODE,
    allowlist: CODER_ALLOWLIST,
    kinds: HELPER_KINDS,
    retention_days: LOG_RETENTION_DAYS,
    max_rows: LOG_MAX_ROWS,
    takes_effect: 'the proxy applies it to the next request; the network change (enforce, or leaving it) applies when each container next starts',
  };
}
