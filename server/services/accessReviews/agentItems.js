import crypto from 'crypto';
import { AppError } from '../../utils/errors.js';
import { logAudit } from '../../middleware/audit.js';
import { recordEvent } from '../eventStore.js';
import { effectiveScopes } from '../mcpBlueprints.js';
import { GRANT_EXPIRY_SQL, grantLifetimeDays, revokeGrantAsAdmin } from '../oauthStore.js';
import { adminRevokeMcpKey } from '../adminMcpKeys.js';
import { revokeTokenById } from '../crewTokens.js';
import { expireUserKey, isExpiredHash } from '../apiKeyExpiry.js';

// Agent credentials in access reviews: the keys, OAuth connections and Crew
// tokens that let software act as a person are reviewed beside people's access.
//
// What is reviewed (live credentials only: not revoked, not expired):
//   mcp_key      personal MCP keys (user_mcp_keys)
//   oauth_grant  MCP OAuth connections (oauth_grants)
//   crew_token   Crew agent tokens (crew_agent_tokens)
//   app_key      personal app sign-in keys (user_app_keys)
//   api_key      personal API keys (users.api_key_hash)
// What is not, and why:
//   - coder-session MCP keys (user_mcp_keys.coder_session_id): AppCrane issues
//     them to its own hosted coder for one session, read-only and pinned to one
//     app; they end with the session and no person or agent holds them.
//   - app coder Crew agents (crew_agents.app_id): run by AppCrane for that app,
//     only on tasks the app's owner approved.
//   - Crew agents without a live token: they have no credential of their own and
//     act through their owner's MCP key or OAuth connection, reviewed as such.
//   - one-shot and app-side secrets (staged upload tokens, IT setup links,
//     webhook secrets, app service keys): single use or owned by an app, not an
//     identity an agent signs in with.
//
// Who reviews: a credential limited to exactly one app goes into that app's
// review (its owners, or the platform admins when it has none); every other
// credential (no app limit, several apps, or none left) reaches beyond one app
// and goes into the platform review (platform admins), which only the default
// campaign has. A credential's app limit is the intersection of what narrows
// it: the key's own app, its scope blueprint's apps and its owner's MCP app
// scope.

const DAY = 86_400_000;
export const AGENT_KINDS = Object.freeze(['mcp_key', 'oauth_grant', 'crew_token', 'app_key', 'api_key']);
export const AGENT_DECISIONS = Object.freeze(['keep', 'revoke']);
export const KIND_LABELS = Object.freeze({
  mcp_key: 'Personal MCP key',
  oauth_grant: 'MCP OAuth connection',
  crew_token: 'Crew agent token',
  app_key: 'App sign-in key',
  api_key: 'Personal API key',
});

// Tells the API key a campaign saw from a later rotation without storing the
// key's hash itself in the review evidence.
const fingerprint = (hash) => crypto.createHash('sha256').update(`access-review:${hash}`).digest('hex').slice(0, 32);

const sqlMs = (ts) => (ts ? Date.parse(String(ts).replace(' ', 'T') + (String(ts).endsWith('Z') ? '' : 'Z')) : NaN);

function parseList(raw) {
  if (raw == null || raw === '') return null;
  try {
    const v = JSON.parse(raw);
    return Array.isArray(v) ? v.map(String) : null;
  } catch (_) { return null; }
}

/** Intersect the app lists that narrow a credential; null = no limit. */
export function limitApps(lists) {
  let out = null;
  for (const l of lists) {
    if (l == null) continue;
    out = out == null ? [...new Set(l)] : out.filter((s) => l.includes(s));
  }
  return out == null ? null : [...new Set(out)].sort();
}

function scopeText(eff, fallback) {
  if (!eff) return fallback;
  return [...eff.scopes].sort().join(' ');
}

function mcpKeys(db) {
  return db.prepare(`
    SELECT k.id, k.user_id, k.label, k.purpose, k.read_only, k.blueprint_id, k.created_at, k.issued_at, k.last_used_at, k.expires_at,
           a.slug AS key_app_slug
      FROM user_mcp_keys k LEFT JOIN apps a ON a.id = k.app_id
     WHERE k.coder_session_id IS NULL AND k.agent_access = 0 AND k.revoked_at IS NULL
       AND (k.expires_at IS NULL OR datetime(k.expires_at) > datetime('now'))
     ORDER BY k.id`).all().map((k) => {
    const eff = effectiveScopes({ blueprintId: k.blueprint_id ?? null }, db);
    return {
      kind: 'mcp_key', credential_id: k.id, owner_user_id: k.user_id,
      label: k.label || (k.purpose === 'onboarding' ? 'onboarding' : null),
      scopes: scopeText(eff, k.read_only ? 'mcp:read' : 'mcp'), blueprint: eff?.blueprint ?? null,
      own_apps: [k.key_app_slug ? [k.key_app_slug] : null, eff ? eff.apps : null],
      credential_created_at: k.created_at, credential_issued_at: k.issued_at, last_used_at: k.last_used_at, expires_at: k.expires_at,
    };
  });
}

function oauthGrants(db) {
  const days = grantLifetimeDays(db);
  return db.prepare(`
    SELECT g.id, g.user_id, g.scope, g.read_only, g.blueprint_id, g.app_ids, g.access_level, g.created_at, g.last_used_at, c.client_name,
           ${GRANT_EXPIRY_SQL} AS expires_at
      FROM oauth_grants g JOIN oauth_clients c ON c.client_id = g.client_id
     WHERE g.revoked_at IS NULL AND ${GRANT_EXPIRY_SQL} > datetime('now')
     ORDER BY g.id`).all(days, days).map((g) => {
    const eff = effectiveScopes({ scope: g.scope, blueprintId: g.blueprint_id ?? null, appIds: g.app_ids, level: g.access_level }, db);
    return {
      kind: 'oauth_grant', credential_id: g.id, owner_user_id: g.user_id, label: g.client_name,
      scopes: scopeText(eff, g.scope || (g.read_only ? 'mcp:read' : 'mcp')), blueprint: eff?.blueprint ?? null,
      own_apps: [eff ? eff.apps : null],
      credential_created_at: g.created_at, credential_issued_at: g.created_at, last_used_at: g.last_used_at, expires_at: g.expires_at,
    };
  });
}

function crewTokens(db) {
  return db.prepare(`
    SELECT t.id, t.hint, t.created_at, t.last_used_at, t.expires_at, a.name AS agent_name, a.owner_user_id, a.status AS agent_status
      FROM crew_agent_tokens t JOIN crew_agents a ON a.id = t.agent_id
     WHERE a.app_id IS NULL AND t.revoked_at IS NULL
       AND (t.expires_at IS NULL OR t.expires_at > datetime('now'))
     ORDER BY t.id`).all().map((t) => ({
    kind: 'crew_token', credential_id: t.id, owner_user_id: t.owner_user_id,
    label: `${t.agent_name} (token ${t.hint}...)${t.agent_status === 'disabled' ? ', agent disabled' : ''}`,
    // A Crew token works platform-wide and is refused to an owner with an MCP
    // app scope, so it never narrows to one app.
    scopes: `crew A2A as agent "${t.agent_name}"`, blueprint: null, own_apps: [], platform_wide: true,
    credential_created_at: t.created_at, credential_issued_at: t.created_at, last_used_at: t.last_used_at, expires_at: t.expires_at,
  }));
}

function appKeys(db) {
  return db.prepare(`
    SELECT k.id, k.user_id, k.label, k.created_at, k.last_used_at, k.expires_at, a.slug AS app_slug
      FROM user_app_keys k JOIN apps a ON a.id = k.app_id
     WHERE k.revoked_at IS NULL AND (k.expires_at IS NULL OR datetime(k.expires_at) > datetime('now'))
     ORDER BY k.id`).all().map((k) => ({
    kind: 'app_key', credential_id: k.id, owner_user_id: k.user_id, label: k.label,
    scopes: `sign in to ${k.app_slug}`, blueprint: null, own_apps: [[k.app_slug]], no_owner_scope: true,
    credential_created_at: k.created_at, credential_issued_at: k.created_at, last_used_at: k.last_used_at, expires_at: k.expires_at,
  }));
}

function apiKeys(db) {
  return db.prepare(`
    SELECT id, role, api_key_hash, api_key_issued_at, api_key_last_used_at, api_key_expires_at
      FROM users
     WHERE api_key_hash IS NOT NULL AND api_key_hash NOT LIKE 'expired:%'
       AND (api_key_expires_at IS NULL OR datetime(api_key_expires_at) > datetime('now'))
     ORDER BY id`).all().map((u) => ({
    kind: 'api_key', credential_id: u.id, owner_user_id: u.id, label: u.role === 'platform_admin' ? 'dhk_admin key' : 'dhk_user key',
    scopes: u.role === 'platform_admin' ? 'full REST API as a platform admin' : 'full REST API as its owner',
    blueprint: null, own_apps: [], platform_wide: true, no_owner_scope: true, key_fingerprint: fingerprint(u.api_key_hash),
    credential_created_at: u.api_key_issued_at, credential_issued_at: u.api_key_issued_at, last_used_at: u.api_key_last_used_at,
    expires_at: u.api_key_expires_at,
  }));
}

/**
 * Every live agent credential, with its owner, its app limit (`apps`: slug
 * list or null) and whether it is unused, ready to be placed into reviews.
 */
export function collectAgentCredentials(db, { unusedDays = 30, now = Date.now() } = {}) {
  const owners = new Map();
  const ownerOf = (id) => {
    if (!owners.has(id)) owners.set(id, db.prepare('SELECT id, name, email, kind, active, mcp_app_scope FROM users WHERE id = ?').get(id) || null);
    return owners.get(id);
  };
  const out = [];
  for (const c of [...mcpKeys(db), ...oauthGrants(db), ...crewTokens(db), ...appKeys(db), ...apiKeys(db)]) {
    const owner = ownerOf(c.owner_user_id);
    const lists = c.platform_wide ? [] : [...c.own_apps, c.no_owner_scope ? null : parseList(owner?.mcp_app_scope)];
    const apps = c.platform_wide ? null : limitApps(lists);
    const since = c.last_used_at || c.credential_created_at;
    const unused = !since || sqlMs(since) < now - unusedDays * DAY;
    let reason = null;
    if (owner && !owner.active) reason = "The owner's account is deactivated";
    else if (unused) reason = c.last_used_at ? `Not used in the last ${unusedDays} days` : `Never used, created more than ${unusedDays} days ago`;
    out.push({
      kind: c.kind, credential_id: c.credential_id,
      owner_user_id: c.owner_user_id, owner_name: owner?.name ?? null, owner_email: owner?.email ?? null,
      owner_kind: owner?.kind ?? null, owner_active: owner ? (owner.active ? 1 : 0) : 0,
      label: c.label ?? null, scopes: c.scopes, blueprint: c.blueprint, apps,
      credential_created_at: c.credential_created_at ?? null, credential_issued_at: c.credential_issued_at ?? null,
      key_fingerprint: c.key_fingerprint ?? null, last_used_at: c.last_used_at ?? null, expires_at: c.expires_at ?? null,
      unused: unused ? 1 : 0, recommendation: reason ? 'revoke' : null, recommendation_reason: reason,
    });
  }
  return out;
}

/** The slug of the one app a credential is limited to, or null when it belongs in the platform review. */
export const singleApp = (item) => (Array.isArray(item.apps) && item.apps.length === 1 ? item.apps[0] : null);

export function insertAgentItem(db, reviewId, it) {
  db.prepare(`INSERT OR IGNORE INTO access_review_agent_items
      (review_id, kind, credential_id, owner_user_id, owner_name, owner_email, owner_kind, owner_active, label, scopes, blueprint, apps,
       credential_created_at, credential_issued_at, key_fingerprint, last_used_at, expires_at, unused, recommendation, recommendation_reason)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
    .run(reviewId, it.kind, it.credential_id, it.owner_user_id, it.owner_name, it.owner_email, it.owner_kind, it.owner_active,
      it.label, it.scopes, it.blueprint, it.apps == null ? null : JSON.stringify(it.apps),
      it.credential_created_at, it.credential_issued_at, it.key_fingerprint ?? null, it.last_used_at, it.expires_at, it.unused, it.recommendation, it.recommendation_reason);
}

/** Stored rows as the API shows them: apps parsed, flags as booleans. */
export function agentItemView(row) {
  const { key_fingerprint: _fp, ...rest } = row;
  return {
    ...rest,
    kind_label: KIND_LABELS[row.kind] || row.kind,
    apps: parseList(row.apps),
    owner_active: !!row.owner_active,
    unused: !!row.unused,
    never_used: !row.last_used_at,
  };
}

export function agentItemsOf(db, reviewId) {
  return db.prepare(`SELECT i.*, d.name AS decided_by_name FROM access_review_agent_items i LEFT JOIN users d ON d.id = i.decided_by
                      WHERE i.review_id = ? ORDER BY i.kind, i.id`).all(reviewId).map(agentItemView);
}

/**
 * Revoke the credential an item names, through the path that revokes it
 * elsewhere, each audited under its own action with the access-review ids.
 * 'already_gone' when it was revoked, expired or (an API key) rotated since
 * the campaign started: nothing is touched then.
 */
export function revokeCredential(db, item, actorId, ctx) {
  const extra = { reason: 'access review', ...ctx };
  switch (item.kind) {
    case 'mcp_key': {
      const k = db.prepare("SELECT id FROM user_mcp_keys WHERE id = ? AND revoked_at IS NULL AND (expires_at IS NULL OR datetime(expires_at) > datetime('now'))").get(item.credential_id);
      if (!k) return 'already_gone';
      return adminRevokeMcpKey(db, k.id, actorId, extra)?.already === false ? 'revoked' : 'already_gone';
    }
    case 'oauth_grant': {
      const days = grantLifetimeDays(db);
      const g = db.prepare(`SELECT id, user_id, revoked_at,
          ${GRANT_EXPIRY_SQL} > datetime('now') AS live
          FROM oauth_grants g WHERE id = ?`).get(days, item.credential_id);
      if (!g || g.revoked_at || !g.live) return 'already_gone';
      revokeGrantAsAdmin(g.id);
      logAudit(actorId, null, 'oauth-grant-revoked-by-admin', { grant_id: g.id, user_id: g.user_id, ...extra });
      return 'revoked';
    }
    case 'crew_token':
      return revokeTokenById(db, item.credential_id, actorId, extra) ? 'revoked' : 'already_gone';
    case 'app_key': {
      const r = db.prepare("UPDATE user_app_keys SET revoked_at = datetime('now') WHERE id = ? AND revoked_at IS NULL AND (expires_at IS NULL OR datetime(expires_at) > datetime('now'))").run(item.credential_id);
      if (!r.changes) return 'already_gone';
      logAudit(actorId, null, 'user-app-key-revoke-admin', { key_id: item.credential_id, owner_user_id: item.owner_user_id, target_user_id: item.owner_user_id, ...extra });
      return 'revoked';
    }
    case 'api_key': {
      const u = db.prepare(`SELECT id, api_key_hash, api_key_issued_at,
          (api_key_expires_at IS NOT NULL AND datetime(api_key_expires_at) <= datetime('now')) AS expired
          FROM users WHERE id = ?`).get(item.credential_id);
      if (!u || !u.api_key_hash || isExpiredHash(u.api_key_hash) || fingerprint(u.api_key_hash) !== item.key_fingerprint) return 'already_gone';
      if (u.expired) {
        // Expired by date but not yet swept: some lookups match on the hash alone until the
        // expiry sweep moves it aside, so do that now. The reviewer did not end it; its date did.
        expireUserKey(db, u.id);
        return 'already_gone';
      }
      db.transaction(() => {
        expireUserKey(db, u.id);
        db.prepare("UPDATE users SET api_key_expires_at = datetime('now') WHERE id = ?").run(u.id);
      })();
      logAudit(actorId, null, 'user-api-key-revoke-admin', { owner_user_id: u.id, target_user_id: u.id, ...extra });
      return 'revoked';
    }
    default:
      throw new AppError('Unknown credential kind', 400, 'VALIDATION');
  }
}

/** Write the decision audit row and event for one agent item. */
export function recordAgentDecision({ user, review, campaign, item, decision, result }) {
  const detail = {
    campaign_id: campaign.id, review_id: review.id, agent_item_id: item.id, kind: item.kind, credential_id: item.credential_id,
    owner_user_id: item.owner_user_id, target_user_id: item.owner_user_id, label: item.label, decision,
    ...(result ? { revoke_result: result } : {}), recommended: item.recommendation || null,
  };
  logAudit(user.id, review.app_id ?? null, 'access-review-agent-decision', detail);
  const what = decision === 'keep' ? 'kept' : result === 'revoked' ? 'revoked' : 'revoke recorded (already revoked or expired)';
  recordEvent({ kind: 'access_review.agent_decision', severity: decision === 'keep' ? 'info' : 'warning', appId: review.app_id, appSlug: review.app_slug,
    userId: user.id, subjectUserId: item.owner_user_id,
    summary: `Access review: ${KIND_LABELS[item.kind] || item.kind}${item.label ? ` "${item.label}"` : ''} ${what}`,
    refTable: 'access_review_agent_items', refId: item.id, data: detail });
}
