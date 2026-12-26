/**
 * Crew automatic registration (v2.185.0).
 *
 * When a person's agent connects to AppCrane over MCP (the `initialize`
 * request on POST /api/mcp), AppCrane registers a Crew agent for it, or
 * refreshes the one it registered before, so the agent is on the roster
 * without having to call appcrane_crew_register itself.
 *
 * It only makes the agent visible and findable. Nothing here sends e-mail,
 * creates a connection, adds a rule or allows anything: first contact,
 * standing rules and blocks work exactly as for a hand-registered agent.
 *
 * ── Who gets one ─────────────────────────────────────────────────────────────
 * A credential that acts as a person and could itself call
 * appcrane_crew_register: a personal MCP key (dhk_mcp_*), an OAuth access
 * token, a user API key. Not:
 *   - an app coder's per-turn key (req.user.coder_key): the coder is the app's
 *     `<slug>-coder`, registered by AppCrane already;
 *   - an agent identity (users.kind = 'agent') or a key limited to some apps
 *     (mcp_app_scope): assertCrewCaller refuses both everywhere in Crew;
 *   - a read-only credential, or a scoped one without mcp:crew: registering is
 *     a write the credential could not make itself;
 *   - a dashboard session or a "view as" credential: neither is an MCP client.
 *
 * ── The name ─────────────────────────────────────────────────────────────────
 * `<handle>-<client>`: handle from the username, else the e-mail's local part;
 * client from `clientInfo.name` in the initialize params ("agent" when absent).
 * Both lowercased to [a-z0-9-], dashes collapsed and trimmed, capped so the
 * whole name stays inside crew.js's own rule (normalizeAgentName). A name
 * another person holds (or an app coder's) gets "-2" … "-9", then a stable
 * hash; someone else's agent is never touched. A same-named agent the person
 * registered by hand is adopted: only last_seen_at changes.
 *
 * ── What it says ─────────────────────────────────────────────────────────────
 * Platform setting `crew_auto_register` (the roster is visible to everyone on
 * the server): 'off' registers nothing, 'name' a name and "<Person>'s <client>
 * agent", 'name_and_apps' (default) adds the names of the apps the person is a
 * member of to the description and their slugs to knows_about. A card the
 * person set by hand (crew_agents.auto_card = 0) is never overwritten.
 *
 * ── Opting out ───────────────────────────────────────────────────────────────
 * Removing an automatically registered agent (crew.js removeAgent) records
 * (person, client) in crew_auto_register_optouts; that client is never
 * registered for that person again.
 *
 * ── Cost ─────────────────────────────────────────────────────────────────────
 * Clients send initialize often. At most one attempt per (person, client) per
 * THROTTLE_MS, decided from an in-memory map before any query. Every failure
 * is caught and logged: initialize never fails because of this.
 */
import crypto from 'crypto';
import { getDb } from '../db.js';
import log from '../utils/logger.js';
import { findSecret } from './crewSecrets.js';
import { isReservedAppCoderName, APP_CODER_SUFFIX } from './crewAppCoderAgents.js';
import { assertCrewCaller, audit, CREW_LIMITS, normalizeAgentName, oneLine, restoreDecisions } from './crew.js';
import { SCOPE, scopesOf } from './mcpScopes.js';
import { notPreview } from './previews/store.js';

export const SETTING_KEY = 'crew_auto_register';
export const MODES = Object.freeze(['off', 'name', 'name_and_apps']);
export const DEFAULT_MODE = 'name_and_apps';
export const THROTTLE_MS = 5 * 60 * 1000;

const HANDLE_MAX = 20;
const CLIENT_MAX = 16;
const BASE_MAX = 36;          // leaves room for "-N" inside the 40-character name
const APPS_LISTED = 10;

export function autoRegisterMode(db = getDb()) {
  const raw = db.prepare('SELECT value FROM settings WHERE key = ?').get(SETTING_KEY)?.value;
  return MODES.includes(raw) ? raw : DEFAULT_MODE;
}

export function setAutoRegisterMode(db, mode) {
  db.prepare(`INSERT INTO settings (key, value) VALUES (?, ?)
              ON CONFLICT(key) DO UPDATE SET value = excluded.value`).run(SETTING_KEY, mode);
}

/** Lowercase [a-z0-9-], dashes collapsed and trimmed, at most `max` characters. */
export function slugPart(raw, max) {
  return String(raw ?? '').toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '')
    .slice(0, max)
    .replace(/-+$/, '');
}

export function clientKeyOf(clientInfo) {
  return slugPart(clientInfo?.name, CLIENT_MAX) || 'agent';
}

export function handleOf(user) {
  const local = String(user?.email ?? '').split('@')[0];
  return slugPart(user?.username, HANDLE_MAX) || slugPart(local, HANDLE_MAX) || `user${user.id}`;
}

/** `<handle>-<client>`, valid under crew.js's name rule. */
export function baseNameFor(user, clientKey) {
  let base = `${handleOf(user)}-${clientKey}`.slice(0, BASE_MAX).replace(/-+$/, '');
  // "<x>-coder" is the shape of an app coder's name; an app created later
  // under that slug would find its coder's name taken.
  if (base.endsWith(APP_CODER_SUFFIX)) base = `${base.slice(0, BASE_MAX - 4)}-mcp`;
  return normalizeAgentName(base);
}

// ── Throttle ────────────────────────────────────────────────────────────────

const lastTry = new Map();

function throttled(key, now) {
  const at = lastTry.get(key);
  if (at != null && now - at < THROTTLE_MS) return true;
  if (lastTry.size > 10_000) lastTry.clear();
  lastTry.set(key, now);
  return false;
}

export function _resetAutoRegisterThrottleForTests() { lastTry.clear(); }

// ── Who qualifies ───────────────────────────────────────────────────────────

/** Why this request registers nothing, or null when it may. */
export function ineligibleReason(req) {
  const user = req.user;
  if (!user?.id) return 'no user';
  if (!['mcp_key', 'oauth', 'api_key'].includes(req.auth_kind)) return 'not an MCP credential';
  if (req.view_as || req.real_user) return 'view as';
  if (user.coder_key || req.user_mcp_key?.coder) return 'app coder key';
  if (user.mcp_read_only || req.user_mcp_key?.read_only) return 'read-only credential';
  const scoped = scopesOf(user, req.user_mcp_key);
  if (scoped && !scoped.has(SCOPE.CREW)) return 'credential without mcp:crew';
  try { assertCrewCaller(user, 'mcp'); } catch (e) { return 'refused by Crew'; }
  return null;
}

// ── The card ────────────────────────────────────────────────────────────────

function personApps(db, userId) {
  return db.prepare(`
    SELECT a.slug, a.name FROM apps a
    WHERE EXISTS (SELECT 1 FROM app_users au WHERE au.app_id = a.id AND au.user_id = ?) AND ${notPreview('a')}
    ORDER BY a.name COLLATE NOCASE, a.slug`).all(userId);
}

function cardFor(db, user, clientInfo, mode, name) {
  const person = oneLine(user.name || handleOf(user), 60);
  const clientLabel = oneLine(clientInfo?.name, 40) || 'MCP';
  let description = `${person}'s ${clientLabel} agent`;
  let knowsAbout = null;
  if (mode === 'name_and_apps') {
    const apps = personApps(db, user.id);
    if (apps.length) {
      const shown = apps.slice(0, APPS_LISTED);
      const more = apps.length > shown.length ? ` and ${apps.length - shown.length} more` : '';
      description = oneLine(`${description}. Apps: ${shown.map((a) => oneLine(a.name || a.slug, 40)).join(', ')}${more}`, 500);
      knowsAbout = oneLine(apps.map((a) => a.slug).join(', '), 500) || null;
    }
  }
  // The same refusal registerAgent applies; here it just drops the text.
  if (findSecret(description)) description = `${person}'s MCP agent`;
  if (knowsAbout && findSecret(knowsAbout)) knowsAbout = null;
  return { card: JSON.stringify({ name, description, skills: [], capabilities: {} }), knowsAbout };
}

// ── Registration ────────────────────────────────────────────────────────────

function freeName(db, userId, base) {
  const usable = (n) => {
    const row = db.prepare('SELECT owner_user_id, app_id FROM crew_agents WHERE name = ?').get(n);
    if (row) return row.app_id == null && row.owner_user_id === userId ? 'mine' : null;
    return isReservedAppCoderName(db, n) ? null : 'free';
  };
  const first = usable(base);
  if (first) return { name: base, existing: first === 'mine' };
  for (let i = 2; i <= 9; i++) {
    const n = `${base}-${i}`;
    if (usable(n) === 'free') return { name: n, existing: false };
  }
  const hash = crypto.createHash('sha256').update(`${userId}:${base}`).digest('hex').slice(0, 6);
  const n = normalizeAgentName(`${base.slice(0, 40 - 7).replace(/-+$/, '')}-${hash}`);
  return usable(n) === 'free' ? { name: n, existing: false } : null;
}

/**
 * Register or refresh the person's agent for this MCP client. Returns
 * { action: 'created' | 'refreshed' | 'adopted' | 'skipped', name?, reason? }.
 * Throws only on a database error; maybeAutoRegister wraps it.
 */
export function autoRegister(user, clientInfo, { db = getDb() } = {}) {
  const mode = autoRegisterMode(db);
  if (mode === 'off') return { action: 'skipped', reason: 'off' };
  const clientKey = clientKeyOf(clientInfo);

  const out = db.transaction(() => {
    if (db.prepare('SELECT 1 FROM crew_auto_register_optouts WHERE user_id = ? AND client = ?').get(user.id, clientKey)) {
      return { action: 'skipped', reason: 'opted out' };
    }
    const mine = db.prepare('SELECT * FROM crew_agents WHERE owner_user_id = ? AND auto_client = ? AND app_id IS NULL ORDER BY id LIMIT 1')
      .get(user.id, clientKey);
    if (mine) {
      if (mine.auto_card) {
        const { card, knowsAbout } = cardFor(db, user, clientInfo, mode, mine.name);
        db.prepare("UPDATE crew_agents SET card_json = ?, knows_about = ?, last_seen_at = datetime('now') WHERE id = ?")
          .run(card, knowsAbout, mine.id);
      } else {
        db.prepare("UPDATE crew_agents SET last_seen_at = datetime('now') WHERE id = ?").run(mine.id);
      }
      return { action: 'refreshed', name: mine.name, id: mine.id };
    }

    const picked = freeName(db, user.id, baseNameFor(user, clientKey));
    if (!picked) return { action: 'skipped', reason: 'no free name' };
    if (picked.existing) {
      // The person already registered this name by hand: adopt it for this
      // client (so a later removal is an opt-out) without touching its card.
      const row = db.prepare('SELECT id FROM crew_agents WHERE name = ?').get(picked.name);
      db.prepare("UPDATE crew_agents SET auto_client = ?, last_seen_at = datetime('now') WHERE id = ?").run(clientKey, row.id);
      return { action: 'adopted', name: picked.name, id: row.id };
    }
    const n = db.prepare('SELECT COUNT(*) AS n FROM crew_agents WHERE owner_user_id = ? AND app_id IS NULL').get(user.id).n;
    if (n >= CREW_LIMITS.AGENTS_PER_OWNER) return { action: 'skipped', reason: 'agent limit' };
    const { card, knowsAbout } = cardFor(db, user, clientInfo, mode, picked.name);
    const id = db.prepare(`INSERT INTO crew_agents (name, owner_user_id, kind, card_json, knows_about, last_seen_at, auto_client, auto_card)
                           VALUES (?, ?, 'mcp', ?, ?, datetime('now'), ?, 1)`)
      .run(picked.name, user.id, card, knowsAbout, clientKey).lastInsertRowid;
    restoreDecisions(db, user.id, picked.name, id);
    return { action: 'created', name: picked.name, id };
  })();

  if (out.action === 'created' || out.action === 'adopted') {
    audit(user, 'crew.agent.auto_register', { agent_id: out.id, agent: out.name, client: clientKey, adopted: out.action === 'adopted' }, 'system');
  }
  return out;
}

/**
 * The hook routes/mcp.js calls on `initialize`. Never throws and never waits:
 * the handshake answers the same whatever happens here.
 */
export function maybeAutoRegister(req, params, { now = Date.now() } = {}) {
  try {
    if (ineligibleReason(req)) return null;
    const clientInfo = params && typeof params.clientInfo === 'object' ? params.clientInfo : null;
    if (throttled(`${req.user.id}:${clientKeyOf(clientInfo)}`, now)) return null;
    return autoRegister(req.user, clientInfo);
  } catch (e) {
    log.warn(`[crew] automatic registration failed for user ${req.user?.id}: ${e.message}`);
    return null;
  }
}
