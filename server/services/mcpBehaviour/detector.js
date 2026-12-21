// MCP behaviour alerts: watches each credential's calls on POST /api/mcp and
// on the hosted-app front door (/api/mcp/apps/<slug>) and raises an alert for
// five patterns. ALERTING ONLY: nothing here refuses, delays or changes a
// call, and every entry point swallows its own errors.
//
//   burst                  calls in one minute above the floor (default 120)
//                          and, once the credential has 30 active minutes of
//                          history, above multiplier x its own baseline
//   read_then_exfil        a secret read (a tool under mcp:secrets:read)
//                          followed within N minutes by a write to another app,
//                          a set_secret elsewhere, or an outbound-capable call
//   first_high_risk_scope  the first successful use by a credential of
//                          mcp:deploy (production), mcp:secrets:read,
//                          mcp:app:delete, mcp:app:access or mcp:platform
//   new_client             a call from a network (/24 or /48) or a client
//                          family (User-Agent product) the credential has not
//                          used before; the first of each is learned silently
//   denial_storm           N refusals (401/403, scope, role, rule) inside the
//                          window from one credential
//
// Protocol-only requests (ping, initialize, tools/list, notifications/*) are
// not calls: they count toward neither burst nor new_client (a client sends
// them on every connect and keep-alive). A refused one still counts toward
// denial_storm.
//
// Dashboard sessions (kind 'session', one credential per user) are watched for
// burst, read_then_exfil and denial_storm only. new_client and
// first_high_risk_scope do not apply: a session is the person signed in to the
// dashboard (sign-in risk and MFA already judge where they sign in from), it
// travels with them across networks and browsers, and Settings > MCP pings
// /api/mcp with it on every visit, so new_client would mail every admin each
// time someone opened that page from a new network. A stolen session cookie
// used to read secrets and send them out is still the exfil pattern, and a run
// of refusals is still a storm, so those two stay.
//
// Cheap by construction: per call, in-memory counters only. SQLite is written
// once per credential per active minute (the baseline), when a credential
// meets a new network, client family or high-risk scope, and when an alert
// is raised. State is in mcp_behaviour_credentials (migration 353).

import { getDb } from '../../db.js';
import log from '../../utils/logger.js';
import { SCOPE, requiredScopes, TOOL_SCOPES } from '../mcpScopes.js';
import { readConfig } from './config.js';
import { networkOf, clientFamilyOf } from './credential.js';
import { raiseAlert } from './alerts.js';

export const HIGH_RISK_SCOPES = Object.freeze([SCOPE.DEPLOY, SCOPE.SECRETS, SCOPE.APP_DELETE, SCOPE.APP_ACCESS, SCOPE.PLATFORM]);
// Calls that can carry data out of AppCrane: fetch an outside URL, message
// another agent or person, send feedback, point backups elsewhere or run one.
export const OUTBOUND_TOOLS = Object.freeze(new Set([
  'appcrane_stage_from_url', 'appcrane_crew_send', 'appcrane_crew_reply', 'appcrane_submit_feedback',
  'appcrane_set_backup_config', 'appcrane_run_backup_now',
]));
const CREATE_TOOLS = new Set(Object.keys(TOOL_SCOPES).filter((t) => TOOL_SCOPES[t] === SCOPE.APP_CREATE));

export const MIN_BASELINE_MINUTES = 30;
const ALPHA = 0.1;            // weight of the newest minute in the baseline
const MAX_GAP_MINUTES = 120;  // idle minutes decayed into the baseline at most
const MAX_NETWORKS = 50;
const MAX_FAMILIES = 20;
const MAX_STATES = 5000;
export const LEARNING_DAYS = 30;

const states = new Map();     // credential key -> state, least recently used first

const parseList = (s) => { try { const v = JSON.parse(s || '[]'); return Array.isArray(v) ? v : []; } catch { return []; } };
const iso = (ms) => new Date(ms).toISOString();

/** The high-risk scope a call uses, or null. A deploy counts only for production. */
export function highRiskScopeOf(tool, args) {
  const need = requiredScopes(tool, args || {});
  return need.find((s) => HIGH_RISK_SCOPES.includes(s)) || null;
}

function trackingSince(db, nowMs) {
  const row = db.prepare("SELECT value FROM settings WHERE key = 'mcp_alerts_since'").get();
  if (row?.value) return Date.parse(row.value) || nowMs;
  db.prepare("INSERT INTO settings (key, value) VALUES ('mcp_alerts_since', ?) ON CONFLICT(key) DO NOTHING").run(iso(nowMs));
  return nowMs;
}

// A credential first met in the detector's first LEARNING_DAYS on this server
// may predate it: the high-risk scopes its owner used through MCP in the last
// 30 days (audit_log mcp.<tool> rows that succeeded) are taken as already
// used, so an upgrade does not alert on every routine production deploy.
function seedScopes(db, ownerId) {
  const out = new Set();
  const rows = db.prepare(`SELECT action, json_extract(detail, '$.args.env') AS env, json_extract(detail, '$.args.stage') AS stage
    FROM audit_log WHERE user_id = ? AND action LIKE 'mcp.appcrane_%' AND created_at >= datetime('now', '-30 days')
      AND json_valid(detail) AND json_extract(detail, '$.ok') = 1
    GROUP BY action, env, stage LIMIT 500`).all(ownerId);
  for (const r of rows) {
    const s = highRiskScopeOf(r.action.slice(4), { env: r.env ?? r.stage ?? undefined });
    if (s) out.add(s);
  }
  return out;
}

function stateFor(db, cred, nowMs) {
  let st = states.get(cred.key);
  if (st) {
    states.delete(cred.key);
    states.set(cred.key, st);
    if (cred.label && !st.label) st.label = cred.label;
    return st;
  }
  let row = db.prepare('SELECT * FROM mcp_behaviour_credentials WHERE credential_key = ?').get(cred.key);
  if (!row) {
    const since = trackingSince(db, nowMs);
    const learning = nowMs - since < LEARNING_DAYS * 86400_000;
    const seeded = learning && cred.ownerId ? [...seedScopes(db, cred.ownerId)] : [];
    db.prepare(`INSERT INTO mcp_behaviour_credentials (credential_key, kind, label, owner_user_id, first_seen_at, last_seen_at, scopes_used)
      VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(credential_key) DO NOTHING`)
      .run(cred.key, cred.kind, cred.label ?? null, cred.ownerId ?? null, iso(nowMs), iso(nowMs), JSON.stringify(seeded));
    row = db.prepare('SELECT * FROM mcp_behaviour_credentials WHERE credential_key = ?').get(cred.key);
  }
  st = {
    key: cred.key, kind: row.kind, label: cred.label ?? row.label, ownerId: cred.ownerId ?? row.owner_user_id,
    minute: null, count: 0, burstAlerted: null,
    baseline: row.baseline_per_min, baselineMinutes: row.baseline_minutes,
    networks: new Map(parseList(row.networks).map((n) => [n, 0])),
    families: new Set(parseList(row.client_families)),
    scopes: new Set(parseList(row.scopes_used)),
    secretReads: [], denials: [],
  };
  states.set(cred.key, st);
  while (states.size > MAX_STATES) states.delete(states.keys().next().value);
  return st;
}

const credOf = (st) => ({ key: st.key, kind: st.kind, label: st.label, ownerId: st.ownerId });

// ── burst ─────────────────────────────────────────────────────────────────

function rollMinute(db, st, minute) {
  if (st.minute === minute) return;
  if (st.minute != null && st.count > 0) {
    st.baseline = st.baselineMinutes === 0 ? st.count : st.baseline * (1 - ALPHA) + st.count * ALPHA;
    st.baselineMinutes += 1;
    const gap = Math.min(MAX_GAP_MINUTES, Math.max(0, minute - st.minute - 1));
    if (gap) st.baseline *= (1 - ALPHA) ** gap;
    db.prepare('UPDATE mcp_behaviour_credentials SET baseline_per_min = ?, baseline_minutes = ?, last_seen_at = ? WHERE credential_key = ?')
      .run(st.baseline, st.baselineMinutes, iso(minute * 60_000), st.key);
  }
  st.minute = minute;
  st.count = 0;
}

/** The per-minute count above which a burst alert fires. */
export function burstThreshold(st, cfg) {
  if (st.baselineMinutes < MIN_BASELINE_MINUTES) return cfg.burstFloor;
  return Math.max(cfg.burstFloor, Math.ceil(cfg.burstMultiplier * st.baseline));
}

function checkBurst(db, st, cfg, nowMs, ev) {
  const minute = Math.floor(nowMs / 60_000);
  rollMinute(db, st, minute);
  st.count += 1;
  const limit = burstThreshold(st, cfg);
  if (st.count > limit && st.burstAlerted !== minute) {
    st.burstAlerted = minute;
    raiseAlert(db, credOf(st), 'burst', {
      summary: `${st.count} MCP calls in one minute (alert above ${limit})`,
      evidence: {
        calls_this_minute: st.count, threshold: limit, floor: cfg.burstFloor, multiplier: cfg.burstMultiplier,
        baseline_per_minute: Math.round(st.baseline * 100) / 100, baseline_minutes: st.baselineMinutes,
        minute_start: iso(minute * 60_000), last_tool: ev.tool || ev.method || null, network: ev.network,
      },
    }, nowMs);
  }
}

// ── read then exfiltrate ──────────────────────────────────────────────────

function exfilKind(ev, readSlugs) {
  if (ev.surface === 'github') return 'outbound';
  if (ev.surface === 'appcrane' && OUTBOUND_TOOLS.has(ev.tool)) return 'outbound';
  if (ev.readOnly) return null;
  if (ev.surface === 'appcrane' && CREATE_TOOLS.has(ev.tool)) return 'write_other_app';
  if (!ev.slug || readSlugs.has(ev.slug)) return null;
  if (ev.tool === 'appcrane_set_secret') return 'set_secret_elsewhere';
  return 'write_other_app';
}

const EXFIL_WORDS = {
  outbound: 'an outbound-capable call',
  write_other_app: 'a write to another app',
  set_secret_elsewhere: 'a set_secret on another app',
};

function checkExfil(st, cfg, nowMs, ev) {
  const windowMs = cfg.exfilMinutes * 60_000;
  st.secretReads = st.secretReads.filter((r) => nowMs - r.at <= windowMs);
  if (ev.scope === SCOPE.SECRETS) {
    st.secretReads.push({ at: nowMs, slug: ev.slug || null, tool: ev.tool });
    if (st.secretReads.length > 20) st.secretReads.shift();
    return;
  }
  if (!st.secretReads.length) return;
  const kind = exfilKind(ev, new Set(st.secretReads.map((r) => r.slug).filter(Boolean)));
  if (!kind) return;
  raiseAlert(getDb(), credOf(st), 'read_then_exfil', {
    summary: `Secret read on ${[...new Set(st.secretReads.map((r) => r.slug || '?'))].join(', ')} followed by ${EXFIL_WORDS[kind]} (${ev.tool}${ev.slug ? ` on ${ev.slug}` : ''})`,
    evidence: {
      pattern: kind, window_minutes: cfg.exfilMinutes,
      secret_reads: st.secretReads.slice(-5).map((r) => ({ tool: r.tool, app: r.slug, at: iso(r.at) })),
      then: { tool: ev.tool, app: ev.slug || null, surface: ev.surface, at: iso(nowMs) },
      network: ev.network,
    },
  }, nowMs);
}

// ── first use of a high-risk scope ────────────────────────────────────────

function checkScope(db, st, nowMs, ev) {
  const s = ev.scope && HIGH_RISK_SCOPES.includes(ev.scope) ? ev.scope : null;
  if (!s || st.scopes.has(s)) return;
  st.scopes.add(s);
  db.prepare('UPDATE mcp_behaviour_credentials SET scopes_used = ? WHERE credential_key = ?').run(JSON.stringify([...st.scopes]), st.key);
  const label = s === SCOPE.DEPLOY ? `${s} (production)` : s;
  raiseAlert(db, credOf(st), 'first_high_risk_scope', {
    summary: `First use of ${label} by this credential (${ev.tool}${ev.slug ? ` on ${ev.slug}` : ''})`,
    evidence: { scope: s, tool: ev.tool, app: ev.slug || null, env: ev.env || null, network: ev.network, at: iso(nowMs) },
  }, nowMs);
}

// ── new client ────────────────────────────────────────────────────────────

function checkClient(db, st, nowMs, ev) {
  const net = ev.network;
  const fam = ev.clientFamily;
  const newNet = net && net !== 'unknown' && !st.networks.has(net);
  const newFam = fam && !st.families.has(fam);
  if (!newNet && !newFam) {
    if (net) { st.networks.delete(net); st.networks.set(net, nowMs); }
    return;
  }
  const learnNet = newNet && st.networks.size === 0;
  const learnFam = newFam && st.families.size === 0;
  const known = { networks: [...st.networks.keys()].slice(-10), client_families: [...st.families].slice(-10) };
  if (newNet) {
    st.networks.set(net, nowMs);
    while (st.networks.size > MAX_NETWORKS) st.networks.delete(st.networks.keys().next().value);
  }
  if (newFam) {
    st.families.add(fam);
    while (st.families.size > MAX_FAMILIES) st.families.delete(st.families.values().next().value);
  }
  db.prepare('UPDATE mcp_behaviour_credentials SET networks = ?, client_families = ? WHERE credential_key = ?')
    .run(JSON.stringify([...st.networks.keys()]), JSON.stringify([...st.families]), st.key);
  const alertNet = newNet && !learnNet;
  const alertFam = newFam && !learnFam;
  if (!alertNet && !alertFam) return;
  const what = [alertNet && `network ${net}`, alertFam && `client ${fam}`].filter(Boolean).join(' and ');
  raiseAlert(db, credOf(st), 'new_client', {
    summary: `Used from a new ${what}`,
    evidence: {
      new_network: alertNet ? net : null, new_client_family: alertFam ? fam : null,
      known_networks: known.networks, known_client_families: known.client_families,
      oauth_client_id: ev.clientId || null, tool: ev.tool || ev.method || null, at: iso(nowMs),
    },
  }, nowMs);
}

// ── denial storm ──────────────────────────────────────────────────────────

function checkDenials(db, st, cfg, nowMs, ev) {
  const windowMs = cfg.denialsMinutes * 60_000;
  st.denials = st.denials.filter((d) => nowMs - d.at <= windowMs);
  st.denials.push({ at: nowMs, reason: ev.reason || 'refused', tool: ev.tool || null });
  if (st.denials.length < cfg.denialsCount) return;
  const reasons = {};
  const tools = new Set();
  for (const d of st.denials) { reasons[d.reason] = (reasons[d.reason] || 0) + 1; if (d.tool) tools.add(d.tool); }
  const n = st.denials.length;
  const first = st.denials[0].at;
  st.denials = [];   // the next alert needs a fresh run of refusals
  raiseAlert(db, credOf(st), 'denial_storm', {
    summary: `${n} refused MCP calls in ${cfg.denialsMinutes} minutes`,
    evidence: {
      refusals: n, threshold: cfg.denialsCount, window_minutes: cfg.denialsMinutes, reasons,
      tools: [...tools].slice(0, 20), first_at: iso(first), last_at: iso(nowMs), network: ev.network,
    },
  }, nowMs);
}

// ── entry points ──────────────────────────────────────────────────────────

const PROTOCOL_METHODS = new Set(['ping', 'initialize', 'tools/list', 'server/discover']);

/** A JSON-RPC method that is protocol housekeeping, not a call. */
export function isProtocolOnly(method) {
  return typeof method === 'string' && (PROTOCOL_METHODS.has(method) || method.startsWith('notifications/'));
}

/**
 * One MCP request by a watched credential.
 * ev: { cred, surface: 'appcrane'|'github'|'app', method, tool, args, slug, env,
 *       outcome: 'ok'|'denied'|'error', reason, readOnly, ip, userAgent }
 * Never throws.
 */
export function observe(ev, nowMs = Date.now()) {
  try {
    if (!ev?.cred?.key) return;
    const db = getDb();
    const cfg = readConfig(db, nowMs);
    if (!cfg.enabled) return;
    if (ev.surface === 'protocol' && isProtocolOnly(ev.method) && ev.outcome !== 'denied') return;
    const protocolOnly = ev.surface === 'protocol' && isProtocolOnly(ev.method);
    const session = ev.cred.kind === 'session';
    const st = stateFor(db, ev.cred, nowMs);
    const e = {
      ...ev,
      network: ev.ip ? networkOf(ev.ip) : null,
      clientFamily: ev.userAgent !== undefined ? clientFamilyOf(ev.userAgent) : null,
      clientId: ev.cred.clientId || null,
      scope: ev.scope !== undefined ? ev.scope : (ev.surface === 'appcrane' && ev.tool ? highRiskScopeOf(ev.tool, ev.args) : null),
    };
    if (!protocolOnly) checkBurst(db, st, cfg, nowMs, e);
    if (!protocolOnly && !session) checkClient(db, st, nowMs, e);
    if (e.outcome === 'denied') { checkDenials(db, st, cfg, nowMs, e); return; }
    if (e.outcome !== 'ok') return;
    if (!session) checkScope(db, st, nowMs, e);
    checkExfil(st, cfg, nowMs, e);
  } catch (err) {
    log.debug?.(`[mcp-behaviour] not observed: ${err.message}`);
  }
}

/** A refusal before the request reached a handler (middleware/auth.js). Never throws. */
export function observeDenial({ cred, reason, ip, userAgent }, nowMs = Date.now()) {
  observe({ cred, surface: 'auth', outcome: 'denied', reason, ip, userAgent }, nowMs);
}

export function _resetDetectorForTests() {
  states.clear();
}
