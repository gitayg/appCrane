// Pinning the tool definitions of a hosted app's MCP front door (migration 352).
//
// What an agent reads about a tool (name, description, input schema) is hashed
// per app environment. A tool is served only when its current definition is
// one that was accepted for that environment:
//   - a clean tool seen for the first time is accepted at once ('first_seen'),
//     so a normal app sees no friction;
//   - a clean tool whose definition changed is accepted at once in sandbox
//     ('sandbox'), and in production waits for an app owner: production is
//     what other people's agents use, and a definition that changes after it
//     was trusted is the "rug pull" form of tool poisoning;
//   - a tool with findings (toolPoisoning.js) waits for an app owner in either
//     environment, first deploy included.
// A waiting tool is left out of tools/list and refused on tools/call with the
// reason, until an owner approves its definition (which pins it) from a
// stepped-up dashboard session. Rejecting keeps it withheld. Every accepted
// definition stays accepted, so a rollback to one needs no new review.
//
// Declared tools (deployhub.json mcp.tools) are checked at deploy
// (checkDeclaredAtDeploy) and on every request (cheap: cached by the tool
// list's hash). Apps that speak MCP themselves (mcp.path) are checked on the
// tools/list answer passing through AppCrane, same cache.
//
// Owners hear about it once per (app, environment, set of new reviews):
// branded mail, an audit row and a SIEM event (kind mcp.tool_review).

import crypto from 'crypto';
import { inspectTool, ruleList } from './toolPoisoning.js';
import { logAudit } from '../../middleware/audit.js';
import { enqueueEmail } from '../emailQueue.js';
import { dashboardBaseUrl } from '../vulnRequests.js';
import { esc, bulletList, renderBrandedEmail, BRAND } from '../mail/brandedLayout.js';
import { serverName } from '../mailServerName.js';
import { AppError } from '../../utils/errors.js';
import log from '../../utils/logger.js';

export const MAIL_SOURCE = 'mcp-tool-review';
const CACHE_MAX = 500;

// ── definitions ─────────────────────────────────────────────────────────────

function canonical(v) {
  if (Array.isArray(v)) return v.map(canonical);
  if (v && typeof v === 'object') {
    const out = {};
    for (const k of Object.keys(v).sort()) if (v[k] !== undefined) out[k] = canonical(v[k]);
    return out;
  }
  return v;
}

/** What an agent reads about a tool, in one shape for both modes. */
export function definitionOf(tool, mode) {
  if (mode === 'tools') {
    return canonical({ name: tool.name, description: tool.description, inputSchema: tool.input_schema ?? null });
  }
  const t = tool && typeof tool === 'object' ? tool : {};
  return canonical({
    name: t.name, title: t.title, description: t.description,
    inputSchema: t.inputSchema ?? null, outputSchema: t.outputSchema, annotations: t.annotations,
  });
}

export function hashDefinition(def) {
  return crypto.createHash('sha256').update(JSON.stringify(canonical(def))).digest('hex');
}

// ── cache ───────────────────────────────────────────────────────────────────
// Keyed by app, env and the hash of the whole tool list; every write to pins
// or reviews bumps the generation, which empties it.

let generation = 0;
const cache = new Map();

function bump() {
  generation++;
  cache.clear();
}

export function _resetToolPinCacheForTests() { bump(); }

// ── evaluation ──────────────────────────────────────────────────────────────

function pinsFor(db, appId, env, name) {
  return db.prepare(`SELECT def_hash, definition_json, source, pinned_at FROM app_mcp_tool_pins
    WHERE app_id = ? AND env = ? AND tool_name = ? ORDER BY pinned_at DESC, rowid DESC`).all(appId, env, name);
}

function pin(db, appId, env, name, hash, def, source, userId = null) {
  db.prepare(`INSERT INTO app_mcp_tool_pins (app_id, env, tool_name, def_hash, definition_json, source, pinned_by)
    VALUES (?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(app_id, env, tool_name, def_hash) DO UPDATE SET source = excluded.source, pinned_by = excluded.pinned_by,
      pinned_at = strftime('%Y-%m-%d %H:%M:%SZ', 'now')`)
    .run(appId, env, name, hash, JSON.stringify(def), source, userId);
}

function reasonText(review) {
  if (review.status === 'rejected') return 'an app owner rejected this definition of the tool';
  const rules = ruleList(JSON.parse(review.findings_json || '[]'));
  if (review.reason === 'changed') return 'its definition changed since an app owner last accepted it, and the change waits for their review';
  if (review.reason === 'changed_findings') return `its definition changed and was flagged (${rules}); it waits for an app owner's review`;
  return `its definition was flagged (${rules}); it waits for an app owner's review`;
}

function setState(db, appId, env, name, hash, withheld, reviewId) {
  db.prepare(`INSERT INTO app_mcp_tool_state (app_id, env, tool_name, def_hash, withheld, review_id) VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(app_id, env, tool_name) DO UPDATE SET def_hash = excluded.def_hash, withheld = excluded.withheld,
      review_id = excluded.review_id, seen_at = strftime('%Y-%m-%d %H:%M:%SZ', 'now')`)
    .run(appId, env, name, hash, withheld ? 1 : 0, reviewId ?? null);
}

/**
 * Check one tool list for one app environment. tools: declared tools (mode
 * 'tools') or the objects of a tools/list answer (mode 'proxy'). Accepts,
 * pins and opens reviews as the header describes, then notifies once for the
 * reviews it opened. Returns { withheld: Map<name, { reason, review_id }> }.
 * Never throws for a bad tool object: a tool with no usable name is withheld.
 */
export function evaluateTools(db, app, env, tools, mode, { full = false } = {}) {
  const list = Array.isArray(tools) ? tools : [];
  const defs = list.map((t) => definitionOf(t, mode));
  const sig = hashDefinition({ mode, defs });
  const key = `${app.id}:${env}:${sig}`;
  const hit = cache.get(key);
  if (hit && hit.generation === generation) return hit.result;

  const ownTools = defs.map((d) => d.name).filter((n) => typeof n === 'string');
  const withheld = new Map();
  const opened = [];
  db.transaction(() => {
    for (const def of defs) {
      const name = typeof def.name === 'string' ? def.name : null;
      if (!name) continue;
      const hash = hashDefinition(def);
      const pins = pinsFor(db, app.id, env, name);
      if (pins.some((p) => p.def_hash === hash)) { setState(db, app.id, env, name, hash, false, null); continue; }
      const findings = inspectTool(def, { ownTools });
      const previous = pins[0] || null;
      if (!findings.length && (!previous || env === 'sandbox')) {
        pin(db, app.id, env, name, hash, def, previous ? 'sandbox' : 'first_seen');
        setState(db, app.id, env, name, hash, false, null);
        continue;
      }
      let review = db.prepare('SELECT * FROM app_mcp_tool_reviews WHERE app_id = ? AND env = ? AND tool_name = ? AND def_hash = ?')
        .get(app.id, env, name, hash);
      if (review?.status === 'approved') {
        // Approved earlier and its pin since removed by nothing: accept again.
        pin(db, app.id, env, name, hash, def, 'approved', review.decided_by);
        setState(db, app.id, env, name, hash, false, null);
        continue;
      }
      if (!review || review.status === 'superseded') {
        db.prepare(`UPDATE app_mcp_tool_reviews SET status = 'superseded', decided_at = strftime('%Y-%m-%d %H:%M:%SZ', 'now')
          WHERE app_id = ? AND env = ? AND tool_name = ? AND status = 'pending' AND def_hash != ?`).run(app.id, env, name, hash);
        const reason = !previous ? 'findings' : findings.length ? 'changed_findings' : 'changed';
        if (review) {
          db.prepare(`UPDATE app_mcp_tool_reviews SET status = 'pending', decided_at = NULL, decided_by = NULL, note = NULL,
            created_at = strftime('%Y-%m-%d %H:%M:%SZ', 'now') WHERE id = ?`).run(review.id);
        } else {
          db.prepare(`INSERT INTO app_mcp_tool_reviews (app_id, env, tool_name, mode, def_hash, definition_json, previous_hash, previous_json, reason, findings_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(app.id, env, name, mode, hash, JSON.stringify(def),
            previous?.def_hash ?? null, previous?.definition_json ?? null, reason, JSON.stringify(findings));
        }
        review = db.prepare('SELECT * FROM app_mcp_tool_reviews WHERE app_id = ? AND env = ? AND tool_name = ? AND def_hash = ?')
          .get(app.id, env, name, hash);
        opened.push(review);
      }
      withheld.set(name, { reason: reasonText(review), review_id: review.id });
      setState(db, app.id, env, name, hash, true, review.id);
    }
    if (full) {
      // A declared list is the whole list: forget tools it no longer has.
      const names = ownTools.length ? ownTools : [''];
      db.prepare(`DELETE FROM app_mcp_tool_state WHERE app_id = ? AND env = ? AND tool_name NOT IN (${names.map(() => '?').join(',')})`)
        .run(app.id, env, ...names);
    }
  })();

  if (opened.length) {
    bump();
    notifyReviews(db, app, env, opened);
  }
  const result = { withheld };
  if (cache.size >= CACHE_MAX) cache.clear();
  cache.set(key, { generation, result });
  return result;
}

/** Deploy hook for declared tools (deployer.js, after storeManifestMcp). */
export function checkDeclaredAtDeploy(db, app, env, decl) {
  if (!decl || decl.mode !== 'tools') {
    if (!decl) db.prepare('DELETE FROM app_mcp_tool_state WHERE app_id = ? AND env = ?').run(app.id, env);
    return { withheld: new Map() };
  }
  return evaluateTools(db, app, env, decl.tools, 'tools', { full: true });
}

/** For tools/call to a proxied app: the reason a tool its last tools/list withheld is refused, or null. */
export function proxiedToolRefusal(db, appId, env, name) {
  if (typeof name !== 'string') return null;
  const row = db.prepare(`SELECT s.withheld, r.* FROM app_mcp_tool_state s LEFT JOIN app_mcp_tool_reviews r ON r.id = s.review_id
    WHERE s.app_id = ? AND s.env = ? AND s.tool_name = ?`).get(appId, env, name);
  if (!row || !row.withheld) return null;
  return { reason: row.id ? reasonText(row) : 'it waits for an app owner\'s review', review_id: row.id ?? null };
}

export function withheldMessage(name, w) {
  return `Withheld by AppCrane: the tool '${String(name).slice(0, 64)}' is not available because ${w.reason}. An owner of the app reviews it on the app's page in AppCrane.`;
}

// ── review list and decisions ───────────────────────────────────────────────

function viewReview(r) {
  return {
    id: r.id, env: r.env, tool: r.tool_name, mode: r.mode, reason: r.reason, status: r.status,
    findings: JSON.parse(r.findings_json || '[]'),
    definition: JSON.parse(r.definition_json),
    previous: r.previous_json ? JSON.parse(r.previous_json) : null,
    created_at: r.created_at, decided_at: r.decided_at, decided_by: r.decided_by_name || null, note: r.note,
    served_now: !!r.current,
  };
}

/** Open reviews plus the last 20 decided ones of an app. */
export function reviewsForApp(db, appId) {
  const rows = db.prepare(`SELECT r.*, u.name AS decided_by_name,
      EXISTS (SELECT 1 FROM app_mcp_tool_state s WHERE s.review_id = r.id) AS current
    FROM app_mcp_tool_reviews r LEFT JOIN users u ON u.id = r.decided_by
    WHERE r.app_id = ? AND (r.status = 'pending' OR r.id IN (
      SELECT id FROM app_mcp_tool_reviews WHERE app_id = ? AND status IN ('approved', 'rejected') ORDER BY decided_at DESC, id DESC LIMIT 20))
    ORDER BY r.status = 'pending' DESC, r.id DESC`).all(appId, appId);
  return rows.map(viewReview);
}

function loadReview(db, appId, id) {
  const r = db.prepare('SELECT * FROM app_mcp_tool_reviews WHERE id = ? AND app_id = ?').get(Number(id) || 0, appId);
  if (!r) throw new AppError('Review not found', 404, 'NOT_FOUND');
  return r;
}

function auditDecision(user, app, r, decision, note) {
  try {
    logAudit(user.id, app.id, `mcp.tool_review_${decision}`, {
      env: r.env, tool_name: r.tool_name, review_id: r.id, def_hash: r.def_hash, reason: r.reason,
      rules: ruleList(JSON.parse(r.findings_json || '[]')), ...(note ? { note } : {}),
    });
  } catch (e) {
    log.warn(`[app-mcp] review audit failed: ${e.message}`);
  }
}

export function approveReview(db, { app, user, id, note = null }) {
  const r = loadReview(db, app.id, id);
  if (r.status !== 'pending' && r.status !== 'rejected') {
    throw new AppError(r.status === 'superseded'
      ? 'A newer definition of this tool replaced this one; review that one instead.'
      : 'This definition is already approved.', 409, 'REVIEW_CLOSED');
  }
  const cleanNote = typeof note === 'string' && note.trim() ? note.trim().slice(0, 500) : null;
  db.transaction(() => {
    pin(db, app.id, r.env, r.tool_name, r.def_hash, JSON.parse(r.definition_json), 'approved', user.id);
    db.prepare(`UPDATE app_mcp_tool_reviews SET status = 'approved', decided_by = ?, note = ?,
      decided_at = strftime('%Y-%m-%d %H:%M:%SZ', 'now') WHERE id = ?`).run(user.id, cleanNote, r.id);
    db.prepare('UPDATE app_mcp_tool_state SET withheld = 0, review_id = NULL WHERE app_id = ? AND env = ? AND tool_name = ? AND def_hash = ?')
      .run(app.id, r.env, r.tool_name, r.def_hash);
  })();
  bump();
  auditDecision(user, app, r, 'approved', cleanNote);
  return loadReview(db, app.id, id);
}

export function rejectReview(db, { app, user, id, note = null }) {
  const r = loadReview(db, app.id, id);
  if (r.status !== 'pending') throw new AppError(`This review is ${r.status}; only a pending one can be rejected.`, 409, 'REVIEW_CLOSED');
  const cleanNote = typeof note === 'string' && note.trim() ? note.trim().slice(0, 500) : null;
  db.prepare(`UPDATE app_mcp_tool_reviews SET status = 'rejected', decided_by = ?, note = ?,
    decided_at = strftime('%Y-%m-%d %H:%M:%SZ', 'now') WHERE id = ?`).run(user.id, cleanNote, r.id);
  bump();
  auditDecision(user, app, r, 'rejected', cleanNote);
  return loadReview(db, app.id, id);
}

// ── notification ────────────────────────────────────────────────────────────

const HUMAN_WITH_EMAIL = "u.active = 1 AND u.email IS NOT NULL AND trim(u.email) != '' AND COALESCE(u.kind, 'human') = 'human'";

function appOwners(db, appId) {
  return db.prepare(`SELECT u.id, u.name, u.email FROM app_user_roles r JOIN users u ON u.id = r.user_id
    WHERE r.app_id = ? AND r.app_role = 'owner' AND ${HUMAN_WITH_EMAIL} ORDER BY u.id`).all(appId);
}

function platformAdmins(db) {
  return db.prepare(`SELECT u.id, u.name, u.email FROM users u WHERE u.role = 'platform_admin' AND ${HUMAN_WITH_EMAIL} ORDER BY u.id`).all();
}

function reviewLine(r) {
  const rules = ruleList(JSON.parse(r.findings_json || '[]'));
  if (r.reason === 'changed') return `${r.tool_name}: definition changed since it was accepted`;
  if (r.reason === 'changed_findings') return `${r.tool_name}: definition changed and flagged (${rules})`;
  return `${r.tool_name}: flagged (${rules})`;
}

function notifyReviews(db, app, env, reviews) {
  const lines = reviews.map(reviewLine);
  try {
    logAudit(null, app.id, 'mcp.tool_withheld', {
      env, tools: reviews.map((r) => ({ tool_name: r.tool_name, review_id: r.id, reason: r.reason, rules: ruleList(JSON.parse(r.findings_json || '[]')) })),
    }, 'system');
  } catch (e) {
    log.warn(`[app-mcp] withheld audit failed: ${e.message}`);
  }
  const owners = appOwners(db, app.id);
  const people = owners.length ? owners : platformAdmins(db);
  if (!people.length) return;
  const server = serverName();
  const url = `${dashboardBaseUrl()}/app?slug=${encodeURIComponent(app.slug)}`;
  const n = reviews.length;
  const subject = `[AppCrane: ${server}] ${app.slug} (${env}): ${n} MCP tool${n === 1 ? '' : 's'} withheld for your review`;
  const intro = `AppCrane stopped offering ${n === 1 ? 'this tool' : 'these tools'} of ${app.name || app.slug} (${env}) to agents. `
    + 'A tool description is text an agent reads and may act on, so a definition that looks written for the model, or that changed after it was trusted in production, waits for an owner of the app to read it. '
    + 'The other tools keep working.';
  const ids = reviews.map((r) => r.id).sort((a, b) => a - b).join(',');
  const seen = new Set();
  for (const p of people) {
    const email = p.email.trim().toLowerCase();
    if (seen.has(email)) continue;
    seen.add(email);
    const footer = owners.length
      ? `You get this because you own ${app.slug}.`
      : `You get this because you are a platform admin and ${app.slug} has no owner with an e-mail address.`;
    try {
      enqueueEmail({
        appId: app.id, env, to: p.email, source: MAIL_SOURCE,
        subject,
        text: `Hi${p.name ? ` ${p.name}` : ''},\n\n${intro}\n\n${lines.map((l) => `- ${l}`).join('\n')}\n\n`
          + `Approve or reject each one under MCP tools on the app's page: ${url}\n\n${footer}\n`,
        html: renderBrandedEmail({
          preheader: `${n} MCP tool${n === 1 ? '' : 's'} of ${app.slug} (${env}) wait for your review`,
          greeting: `Hi${p.name ? ` ${p.name}` : ''},`,
          intro,
          bodyHtml: bulletList(lines)
            + `<p style="margin:12px 0 0;font-size:14px;line-height:21px;color:${BRAND.text};">${esc('Approve or reject each one under MCP tools on the app\'s page. Approving needs a recent sign-in.')}</p>`,
          cta: { label: 'Review the tools', url },
          footer,
        }),
        idempotencyKey: `mcp-tool-review:${env}:${ids}:${email}`,
      });
    } catch (e) {
      if (e.code !== 'SQLITE_CONSTRAINT_UNIQUE') log.warn(`[app-mcp] review mail to ${p.email} skipped: ${e.message}`);
    }
  }
}
