// Entry points the MCP routes call. Each turns what the route already knows
// (the credential on req, the JSON-RPC method, the tool, the response) into
// one detector observation. Alerting only: none of these can change or delay
// a response, and none throws.

import { observe, observeDenial } from './detector.js';
import { credentialOf, credentialOfRefusal } from './credential.js';
import { canonicalToolName } from '../mcpToolAliases.js';

const clampSlug = (v) => (typeof v === 'string' && v ? v.slice(0, 64) : null);

/**
 * POST /api/mcp, after the answer was written. `body` is the JSON-RPC answer
 * (null for one sent without a body), `status` the HTTP status.
 */
export function observeMcpRequest(req, { method, params, status, body, readOnlyTools }) {
  try {
    const cred = credentialOf(req);
    if (!cred) return;
    const ev = { cred, method: typeof method === 'string' ? method.slice(0, 40) : null, ip: req.ip, userAgent: req.get?.('user-agent') ?? req.headers?.['user-agent'] ?? '' };
    if (method === 'tools/call' && typeof params?.name === 'string') {
      const raw = params.name.slice(0, 120);
      const args = params.arguments && typeof params.arguments === 'object' ? params.arguments : {};
      // callTool runs an old alias as its canonical tool (appcrane_get_env is
      // appcrane_get_secret): judge it as that tool, or a secret read under an
      // old name would escape the scope and exfil checks.
      const name = canonicalToolName(raw.startsWith('mcp__appcrane__') ? raw.slice(15) : raw);
      const appcrane = name.startsWith('appcrane_');
      ev.surface = appcrane ? 'appcrane' : 'github';
      ev.tool = appcrane ? name : `github:${raw.replace(/^mcp__github__/, '').slice(0, 80)}`;
      ev.args = { env: args.env ?? args.stage };
      ev.slug = appcrane ? clampSlug(args.slug) : null;
      ev.env = typeof ev.args.env === 'string' ? ev.args.env.slice(0, 20) : null;
      ev.readOnly = appcrane ? !!readOnlyTools?.has(name) : false;
    } else {
      ev.surface = 'protocol';
    }
    const err = body?.error;
    if (status === 401 || status === 403 || (err && /^Forbidden\b/.test(String(err.message || '')))) {
      ev.outcome = 'denied';
      ev.reason = status === 403 ? 'insufficient_scope' : status === 401 ? 'unauthorized' : 'forbidden';
    } else if (err || body?.result?.isError) {
      ev.outcome = 'error';
    } else {
      ev.outcome = 'ok';
    }
    observe(ev);
  } catch (_) { /* never reaches the caller */ }
}

/** One tools/call on the hosted-app front door (services/appMcp/record.js). */
export function observeAppToolCall({ req, app, env, tool, outcome, readOnly }) {
  try {
    const cred = credentialOf(req);
    if (!cred) return;
    const denied = typeof outcome === 'string' && outcome.startsWith('refused');
    observe({
      cred, surface: 'app', method: 'tools/call', tool: `app:${String(tool || '(none)').slice(0, 64)}`,
      slug: app?.slug || null, env: env || null, readOnly: !!readOnly, scope: null,
      outcome: denied ? 'denied' : outcome === 'ok' ? 'ok' : 'error', reason: denied ? outcome : null,
      ip: req.ip, userAgent: req.get?.('user-agent') ?? '',
    });
  } catch (_) { /* never reaches the caller */ }
}

/** A refusal on the hosted-app front door before any tool ran (no app access). */
export function observeAppRefusal(req, reason) {
  try {
    const cred = credentialOf(req);
    if (!cred) return;
    observeDenial({ cred, reason, ip: req.ip, userAgent: req.get?.('user-agent') ?? '' });
  } catch (_) { /* never reaches the caller */ }
}

/** middleware/auth.js refuse(): a known credential refused on an MCP path. */
export function observeAuthRefusal(req, { method, reason, keyId, userId }) {
  try {
    const path = req.baseUrl + (req.path || '') || req.originalUrl || '';
    if (!/^\/api\/mcp(\/|$)/.test(path)) return;
    const cred = credentialOfRefusal({ method, keyId, userId });
    if (!cred) return;
    observeDenial({ cred, reason: `auth_${reason}`, ip: req.ip, userAgent: req.headers?.['user-agent'] ?? '' });
  } catch (_) { /* never reaches the caller */ }
}
