// What the short-lived key of an agent session may do (issued by agentAccess.js).
//
// The agent has a shell and can send the key anywhere, so the limits are here and in
// middleware/auth.js, never in the text the agent is given:
//   - one app: requireAuth sets the MCP app scope to exactly that slug, and on /git
//     opens exactly that repository;
//   - sandbox only: a call that names production, or a production deployment, is refused;
//   - only the tools below: no secret values, no members, no settings, no database
//     queries, no promote, no delete, no other app;
//   - POST /api/mcp and the app's own /git repository, nothing else on the API.
// The person's role is checked again on every call, so losing the app ends it too.

import { getDb } from '../db.js';
import { SCOPE, expandScopes } from './mcpScopes.js';
import { isMcpOauthOnly } from './apiKeyExpiry.js';

export const AGENT_ACCESS_SETTING = 'agent_access';

/** On unless a platform admin turned it off. Never chosen and MCP is "OAuth only": off, because these are keys. */
export function agentAccessOn(db = getDb()) {
  const v = db.prepare('SELECT value FROM settings WHERE key = ?').get(AGENT_ACCESS_SETTING)?.value;
  return v ? v === 'on' : !isMcpOauthOnly(db);
}

export const AGENT_SCOPES = Object.freeze([SCOPE.READ, SCOPE.FEEDBACK, SCOPE.DEPLOY_SANDBOX, SCOPE.APP_WRITE]);

const PUSH_TOOLS = new Set([
  'appcrane_push_to_managed_app', 'appcrane_managed_push_chunk', 'appcrane_managed_assemble', 'appcrane_managed_patch',
]);

export const AGENT_TOOLS = Object.freeze([
  'appcrane_get_app', 'appcrane_get_guide', 'appcrane_get_app_context', 'appcrane_get_health', 'appcrane_get_logs',
  'appcrane_get_deploy_log', 'appcrane_wait_deploy', 'appcrane_list_releases', 'appcrane_list_app_releases',
  'appcrane_get_secret', 'appcrane_list_settings', 'appcrane_list_databases', 'appcrane_get_app_scan', 'appcrane_ls',
  'appcrane_list_requests', 'appcrane_list_comments', 'appcrane_reply_comment', 'appcrane_list_app_errors',
  'appcrane_list_cron', 'appcrane_run_cron_now', 'appcrane_list_workers', 'appcrane_restart_worker',
  'appcrane_list_previews', 'appcrane_create_preview', 'appcrane_delete_preview',
  'appcrane_deploy', 'appcrane_rollback', 'appcrane_deploy_artifact', 'appcrane_push_staged_file', 'appcrane_stage_upload_url',
  'appcrane_set_secret', 'appcrane_submit_feedback', ...PUSH_TOOLS,
]);

/** What a connection limited to sandbox work may call (grantAccess.js): the agent's tools, for several apps. */
export const SANDBOX_TOOLS = Object.freeze([...AGENT_TOOLS, 'appcrane_list_apps']);

/** A push with this tool reaches production by itself on an app that deploys every push there. */
export function pushesToProduction(db, toolName, slug) {
  return PUSH_TOOLS.has(toolName) && !!db.prepare('SELECT 1 FROM webhook_configs w JOIN apps a ON a.id = w.app_id WHERE a.slug = ? AND w.auto_deploy_prod = 1').get(slug ?? null);
}

export const agentOf = (user, key = null) => key?.agent || user?.agent_access || null;

/** Paths an agent key opens. `path` is the full request path. */
export function agentPathAllowed(method, path, slug) {
  if (method === 'POST' && /^\/api\/mcp\/?$/.test(path)) return true;
  const git = /^\/git\/([a-z0-9][a-z0-9-]*)\.git\/(info\/refs|git-upload-pack|git-receive-pack)$/.exec(path);
  return !!git && git[1] === slug;
}

export const agentScopes = () => ({ scopes: expandScopes(AGENT_SCOPES), apps: null, blueprint: null });

const no = (what) => { throw new Error(`Forbidden: this agent access ${what}`); };

/**
 * The arguments an agent key's call runs with, or a throw. Fills in its app and
 * the sandbox stage where the call left them out. A no-op for every other caller.
 */
export function agentCallArgs(user, tool, args, key = null) {
  const agent = agentOf(user, key);
  if (!agent) return args;
  if (!AGENT_TOOLS.includes(tool.name)) no(`does not include ${tool.name}. It covers the sandbox of '${agent.slug}'. The person does the rest in AppCrane`);
  const props = tool.inputSchema?.properties || {};
  const out = { ...(args || {}) };
  for (const stage of [out.stage, out.env]) {
    if (stage != null && stage !== 'sandbox') no(`is for sandbox only. The person promotes to production in AppCrane`);
  }
  const db = getDb();
  if (out.deployment_id != null) {
    const d = db.prepare('SELECT app_id, env FROM deployments WHERE id = ?').get(out.deployment_id);
    if (!d || d.app_id !== agent.appId || d.env !== 'sandbox') no('covers sandbox deployments of its own app only');
  }
  if (out.slug == null && 'slug' in props) out.slug = agent.slug;
  if (out.stage == null && out.env == null && ('stage' in props || 'env' in props)) out.stage = 'sandbox';
  if (tool.name === 'appcrane_get_guide' && out.topic == null) out.topic = 'operations'; // the default is about creating apps
  if (out.acknowledge_data_loss) no('cannot accept data loss. Tell the person what would be lost; they can deploy it from AppCrane');
  if (pushesToProduction(db, tool.name, agent.slug)) {
    no('cannot push with this tool, because this app sends every push straight to production. Push with git instead, then deploy to sandbox');
  }
  return out;
}
