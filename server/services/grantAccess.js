// What a person allows an MCP OAuth connection to do, chosen on the consent screen:
// which apps, how much, and for how long. Stored on the grant (migration 378) and
// enforced on every call: the scopes and apps through effectiveScopes()
// (mcpBlueprints.js), the two rules scopes cannot express through limitCallArgs()
// (mcpTools.js callTool) and limitListed() (tools/list).
//
// It only ever narrows: the client's own scopes, a blueprint, the person's MCP app
// scope and their role still apply on top.

import { getDb } from '../db.js';
import { ALL_SCOPES, SCOPE, expandScopes } from './mcpScopes.js';
import { SANDBOX_TOOLS, pushesToProduction } from './agentKey.js';

export const LEVELS = Object.freeze({
  read: {
    label: 'Look only',
    description: 'See deploys, logs and settings. Changes nothing and never sees secret values.',
    scopes: [SCOPE.READ, SCOPE.FEEDBACK, SCOPE.LAUNCHER],
  },
  sandbox: {
    label: 'Work in sandbox',
    description: 'Change code, settings and deploy, in sandbox only. Cannot touch production or manage people, and is not shown secret values.',
    scopes: [SCOPE.READ, SCOPE.FEEDBACK, SCOPE.DEPLOY_SANDBOX, SCOPE.APP_WRITE, SCOPE.LAUNCHER],
  },
  manage: {
    label: 'Work in sandbox and production',
    description: 'The same in production too, and promote a release. With all apps it can also create new ones. Cannot manage people or delete an app, and is not shown secret values.',
    scopes: [SCOPE.READ, SCOPE.FEEDBACK, SCOPE.DEPLOY, SCOPE.APP_WRITE, SCOPE.APP_CREATE, SCOPE.LAUNCHER],
  },
  full: {
    label: 'Everything you can do',
    description: 'Also secret values, files inside containers, who has access, and deleting apps.',
    scopes: ALL_SCOPES,
  },
});
export const LEVEL_IDS = Object.freeze(Object.keys(LEVELS));
export const DEFAULT_LEVEL = 'sandbox';
export const DEFAULT_DAYS = 30;

// Belong to no app, so a connection limited to some apps never holds them.
const NOT_PER_APP = [SCOPE.PLATFORM, SCOPE.APP_CREATE, SCOPE.CREW, SCOPE.GITHUB];

/** The scopes a grant's level and app limit leave. An unknown level leaves none. */
export function levelScopes(level, limited) {
  const out = level == null ? expandScopes([SCOPE.FULL]) : expandScopes(LEVELS[level]?.scopes || []);
  if (limited) for (const s of NOT_PER_APP) out.delete(s);
  return out;
}

/** Slugs the stored id list names now, or null when the grant is not limited to apps. Unreadable: none. */
export function grantSlugs(appIds, db = getDb()) {
  if (appIds == null) return null;
  let ids;
  try { ids = JSON.parse(appIds); } catch (_) { return []; }
  if (!Array.isArray(ids)) return [];
  const get = db.prepare('SELECT slug FROM apps WHERE id = ?');
  return ids.map((id) => get.get(id)?.slug).filter(Boolean);
}

/** The flags callTool and tools/list read, for both views of the caller. */
export const limitFlags = ({ appIds = null, level = null } = {}) => ({ apps: appIds != null, sandbox: level === 'sandbox' });
const limitOf = (user, key) => key?.grant_limit || user?.mcp_grant_limit || null;

const RECONNECT = 'To allow more, the person connects again and picks it on the approval screen';
const no = (what) => { throw new Error(`Forbidden: this connection ${what}. ${RECONNECT}`); };
const platformWide = (tool) => tool.requiredRole === 'admin' && !tool.inputSchema?.properties?.slug;

export function limitListed(user, tool, key = null) {
  const limit = limitOf(user, key);
  if (!limit) return true;
  return !(limit.apps && platformWide(tool)) && !(limit.sandbox && !SANDBOX_TOOLS.includes(tool.name));
}

/** The arguments a limited connection's call runs with (sandbox filled in), or a throw. */
export function limitCallArgs(user, tool, args, key = null) {
  const limit = limitOf(user, key);
  if (!limit) return args;
  if (limit.apps && platformWide(tool)) no('is limited to some apps, and this tool is about the whole server');
  if (!limit.sandbox) return args;
  if (!SANDBOX_TOOLS.includes(tool.name)) no(`is for sandbox work only, which does not include ${tool.name}`);
  const props = tool.inputSchema?.properties || {};
  const out = { ...(args || {}) };
  for (const stage of [out.stage, out.env]) if (stage != null && stage !== 'sandbox') no('is for sandbox only');
  const db = getDb();
  if (out.deployment_id != null && db.prepare('SELECT env FROM deployments WHERE id = ?').get(out.deployment_id)?.env !== 'sandbox') no('covers sandbox deployments only');
  if (out.stage == null && out.env == null && ('stage' in props || 'env' in props)) out.stage = 'sandbox';
  if (pushesToProduction(db, tool.name, out.slug)) no('cannot push with this tool, because this app sends every push straight to production');
  return out;
}

/** The refusal for an app outside the grant, naming what it does cover. */
export function outsideGrant(user, key, what, slugs) {
  if (!limitOf(user, key)?.apps) return null;
  return `Forbidden: ${what} is not one of the apps this connection was limited to (${slugs.slice(0, 10).join(', ') || 'none left'}). ${RECONNECT}`;
}

/** Read the consent screen's choice. `reachable` is the ids the person may pick from. Throws a plain Error on bad input. */
export function parseChoice(choice, { reachable, maxDays }) {
  const { apps, level, days } = choice || {};
  if (!LEVEL_IDS.includes(level)) throw new Error(`access.level must be one of ${LEVEL_IDS.join(', ')}`);
  if (!Number.isInteger(days) || days < 1 || days > maxDays) throw new Error(`access.days must be a whole number from 1 to ${maxDays}`);
  if (apps === 'all') return { appIds: null, level, maxDays: days };
  if (!Array.isArray(apps) || !apps.length) throw new Error("access.apps must be 'all' or a list of at least one app id");
  const ids = [...new Set(apps)];
  if (ids.some((id) => !reachable.includes(id))) throw new Error('access.apps names an app you cannot give access to');
  return { appIds: JSON.stringify(ids), level, maxDays: days };
}
