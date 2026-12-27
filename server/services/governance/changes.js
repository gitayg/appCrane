// Who changed what in production, over the window.
//
// Two sources, each used for what it alone records:
//   deployments  every production release (deploy, promote, rollback),
//                whatever started it: a person, an MCP agent, deploy-on-push
//                or auto-patch. Kind is read from the log's first line, the
//                same markers releaseLog.js reads (deployer.js writes them).
//   audit_log    the production changes that are not releases: production
//                env vars, env files and secrets, promotion requests and their
//                approvals, the dual-approval switch, intake decisions (they
//                open or close production), and auto-patch decisions.
// The REST and MCP audit rows for deploy / promote / rollback are not listed:
// they describe the same release as its deployments row, which also covers
// the releases that have no audit row (deploy-on-push, auto-patch).
//
// A platform admin reads every audit row (routes/logs.js), so no row is
// filtered out here; this section is served to platform admins only.

import { isoOf, toSql } from './time.js';

export const LIST_LIMIT = 200;

export const CATEGORIES = Object.freeze([
  { key: 'deploy', label: 'Deploys' },
  { key: 'promote', label: 'Promotions' },
  { key: 'rollback', label: 'Rollbacks' },
  { key: 'config', label: 'Production settings and secrets' },
  { key: 'approval', label: 'Approvals' },
  { key: 'dual_approval', label: 'Dual approval switched' },
  { key: 'auto_patch', label: 'Auto-patch decisions' },
]);

const RELEASE_KIND_SQL = `CASE
  WHEN COALESCE(d.log, '') LIKE 'Rollback to deployment #%' THEN 'rollback'
  WHEN COALESCE(d.log, '') LIKE 'Promote from sandbox #%' OR COALESCE(d.log, '') LIKE 'Promoted from sandbox %' THEN 'promote'
  ELSE 'deploy' END`;

// json_extract raises on text that is not JSON, and a few legacy rows are
// plain text; CASE evaluates the extract only for valid JSON.
const jx = (path) => `(CASE WHEN json_valid(al.detail) THEN json_extract(al.detail, '${path}') END)`;

const MCP_SECRET = ['mcp.appcrane_set_secret', 'mcp.appcrane_set_env', 'mcp.appcrane_delete_secret'];
const AUDIT_CATEGORY_SQL = `CASE
  WHEN al.action IN ('production_approval.enabled', 'production_approval.disabled') THEN 'dual_approval'
  WHEN al.action LIKE 'change.%' THEN 'auto_patch'
  WHEN al.action LIKE 'promotion\\_request.%' ESCAPE '\\' OR al.action IN ('app-intake-approve', 'app-intake-reject') THEN 'approval'
  ELSE 'config' END`;
const AUDIT_WHERE_SQL = `al.created_at >= ? AND al.created_at <= ? AND (
     al.action IN ('production_approval.enabled', 'production_approval.disabled',
                   'change.auto_approved', 'change.auto_patch_awaiting_approval', 'change.auto_patch_fallback',
                   'app-intake-approve', 'app-intake-reject')
  OR al.action LIKE 'promotion\\_request.%' ESCAPE '\\'
  OR (al.action IN ('env-set', 'env-delete') AND ${jx('$.params.env')} = 'production')
  OR (al.action IN ('env_file.replace', 'env_file.delete') AND ${jx('$.env')} = 'production')
  OR (al.action IN (${MCP_SECRET.map((a) => `'${a}'`).join(', ')}) AND ${jx('$.args.env')} = 'production' AND ${jx('$.ok')} = 1)
)`;

const RELEASE_WHERE_SQL = "d.env = 'production' AND d.started_at >= ? AND d.started_at <= ?";

function parse(detail) {
  if (detail == null) return null;
  try { return JSON.parse(detail); } catch { return null; }
}

const OUTCOME = { live: 'live', failed: 'failed', rolled_back: 'replaced', pending: 'in progress', building: 'in progress', deploying: 'in progress' };

function releaseRow(r) {
  const version = r.version && r.version !== 'unknown' ? `v${r.version}` : `release #${r.id}`;
  const action = r.kind === 'rollback' ? `Rolled back to an earlier release (${version})`
    : r.kind === 'promote' ? `Promoted ${version} from sandbox` : `Deployed ${version}`;
  return {
    time: isoOf(r.started_at), source: 'release', source_id: r.id, category: r.kind,
    app: { slug: r.slug, name: r.name }, action,
    actor: r.deployed_by == null ? null : { name: r.user_name, kind: r.user_kind || null },
    outcome: OUTCOME[r.status] || r.status,
    detail: r.commit_hash ? `commit ${String(r.commit_hash).slice(0, 12)}` : null,
  };
}

function auditAction(action, d) {
  const key = d?.params?.key || d?.args?.key || null;
  switch (action) {
    case 'env-set': return 'Changed production environment variables';
    case 'env-delete': return `Deleted production variable${key ? ` ${key}` : ''}`;
    case 'env_file.replace': return `Replaced production env file${d?.path ? ` ${d.path}` : ''}`;
    case 'env_file.delete': return `Deleted production env file${d?.path ? ` ${d.path}` : ''}`;
    case 'mcp.appcrane_set_secret':
    case 'mcp.appcrane_set_env': return `Set production secret${key ? ` ${key}` : ''} (MCP)`;
    case 'mcp.appcrane_delete_secret': return `Deleted production secret${key ? ` ${key}` : ''} (MCP)`;
    case 'production_approval.enabled': return 'Turned dual approval for production on';
    case 'production_approval.disabled': return 'Turned dual approval for production off';
    case 'app-intake-approve': return 'Approved the app intake';
    case 'app-intake-reject': return 'Rejected the app intake';
    case 'change.auto_approved': return `Auto-patch shipped ${d?.package || 'a fix'}${d?.to_version ? ` ${d.to_version}` : ''}${d?.outcome ? ` (${d.outcome})` : ''}`;
    case 'change.auto_patch_awaiting_approval': return `Auto-patch waiting for production approval: ${d?.package || 'a fix'}`;
    case 'change.auto_patch_fallback': return `Auto-patch handed back to a person: ${d?.package || 'a fix'}`;
    default: {
      const m = /^promotion_request\.(.+)$/.exec(action);
      if (m) return `Promotion request ${d?.request_id ? `#${d.request_id} ` : ''}${m[1].replace(/_/g, ' ')}`;
      return action;
    }
  }
}

function auditRow(r) {
  const d = parse(r.detail);
  const system = r.user_id == null;
  return {
    time: isoOf(r.created_at), source: 'audit', source_id: r.id, category: r.category,
    app: r.slug ? { slug: r.slug, name: r.app_name } : null,
    action: auditAction(r.action, d), audit_action: r.action,
    actor: system ? null : { name: r.user_name, kind: r.actor_kind || r.user_kind || null },
    outcome: null,
    detail: d?.note || d?.comment || null,
  };
}

export function changesSection(db, { nowMs, sinceMs, limit = LIST_LIMIT }) {
  const since = toSql(sinceMs);
  const until = toSql(nowMs);
  const counts = Object.fromEntries(CATEGORIES.map((c) => [c.key, 0]));
  for (const r of db.prepare(`SELECT ${RELEASE_KIND_SQL} AS k, COUNT(*) AS n FROM deployments d WHERE ${RELEASE_WHERE_SQL} GROUP BY k`).all(since, until)) counts[r.k] += r.n;
  for (const r of db.prepare(`SELECT ${AUDIT_CATEGORY_SQL} AS k, COUNT(*) AS n FROM audit_log al WHERE ${AUDIT_WHERE_SQL} GROUP BY k`).all(since, until)) counts[r.k] += r.n;

  const releases = db.prepare(`
    SELECT d.id, d.started_at, d.status, d.version, d.commit_hash, d.deployed_by, ${RELEASE_KIND_SQL} AS kind,
           a.slug, a.name, u.name AS user_name, u.kind AS user_kind
      FROM deployments d JOIN apps a ON a.id = d.app_id LEFT JOIN users u ON u.id = d.deployed_by
     WHERE ${RELEASE_WHERE_SQL} ORDER BY d.started_at DESC, d.id DESC LIMIT ?`).all(since, until, limit).map(releaseRow);
  const audits = db.prepare(`
    SELECT al.id, al.created_at, al.action, al.detail, al.user_id, al.actor_kind, ${AUDIT_CATEGORY_SQL} AS category,
           u.name AS user_name, u.kind AS user_kind, a.slug, a.name AS app_name
      FROM audit_log al LEFT JOIN users u ON u.id = al.user_id LEFT JOIN apps a ON a.id = al.app_id
     WHERE ${AUDIT_WHERE_SQL} ORDER BY al.created_at DESC, al.id DESC LIMIT ?`).all(since, until, limit).map(auditRow);

  const rows = [...releases, ...audits]
    .sort((x, y) => (x.time < y.time ? 1 : x.time > y.time ? -1 : y.source_id - x.source_id))
    .slice(0, limit);
  const total = Object.values(counts).reduce((s, n) => s + n, 0);
  const people = new Set(rows.filter((r) => r.actor).map((r) => r.actor.name));
  return {
    total,
    shown: rows.length,
    truncated: total > rows.length,
    by_category: CATEGORIES.map((c) => ({ ...c, count: counts[c.key] })),
    shown_by_actor: {
      human: rows.filter((r) => r.actor && r.actor.kind !== 'agent').length,
      agent: rows.filter((r) => r.actor?.kind === 'agent').length,
      automatic: rows.filter((r) => !r.actor).length,
    },
    distinct_actors_shown: people.size,
    rows,
  };
}

export const CSV_COLUMNS = Object.freeze(['time', 'app', 'category', 'action', 'actor', 'actor_kind', 'outcome', 'detail', 'source', 'source_id']);

export function changesCsvRows(section) {
  return section.rows.map((r) => ({
    time: r.time, app: r.app?.slug ?? '', category: r.category, action: r.action,
    actor: r.actor ? r.actor.name : 'AppCrane (automatic)', actor_kind: r.actor ? r.actor.kind : 'system',
    outcome: r.outcome, detail: r.detail, source: r.source === 'release' ? 'deployments' : 'audit_log', source_id: r.source_id,
  }));
}
