// Owner activity: when an owner of an app last did something to THAT app.
//
// The definition, per (app, owner), is the latest of:
//   audit   - an audit_log row with user_id = the owner and app_id = the app.
//             Every REST write on the app (auditMiddleware), every MCP tool
//             call naming the app (mcpTools.js auditMcpCall, reads included)
//             and every action an agent takes for the owner land here with
//             the owner's user_id: MCP keys, OAuth tokens, coder session keys
//             and Crew agents all act AS their person (actor_kind 'agent'),
//             so an agent acting for the owner counts as the owner.
//   deploy  - a deployments row with deployed_by = the owner on the app
//             (any environment, any outcome). AppCrane's own deploys
//             (auto-patch, webhooks, container recovery) have deployed_by NULL.
//   granted - the owner role being given to them on the app
//             (app_access_changes, new_role 'owner', written by a trigger on
//             app_user_roles since migration 171): a new owner is active.
//
// NOT counted: signing in to AppCrane, using a session or API key without
// touching the app, and reading the app's dashboard pages over REST (GETs are
// not audited). A person who signs in daily but never acts on the app is a
// dormant owner of it. Their last sign-in is reported next to it
// (last_sign_in_at) so a platform admin can tell the two apart.
//
// A users row of kind 'agent' (the "+ New App Agent" identity) records no
// person it acts for, so its activity counts only for itself.

const JD_UNIX_EPOCH = 2440587.5;
const DAY_MS = 86_400_000;

export const jdToMs = (jd) => (jd == null ? null : Math.round((jd - JD_UNIX_EPOCH) * DAY_MS));
export const msToIso = (ms) => (ms == null ? null : new Date(ms).toISOString());
export const sqlTime = (date) => date.toISOString().slice(0, 19).replace('T', ' ');

/**
 * Every owner row (active or not) with its activity, one query. Returns
 * Map<appId, Array<owner>> where owner carries the per-source timestamps (ms)
 * and last_activity_ms / last_activity_source.
 */
export function ownerActivity(db) {
  const rows = db.prepare(`
    SELECT r.app_id, u.id, u.name, u.email, u.kind, u.active,
           julianday(u.last_login_at) AS sign_in_jd,
           (SELECT MAX(julianday(l.created_at)) FROM audit_log l
             WHERE l.app_id = r.app_id AND l.user_id = r.user_id) AS audit_jd,
           (SELECT MAX(julianday(d.started_at)) FROM deployments d
             WHERE d.app_id = r.app_id AND d.deployed_by = r.user_id) AS deploy_jd,
           (SELECT MAX(julianday(c.created_at)) FROM app_access_changes c
             WHERE c.app_id = r.app_id AND c.user_id = r.user_id AND c.new_role = 'owner') AS granted_jd
      FROM app_user_roles r JOIN users u ON u.id = r.user_id
     WHERE r.app_role = 'owner'
     ORDER BY r.app_id, u.id`).all();
  const byApp = new Map();
  for (const r of rows) {
    const sources = { audit: jdToMs(r.audit_jd), deploy: jdToMs(r.deploy_jd), granted: jdToMs(r.granted_jd) };
    let last = null;
    let source = null;
    for (const [k, v] of Object.entries(sources)) {
      if (v != null && (last == null || v > last)) { last = v; source = k; }
    }
    const owner = {
      id: r.id, name: r.name, email: r.email, kind: r.kind, active: r.active === 1,
      sign_in_ms: jdToMs(r.sign_in_jd), last_activity_ms: last, last_activity_source: source,
    };
    if (!byApp.has(r.app_id)) byApp.set(r.app_id, []);
    byApp.get(r.app_id).push(owner);
  }
  return byApp;
}
