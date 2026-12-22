/**
 * Configurable RBAC for the per-app role tiers (user / admin / owner).
 *
 * A platform admin (users.role = 'platform_admin') always has every
 * permission — a hardcoded escape hatch so an admin can never lock themselves
 * out by tweaking the matrix. (The global 'admin' tier that used to share this
 * bypass was retired in migration 105; the matrix's 'admin' column is the
 * per-app admin tier.)
 *
 * The matrix in role_permissions only governs a handful of "high-stakes"
 * operations (production deploys, marking requests shipped, etc.) where
 * orgs differ on who should be allowed. Most authz in AppCrane stays
 * hardcoded via requireAdmin / requireAppAccess / requireAppUser.
 *
 * Permission names are atomic strings — code refers to them as constants.
 * Adding a new configurable permission requires (a) adding the string here
 * via PERMISSIONS, (b) seeding defaults in a migration, (c) calling
 * userHasAppPermission() at the authz site.
 */

import { getDb } from '../db.js';

/** Currently-configurable permissions. Used by the Settings UI to render
 *  the matrix and by routes to check authz. Add new entries here when
 *  introducing new configurable gates. */
export const PERMISSIONS = [
  {
    key: 'platform.create_app',
    label: 'Create apps',
    description: 'Onboard a brand-new app (dashboard "+ Add Application" button and the appcrane_create_app / appcrane_create_managed_app MCP tools).',
    // Platform-scoped: there is no app yet, so the per-app owner/admin tiers
    // don't apply. Only the global `user` tier is meaningful — global admins
    // always have it. The Settings matrix greys the per-app columns.
    scope: 'platform',
  },
  {
    key: 'deploy.production',
    label: 'Deploy to production',
    description: 'Trigger a production deploy or promote sandbox → prod for this app.',
  },
  {
    key: 'request.ship',
    label: 'Mark request shipped',
    description: 'Move a request from in_progress to shipped — the "I wrote this code, it\'s done" gate.',
  },
  {
    key: 'env.write.production',
    label: 'Write production env vars',
    description: 'Set or delete environment variables on the production environment of this app. Only the app owner and platform admins can hold this: secrets are closed to every other role.',
  },
  {
    key: 'code.modify_repo_settings',
    label: 'Modify repo settings',
    description: 'Change the app\'s GitHub URL, branch, or repo-related fields.',
  },
  {
    key: 'app.delete',
    label: 'Delete the app',
    description: 'Permanently delete this app from AppCrane. Irreversible.',
  },
  {
    key: 'request.view_app',
    label: 'View app requests',
    description: 'See the enhancement/bug requests filed against this app on the Requests page (and the sidebar badge). Owners can always see their own app\'s requests; flip this on for Admin or User to widen the triage view.',
  },
  {
    key: 'app.logs.view',
    label: 'View runtime logs',
    description: 'Read the container logs for this app\'s environments. Runtime logs routinely contain bearer tokens, e-mail addresses and full request paths, so this is deliberately narrower than app membership (default: Owner only).',
  },
  {
    key: 'app.audit.view',
    label: 'View the audit trail',
    description: 'Read the audit log for this app — who deployed, who changed env vars, who was granted access. Also scopes what this person sees on the platform-wide audit page.',
  },
];

const PERMISSION_KEYS = new Set(PERMISSIONS.map(p => p.key));
// Platform-scoped permissions are checked against the caller's GLOBAL role
// (users.role) rather than a per-app role, because the action isn't tied to
// an existing app. Checked via userHasPlatformPermission(), not
// userHasAppPermission().
const PLATFORM_PERMISSION_KEYS = new Set(
  PERMISSIONS.filter(p => p.scope === 'platform').map(p => p.key)
);
// Per-app role tiers shown in the matrix. 'platform_admin' is technically a
// global role on users.role, but it's surfaced here so the operator can
// configure what platform admins are allowed to do per-permission, same
// UI/storage as the per-app tiers.
const VALID_ROLES = ['user', 'admin', 'owner', 'platform_admin'];

/**
 * Resolve the caller's role on a specific app:
 *   'owner' | 'admin' | 'user' | null  (null = no per-app assignment)
 *
 * AppCrane global admins are NOT mapped to a per-app role — callers handle
 * that case separately (they bypass the matrix entirely).
 */
export function roleForUserOnApp(user, app) {
  if (!user || !app) return null;
  // View as role: the previewed role on the previewed app. middleware/auth.js
  // only sets view_as after checking it is below the caller's real role.
  if (user.view_as && user.view_as.app_id === app.id) {
    return user.view_as.role === 'none' ? null : user.view_as.role;
  }
  const db = getDb();
  const row = db.prepare(
    'SELECT app_role FROM app_user_roles WHERE app_id = ? AND user_id = ?'
  ).get(app.id, user.id);
  if (row?.app_role === 'owner' || row?.app_role === 'admin') return row.app_role;
  // Plain assignment (no role) → 'user'
  const assigned = db.prepare(
    'SELECT 1 FROM app_users WHERE app_id = ? AND user_id = ?'
  ).get(app.id, user.id);
  return assigned ? 'user' : null;
}

/**
 * Check whether `user` has `permission` on `app`. AppCrane global admin
 * always returns true. Otherwise looks up the user's per-app role and
 * checks the matrix. Returns false if no per-app role.
 *
 * Throws if `permission` isn't a known key — better to fail loudly than
 * to silently allow because of a typo.
 */
export function userHasAppPermission(user, app, permission) {
  if (!PERMISSION_KEYS.has(permission)) {
    throw new Error(`Unknown permission: ${permission}`);
  }
  if (!user) return false;
  if (user.role === 'platform_admin') return true;

  const role = roleForUserOnApp(user, app);
  if (!role) return false;

  const db = getDb();
  const row = db.prepare(
    'SELECT granted FROM role_permissions WHERE permission = ? AND role = ?'
  ).get(permission, role);
  return row?.granted === 1;
}

/**
 * Check whether `user` holds a platform-scoped permission (e.g. creating an
 * app, where no app exists yet to carry a per-app role). AppCrane global
 * admins always return true. Otherwise the caller's GLOBAL role
 * (users.role — 'user' for plain users) is looked up against the matrix.
 *
 * Throws if `permission` isn't a known platform permission key.
 */
export function userHasPlatformPermission(user, permission) {
  if (!PLATFORM_PERMISSION_KEYS.has(permission)) {
    throw new Error(`Unknown platform permission: ${permission}`);
  }
  if (!user) return false;
  if (user.role === 'platform_admin') return true;

  const db = getDb();
  const row = db.prepare(
    'SELECT granted FROM role_permissions WHERE permission = ? AND role = ?'
  ).get(permission, user.role);
  return row?.granted === 1;
}

/**
 * Return the entire matrix as { permission: { user, admin, owner, platform_admin } }
 * for the Settings UI to render. All cells default to 0 if the row is
 * missing in role_permissions.
 */
export function getMatrix() {
  const db = getDb();
  const rows = db.prepare('SELECT permission, role, granted FROM role_permissions').all();
  const matrix = {};
  for (const p of PERMISSIONS) {
    matrix[p.key] = Object.fromEntries(VALID_ROLES.map(r => [r, 0]));
  }
  for (const r of rows) {
    if (matrix[r.permission] && VALID_ROLES.includes(r.role)) {
      matrix[r.permission][r.role] = r.granted ? 1 : 0;
    }
  }
  return matrix;
}

// Granted to these roles at most, whatever a matrix save says.
const OWNER_AT_MOST = ['owner', 'platform_admin'];
const MAX_ROLES = {
  'env.write.production': OWNER_AT_MOST,
  'code.modify_repo_settings': OWNER_AT_MOST,
  'app.delete': OWNER_AT_MOST,
  'app.logs.view': OWNER_AT_MOST,
};

/**
 * Bulk-set grants. Body shape: { permission: { user, admin, owner } }.
 * Skips unknown permissions. Used by the Settings UI on save.
 */
export function setMatrix(matrix) {
  const db = getDb();
  const upsert = db.prepare(`
    INSERT INTO role_permissions (permission, role, granted) VALUES (?, ?, ?)
    ON CONFLICT(permission, role) DO UPDATE SET granted = excluded.granted
  `);
  db.transaction(() => {
    for (const [permission, byRole] of Object.entries(matrix)) {
      if (!PERMISSION_KEYS.has(permission)) continue;
      for (const role of VALID_ROLES) {
        const v = byRole[role] && (MAX_ROLES[permission]?.includes(role) ?? true) ? 1 : 0;
        upsert.run(permission, role, v);
      }
    }
  })();
}

/** Restore the seeded defaults for one or more permissions. */
export function resetToDefaults(permissionKeys = null) {
  const DEFAULTS = {
    'platform.create_app':       { user: 0, admin: 1, owner: 1, platform_admin: 1 },
    'deploy.production':         { user: 0, admin: 1, owner: 1, platform_admin: 1 },
    'request.ship':              { user: 0, admin: 0, owner: 1, platform_admin: 1 },
    'env.write.production':      { user: 0, admin: 0, owner: 1, platform_admin: 1 },
    'code.modify_repo_settings': { user: 0, admin: 0, owner: 1, platform_admin: 1 },
    'app.delete':                { user: 0, admin: 0, owner: 1, platform_admin: 1 },
    'request.view_app':          { user: 0, admin: 0, owner: 1, platform_admin: 1 },
    'app.logs.view':             { user: 0, admin: 0, owner: 1, platform_admin: 1 },
    'app.audit.view':            { user: 0, admin: 1, owner: 1, platform_admin: 1 },
  };
  const subset = {};
  const keys = permissionKeys || Object.keys(DEFAULTS);
  for (const k of keys) {
    if (DEFAULTS[k]) subset[k] = DEFAULTS[k];
  }
  setMatrix(subset);
}

/**
 * An app's secrets, both environments, their names included: the owner's and
 * platform admins' alone. Sandbox is no exception, since it often holds the
 * same keys as production. Not configurable from the role matrix.
 */
export const SECRETS_REFUSAL = "This app's secrets are open only to the app owner and platform admins.";
export function canAccessAppSecrets(user, app) {
  return isAppOwnerOrPlatformAdmin(user, app);
}

/**
 * The app's owner, or a platform admin — and nobody else: not a global
 * 'admin', not an app-level admin. For the operations the operator reserved
 * after the 2026-10-06 security audit (M2, M5): destroying or replacing
 * production state, and reading unredacted runtime logs.
 */
export function isAppOwnerOrPlatformAdmin(user, app) {
  if (!user || !app) return false;
  if (user.role === 'platform_admin') return true;
  return roleForUserOnApp(user, app) === 'owner';
}

/**
 * The app's owner, an app admin (app_user_roles 'admin'), or a platform admin.
 * For per-app settings the people who build and release the app may change but
 * plain members and viewers may not — "Separate sandbox database" (107) first.
 * Deliberately not a matrix permission: the operator fixed this set, and a
 * matrix key would let it be widened from the settings page.
 */
export function isAppOwnerAdminOrPlatformAdmin(user, app) {
  if (!user || !app) return false;
  if (user.role === 'platform_admin') return true;
  const role = roleForUserOnApp(user, app);
  return role === 'owner' || role === 'admin'; // role:platform-admin-skipped (per-app role from roleForUserOnApp)
}
