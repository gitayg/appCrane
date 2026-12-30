// An app's Manage page, and everything behind it, is the app owner's and
// platform admins' alone: settings, secrets, deploy logs, the health check,
// members, databases, backups, metrics, release log. App admins and members
// keep what they need to use the app and to ship code to it, and that is the
// list below. It is an allow list on purpose: requireAppAccess, requireAppUser
// and callTool refuse everything not named here, so a new per-app route or tool
// starts closed. test/manage-owner-only.test.js holds both lists to the code.
import { isAppOwnerOrPlatformAdmin, SECRETS_REFUSAL } from './permissions.js';

export const MANAGE_REFUSAL = "This app's Manage page and settings, deploy logs and health check are open only to the app owner and platform admins.";

/** `METHOD path-after-the-slug`, route params written as ':'. */
export const MEMBER_ROUTES = new Set([
  // Using the app.
  'GET /',                                // the app row; apps.js leaves the manage parts out
  'PUT /favorite', 'DELETE /favorite',
  'GET /plain-settings',                  // only variables the owner marked "not a secret"
  'GET /whats-new', 'POST /whats-new/seen',
  'GET /notices',
  'GET /message',                         // the owner's message to the app's users
  'GET /about', 'GET /screenshots/:',      // the Launch page; copy and edit rights only for the owner
  'GET /live-version/:',                  // the version number only
  'POST /sleep/:/wake',
  // Shipping code to it. Each keeps its own check (deploy.production and so on).
  'POST /deploy/:', 'POST /deploy/upload',
  'GET /deploy/:/risk',
  'GET /deployments/:',                   // history without the log or the failure text
  'GET /production-approval',
  'GET /previews', 'POST /previews', 'POST /previews/:/redeploy', 'DELETE /previews/:', // its own page per branch; failure text is left out
  'GET /comments', 'POST /comments', 'POST /comments/:/replies', 'PATCH /comments/:', 'DELETE /comments/:', // delete checks the author
  'POST /promotion-requests/:/cancel',
  // accessDecision.js lets an app admin answer, as 'user' only; a member is refused there.
  'GET /access-requests/:', 'POST /access-requests/:/decide',
  // app.audit.view decides; secret names are masked (services/secretNames.js).
  'GET /audit',
]);

/** Tools on an app that an app admin or member may still call. */
export const MEMBER_TOOLS = new Set([
  'appcrane_get_app',                     // without health and config
  'appcrane_list_releases', 'appcrane_list_requests', 'appcrane_set_request_status', 'appcrane_submit_feedback',
  'appcrane_deploy', 'appcrane_wait_deploy', 'appcrane_deploy_artifact', 'appcrane_push_staged_file',
  'appcrane_stage_from_url', 'appcrane_stage_upload_url', 'appcrane_stage_chunk', 'appcrane_stage_assemble',
  'appcrane_push_to_managed_app', 'appcrane_managed_push_chunk', 'appcrane_managed_assemble',
  'appcrane_get_app_scan',                // what a developer needs to fix a dependency
  'appcrane_get_audit',
  'appcrane_list_previews', 'appcrane_create_preview', 'appcrane_delete_preview',
  'appcrane_list_comments', 'appcrane_reply_comment',
  'appcrane_list_access_requests',        // app admins and owners: only their own apps' requests
  'appcrane_list_settings',               // the same as GET /plain-settings
]);

/** The key MEMBER_ROUTES uses for the matched route, or null outside one. */
export function memberRouteKey(method, routePath) {
  const m = /^(?:\/apps)?\/:\w+(\/.*)?$/.exec(String(routePath || ''));
  if (!m) return null;
  return `${method === 'HEAD' ? 'GET' : method} ${(m[1] || '/').replace(/:\w+/g, ':')}`;
}

/**
 * Why `user` may not use this request's route on `app`, or null. Reads the
 * matched route's own pattern rather than the URL, so case, a trailing slash or
 * an encoded character cannot make a closed route look like an open one.
 */
export function manageRouteRefusal(req, app) {
  if (isAppOwnerOrPlatformAdmin(req.user, app)) return null;
  const key = memberRouteKey(req.method, req.route?.path);
  if (key && MEMBER_ROUTES.has(key)) return null;
  return / \/env\//.test(key || '') ? SECRETS_REFUSAL : MANAGE_REFUSAL;
}
