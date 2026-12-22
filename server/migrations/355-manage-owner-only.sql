-- The Manage page is the app owner's and platform admins' alone, so these
-- permissions stop at the owner (MAX_ROLES in services/permissions.js). A grant
-- a platform admin once gave the app admin or user tier is cleared, so the role
-- matrix shows what is enforced.
UPDATE role_permissions SET granted = 0
 WHERE permission IN ('code.modify_repo_settings', 'app.delete', 'app.logs.view')
   AND role IN ('user', 'admin');
