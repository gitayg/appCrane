-- Secrets are open only to the app owner and platform admins, in both
-- environments. The routes and tools enforce it; this keeps the role matrix
-- from showing a grant that no longer does anything.
UPDATE role_permissions SET granted = 0
WHERE permission = 'env.write.production' AND role IN ('user', 'admin');
