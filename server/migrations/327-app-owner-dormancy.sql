-- Dormant owners. An app is dormant when it has active owners but none of them
-- has acted on it for owner_dormant_after_days days (default 90). The rule and
-- the definition of owner activity live in services/ownership/state.js and
-- activity.js; services/ownership/dormancy.js records each dormant spell here
-- once, audits it, e-mails platform admins once, and resolves the row when an
-- owner acts again, a new owner arrives, the app loses its last owner or is
-- deleted.
--
-- No foreign key to apps on purpose, as app_owner_orphans (migration 176).

CREATE TABLE IF NOT EXISTS app_owner_dormancy (
  id                 INTEGER PRIMARY KEY,
  app_id             INTEGER NOT NULL,
  dormant_since      TEXT NOT NULL DEFAULT (datetime('now')),
  last_activity_at   TEXT,
  dormant_after_days INTEGER NOT NULL,
  notified_at        TEXT,
  notify_note        TEXT,
  resolved_at        TEXT,
  resolution         TEXT
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_app_owner_dormancy_open
  ON app_owner_dormancy(app_id) WHERE resolved_at IS NULL;

-- An owner's last activity on an app is MAX(created_at) over that app's audit
-- rows by that user; without this index every report and sweep scans each
-- app's whole audit history (2 s for a million rows, measured).
CREATE INDEX IF NOT EXISTS idx_audit_log_app_user ON audit_log(app_id, user_id, created_at);

-- Apps already dormant when this ships (at the default 90 days) are recorded,
-- not mailed: one e-mail per such app to every platform admin on upgrade would
-- be a flood. They show on the ownership report. The expression is the same
-- definition as activity.js + state.js (test/ownership-dormancy.test.js holds
-- the two together).
INSERT INTO app_owner_dormancy (app_id, last_activity_at, dormant_after_days, notified_at, notify_note)
  SELECT x.app_id, CASE WHEN x.last_jd IS NULL THEN NULL ELSE datetime(x.last_jd) END, 90, datetime('now'),
         'not mailed: dormant before dormant-owner tracking existed'
    FROM (
      SELECT a.id AS app_id, julianday(a.created_at) AS created_jd,
             (SELECT MAX(v) FROM (
                SELECT MAX(julianday(l.created_at)) AS v FROM audit_log l
                  JOIN app_user_roles r ON r.app_id = l.app_id AND r.user_id = l.user_id AND r.app_role = 'owner'
                  JOIN users u ON u.id = r.user_id AND u.active = 1
                 WHERE l.app_id = a.id
                UNION ALL
                SELECT MAX(julianday(d.started_at)) FROM deployments d
                  JOIN app_user_roles r ON r.app_id = d.app_id AND r.user_id = d.deployed_by AND r.app_role = 'owner'
                  JOIN users u ON u.id = r.user_id AND u.active = 1
                 WHERE d.app_id = a.id
                UNION ALL
                SELECT MAX(julianday(c.created_at)) FROM app_access_changes c
                  JOIN app_user_roles r ON r.app_id = c.app_id AND r.user_id = c.user_id AND r.app_role = 'owner'
                  JOIN users u ON u.id = r.user_id AND u.active = 1
                 WHERE c.app_id = a.id AND c.new_role = 'owner'
             )) AS last_jd
        FROM apps a
       WHERE EXISTS (SELECT 1 FROM app_user_roles r JOIN users u ON u.id = r.user_id
                      WHERE r.app_id = a.id AND r.app_role = 'owner' AND u.active = 1)
    ) x
   WHERE julianday('now') - MAX(COALESCE(x.last_jd, x.created_jd, 0), COALESCE(x.created_jd, 0)) >= 90;
