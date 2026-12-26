-- Guests: people from outside the company who may use one or more apps until a
-- date, and nothing else of AppCrane. A guest is a users row with kind 'guest'
-- (services/guests.js), role 'user', no password, no key and no SSO identity.
-- They sign in with an e-mailed code (services/guestSignin.js) into a session
-- of scope 'guest', which only forward_auth and the app sign-in handoff accept.

-- When a person's access to an app ends (services/accessEnds.js). For guests it
-- is required; for members it is optional. Owners never have one.
CREATE TABLE IF NOT EXISTS app_access_ends (
  app_id     INTEGER NOT NULL REFERENCES apps(id) ON DELETE CASCADE,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  ends_at    TEXT NOT NULL,
  set_by     INTEGER REFERENCES users(id) ON DELETE SET NULL,
  set_at     TEXT NOT NULL DEFAULT (datetime('now')),
  warned_at  TEXT,
  PRIMARY KEY (app_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_app_access_ends_at ON app_access_ends(ends_at);

CREATE TABLE IF NOT EXISTS guest_signin_codes (
  id           INTEGER PRIMARY KEY,
  user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash    TEXT NOT NULL,
  -- sha256 of the cookie of the browser that asked: a code works nowhere else.
  browser_hash TEXT NOT NULL,
  attempts     INTEGER NOT NULL DEFAULT 0,
  expires_at   TEXT NOT NULL,
  used_at      TEXT,
  created_at   TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_guest_signin_codes_user ON guest_signin_codes(user_id, created_at);

-- An end date lives and dies with the role it belongs to.
CREATE TRIGGER IF NOT EXISTS trg_access_ends_role_delete
AFTER DELETE ON app_user_roles
BEGIN
  DELETE FROM app_access_ends WHERE app_id = OLD.app_id AND user_id = OLD.user_id;
END;

CREATE TRIGGER IF NOT EXISTS trg_access_ends_role_owner
AFTER UPDATE OF app_role ON app_user_roles
WHEN NEW.app_role = 'owner'
BEGIN
  DELETE FROM app_access_ends WHERE app_id = NEW.app_id AND user_id = NEW.user_id;
END;

-- A guest who can open nothing any more is signed out in the same statement.
-- Rows on previews are mirrors (migration 356) and do not count.
CREATE TRIGGER IF NOT EXISTS trg_guest_last_access
AFTER DELETE ON app_user_roles
WHEN (SELECT kind FROM users WHERE id = OLD.user_id) = 'guest'
 AND NOT EXISTS (SELECT 1 FROM app_user_roles r WHERE r.user_id = OLD.user_id
                 AND r.app_id NOT IN (SELECT app_id FROM app_previews))
BEGIN
  DELETE FROM identity_sessions WHERE user_id = OLD.user_id;
  DELETE FROM guest_signin_codes WHERE user_id = OLD.user_id;
END;

-- What a guest can never be, whatever code path tries it.
CREATE TRIGGER IF NOT EXISTS trg_guest_role_insert
BEFORE INSERT ON app_user_roles
WHEN NEW.app_role NOT IN ('user', 'none') AND (SELECT kind FROM users WHERE id = NEW.user_id) = 'guest'
BEGIN SELECT RAISE(ABORT, 'A guest can only be a user of an app'); END;

CREATE TRIGGER IF NOT EXISTS trg_guest_role_update
BEFORE UPDATE OF app_role ON app_user_roles
WHEN NEW.app_role NOT IN ('user', 'none') AND (SELECT kind FROM users WHERE id = NEW.user_id) = 'guest'
BEGIN SELECT RAISE(ABORT, 'A guest can only be a user of an app'); END;

CREATE TRIGGER IF NOT EXISTS trg_guest_user_update
BEFORE UPDATE ON users
WHEN NEW.kind = 'guest' AND (NEW.role != 'user' OR NEW.api_key_hash IS NOT NULL OR NEW.password_hash IS NOT NULL
  OR NEW.sso_sub IS NOT NULL OR NEW.saml_name_id IS NOT NULL OR NEW.scim_external_id IS NOT NULL)
BEGIN SELECT RAISE(ABORT, 'A guest signs in only with an e-mailed code'); END;

CREATE TRIGGER IF NOT EXISTS trg_guest_session_insert
BEFORE INSERT ON identity_sessions
WHEN NEW.scope NOT IN ('guest', 'app') AND (SELECT kind FROM users WHERE id = NEW.user_id) = 'guest'
BEGIN SELECT RAISE(ABORT, 'A guest cannot have an AppCrane session'); END;

CREATE TRIGGER IF NOT EXISTS trg_guest_app_key_insert
BEFORE INSERT ON user_app_keys
WHEN (SELECT kind FROM users WHERE id = NEW.user_id) = 'guest'
BEGIN SELECT RAISE(ABORT, 'A guest cannot have a key'); END;

CREATE UNIQUE INDEX IF NOT EXISTS idx_email_queue_access_end
  ON email_queue(idempotency_key) WHERE source = 'access-end' AND idempotency_key IS NOT NULL;
