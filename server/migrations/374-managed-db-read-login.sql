-- A read-only login per managed database (services/managedDbRead.js).
-- ro_user NULL: never asked for. ro_user set and ro_password_enc NULL: turned
-- off; the role stays, unable to log in, because a dump taken while it existed
-- names it in its GRANTs and would not restore without it.
ALTER TABLE managed_databases ADD COLUMN ro_user TEXT;
ALTER TABLE managed_databases ADD COLUMN ro_password_enc TEXT;
ALTER TABLE managed_databases ADD COLUMN ro_created_by INTEGER;
ALTER TABLE managed_databases ADD COLUMN ro_created_at TEXT;
