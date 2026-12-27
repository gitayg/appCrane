// Which tables of an app's Postgres database keep each person to their own rows
// (v2.210.0). Reads the catalog of the app's own database only: table and column
// names and the rules on them, never a row. The rules themselves are the app's: its
// migrations make them with ownRowsSql() from packages/tenant.

import { AppError } from '../utils/errors.js';
import { managedDbScopeFor, SANDBOX_TENANT } from './sandboxDb.js';

/** Column names that usually say whose row it is. A hint for the list, never a verdict. */
const PERSON_COLUMNS = ['user_id', 'userid', 'user_email', 'owner', 'owner_id', 'owner_email', 'employee_id', 'employee_email', 'created_by', 'created_by_id', 'created_by_email', 'author_id', 'author_email', 'requested_by', 'requester_id', 'requester_email', 'submitted_by', 'person_id', 'member_id', 'email'];

// Runs as the superuser in a database whose schemas the app owns, so the path is
// pinned: nothing the app defines can be picked up in place of a built-in.
export const ROW_PROTECTION_SQL = `SET search_path = pg_catalog;
SET statement_timeout = '15s';
SELECT coalesce(json_agg(t ORDER BY t."schema", t."table"), '[]'::json) FROM (
  SELECT n.nspname AS "schema", c.relname AS "table", c.relrowsecurity AS "on", c.relforcerowsecurity AS "forced",
    (SELECT coalesce(json_agg(a.attname ORDER BY a.attnum), '[]'::json) FROM pg_attribute a
      WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped AND lower(a.attname::text) = ANY (ARRAY[${PERSON_COLUMNS.map((c) => `'${c}'`).join(',')}])) AS "person_columns",
    (SELECT coalesce(json_agg(json_build_object('name', p.polname, 'open', p.polpermissive AND p.polcmd IN ('*', 'r') AND (p.polqual IS NULL OR pg_get_expr(p.polqual, p.polrelid) = 'true')) ORDER BY p.polname), '[]'::json) FROM pg_policy p WHERE p.polrelid = c.oid) AS "rules"
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relkind IN ('r', 'p') AND NOT c.relispartition AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'appcrane_stats') AND n.nspname NOT LIKE 'pg\\_%'
  ORDER BY 1, 2 LIMIT 500
) t;`;

/**
 * protected  a rule holds for every login of the app
 * owner_free a rule exists, but the login that owns the table is not held by it
 * open       a rule lets everybody read every row
 * locked     rules are on and there is none, so nobody sees a row
 * none       no rules
 */
export function classifyTable(t) {
  if (!t.on) return 'none';
  if (!t.rules.length) return 'locked';
  if (t.rules.some((r) => r.open)) return 'open';
  return t.forced ? 'protected' : 'owner_free';
}

/** The managed Postgres row `env` uses, or null. */
export function postgresRowFor(db, app, env) {
  const get = (tenant) => db.prepare("SELECT id, db_name, tenant FROM managed_databases WHERE app_id = ? AND engine = 'postgres' AND tenant = ?").get(app.id, tenant) || null;
  if (env !== 'sandbox') return get('');
  // A database the app's own deployhub.json declares is separate in sandbox
  // whatever the setting says (deployer.js), so the sandbox's own row wins.
  return get(SANDBOX_TENANT) || (managedDbScopeFor(db, app, env).tenant ? null : get(''));
}

/** `run(dbName, sql)` returns psql's output; the default asks the shared server. */
export async function rowProtection(db, app, env, { run } = {}) {
  if (env !== 'sandbox' && env !== 'production') throw new AppError('env must be sandbox or production', 400, 'VALIDATION');
  const row = postgresRowFor(db, app, env);
  if (!row) return { env, available: false, why: 'This environment has no Postgres database from AppCrane, so its tables cannot be checked here.', tables: [] };
  const query = run || (await import('./managedDb.js')).readCatalog;
  let out;
  try { out = await query(row.db_name, ROW_PROTECTION_SQL); } catch { throw new AppError('AppCrane could not read the database. Is the database server running?', 503, 'DATABASE_UNAVAILABLE'); }
  const tables = JSON.parse(out).map((t) => ({
    table: t.schema === 'public' ? t.table : `${t.schema}.${t.table}`,
    status: classifyTable(t),
    person_columns: t.person_columns,
    rules: t.rules.map((r) => r.name),
  }));
  return { env, available: true, shared_with_production: env === 'sandbox' && !row.tenant, tables, unprotected: tables.filter((t) => t.person_columns.length && t.status !== 'protected' && t.status !== 'locked').map((t) => t.table) };
}
