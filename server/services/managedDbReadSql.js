// The read-only login of a managed database: SQL builders and argv, nothing run
// (services/managedDbRead.js runs them; test/managed-db-read-login.test.js runs
// them against a real PostgreSQL and MariaDB).
//
// `<owner>_ro` may SELECT every table and view of its own database and nothing
// else. It always needs its own client certificate, whatever the app's own login
// needs, so it never puts a password-only login back on the shared server.
//
// Row rules (row level security) apply to it: it owns no table. A table that
// keeps people to their own rows therefore shows it nothing unless a policy says
// otherwise, which is the safe way round.

export const READ_LOGIN_SUFFIX = '_ro';
export const READ_LOGIN_ENGINES = Object.freeze(['postgres', 'mariadb']);
export const READ_CONN_LIMIT = 5;
export const READ_TIMEOUT_S = 60;

const SAFE_IDENT = /^[a-z][a-z0-9_]{0,30}$/;
const SAFE_PASSWORD = /^[A-Za-z0-9_-]{24,128}$/;

function ident(name) {
  if (!SAFE_IDENT.test(String(name))) throw new Error(`managedDbReadSql: refusing identifier ${JSON.stringify(name)}`);
  return name;
}
function password(pw) {
  if (!SAFE_PASSWORD.test(String(pw))) throw new Error('managedDbReadSql: password outside the safe alphabet; refusing to build SQL');
  return pw;
}
function engineOf(engine) {
  if (!READ_LOGIN_ENGINES.includes(engine)) throw new Error(`A read-only login is supported for ${READ_LOGIN_ENGINES.join(' and ')}, not ${engine}`);
  return engine;
}

export const readLoginName = (owner) => ident(`${ident(owner)}${READ_LOGIN_SUFFIX}`);

/** The role exists afterwards, unable to log in if it had to be created. */
export function pgReadRoleExistsSql(user) {
  ident(user);
  return `DO $$ BEGIN\n  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '${user}') THEN\n    CREATE ROLE "${user}" NOLOGIN;\n  END IF;\nEND $$;`;
}

/** On the server. Postgres also needs pgReadGrantsSql, on the database itself. */
export function readLoginServerSql(engine, database, user, pw) {
  engineOf(engine); ident(database); ident(user); password(pw);
  if (engine === 'postgres') {
    return [
      pgReadRoleExistsSql(user),
      `ALTER ROLE "${user}" WITH LOGIN PASSWORD '${pw}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;`,
      `ALTER ROLE "${user}" SET default_transaction_read_only = on;`,
      `REVOKE ALL ON DATABASE "${database}" FROM "${user}";`,
      `GRANT CONNECT ON DATABASE "${database}" TO "${user}";`,
    ].join('\n');
  }
  return [
    `CREATE USER IF NOT EXISTS '${user}'@'%' IDENTIFIED BY '${pw}';`,
    `ALTER USER '${user}'@'%' IDENTIFIED BY '${pw}' ACCOUNT UNLOCK;`,
    `GRANT SELECT, SHOW VIEW ON \`${database}\`.* TO '${user}'@'%';`,
    'FLUSH PRIVILEGES;',
  ].join('\n');
}

/**
 * On the app's own database: every schema of the app's, now and later. REVOKE ALL
 * first, so a write privilege the app's owner login once granted by hand is gone.
 */
export function pgReadGrantsSql(owner, user) {
  ident(owner); ident(user);
  return [
    'DO $$ DECLARE s text; BEGIN',
    "  FOR s IN SELECT nspname FROM pg_namespace WHERE nspname NOT LIKE 'pg\\_%' AND nspname <> 'information_schema' LOOP",
    `    EXECUTE format('REVOKE ALL ON SCHEMA %I FROM "${user}"', s);`,
    `    EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA %I FROM "${user}"', s);`,
    `    EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA %I FROM "${user}"', s);`,
    `    EXECUTE format('GRANT USAGE ON SCHEMA %I TO "${user}"', s);`,
    `    EXECUTE format('GRANT SELECT ON ALL TABLES IN SCHEMA %I TO "${user}"', s);`,
    '  END LOOP;',
    'END $$;',
    `ALTER DEFAULT PRIVILEGES FOR ROLE "${owner}" GRANT USAGE ON SCHEMAS TO "${user}";`,
    `ALTER DEFAULT PRIVILEGES FOR ROLE "${owner}" GRANT SELECT ON TABLES TO "${user}";`,
  ].join('\n');
}

/** Turned off: no new sign-in, and (Postgres) the open sessions end. */
export function readLoginDisableSql(engine, user) {
  engineOf(engine); ident(user);
  if (engine === 'mariadb') return `ALTER USER IF EXISTS '${user}'@'%' ACCOUNT LOCK;\n`;
  return [
    `DO $$ BEGIN\n  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '${user}') THEN\n    ALTER ROLE "${user}" NOLOGIN PASSWORD NULL;\n  END IF;\nEND $$;`,
    `DO $$ BEGIN\n  PERFORM pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '${user}';\nEND $$;`,
  ].join('\n');
}

/** Deprovision, after the database itself is gone. */
export function readLoginDropSql(engine, user) {
  engineOf(engine); ident(user);
  return engine === 'postgres' ? `DROP ROLE IF EXISTS "${user}";` : `DROP USER IF EXISTS '${user}'@'%';`;
}

// ---------------------------------------------------------------------------
// One read, for a person or an agent
// ---------------------------------------------------------------------------

export const QUERY_MAX_ROWS = 200;
export const QUERY_TIMEOUT_S = 15;
const QUERY_MAX_CHARS = 20_000;

/** The statement to run, or a refusal in plain words. One statement, one read. */
export function readableStatement(sql) {
  const s = String(sql ?? '').trim().replace(/[;\s]+$/, '');
  if (!s) throw new Error('Write one SELECT.');
  if (s.length > QUERY_MAX_CHARS) throw new Error(`The query is longer than ${QUERY_MAX_CHARS} characters.`);
  if (s.includes('\0')) throw new Error('The query holds a NUL character.');
  if (s.includes(';')) throw new Error('Send one statement at a time, without a semicolon inside it.');
  if (!/^(?:select|with|values|table|\()/i.test(s)) throw new Error('Only a read is possible here: start with SELECT or WITH.');
  return s;
}

/**
 * docker argv and stdin of one read, AS the read-only login.
 *
 * Neither client ever parses the caller's text. psql gets it with -c, which goes
 * to the server as it is and starts with AppCrane's own SELECT, so no backslash
 * command can be in it. The MariaDB client gets it base64-coded and the server
 * prepares it (PREPARE takes one statement).
 */
export function readQueryCommand(engine, { container, database, user, scratch, sql }) {
  engineOf(engine); ident(database); ident(user);
  const statement = readableStatement(sql);
  const limit = QUERY_MAX_ROWS + 1;
  if (engine === 'postgres') {
    return {
      args: ['exec', '-u', 'postgres',
        '-e', `PGOPTIONS=-c statement_timeout=${QUERY_TIMEOUT_S}s -c default_transaction_read_only=on`, '-e', 'PGCLIENTENCODING=UTF8',
        container, 'psql', '-X', '-q', '-A', '-t', '--no-password', '-v', 'ON_ERROR_STOP=1', '-U', user, '-d', database,
        // The line end keeps a trailing comment of the caller's from eating the bracket.
        '-c', `SELECT row_to_json(appcrane_q) FROM (\n${statement}\n) appcrane_q LIMIT ${limit}`],
      input: null,
    };
  }
  if (!/^\/tmp\/appcrane-restore-[0-9a-f]{16,64}$/.test(String(scratch))) throw new Error('managedDbReadSql: refusing scratch dir');
  return {
    args: ['exec', '-i', '-e', 'MYSQL_PWD', container, 'mariadb', '--no-defaults',
      '--protocol=tcp', '--host=127.0.0.1', '--port=3306', `--user=${user}`,
      '--ssl', '--ssl-verify-server-cert', '--ssl-ca=/tmp/appcrane-tls/ca.crt',
      `--ssl-cert=${scratch}/client.crt`, `--ssl-key=${scratch}/client.key`,
      '--local-infile=0', '--batch', '--column-names', '--default-character-set=utf8mb4', database],
    input: `SET SESSION max_statement_time=${QUERY_TIMEOUT_S}, sql_select_limit=${limit};\nSET SESSION TRANSACTION READ ONLY;\n`
      + `SET @appcrane_q = CONVERT(FROM_BASE64('${Buffer.from(statement, 'utf8').toString('base64')}') USING utf8mb4);\n`
      + 'PREPARE appcrane_s FROM @appcrane_q;\nEXECUTE appcrane_s;\n',
  };
}

const UNTAB = { n: '\n', t: '\t', '\\': '\\', 0: '\0' };

/** The rows of readQueryCommand's output: { columns, rows, truncated }. */
export function parseReadOutput(engine, out) {
  const lines = String(out || '').split('\n').filter((l) => l !== '');
  let columns = []; let rows;
  if (engine === 'postgres') {
    rows = lines.map((l) => JSON.parse(l));
    columns = rows.length ? Object.keys(rows[0]) : [];
  } else {
    const cells = (l) => l.split('\t').map((c) => (c === 'NULL' ? null : c.replace(/\\([nt\\0])/g, (_, x) => UNTAB[x])));
    columns = lines.length ? cells(lines[0]).map(String) : [];
    rows = lines.slice(1).map((l) => { const v = cells(l); return Object.fromEntries(columns.map((c, i) => [c, v[i] ?? null])); });
  }
  const truncated = rows.length > QUERY_MAX_ROWS;
  return { columns, rows: rows.slice(0, QUERY_MAX_ROWS), truncated };
}
