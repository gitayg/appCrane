// Read-only access to an app's managed database, for reports or an AI agent
// (v2.216.0). An app owner or platform admin turns it on per environment. Then:
//   - appcrane_query_database and the Manage page run one SELECT at a time through
//     AppCrane, as that login, so nobody needs the credential for this;
//   - the credential itself is shown once, when it is created, for a tool that
//     connects by itself. The database is published only on this server, so that
//     tool runs here (an app, with host.docker.internal) or comes in over SSH.
// SQL and argv: managedDbReadSql.js. managedDb.js is loaded lazily: it imports this.
import { randomBytes } from 'crypto';
import { spawn } from 'child_process';
import { getDb } from '../db.js';
import { AppError } from '../utils/errors.js';
import log from '../utils/logger.js';
import { logAudit } from '../middleware/audit.js';
import { encrypt } from './encryption.js';
import { envForTenant } from './sandboxDb.js';
import { isAppOwnerOrPlatformAdmin } from './permissions.js';
import * as certs from './dbCerts.js';
import * as tlsCfg from './managedDbTls.js';
import { mariadbKillSql, mariadbSessionsSql, scratchRemoveArgs, scratchWriteArgs } from './managedDbDumpCmd.js';
import {
  parseReadOutput, pgReadGrantsSql, pgReadRoleExistsSql, readableStatement, readLoginDisableSql, readLoginName,
  readLoginServerSql, readQueryCommand, QUERY_MAX_ROWS, QUERY_TIMEOUT_S, READ_CONN_LIMIT, READ_LOGIN_ENGINES, READ_TIMEOUT_S,
} from './managedDbReadSql.js';

const MAX_OUTPUT_BYTES = 1024 * 1024;
const mdb = () => import('./managedDb.js');
let seam = null;
/** Tests hand in { ops, runDocker }. */
export function __setReadSeamForTests(s) { seam = s; }
const opsOf = async () => seam?.ops || (await mdb()).backupAccess;

/** Set up, or set right again, a row's read-only login. A row without one is left alone. */
export async function applyReadLogin(row, ops) {
  if (!row?.ro_user || !row.ro_password_enc || !READ_LOGIN_ENGINES.includes(row.engine)) return false;
  const pw = ops.decrypt(row.ro_password_enc);
  try {
    await ops.runAdminSql(row.engine, readLoginServerSql(row.engine, row.db_name, row.ro_user, pw));
    if (row.engine === 'postgres') await ops.runAdminSql('postgres', pgReadGrantsSql(row.db_user, row.ro_user), { database: row.db_name });
    await ops.runAdminSql(row.engine, tlsCfg.loginPolicySql(row.engine, row.ro_user, { certRequired: true, connLimit: READ_CONN_LIMIT, statementTimeoutS: READ_TIMEOUT_S }));
  } catch (e) {
    throw new Error(`the read-only login could not be set up: ${ops.redactSecret(e.message, pw)}`);
  }
  return true;
}

/** Before a Postgres restore: the dump may name the role in its GRANTs. */
export async function ensureReadRole(row, ops) {
  if (row?.ro_user && row.engine === 'postgres') await ops.runAdminSql('postgres', pgReadRoleExistsSql(row.ro_user));
}

function rowFor(app, env, engine) {
  const rows = getDb().prepare(`SELECT * FROM managed_databases WHERE app_id = ? AND engine IN (${READ_LOGIN_ENGINES.map(() => '?').join(',')})`).all(app.id, ...READ_LOGIN_ENGINES)
    .filter((r) => envForTenant(r.tenant) === env && (!engine || r.engine === engine));
  if (rows.length === 1) return rows[0];
  if (rows.length > 1) throw new AppError(`This app has more than one ${env} database: say which engine (${rows.map((r) => r.engine).join(' or ')}).`, 400, 'ENGINE_REQUIRED');
  const shared = env === 'sandbox' ? ' If sandbox has no database of its own, it uses the production one.' : '';
  throw new AppError(`This app has no ${env} PostgreSQL or MariaDB database.${shared}`, 404, 'NO_DATABASE');
}

function assertOwner(user, app) {
  if (!isAppOwnerOrPlatformAdmin(user, app)) throw new AppError("Only the app owner or a platform admin can read an app's database.", 403, 'FORBIDDEN');
}

/** What a page may say about it. Never the password. */
export function readLoginView(row) {
  if (!READ_LOGIN_ENGINES.includes(row.engine)) return { supported: false, on: false };
  if (!row.ro_user || !row.ro_password_enc) return { supported: true, on: false };
  const by = row.ro_created_by ? getDb().prepare('SELECT name FROM users WHERE id = ?').get(row.ro_created_by)?.name : null;
  return { supported: true, on: true, username: row.ro_user, created_at: row.ro_created_at, created_by: by || null, cert_expires_at: certs.clientCertInfo(row.ro_user)?.not_after || null };
}

/** The view of each of an app's databases, keyed by row id. */
export function readLoginViews(appId) {
  return new Map(getDb().prepare('SELECT * FROM managed_databases WHERE app_id = ?').all(appId).map((r) => [r.id, readLoginView(r)]));
}

/** Turn it on, or on again with a new password. The answer is the only place the credential is shown. */
export async function createReadLogin(user, app, { env, engine } = {}) {
  assertOwner(user, app);
  const row = rowFor(app, env, engine);
  const ops = await opsOf();
  const server = await ops.ensureServer(row.engine);
  const login = readLoginName(row.db_user);
  const password = randomBytes(24).toString('base64url');
  const again = Boolean(row.ro_password_enc);
  // The row first, as provisioning does: the password then exists in one place
  // before the engine sees it, and the next deploy finishes a half-done setup.
  getDb().prepare("UPDATE managed_databases SET ro_user = ?, ro_password_enc = ?, ro_created_by = ?, ro_created_at = datetime('now') WHERE id = ?")
    .run(login, encrypt(password), user.id, row.id);
  try {
    await applyReadLogin(getDb().prepare('SELECT * FROM managed_databases WHERE id = ?').get(row.id), ops);
  } catch (e) {
    getDb().prepare('UPDATE managed_databases SET ro_user = ?, ro_password_enc = ?, ro_created_by = ?, ro_created_at = ? WHERE id = ?')
      .run(row.ro_user || login, row.ro_password_enc, row.ro_created_by, row.ro_created_at, row.id);
    throw e;
  }
  const cert = certs.ensureClientCert(login);
  const port = server?.port || getDb().prepare('SELECT host_port FROM managed_db_servers WHERE engine = ?').get(row.engine)?.host_port || (row.engine === 'postgres' ? 5432 : 3306);
  logAudit(user.id, app.id, again ? 'database-read-login-renew' : 'database-read-login-create', { engine: row.engine, env, login });
  log.info(`managedDb: read-only login ${login} ${again ? 'renewed' : 'created'} for ${app.slug} (${env}) by user ${user.id}`);
  const url = (host) => (row.engine === 'postgres'
    ? `postgresql://${login}:${password}@${host}:${port}/${row.db_name}?sslmode=verify-full&sslrootcert=ca.crt&sslcert=client.crt&sslkey=client.key`
    : `mysql://${login}:${password}@${host}:${port}/${row.db_name}?ssl-mode=VERIFY_IDENTITY&ssl-ca=ca.crt&ssl-cert=client.crt&ssl-key=client.key`);
  return {
    engine: row.engine, env, database: row.db_name, username: login, password, port,
    url: url('host.docker.internal'), tunnel_url: url('localhost'),
    files: { 'ca.crt': cert.ca.certPem, 'client.crt': cert.certPem, 'client.key': cert.keyPem },
    cert_expires_at: cert.notAfter,
  };
}

export async function removeReadLogin(user, app, { env, engine } = {}) {
  assertOwner(user, app);
  const row = rowFor(app, env, engine);
  if (!row.ro_user || !row.ro_password_enc) return { removed: false };
  const ops = await opsOf();
  await ops.ensureServer(row.engine);
  await ops.runAdminSql(row.engine, readLoginDisableSql(row.engine, row.ro_user));
  if (row.engine === 'mariadb') {
    const kill = mariadbKillSql(String(await ops.runAdminSql('mariadb', mariadbSessionsSql(row.ro_user)) || '').split(/\s+/));
    if (kill) await ops.runAdminSql('mariadb', kill).catch(() => {});
  }
  getDb().prepare('UPDATE managed_databases SET ro_password_enc = NULL WHERE id = ?').run(row.id);
  certs.dropClientCert(row.ro_user);
  logAudit(user.id, app.id, 'database-read-login-remove', { engine: row.engine, env, login: row.ro_user });
  return { removed: true };
}

/** docker, its stdout capped. A failure carries the engine's own words. */
function runDocker(args, { input = null, env = {}, timeout = 60_000 } = {}) {
  return new Promise((done, fail) => {
    const child = spawn('docker', args, { stdio: [input == null ? 'ignore' : 'pipe', 'pipe', 'pipe'], env: { ...process.env, ...env } });
    const out = []; let size = 0; let err = ''; let over = null;
    const stop = (why) => { over = over || why; child.kill('SIGKILL'); };
    const timer = setTimeout(() => stop(`The query took longer than ${QUERY_TIMEOUT_S} seconds.`), timeout);
    child.stdout.on('data', (d) => { size += d.length; if (size > MAX_OUTPUT_BYTES) stop('The answer is larger than 1 MB. Ask for fewer columns or rows.'); else out.push(d); });
    child.stderr.on('data', (d) => { if (err.length < 8000) err += d; });
    child.on('error', (e) => { clearTimeout(timer); fail(e); });
    child.on('close', (code) => {
      clearTimeout(timer);
      if (over) return fail(new Error(over));
      if (code !== 0) return fail(new Error(err.trim() || `docker exited ${code}`));
      done(Buffer.concat(out).toString('utf8'));
    });
    if (input != null) { child.stdin.on('error', () => {}); child.stdin.end(input); }
  });
}

/** The engine's message without the statement it echoes. */
const engineSays = (m) => String(m).split('\n').map((l) => l.trim())
  .filter((l) => /ERROR|HINT|DETAIL|longer than|larger than/.test(l)).join(' ').replace(/^(?:psql:[^:]*:\s*)?ERROR(?:\s+\d+ \(\w+\)(?: at line \d+)?)?:\s*/, '').slice(0, 500) || 'The database refused the query.';

/** One SELECT as the read-only login. */
export async function queryDatabase(user, app, { env, engine, sql, via = 'api' } = {}) {
  assertOwner(user, app);
  const row = rowFor(app, env, engine);
  if (!row.ro_user || !row.ro_password_enc) {
    throw new AppError(`Read-only access is off for this app's ${env} database. The app owner or a platform admin turns it on on the app's Manage page, under Managed databases.`, 409, 'READ_LOGIN_OFF');
  }
  let statement;
  try { statement = readableStatement(sql); } catch (e) { throw new AppError(e.message, 400, 'VALIDATION'); }
  const ops = await opsOf();
  const docker = seam?.runDocker || runDocker;
  await ops.ensureServer(row.engine);
  const container = ops.containerFor(row.engine);
  const scratch = row.engine === 'mariadb' ? `/tmp/appcrane-restore-${randomBytes(12).toString('hex')}` : null;
  const pw = ops.decrypt(row.ro_password_enc);
  // The text is kept: who read what is the point of the trail.
  logAudit(user.id, app.id, 'database-query', { engine: row.engine, env, via, sql: statement.slice(0, 1000) });
  let out;
  try {
    if (scratch) {
      const cert = certs.ensureClientCert(row.ro_user);
      await docker(scratchWriteArgs(container, scratch, 'client.crt'), { input: cert.certPem });
      await docker(scratchWriteArgs(container, scratch, 'client.key'), { input: cert.keyPem });
    }
    const c = readQueryCommand(row.engine, { container, database: row.db_name, user: row.ro_user, scratch, sql: statement });
    out = await docker(c.args, { input: c.input, timeout: (QUERY_TIMEOUT_S + 10) * 1000, env: scratch ? { MYSQL_PWD: pw } : {} });
  } catch (e) {
    throw new AppError(engineSays(ops.redactSecret(e.message, pw)), 400, 'QUERY_FAILED');
  } finally {
    if (scratch) await docker(scratchRemoveArgs(container, scratch), {}).catch(() => {});
  }
  return { app: app.slug, env, engine: row.engine, ...parseReadOutput(row.engine, out), max_rows: QUERY_MAX_ROWS };
}

