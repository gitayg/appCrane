/**
 * Managed databases — one shared Postgres, one shared MariaDB and one shared
 * MongoDB for the whole platform, with a database and a login role per scope
 * inside each; plus Redis, which is one small container PER SCOPE.
 *
 * Mongo is on the shared side because it earns it: it has real per-database
 * users, and a credential scoped to one database is refused by the engine on
 * every other one — measured, with the transcript in services/managedMongo.js,
 * which also explains the two things it needs that no other engine does (a
 * single-node replica set, and a host port that mirrors the container port so
 * the replica set config names one address that is correct from both sides).
 *
 * =========================================================================
 * WHY REDIS BREAKS THE SHARED-SERVER SHAPE
 * =========================================================================
 * Everything below rests on isolation being enforceable INSIDE the engine: a
 * credential reaches one database and the engine refuses the rest. Redis has no
 * such mechanism. Measured, not assumed — ACL key patterns do not scope to a
 * numbered database, `COPY ... DB n` and `MOVE key n` write across it even for
 * a user pinned to one index, and Redis 8's core modules refuse to run outside
 * database 0. services/managedRedis.js carries the verbatim transcript.
 *
 * So the Redis boundary is a PROCESS: one container per (app, tenant), its own
 * port, its own volume, its own password, database 0, the full command set.
 * That is affordable for Redis (measured: ~6 MiB resident at rest) and was
 * never affordable for Postgres, which is why the two shapes differ. See
 * SHARED_SERVER_ENGINES below — the split has a name so nothing has to
 * special-case 'redis' by string.
 *
 * The reachability and publishing notes that follow apply to BOTH shapes: a
 * per-scope Redis is published on the same addresses, on the same host-gateway
 * route, with the same "any container can open a socket, the credential is the
 * boundary" consequence.
 *
 * =========================================================================
 * WHY APPS REACH THE DATABASE THROUGH THE HOST GATEWAY, AND NOT THE NETWORK
 * =========================================================================
 * Every app container runs on the single shared `appcrane-apps` bridge with
 * com.docker.network.bridge.enable_icc=false (services/docker.js, v2.42.1).
 * The daemon DROPS container-to-container traffic there. That is a shipped
 * security fix — before it, one compromised app could open a sibling's origin
 * directly, behind Caddy, with no auth, audit or rate limit — and a network per
 * app was considered and rejected in the same change, because Docker's default
 * address pools run out at ~16-31 networks and the failure lands mid-deploy as
 * an unrelated-looking subnet error.
 *
 * So an app cannot reach a database container over the docker network, and
 * neither icc nor the one-network design is negotiable. Apps reach it the way
 * they already reach AppCrane itself: `host.docker.internal`, the host-gateway
 * convention deployer.js:1349/1382 established for CRANE_INTERNAL_URL.
 *
 * The consequence has to be said out loud: ANY container that gets
 * --add-host host.docker.internal:host-gateway can open a TCP socket to these
 * servers. Network isolation is not available to us. EVERY isolation guarantee
 * in this file is enforced INSIDE THE ENGINE, by grants — a credential reaches
 * exactly one database and nothing else. See provisionSql() below.
 *
 * And because docker-proxy rewrites the source of every connection to the
 * bridge gateway (measured), the engine cannot tell WHICH app is connecting
 * either. So a login whose database the app's own deployhub.json declares also
 * has to present that app's client certificate over TLS, as well as its
 * password: the certificate key is mounted into that one container only.
 * services/managedDbTls.js has the per-engine detail, services/dbCerts.js the
 * storage and mount design, and secureLogin() below the conversion.
 *
 * =========================================================================
 * WHERE THE PORT IS PUBLISHED — MEASURED, NOT REASONED
 * =========================================================================
 * "Publish on 127.0.0.1 so the database is never on the internet" and "apps must
 * reach it via host.docker.internal" are in direct conflict on Linux, which is
 * what the production box runs. Measured against a real Linux daemon (Docker
 * 27.5.1 in privileged dind, aarch64), probing from a container ON
 * appcrane-apps with icc=false and --add-host host.docker.internal:host-gateway:
 *
 *   victim container -p 127.0.0.1:P     ->  wget: can't connect (172.18.0.1)
 *   victim container -p 0.0.0.0:P       ->  200   (works; database on the
 *                                                  internet — rejected)
 *   host process on 0.0.0.0:P           ->  200   (this is why the existing
 *                                                  CRANE_INTERNAL_URL works:
 *                                                  AppCrane is a host process,
 *                                                  not a container)
 *   host process on 127.0.0.1:P         ->  wget: can't connect (172.18.0.1)
 *   victim container -p 127.0.0.1:P
 *                    -p 172.18.0.1:P    ->  200, and `netstat -ltn` shows
 *                                           listeners on 127.0.0.1 and
 *                                           172.18.0.1 only, never 0.0.0.0
 *
 * On Linux, host.docker.internal resolves to the default bridge's gateway, and a
 * port bound to loopback is simply not on that interface. On macOS Docker
 * Desktop the same probe against a 127.0.0.1 publish returns 200, because
 * host.docker.internal there is 192.168.65.254 — an address on the Mac side that
 * the VM's port forwarder routes back to the host's loopback, and one that
 * cannot be bound inside the daemon (measured: `bind: cannot assign requested
 * address`).
 *
 * So we publish on BOTH 127.0.0.1 and the default bridge gateway, and treat the
 * second as best-effort — it is what makes Linux work and it is unbindable on
 * Desktop, where the first already works. Neither address is 0.0.0.0 and neither
 * is on a public NIC: the gateway of a docker bridge is reachable from the host
 * and from containers routing through it, and from nowhere else.
 *
 * NOTE the servers are deliberately NOT placed on `appcrane-apps`. If they were,
 * an app reaching them through the gateway would be a same-bridge hairpin, and
 * docker.js measured that path as blocked by icc=false. On the default bridge it
 * is a cross-bridge hairpin, which the matrix above measured as working.
 */

import { execFile, spawn } from 'child_process';
import { promisify } from 'util';
import crypto from 'crypto';
import { join, resolve } from 'path';
import { mkdirSync, writeFileSync, rmSync, chmodSync, renameSync } from 'fs';
import { getDb } from '../db.js';
import { encrypt, decrypt } from './encryption.js';
import log from '../utils/logger.js';
import { removeTreeAsRoot } from './docker.js';
import * as redis from './managedRedis.js';
import * as mongo from './managedMongo.js';
import { SANDBOX_TENANT } from './sandboxDb.js';
import * as certs from './dbCerts.js';
import * as tlsCfg from './managedDbTls.js';
import * as tlsCheck from './managedDbTlsCheck.js';
import { getManagedDbSettings } from './managedDbSettings.js';
import * as tde from './managedDbEncryption.js';
import * as fipsImages from './fipsImages.js';
import * as fipsMongo from './fipsMongo.js';
import { AppError } from '../utils/errors.js';
import { logAudit } from '../middleware/audit.js';
import * as appLogin from './managedDbAppLogin.js';
import * as pgStats from './managedDbStats.js';
import { applyReadLogin } from './managedDbRead.js';
import { readLoginDropSql } from './managedDbReadSql.js';
import { passwordOnlyLogins } from './managedDbPasswordOnly.js';
import { OOM_DB_FLAG } from './oomPriority.js';
import { CPU_DB_FLAG } from './cpuPriority.js';
import { managedDbCpuDrift } from './resourceDrift.js';
import { admitContainer } from './memoryAdmission.js';
import { dbGuarantee } from './memoryGuarantee.js';
import { assertMongoKernelCompatible, dockerHostMongoCompat, isMongodKernelRefusal, mongoKernelError } from './kernelCompat.js';

const execFileAsync = promisify(execFile);

/** The hostname an app container uses. Same convention as CRANE_INTERNAL_URL. */
export const DB_HOST_FOR_CONTAINERS = 'host.docker.internal';

export const SUPPORTED_ENGINES = ['postgres', 'mariadb', 'mongo', 'redis'];

/**
 * The engines served by ONE shared container for the whole platform.
 *
 * Redis is deliberately not one of them: it gets a container PER SCOPE, because
 * Redis has no in-engine boundary to enforce isolation with — ACL key patterns
 * do not scope to a numbered database, two commands carry a destination
 * database of their own, and the modules refuse to run outside database 0. All
 * three were measured; services/managedRedis.js carries the transcript.
 *
 * This split exists so nothing has to ask "is this engine shared?" by naming
 * redis. ensureServer(), stopServer() and the managed_db_servers table are for
 * this list and only this list.
 */
export const SHARED_SERVER_ENGINES = ['postgres', 'mariadb', 'mongo'];

/** True for engines whose container is created once per (app, tenant). */
export function isPerScopeEngine(engine) {
  return engine === 'redis';
}

// Ports sit well clear of tcpIngress.js's 31000-31999 auto-allocation range and
// of the 3000 control plane, so an app can never be handed a port a database is
// already holding.
// Container names carry a prefix so a test run cannot adopt — or destroy — the
// platform's real database servers on a developer's machine. Production never
// sets it.
const CONTAINER_PREFIX = process.env.MANAGED_DB_CONTAINER_PREFIX || 'appcrane-db';

// A CPU cap per database server, configured like memory: MANAGED_DB_CPUS for
// every engine (default 1), MANAGED_DB_<ENGINE>_CPUS for one. One core, because
// a database pegging every core of a small host is the incident this exists
// for, and the --cpu-shares weight lets it use idle cores' worth of time slices
// within that cap. Like memoryMb it is a `docker run` flag and NOT part of
// serverConfigLabel(): it applies when a server is next created, and the
// status (cpu_drift) says which running servers do not have it yet.
function dbCpus(engine) {
  const pick = (v) => { const n = Number(v); return Number.isFinite(n) && n > 0 ? n : null; };
  return pick(process.env[`MANAGED_DB_${engine.toUpperCase()}_CPUS`]) ?? pick(process.env.MANAGED_DB_CPUS) ?? 1;
}

const ENGINES = {
  postgres: {
    get image() { return fipsImages.describeImage('postgres').image; },
    container: `${CONTAINER_PREFIX}-postgres`,
    defaultPort: Number(process.env.MANAGED_DB_POSTGRES_PORT) || 45432,
    containerPort: 5432,
    dataPath: '/var/lib/postgresql/data',
    // Honoured only on first init of an empty data dir — see migration 085 for
    // why the value is stored rather than regenerated.
    passwordEnv: 'POSTGRES_PASSWORD',
    // 1024, up from 512 when managed-database TLS shipped, because max_connections went from 100 to
    // 300 (platform setting, managedDbSettings.js). Measured on
    // postgres:16-alpine with max_connections=300, shared_buffers=128MB,
    // work_mem=4MB under a 512m cap: 28.9 MiB at rest, 266.4 MiB with 100
    // idle sessions open (about 2.4 MiB per session, client included). At 300
    // sessions that is ~750 MiB before a single sort uses work_mem, and this
    // cap is a kill, not a slowdown (--memory-swap equals it) — one OOM takes
    // every app's database down at once. The per-login cap (25) means 300 is
    // reached only by 12+ busy apps, but the ceiling should not be the thing
    // that decides when that happens. Applies when the container is next
    // created, which the TLS change does once anyway.
    memoryMb: Number(process.env.MANAGED_DB_POSTGRES_MEMORY_MB) || 1024,
    cpus: dbCpus('postgres'),
    scheme: 'postgresql',
  },
  mariadb: {
    get image() { return fipsImages.describeImage('mariadb').image; },
    container: `${CONTAINER_PREFIX}-mariadb`,
    defaultPort: Number(process.env.MANAGED_DB_MARIADB_PORT) || 43306,
    containerPort: 3306,
    dataPath: '/var/lib/mysql',
    passwordEnv: 'MARIADB_ROOT_PASSWORD',
    // 1024, not the 512 this shipped with (v2.65.7).
    //
    // The ceiling is enforced with --memory-swap set equal to it, which is
    // Docker's spelling for "no swap at all", so this is a hard wall rather than
    // a point where the kernel starts paging: MariaDB does not get slow at the
    // limit, it gets killed. mariadb:11.4's resident set at rest is already in
    // the mid-hundreds of MB before the InnoDB buffer pool, the log buffer and
    // per-connection buffers are counted, so 512 left almost no headroom and the
    // first real workload takes the process out. (Postgres stayed at 512 then —
    // the alpine image's baseline is a fraction of MariaDB's — until managed-database TLS
    // tripled its max_connections; see its own entry above.)
    //
    // Honest about the evidence: this is not confirmed to be what failed on the
    // instance that prompted it — the container was found RUNNING, so an OOM
    // kill was never observed, only a restart in the right window. The change is
    // made because a hard 512MB wall with no swap under a general-purpose
    // database is a bad default on its own terms, not because it is a diagnosed
    // fix. If a provision still fails at 1024, the cause is elsewhere.
    memoryMb: Number(process.env.MANAGED_DB_MARIADB_MEMORY_MB) || 1024,
    cpus: dbCpus('mariadb'),
    scheme: 'mysql',
  },
  // Mongo is a SHARED server, like the two above and unlike Redis: it has real
  // per-database users whose grants the engine enforces, so one container
  // serves the platform. services/managedMongo.js carries the transcript, and
  // the two entries here that no other engine has are explained there:
  //
  //   portMirrors  the host port and the container port are the SAME number.
  //                Everything else maps 45432->5432; this maps 47017->47017,
  //                because a replica set config names one host:port that has to
  //                mean the same thing inside the container and outside it.
  //   extraRunArgs --add-host, mapping that same name to 127.0.0.1 INSIDE this
  //                container so mongod recognises the member address as itself
  //                without a NAT hairpin.
  mongo: {
    image: mongo.MONGO_IMAGE,
    container: `${CONTAINER_PREFIX}-mongo`,
    defaultPort: mongo.MONGO_PORT,
    containerPort: mongo.MONGO_PORT,
    portMirrors: true,
    dataPath: mongo.MONGO_DATA_PATH,
    passwordEnv: mongo.MONGO_PASSWORD_ENV,
    memoryMb: mongo.MONGO_MEMORY_MB,
    cpus: dbCpus('mongo'),
    scheme: mongo.MONGO_SCHEME,
  },
  // Per-scope, so there is no `container` and no `defaultPort` here: both are
  // allocated per instance and stored on the managed_databases row (migration
  // 089). Everything engine-specific lives in services/managedRedis.js; this
  // entry exists so ENGINES[engine] stays the one place that answers "is this a
  // real engine, and what is its URL scheme".
  redis: {
    get image() { return redis.redisImage(); },
    container: null,
    defaultPort: null,
    containerPort: redis.REDIS_CONTAINER_PORT,
    dataPath: redis.REDIS_DATA_PATH,
    passwordEnv: redis.REDIS_PASSWORD_ENV,
    memoryMb: redis.REDIS_MEMORY_MB,
    cpus: dbCpus('redis'),
    scheme: 'redis',
    perScope: true,
  },
};

// Identifiers this module generates. Anything that fails this never reaches an
// engine: db_name and db_user are interpolated into DDL (they are identifiers,
// which no driver can bind as parameters), so this regex is the injection
// boundary, not a tidiness check.
const SAFE_IDENT = /^[a-z][a-z0-9_]{0,62}$/;

// Generated passwords are base64url, so this alphabet contains no quote,
// backslash or backtick and the literal below cannot be broken out of. Checked
// rather than assumed, because an operator-supplied or migrated password would
// reach the same code path.
const SAFE_PASSWORD = /^[A-Za-z0-9_-]{24,128}$/;

// MariaDB's user column was 32 bytes before 10.6 and Postgres truncates every
// identifier at 63. Both ceilings are enforced against the SHORTER one, so a
// name that works here works on any supported engine.
const MAX_IDENT_BYTES = 31;

// "the daemon cannot bind that host address". Native Linux says "cannot assign
// requested address"; Docker Desktop says "ports are not available: ... can't
// assign requested address". Matching only the first spelling is how the first
// run of this code failed on Desktop — the fallback never fired and the bad
// container was left behind for every later call to trip over.
const ADDR_UNAVAILABLE = /can(?:no|')t assign requested address|address not available|ports are not available/i;

/**
 * Remove a known secret from a message so it can be logged.
 *
 * Takes the secret as an argument rather than pattern-matching for
 * password-shaped strings: generated passwords are base64url, which is the same
 * alphabet as container ids, image digests and identifiers, so a shape-based
 * redactor would mangle every useful error while still missing an
 * operator-supplied password that happened to look different.
 */
function redactSecret(message, secret) {
  const text = String(message ?? '');
  if (!secret) return text;
  return text.split(secret).join('[redacted]');
}

async function dockerExec(args, opts = {}) {
  try {
    const { stdout } = await execFileAsync('docker', args, { timeout: 60000, ...opts });
    return stdout.trim();
  } catch (e) {
    // stderr first, matching docker.js: `docker run -d` writes the new container
    // id to stdout even when the run fails, so a stdout-first pick returns a
    // bare hex string and discards the reason.
    const output = e.stderr?.toString().trim() || e.stdout?.toString().trim() || e.message;
    throw new Error(output);
  }
}

/**
 * `docker ...` with a body on STDIN.
 *
 * spawn, not execFile: execFile has no `input` option (that belongs to the
 * *Sync* family), so passing one is silently ignored — the child gets an
 * inherited-empty stdin and psql/mariadb read EOF, which for psql looks like a
 * successful run of an empty script. Every provisioning statement in this module
 * travels this path, so getting it wrong would mean rows in SQLite and no
 * database in the engine. execFileSync would work and would block the event
 * loop for the length of a database DDL, which is not acceptable in a server.
 */
function dockerExecStdin(args, input, { timeout = 60000 } = {}) {
  return new Promise((resolve_, reject) => {
    const child = spawn('docker', args, { stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error(`docker ${args[0]} timed out after ${timeout}ms`));
    }, timeout);
    child.stdout.on('data', d => { out += d; });
    child.stderr.on('data', d => { err += d; });
    child.on('error', e => { clearTimeout(timer); reject(e); });
    child.on('close', code => {
      clearTimeout(timer);
      if (code === 0) return resolve_(out.trim());
      reject(new Error(err.trim() || out.trim() || `docker exited ${code}`));
    });
    // EPIPE if the child died before reading — the close handler already has the
    // real reason, so swallow it rather than replacing a useful SQL error with
    // a write error.
    child.stdin.on('error', () => {});
    child.stdin.end(input);
  });
}

// ---------------------------------------------------------------------------
// Scope -> names. ONE function, deliberately.
// ---------------------------------------------------------------------------

/**
 * A scope is `{ appId, tenant }`. tenant is null/'' today — the app itself — and
 * is the dimension multitenancy will fill in (services/tenants.js already models
 * a tenant as org+user). Everything downstream keys on the value this returns,
 * so adding the tenant dimension is a change HERE and nowhere else.
 */
export function normalizeScope(scope) {
  const appId = Number(scope?.appId);
  if (!Number.isInteger(appId) || appId <= 0) {
    throw new Error(`managedDb: scope.appId must be a positive integer, got ${JSON.stringify(scope?.appId)}`);
  }
  const tenant = scope?.tenant == null ? '' : String(scope.tenant);
  return { appId, tenant };
}

/**
 * Derive the database and role names for a scope.
 *
 *   app-scoped     { appId: 42 }                     -> crane_a42       / crane_a42_u
 *   tenant-scoped  { appId: 42, tenant: 'acme.com/u7' } -> crane_a42_t3f9a1c2b7e0
 *                                                       / crane_a42_t3f9a1c2b7e0_u
 *   sandbox        { appId: 42, tenant: SANDBOX_TENANT } -> crane_a42_sandbox
 *                                                       / crane_a42_sandbox_u
 *
 * THE TENANT IS HASHED, NOT SLUGGED, and so is anything else variable-length.
 * The tempting version builds the name from the app slug and the tenant string
 * and lets Postgres truncate at 63 bytes. Postgres truncates SILENTLY, and two
 * long scopes sharing a prefix truncate to the SAME identifier — at which point
 * the second app is handed the first app's database and every isolation grant in
 * this file is satisfied while the data is shared. That is a cross-app data leak
 * that presents as a successful deploy. A fixed-width hash of the full scope
 * string removes the failure mode instead of making it less likely, and the app
 * id (already unique, already short) carries the readable half.
 *
 * 12 hex characters is 48 bits: at the ~57 apps this platform runs, times any
 * plausible tenant count, the collision probability is negligible — and it is
 * not the last line of defence anyway, because migration 085's UNIQUE index on
 * (engine, db_name) turns a collision into a failed INSERT rather than a leak.
 */
export function namesForScope(scope) {
  const { appId, tenant } = normalizeScope(scope);
  let base = `crane_a${appId}`;
  if (tenant === SANDBOX_TENANT) {
    // A readable name rather than the tenant hash: an operator reading the
    // app's database card or `\l` must see at a glance which database is the
    // sandbox's. Cannot collide with a hashed tenant (`_t<hex>`) or with
    // another app (the app id comes first and is unique), and the UNIQUE
    // (engine, db_name) index still backs that up.
    base += '_sandbox';
  } else if (tenant) {
    const h = crypto.createHash('sha256').update(tenant).digest('hex').slice(0, 12);
    base += `_t${h}`;
  }
  const database = base;
  const username = `${base}_u`;

  // Not defensive padding: an appId large enough to breach this would produce a
  // name Postgres silently truncates, which is the exact leak the hash exists to
  // prevent. Refusing to provision is the only safe answer.
  if (Buffer.byteLength(username) > MAX_IDENT_BYTES) {
    throw new Error(
      `managedDb: derived identifier "${username}" is ${Buffer.byteLength(username)} bytes, ` +
      `over the ${MAX_IDENT_BYTES}-byte ceiling. Shorten the naming scheme rather than letting ` +
      `the engine truncate it — truncation can collide with another scope's database.`
    );
  }
  if (!SAFE_IDENT.test(database) || !SAFE_IDENT.test(username)) {
    throw new Error(`managedDb: derived unsafe identifier from scope ${JSON.stringify(scope)}`);
  }
  return { database, username };
}

function assertIdent(name) {
  if (!SAFE_IDENT.test(name) || Buffer.byteLength(name) > MAX_IDENT_BYTES) {
    throw new Error(`managedDb: refusing to build SQL with identifier ${JSON.stringify(name)}`);
  }
  return name;
}

function assertPassword(pw) {
  if (!SAFE_PASSWORD.test(pw)) {
    // The value is NEVER echoed, here or anywhere else in this module.
    throw new Error('managedDb: password contains characters outside the safe alphabet; refusing to build SQL');
  }
  return pw;
}

/** 32 chars of base64url — no quote, backslash or backtick, and URL-safe, so it
 *  needs no escaping in SQL or in a connection string. Never logged. */
function generatePassword() {
  return crypto.randomBytes(24).toString('base64url');
}

// ---------------------------------------------------------------------------
// The shared server containers
// ---------------------------------------------------------------------------

function managedDbRoot() {
  return join(resolve(process.env.DATA_DIR || './data'), 'managed-db');
}

function dataDirFor(engine) {
  return join(managedDbRoot(), engine);
}

/**
 * Host addresses to publish on. See the header: 127.0.0.1 alone is unreachable
 * from app containers on Linux, and 0.0.0.0 puts a database on the internet.
 */
async function bindAddresses() {
  const override = process.env.MANAGED_DB_BIND;
  if (override) return override.split(',').map(s => s.trim()).filter(Boolean);

  const addrs = ['127.0.0.1'];
  try {
    const gw = await dockerExec(
      ['network', 'inspect', 'bridge', '--format', '{{range .IPAM.Config}}{{.Gateway}}{{end}}'],
      { timeout: 10000 }
    );
    // host.docker.internal:host-gateway resolves to the default bridge gateway
    // on Linux. A daemon started with an explicit --host-gateway-ip breaks that
    // assumption; MANAGED_DB_BIND is the escape hatch for it.
    if (/^\d+\.\d+\.\d+\.\d+$/.test(gw) && gw !== '127.0.0.1') addrs.push(gw);
  } catch (e) {
    log.debug(`managedDb: could not read the default bridge gateway (${e.message}); publishing on loopback only`);
  }
  return addrs;
}

async function containerState(name) {
  try {
    return await dockerExec(['inspect', '-f', '{{.State.Status}}', name], { timeout: 10000 });
  } catch (_) {
    return null;
  }
}

/**
 * State plus the two labels ensureServer() decides on: whether the container
 * is AppCrane's at all (`appcrane-db`), and which server configuration it was
 * created with (`appcrane-db-config`). A missing label reads as ''.
 */
async function containerFacts(name) {
  try {
    const out = await dockerExec(
      ['inspect', '-f', '{{.State.Status}}|{{index .Config.Labels "appcrane-db"}}|{{index .Config.Labels "appcrane-db-config"}}|{{.Config.Image}}', name],
      { timeout: 10000 },
    );
    const [state, owner, config, image] = out.split('|');
    return { state: state || null, owner: owner || '', config: config || '', image: (image || '').trim() };
  } catch (_) {
    return { state: null, owner: '', config: '', image: '' };
  }
}

/**
 * One ensure at a time per server. Before TLS this was merely wasteful when two
 * deploys raced; now ensureServer() can RECREATE a container (a configuration
 * change), and two concurrent recreates would `rm -f` each other's fresh
 * container. In-process only — one AppCrane owns a DATA_DIR.
 */
const locks = new Map();
function withLock(key, fn) {
  const prev = locks.get(key) || Promise.resolve();
  const run = prev.catch(() => {}).then(fn);
  locks.set(key, run.catch(() => {}));
  return run;
}

// ---------------------------------------------------------------------------
// TLS for the servers
// ---------------------------------------------------------------------------

/**
 * The configuration a server container is created with, as a short label
 * value. ensureServer() recreates an AppCrane container whose label differs —
 * which is how every server that exists before this release gets TLS (its
 * label is empty), and how a new max_connections reaches Postgres (it is a
 * start-time parameter; ALTER SYSTEM would also need a restart).
 *
 * Deliberately NOT included: memoryMb. A memory change has never recreated a
 * running server (serverStatus() reports the live cgroup next to the configured
 * value for exactly that reason), and folding it in here would turn an env
 * tweak into a surprise restart of every app's database.
 */
function serverConfigLabel(engine) {
  const parts = { tls: tlsCfg.TLS_CONFIG_VERSION };
  if (engine === 'postgres') {
    const settings = getManagedDbSettings(getDb());
    parts.maxConnections = settings.pg_max_connections;
    // Only while on, so a server whose admin never turned it on keeps the
    // label it has and this release recreates nothing by itself. Flipping it
    // recreates the shared Postgres once (it is a start-time setting).
    if (settings.pg_stat_statements === 1) parts.pgStatStatements = 1;
  }
  // MariaDB data-at-rest encryption (managedDbEncryption.js): the mode, plus a
  // one-way tag of the key file's wrapping secret so a changed ENCRYPTION_KEY
  // recreates a container still holding the old secret. ONLY when the key is
  // loaded: a server that never turned encryption on keeps the label it has,
  // so this release recreates nothing by itself.
  if (engine === 'mariadb') {
    const mode = tde.modeFor(tde.getState(getDb()));
    if (mode !== 'none') parts.tde = `${mode}:${tde.fileKeyFingerprint()}`;
    // The Aria log flags (tde.ariaLogArgs) come with encrypt mode only. A
    // separate part so a server already encrypting before they existed is
    // recreated once to get them, and a decrypt/none server is left alone.
    if (mode === 'encrypt') parts.ariaLog = tde.ARIA_LOG_CONFIG_VERSION;
  }
  return crypto.createHash('sha256').update(JSON.stringify(parts)).digest('hex').slice(0, 12);
}

/**
 * Issue (or renew) the server certificate and write the files the container
 * mounts. SANs: the name apps dial (host.docker.internal), loopback, and every
 * address the server is published on — the bridge gateway is what
 * host.docker.internal resolves to on Linux, and a client that verifies the
 * hostname (sslmode=verify-full) checks the name, not the address, but a tool
 * dialling the IP directly should verify too.
 */
async function prepareServerTls(engine, addrs) {
  const cert = certs.ensureServerCert(engine, {
    dnsNames: [DB_HOST_FOR_CONTAINERS, 'localhost'],
    ips: [...new Set(['127.0.0.1', ...addrs.filter(a => /^\d+\.\d+\.\d+\.\d+$/.test(a))])],
    // mongod and redis-cli present the server certificate as a CLIENT too.
    bothUsages: engine === 'mongo' || engine === 'redis',
  });
  // pg_hba keeps whatever strictness syncPgHba() last decided: rewriting it
  // non-strict here would loosen a recreated server until the next sync.
  const extra = engine === 'postgres'
    ? { 'pg_hba.conf': tlsCfg.pgHbaConf({ strict: tlsCfg.isStrictPgHba(certs.readServerFile('postgres', 'pg_hba.conf')) }) }
    : {};
  const dir = certs.writeServerFiles(engine, cert, extra);
  return { dir, renewed: cert.renewed };
}

/**
 * The server-side files for ONE per-scope Redis: the shared Redis server
 * certificate (platform CA, so apps verify it exactly as before) plus that
 * instance's own client CA and AppCrane's admin certificate under it. The
 * instance CA is the only anchor the container's tls-ca-cert-file holds — see
 * managedRedis.tlsServerFlags and the dbCerts.js header for why.
 *
 * `renewed` covers the server AND admin certificates: either one being new
 * means the running container's private copy is stale.
 */
async function prepareRedisInstanceTls(dbName, addrs) {
  const server = certs.ensureServerCert('redis', {
    dnsNames: [DB_HOST_FOR_CONTAINERS, 'localhost'],
    ips: [...new Set(['127.0.0.1', ...addrs.filter(a => /^\d+\.\d+\.\d+\.\d+$/.test(a))])],
    // Still both usages: a TLS instance created before the per-instance CA
    // keeps presenting server.crt as redis-cli's client certificate (the
    // fallback in managedRedis.cliArgs) until it is converted.
    bothUsages: true,
  });
  const instanceCa = certs.ensureRedisCa(dbName);
  const admin = certs.ensureRedisAdminCert(dbName);
  const dir = certs.writeRedisServerFiles(dbName, { server, instanceCa, admin });
  return { dir, renewed: server.renewed || admin.renewed };
}

/**
 * Make a RUNNING server pick up renewed certificate files: copy them into its
 * private directory again (same fixed snippet the start command runs), then
 * ask the engine to reload. Applied connections keep their session; new ones
 * get the new certificate. A failure is logged, not thrown — the old
 * certificate is still valid for at least RENEW_BEFORE_DAYS, and the next
 * recreate picks the files up regardless.
 */
async function reloadServerTls(engine, container, coords = null) {
  try {
    await dockerExec(['exec', container, 'sh', '-c', tlsCfg.installSnippet(engine)], { timeout: 30000 });
    if (engine === 'postgres' || engine === 'mariadb') {
      await runAdminSql(engine, tlsCfg.RELOAD_STATEMENT[engine]);
    } else if (engine === 'mongo') {
      const { adminPassword } = coords || adminCoordsFor('mongo');
      await runAdminMongo(
        `db.getSiblingDB('admin').auth('${mongo.MONGO_ADMIN_USER}', '${assertPassword(adminPassword)}');\n`
        + 'const r = db.adminCommand({ rotateCertificates: 1 }); if (!r.ok) throw new Error(JSON.stringify(r));\n',
        coords || undefined,
      );
    } else if (engine === 'redis') {
      await dockerExec([...redis.cliArgs(container, { tls: true }), 'CONFIG', 'SET', 'tls-cert-file', `${certs.SERVER_RUNTIME_PATH}/server.crt`], { timeout: 15000 });
    }
    log.info(`managedDb: ${container} reloaded its renewed TLS certificate`);
  } catch (e) {
    log.warn(`managedDb: ${container} could not reload its renewed TLS certificate (${e.message}); it will use it after its next restart`);
  }
}

/**
 * Strict pg_hba: once no Postgres login can authenticate with a password
 * alone, the last pg_hba line becomes `reject` (managedDbTls.pgHbaConf), so
 * no TCP connection gets in without TLS and a client certificate — the
 * superuser and any role created by hand included. Back to scram-sha-256 the
 * moment one password-only login exists again (a catalogue app provisioned,
 * a manifest login between provision and secureLogin).
 *
 * strict needs BOTH views to be empty: SQLite's (passwordOnlyLogins) and the
 * engine's (login roles outside the cert group, superuser aside). A row that
 * says "certificate" while the engine never got the GRANT keeps the server
 * non-strict instead of locking that app out.
 *
 * Only on a RUNNING server, never starting one, and a reload, never a
 * restart: the file is copied into the container's private directory again
 * (installSnippet) and pg_reload_conf() applies it to new connections.
 * pg_hba_file_rules is checked first, because a reload of an unparsable file
 * keeps the old rules and only says so in the server log.
 *
 * `ops` is a test seam (runAdminSql, containerState, exec); production never
 * passes it.
 */
export async function syncPgHba({ ops = null, loosen = false } = {}) {
  return withLock('pg-hba', async () => {
    const o = ops || {
      runAdminSql,
      containerState,
      exec: (args) => dockerExec(args, { timeout: 30000 }),
    };
    const cfg = ENGINES.postgres;
    const logins = passwordOnlyLogins({ engine: 'postgres' });
    const have = certs.readServerFile('postgres', 'pg_hba.conf');
    const running = Boolean(serverRow('postgres')) && await o.containerState(cfg.container) === 'running';
    if (!running) {
      // loosen (provision, before CREATE ROLE): a stopped server reads the
      // host file when it starts, so the file alone is enough.
      if (loosen && tlsCfg.isStrictPgHba(have)) {
        certs.writeServerFile('postgres', 'pg_hba.conf', tlsCfg.pgHbaConf({ strict: false }));
        return { running: false, strict: false, changed: true, logins, engineRoles: [] };
      }
      return { running: false, strict: null, changed: false, logins, engineRoles: [] };
    }
    // loosen: only ever towards scram-sha-256, never decides strict.
    if (loosen && !tlsCfg.isStrictPgHba(have)) return { running: true, strict: false, changed: false, logins, engineRoles: [] };
    const engineRoles = loosen ? [] : String(await o.runAdminSql('postgres', tlsCfg.pgPasswordOnlyRolesSql()) || '')
      .split('\n').map((r) => r.trim()).filter(Boolean);
    const strict = !loosen && logins.length === 0 && engineRoles.length === 0;
    const want = tlsCfg.pgHbaConf({ strict });
    if (have === want) return { running: true, strict, changed: false, logins, engineRoles };
    const install = () => o.exec(['exec', cfg.container, 'sh', '-c', tlsCfg.installSnippet('postgres')]);
    certs.writeServerFile('postgres', 'pg_hba.conf', want);
    try {
      await install();
      const errors = String(await o.runAdminSql('postgres',
        'COPY (SELECT line_number || \': \' || error FROM pg_hba_file_rules WHERE error IS NOT NULL) TO STDOUT;') || '').trim();
      if (errors) throw new Error(`pg_hba.conf does not parse (${errors})`);
      await o.runAdminSql('postgres', tlsCfg.RELOAD_STATEMENT.postgres);
    } catch (e) {
      // Put the old file back on the host AND in the container's private
      // copy, so a later container restart does not load the rejected one.
      if (have != null) {
        certs.writeServerFile('postgres', 'pg_hba.conf', have);
        await install().catch((e2) => log.warn(`managedDb: could not copy the previous pg_hba.conf back into ${cfg.container} (${e2.message})`));
      }
      throw e;
    }
    log.info(strict
      ? 'managedDb: every Postgres login requires its client certificate; pg_hba now rejects any TCP login without one'
      : `managedDb: ${logins.length + engineRoles.length} Postgres login(s) still use a password alone; pg_hba falls back to scram-sha-256 for them`);
    return { running: true, strict, changed: true, logins, engineRoles };
  });
}

/** For the paths that change a login: a failed sync is logged, the hourly check retries it. */
async function syncPgHbaQuietly(sync = syncPgHba) {
  try {
    return await sync();
  } catch (e) {
    log.warn(`managedDb: could not update the Postgres pg_hba policy (${e.message}); the hourly login check retries it`);
    return null;
  }
}

// ---------------------------------------------------------------------------
// MariaDB data-at-rest encryption (state, key and flags: managedDbEncryption.js)
// ---------------------------------------------------------------------------

/**
 * Put the key file where the container expects it, or take it away. Returns
 * the mode the container is (re)created with. The key directory must never be
 * the data volume or inside it — checked against THIS module's idea of the
 * volume too, so the two files cannot drift apart silently.
 */
function prepareServerEncryption() {
  const mode = tde.modeFor(tde.getState(getDb()));
  if (resolve(tde.dataVolumeDir()) !== resolve(dataDirFor('mariadb'))) {
    throw new Error('managedDb: managedDbEncryption.dataVolumeDir() disagrees with the MariaDB data directory');
  }
  if (mode === 'none') tde.removeKeyFile();
  else tde.writeKeyFile(getDb());
  return mode;
}

/** Error with a code the router maps to an HTTP status. */
function encryptionError(message, code) {
  const e = new Error(message);
  e.code = code;
  return e;
}

/** Live tablespace counts and settings, or null when the server is not running. */
async function readEncryptionLive() {
  const facts = await containerFacts(ENGINES.mariadb.container);
  if (facts.state !== 'running' || facts.owner !== 'mariadb') return null;
  return tde.parseStatus(await runAdminSql('mariadb', tde.STATUS_SQL));
}

/**
 * Move app tables out of Aria and MyISAM into InnoDB while encryption is on,
 * so their rows live in encrypted tablespaces instead of files (and, for Aria,
 * a transaction log) MariaDB does not encrypt. Runs on every ensure in encrypt
 * mode: the listing is one SELECT, and an app can create a new Aria table at
 * any time. Only tables in databases AppCrane provisioned (managed_databases),
 * never the system schemas (tde.conversionPlan).
 *
 * One ALTER per table, each on its own: InnoDB rejects some tables (a row too
 * wide for its page size, an index longer than its limit), and one refusal
 * must neither stop the others nor fail the ensure that runs this. A refused
 * table stays as it is, its error goes to the platform log and the status
 * card, and it is tried again on the next ensure — the app may have changed
 * it. The ALTER copies the table and holds a lock on it meanwhile; ten minutes
 * per table is the ceiling, after which it is reported as failed.
 */
async function convertAppTablesToInnodb() {
  const databases = getDb().prepare(
    "SELECT db_name FROM managed_databases WHERE engine = 'mariadb' AND db_name IS NOT NULL"
  ).all().map(r => r.db_name);
  const rows = tde.parseConvertList(await runAdminSql('mariadb', tde.CONVERT_LIST_SQL));
  const { convert, skipped } = tde.conversionPlan(rows, { databases, assertIdent });
  const converted = [];
  const failed = [...skipped];
  for (const t of convert) {
    try {
      await runAdminSql('mariadb', t.sql, { timeout: 600000 });
      converted.push(t.name);
      log.info(`managedDb: MariaDB encryption: converted ${t.engine} table ${t.name} to InnoDB`);
    } catch (e) {
      // The client echoes the statement above its error; keep the ERROR line.
      const msg = String(e.message || e);
      const error = (msg.match(/ERROR \d+[^\n]*/)?.[0] || msg).slice(0, 300);
      failed.push({ name: t.name, engine: t.engine, error });
      log.warn(`managedDb: MariaDB encryption: could not convert ${t.engine} table ${t.name} to InnoDB; left as it is (${error})`);
    }
  }
  for (const f of skipped) log.warn(`managedDb: MariaDB encryption: not converting ${f.engine} table ${f.name}: ${f.error}`);
  return tde.recordConversion(getDb(), { converted, failed });
}

async function scanAriaEncryption() {
  const out = await dockerExec(['exec', ENGINES.mariadb.container, 'sh', '-c', tde.ARIA_SCAN_SNIPPET], { timeout: 300000 });
  return tde.parseAriaScan(out);
}

/**
 * GET /api/managed-db/encryption. READ ONLY, like serverStatus(): it reads the
 * running server (one SELECT over the admin socket) and never ensures,
 * recreates or starts anything. Never returns key material.
 */
export async function mariadbEncryptionStatus() {
  const state = tde.getState(getDb());
  let live = null;
  let error = null;
  let ariaLive = null;
  try {
    if (serverRow('mariadb')) live = await readEncryptionLive();
    if (live) ariaLive = tde.parseAriaLog(await runAdminSql('mariadb', tde.ARIA_LOG_SQL));
  } catch (e) {
    error = e.message;
  }
  const encrypting = tde.modeFor(state) === 'encrypt';
  return {
    engine: 'mariadb',
    enabled: state.enabled,
    key_loaded: state.keyLoaded,
    key_exists: state.keyExists,
    phase: tde.phaseFor(state, live),
    server_provisioned: Boolean(serverRow('mariadb')),
    server_running: Boolean(live),
    tablespaces: live ? { total: live.total, encrypted: live.encrypted, plain: live.plain, in_progress: live.in_progress } : null,
    live: live ? live.live : null,
    // What MariaDB cannot encrypt, and what is done about it (encrypt mode).
    aria_log: encrypting ? { encryptable: false, note: tde.ARIA_LOG_NOTE, live: ariaLive } : null,
    conversion: tde.getConversion(getDb()),
    error,
    caveat: tde.CAVEAT,
  };
}

/**
 * Turn encryption on or off. ON generates the key once and recreates the
 * running server with the plugin and every *_encrypt_* setting on; the
 * encryption threads then encrypt existing tablespaces in the background. OFF
 * needs `confirm` and only switches the settings off — the key stays loaded,
 * and the threads decrypt; unloadMariadbEncryptionKey() is the only way out of
 * that state. Either way the server is recreated once on its existing data
 * volume, so connections open at that moment drop.
 *
 * A platform whose MariaDB was never created just records the choice: the
 * server is then initialised with it on first use.
 */
export async function setMariadbEncryption(enabled, { confirm = false, userId = null } = {}) {
  return withLock('tde:mariadb', async () => {
    const db = getDb();
    const before = tde.getState(db);
    if (enabled) {
      tde.enable(db, userId);
    } else {
      if (!confirm) {
        throw encryptionError(
          'Turning MariaDB encryption off restarts the server and decrypts every tablespace in the background. Send confirm: true to proceed.',
          'CONFIRM_REQUIRED',
        );
      }
      tde.disable(db, userId);
      // Never ran here: nothing can have been encrypted with this key, so there
      // is no decrypt phase to wait for.
      if (!serverRow('mariadb') && before.keyLoaded) tde.markKeyUnloaded(db, userId);
    }
    const after = tde.getState(db);
    const changed = tde.modeFor(before) !== tde.modeFor(after);
    if (changed && serverRow('mariadb')) {
      log.info(`managedDb: MariaDB encryption ${enabled ? 'on' : 'off'}; recreating the MariaDB server on its existing data volume`);
      await ensureServer('mariadb');
    }
    return { restarted: changed && Boolean(serverRow('mariadb')), status: await mariadbEncryptionStatus() };
  });
}

/**
 * Stop loading the key once nothing is encrypted with it — and optionally
 * delete it. THE SERVER-SIDE SAFETY RULE: tde.unloadRefusal() over what the
 * RUNNING server reports right now (InnoDB tablespaces, live settings, an
 * aria_chk pass over every Aria table). Any reason -> refused, nothing changes.
 *
 * After the restart without the plugin the tablespaces are read once more: an
 * app could have created a table with ENCRYPTED=YES between the check and the
 * restart. If anything reads as encrypted then, or the server will not start,
 * the key is loaded again and nothing is deleted.
 */
export async function unloadMariadbEncryptionKey({ deleteKey = false, userId = null } = {}) {
  return withLock('tde:mariadb', async () => {
    const db = getDb();
    let state = tde.getState(db);
    if (state.enabled) throw encryptionError('Encryption is on. Turn it off first and wait for decryption to finish.', 'ENCRYPTION_IN_USE');
    if (state.keyLoaded) {
      const live = await readEncryptionLive();
      let aria = null;
      if (live && !tde.unloadRefusal({ state, status: live, aria: { complete: true, encrypted: [], unreadable: [] } })) {
        // InnoDB is plain and the server runs in decrypt mode: only now is a
        // rebuild of an encrypted Aria table guaranteed to come out plain.
        aria = await scanAriaEncryption();
        const { sql } = tde.ariaRebuildSql(aria.encrypted);
        if (sql.length) {
          log.info(`managedDb: rebuilding ${sql.length} encrypted Aria table(s) without encryption before unloading the MariaDB key`);
          await runAdminSql('mariadb', sql.join('\n'));
          aria = await scanAriaEncryption();
        }
      }
      const refusal = tde.unloadRefusal({ state, status: live, aria });
      if (refusal) throw encryptionError(refusal, 'ENCRYPTION_IN_USE');

      tde.markKeyUnloaded(db, userId);
      let reason = null;
      try {
        await ensureServer('mariadb');
        const after = tde.parseStatus(await runAdminSql('mariadb', tde.STATUS_SQL));
        if (after.plain !== after.total) reason = `${after.total - after.plain} tablespace(s) read as encrypted after the restart`;
      } catch (e) {
        reason = `MariaDB did not start without the key (${e.message})`;
      }
      if (reason) {
        tde.markKeyLoaded(db, userId);
        await ensureServer('mariadb').catch((e) => log.error(`managedDb: could not reload the MariaDB key: ${e.message}`));
        throw encryptionError(`${reason}. The key was loaded again and nothing was deleted.`, 'ENCRYPTION_IN_USE');
      }
      state = tde.getState(db);
    }
    if (deleteKey && state.keyExists) {
      tde.deleteKey(db);
      tde.removeKeyFile();
    }
    return mariadbEncryptionStatus();
  });
}

function serverRow(engine) {
  return getDb().prepare('SELECT * FROM managed_db_servers WHERE engine = ?').get(engine) || null;
}

function upsertServerRow(engine, cfg, port, adminPassword) {
  getDb().prepare(`
    INSERT INTO managed_db_servers (engine, container_name, image, host_port, admin_password_enc)
    VALUES (?, ?, ?, ?, ?)
    ON CONFLICT(engine) DO UPDATE SET container_name = excluded.container_name, image = excluded.image
  `).run(engine, cfg.container, cfg.image, port, encrypt(adminPassword));
}

/**
 * Wait until the server is serving on TCP, which is the only readiness signal
 * that means anything here.
 *
 * BOTH images run a TEMPORARY server during first-time initialisation — postgres
 * with listen_addresses='', MariaDB with --skip-networking — and then restart it
 * for real. A readiness probe over the unix socket therefore goes GREEN in the
 * middle of init, and the provisioning statements that follow land on a server
 * that is about to be shut down and reinitialised. Probing TCP on 127.0.0.1
 * inside the container is the check that cannot pass early, because TCP is
 * exactly what the temporary server does not offer.
 *
 * MONGO'S image has the same two-phase init — docker-entrypoint.sh forces the
 * temporary server onto `--bind_ip 127.0.0.1 --port 27017` — so probing the
 * container's LOOPBACK would go green mid-init for the same reason. Its probe
 * targets the container's ROUTABLE address on the REAL port instead, which the
 * temporary server offers on neither count. Measured, polling both once a
 * second from container start:
 *
 *   t=1s  tempmongod(127.0.0.1:27017)=[up]     realport(routableIP:47021)=[MongoNetworkError]
 *   t=3s  tempmongod(127.0.0.1:27017)=[gone]   realport(routableIP:47021)=[up]
 *
 * NO probe carries a credential. pg_isready needs none, mongosh's `hello` is
 * answerable before authentication, and mariadb-admin is given a username that
 * does not exist: once the server is up it answers "Access denied", which
 * proves the server is accepting and authenticating TCP connections just as
 * well as a successful ping would — without putting the superuser password in
 * the host's process table on every poll.
 */
async function waitReady(engine, port, { timeoutMs = 120000, secrets = [] } = {}) {
  const cfg = ENGINES[engine];
  const probe = engine === 'postgres'
    ? ['exec', cfg.container, 'pg_isready', '-q', '-h', '127.0.0.1', '-p', String(cfg.containerPort), '-U', 'postgres']
    : engine === 'mongo'
    ? mongo.readyProbeArgs(cfg.container, port)
    : ['exec', cfg.container, 'mariadb-admin', 'ping', '--protocol=tcp', '-h', '127.0.0.1',
       '-P', String(cfg.containerPort), '-u', 'appcrane_readiness_probe', '--skip-ssl'];
  const upAnyway = /access denied|using password/i;
  const deadline = Date.now() + timeoutMs;
  let last = '';
  while (Date.now() < deadline) {
    try {
      const out = await dockerExec(probe, { timeout: 20000 });
      // mongosh exits 0 even when it cannot reach the server on some paths, so
      // the probe asserts on what it PRINTED rather than on the exit code.
      if (engine !== 'mongo' || /MONGO_READY 1/.test(out)) return;
      last = out;
      await new Promise(r => setTimeout(r, 1000));
      continue;
    } catch (e) {
      if (engine === 'mariadb' && upAnyway.test(e.message)) return;
      last = e.message;
      await throwIfExited(cfg.container, engine, secrets);
      await new Promise(r => setTimeout(r, 1000));
    }
  }
  throw new Error(`managedDb: ${engine} container did not become ready within ${timeoutMs}ms (last probe: ${last})`);
}

export { waitReady as _waitReadyForTests };

/**
 * Stop waiting for a container that has stopped. `restarting` is not final:
 * the servers run with --restart=on-failure:2, so Docker is still retrying.
 * `exited` / `dead` (retries used up, or a clean exit) and a removed container
 * are, and waiting the full timeout for them only hides the reason.
 */
async function throwIfExited(container, engine, secrets = []) {
  let state;
  let exitCode;
  try {
    [state, exitCode] = (await dockerExec(['inspect', '-f', '{{.State.Status}}|{{.State.ExitCode}}', container], { timeout: 10000 })).split('|');
  } catch (e) {
    if (!NO_SUCH_CONTAINER.test(e.message)) return;
    throw new Error(`managedDb: the ${engine} container ${container} no longer exists; it was removed before it became ready`);
  }
  if (state !== 'exited' && state !== 'dead') return;
  let tail = '';
  try {
    const { stdout, stderr } = await execFileAsync('docker', ['logs', '--tail', '20', container], { timeout: 10000, maxBuffer: 4 * 1024 * 1024 });
    tail = [stdout, stderr].map(t => String(t || '').trim()).filter(Boolean).join('\n');
  } catch (e) {
    tail = `(could not read its logs: ${e.stderr?.toString().trim() || e.message})`;
  }
  for (const secret of secrets) tail = redactSecret(tail, secret);
  if (engine === 'mongo' && isMongodKernelRefusal(tail)) {
    const { kernel } = await dockerHostMongoCompat();
    throw mongoKernelError(kernel || 'unknown');
  }
  throw new Error(
    `managedDb: the ${engine} container ${container} stopped with exit code ${exitCode} before it became ready. ` +
    `Last log lines:\n${tail || '(no log output)'}`,
  );
}

/**
 * Start the shared server for an engine if it is not already running, and return
 * its connection coordinates. Idempotent, and LAZY — nothing here runs until an
 * app actually asks for a database, so a platform whose apps need no SQL server
 * never pays for one.
 */
export async function ensureServer(engine) {
  const cfg = ENGINES[engine];
  if (!cfg) throw new Error(`managedDb: unknown engine '${engine}' (supported: ${SUPPORTED_ENGINES.join(', ')})`);
  if (cfg.perScope) {
    // Not a "not implemented" — there is no such object to ensure. A caller
    // that reaches here is holding an engine-shaped assumption that does not
    // apply, and silently returning something would let it hand an app a port
    // that belongs to nothing.
    throw new Error(
      `managedDb: '${engine}' has no shared server — it runs one container per scope. ` +
      `Use provision(scope, '${engine}') instead of ensureServer('${engine}').`
    );
  }
  if (engine === 'mongo') {
    // A server with no row holds no data yet: creating it is creating Community
    // or Enterprise from scratch, which APPCRANE_FIPS=require decides
    // (services/fipsMongo.js). An existing server is started as it is.
    if (!serverRow('mongo')) fipsMongo.assertNewMongoDatabase('start a new managed MongoDB server');
    await assertMongoKernelCompatible(cfg.image);
  } else fipsImages.resolveImage(engine);
  return withLock(`server:${engine}`, () => ensureServerLocked(engine, cfg));
}

async function ensureServerLocked(engine, cfg) {
  let row = serverRow(engine);
  const port = row?.host_port || cfg.defaultPort;
  const adminPassword = row ? decrypt(row.admin_password_enc) : generatePassword();
  if (!row) {
    upsertServerRow(engine, cfg, port, adminPassword);
    row = serverRow(engine);
  }

  // Certificate files first: a container about to be created mounts them, and
  // one that is running may need to reload them.
  const addrs = await bindAddresses();
  const tls = await prepareServerTls(engine, addrs);
  // The MariaDB key file, rewritten from SQLite BEFORE anything can start or
  // create the container — including the plain `docker start` below, which
  // reuses the existing mount. This is what lets a restored host (deployhub.db
  // back, DATA_DIR/managed-db/_tde gone) open its encrypted data.
  const tdeMode = engine === 'mariadb' ? prepareServerEncryption() : 'none';
  const wantConfig = serverConfigLabel(engine);

  const facts = await containerFacts(cfg.container);
  let state = facts.state;
  const ours = facts.owner === engine;

  // An AppCrane container created with a different configuration — no TLS
  // (every server before this release) or another max_connections — is
  // recreated. The data is in the volume, not the container. The connections
  // open at that moment drop and reconnect; that is the one-time cost of
  // turning TLS on, and it is logged so it is never a mystery.
  //
  // ONLY containers carrying AppCrane's own `appcrane-db` label. A foreign
  // container of the same name (another AppCrane on this Docker host, a test
  // run, a hand-run `docker run`) is never removed here — it falls through to
  // verifyAdminLogin(), which refuses it by name, and to the check below.
  if (state && ours && facts.config !== wantConfig) {
    log.info(
      `managedDb: ${cfg.container} was created with a different server configuration ` +
      `(${facts.config || 'no TLS'} -> ${wantConfig}); recreating it on its existing data volume`,
    );
    await dockerExec(['rm', '-f', cfg.container], { timeout: 60000 }).catch(() => {});
    state = null;
  }

  if (state && state !== 'running') {
    // exited / created / paused: the volume is intact and the password matches
    // the row, so a start is enough and a recreate would only risk the data.
    try {
      await dockerExec(['start', cfg.container], { timeout: 60000 });
    } catch (e) {
      // A container CREATED with a port binding the host cannot provide never
      // starts, and retrying `docker start` forever just repeats the same
      // error — which is what a run against Docker Desktop produced before this
      // branch existed. Recreate it against the bindable address instead. The
      // data is in the volume, not the container, so nothing is lost.
      if (!ADDR_UNAVAILABLE.test(e.message)) throw e;
      log.info(`managedDb: ${cfg.container} cannot start on its recorded bindings; recreating`);
      await dockerExec(['rm', '-f', cfg.container], { timeout: 60000 }).catch(() => {});
      await createServerContainer(engine, cfg, port, adminPassword, tls.dir);
    }
  } else if (!state) {
    // Only a server that did not exist is admitted: a recreate restores memory
    // this database already held, and refusing it would leave it down.
    if (!facts.state) {
      await admitContainer({ name: cfg.container, memoryMb: cfg.memoryMb, cpus: cfg.cpus, kind: 'db', what: 'database start', subject: `the managed ${engine} server` });
    }
    await createServerContainer(engine, cfg, port, adminPassword, tls.dir);
  }
  if (engine === 'mongo' && fipsMongo.serverEdition() === mongo.MONGO_EDITION_COMMUNITY) fipsMongo.noteCommunityStart();

  await waitReady(engine, port, { secrets: engine === 'mongo' ? [adminPassword, mongo.keyfileFor(adminPassword)] : [adminPassword] });
  await ensureAdminCredentialFile(engine, adminPassword);
  await verifyAdminLogin(engine, { adopted: state === 'running' });
  if (tdeMode === 'decrypt' && ours) {
    // Starting with innodb_encrypt_tables=OFF does not start decryption; the
    // statement on the running server does (measured; see DECRYPT_KICK_SQL).
    // Idempotent, so it is issued on every ensure while decrypting.
    await runAdminSql('mariadb', tde.DECRYPT_KICK_SQL);
  }
  if (state && !ours) {
    // Reached only for a foreign container the admin check did not already
    // refuse (Postgres's admin path is the unix socket and checks no
    // password). It has none of the TLS configuration below, so a login that
    // must present a client certificate could never connect to it.
    throw new Error(
      `managedDb: the container '${cfg.container}' is not one AppCrane created (it has no appcrane-db=${engine} label), ` +
      'so AppCrane will not configure TLS on it or hand its databases to apps. ' +
      'Stop or rename that container if it is not AppCrane\'s, then retry.',
    );
  }
  if (tls.renewed && facts.state === 'running' && facts.config === wantConfig) {
    await reloadServerTls(engine, cfg.container, engine === 'mongo' ? { port, adminPassword } : null);
  }
  await hardenServer(engine, port, adminPassword);
  if (engine === 'postgres') await syncPgHbaQuietly();
  if (tdeMode === 'encrypt' && ours) {
    // Logged, never thrown: a conversion problem must not stop a deploy from
    // getting its database. The summary (and any failures) is on the card.
    await convertAppTablesToInnodb().catch((e) => log.warn(`managedDb: MariaDB encryption: Aria/MyISAM conversion did not run (${e.message})`));
  }
  return { engine, host: DB_HOST_FOR_CONTAINERS, port, container: cfg.container };
}

/**
 * The container argv after the image: the fixed TLS install snippet, then the
 * image's own entrypoint with the server flags as separate argv elements
 * ("$@"), so no flag value is ever parsed by a shell. docker-entrypoint.sh is
 * invoked explicitly for the same reason managedMongo/managedRedis do it: it
 * is what initialises an empty data directory, and both SQL images also run a
 * temporary init server that receives these same flags.
 */
function serverCommandFor(engine, port) {
  if (engine === 'mongo') return mongo.serverCommand(port, { tls: true });
  if (engine === 'postgres') {
    const settings = getManagedDbSettings(getDb());
    const flags = tlsCfg.pgServerArgs({
      maxConnections: settings.pg_max_connections,
      pgStatStatements: settings.pg_stat_statements === 1,
    });
    return ['sh', '-c', `${tlsCfg.installSnippet(engine)} && exec docker-entrypoint.sh "$@"`, 'sh', ...flags];
  }
  // MariaDB: the TLS flags, plus the encryption flags and the key install
  // snippet when the key is loaded (both fixed literals; see
  // managedDbEncryption.js).
  const mode = tde.modeFor(tde.getState(getDb()));
  const snippet = mode === 'none'
    ? tlsCfg.installSnippet(engine)
    : `${tlsCfg.installSnippet(engine)} && ${tde.installSnippet()}`;
  return ['sh', '-c', `${snippet} && exec docker-entrypoint.sh "$@"`, 'sh', ...tlsCfg.mariadbServerArgs(), ...tde.serverArgs(mode)];
}

/**
 * Create and start the shared server container.
 *
 * The bridge-gateway publish is best-effort by design (see the header): it is
 * what makes Linux work and it is unbindable on Docker Desktop, where the
 * loopback publish alone is what apps reach. Rather than sniffing the platform,
 * ask for both and fall back when the daemon says it cannot bind — the daemons
 * disagree on the wording ("cannot assign requested address" on native Linux,
 * "ports are not available: ... can't assign requested address" on Desktop), so
 * ADDR_UNAVAILABLE matches both. A miss here is not silent: it surfaces as a
 * failed provision, not as a database quietly published somewhere else.
 */
async function createServerContainer(engine, cfg, port, adminPassword, tlsDir) {
  const dir = dataDirFor(engine);
  mkdirSync(dir, { recursive: true });

  // The superuser password goes in through --env-file rather than -e so it
  // never appears in the host's process table, where any local user can read
  // it. It is still visible in `docker inspect` — that is unavoidable for an
  // image that takes its init credential from the environment, and reading it
  // needs docker socket access, which is already root-equivalent.
  //
  // MONGO NEEDS THREE VARIABLES, not one: the image's two init variables plus
  // the replica set's internal-auth key, which is derived from this same
  // password rather than stored separately (services/managedMongo.js explains
  // why). The run command materialises the key file from it inside the
  // container, so the key never touches the host's process table either.
  //
  // MARIADB WITH ENCRYPTION carries one more: the key file's wrapping secret,
  // which the start command moves to a tmpfs and unsets before the server
  // starts (managedDbEncryption.js). Same lifetime as the root password: in
  // this file for the one `docker run`, then deleted.
  const tdeMode = engine === 'mariadb' ? tde.modeFor(tde.getState(getDb())) : 'none';
  const envFile = envFileFor(engine);
  writeFileSync(
    envFile,
    engine === 'mongo'
      ? mongo.envFileBody(adminPassword)
      : `${cfg.passwordEnv}=${adminPassword}\n${tdeMode === 'none' ? '' : tde.envFileLine()}`,
    { mode: 0o600 },
  );

  const args = [
    'run', '-d',
    '--name', cfg.container,
    '--label', 'appcrane=true',
    '--label', `appcrane-db=${engine}`,
    '--label', `appcrane-db-config=${serverConfigLabel(engine)}`,
    '--restart=on-failure:2',
    OOM_DB_FLAG,
    CPU_DB_FLAG,
    `--cpus=${cfg.cpus}`,
    `--memory=${cfg.memoryMb}m`,
    // Equal to --memory: Docker's spelling for "no swap at all". Omitting it
    // silently doubles the real ceiling on any host that has swap. Same
    // reasoning as docker.js's app containers.
    `--memory-swap=${cfg.memoryMb}m`,
    // Guaranteed half its cap (memoryGuarantee.js dbGuarantee), the figure
    // memory admission counts for a database start; the cap stays the wall.
    `--memory-reservation=${dbGuarantee(cfg.memoryMb).mb}m`,
    '--security-opt', 'no-new-privileges',
    '--cap-drop', 'NET_RAW',
    '--log-opt', 'max-size=10m',
    '--log-opt', 'max-file=3',
    '--env-file', envFile,
    '-v', `${dir}:${cfg.dataPath}`,
    // The certificate files, read-only, from outside the data volume
    // (services/dbCerts.js explains both halves). The start command copies
    // them to a private directory owned by the engine user.
    '-v', tlsCfg.serverMountArg(tlsDir),
    // The wrapped MariaDB key file: read-only, from DATA_DIR/managed-db/_tde,
    // a sibling of the data volume above and never inside it; plus the tmpfs
    // the start command copies it into.
    ...(tdeMode === 'none' ? [] : tde.runArgs(tde.keyDir())),
    ...(engine === 'mongo' ? mongo.extraRunArgs(DB_HOST_FOR_CONTAINERS) : []),
  ];
  // Community or Enterprise in FIPS mode, and which image (services/fipsMongo.js).
  const mongoRun = engine === 'mongo' ? fipsMongo.mongoPlan() : null;
  if (mongoRun) args.push('--label', `appcrane-mongo-edition=${mongoRun.edition}`);
  // NOT `--network appcrane-apps`: see the header. On that bridge the
  // app -> gateway -> database hop is a same-bridge hairpin, which
  // enable_icc=false drops. The default bridge makes it a cross-bridge hop,
  // which is the one that was measured working.
  // `portMirrors` engines listen on the SAME number the host publishes, so the
  // one address in a replica set config is correct from both sides. Everything
  // else maps a distinct host port onto the image's default.
  const containerPort = cfg.portMirrors ? port : cfg.containerPort;
  for (const addr of await bindAddresses()) {
    args.push('-p', `${addr}:${port}:${containerPort}`);
  }
  if (mongoRun) {
    args.push(...mongo.editionRunArgs(mongoRun.edition), mongoRun.image);
    args.push(...mongo.serverCommand(port, { tls: true, edition: mongoRun.edition }));
  } else {
    args.push(fipsImages.serverImageFor(engine, serverRow(engine)?.image || null).image);
    args.push(...serverCommandFor(engine, port));
  }

  try {
    await dockerExec(args, { timeout: 180000 });
  } catch (e) {
    // Retry without the bridge-gateway publish. On Docker Desktop
    // host.docker.internal is a Mac-side address that cannot be bound inside
    // the VM ("bind: cannot assign requested address"), and there the
    // loopback publish alone is what apps actually reach — measured.
    if (ADDR_UNAVAILABLE.test(e.message)) {
      log.info(`managedDb: bridge-gateway publish unavailable for ${engine}; publishing on loopback only`);
      // Drop every `-p <addr>:...` pair whose address is not loopback, taking
      // the flag and its value together. A filter that tests each element
      // independently leaves the orphaned `-p` behind and docker then reads
      // the image name as the port spec.
      const loopbackOnly = [];
      for (let i = 0; i < args.length; i++) {
        if (args[i] === '-p' && !args[i + 1].startsWith('127.0.0.1')) { i++; continue; }
        loopbackOnly.push(args[i]);
      }
      // A half-created container from the failed run would make the retry fail
      // with "name already in use", which reads as an unrelated problem.
      await dockerExec(['rm', '-f', cfg.container], { timeout: 60000 }).catch(() => {});
      await dockerExec(loopbackOnly, { timeout: 180000 });
    } else {
      throw e;
    }
  } finally {
    // The plaintext credential must not outlive the one `docker run` that
    // needs it. Best-effort: a leftover file is a finding, not a crash.
    try { rmSync(envFile, { force: true }); } catch (_) {}
  }
  if (mongoRun?.edition === mongo.MONGO_EDITION_ENTERPRISE_FIPS) {
    fipsMongo.recordServerEdition(mongoRun.edition, mongoRun.image, null);
    getDb().prepare("UPDATE managed_db_servers SET image = ? WHERE engine = 'mongo'").run(mongoRun.image);
  }
  log.info(`managedDb: started shared ${engine} server on 127.0.0.1:${port}${mongoRun ? ` (${mongoRun.edition}, ${mongoRun.image})` : ''}`);
}

/**
 * MariaDB's client cannot take a password on stdin while stdin is carrying the
 * script, and passing --password on the command line publishes the superuser
 * credential to the host's process table on every provisioning call. So the
 * credential is written INSIDE the container, over stdin, at 0600, and the
 * client picks it up from there. Rewritten on every ensureServer() because it
 * lives in the container's writable layer, not the volume, and so does not
 * survive a recreate.
 *
 * Postgres needs nothing equivalent: the official image ships
 * `local all all trust` in pg_hba.conf (verified by reading the file out of a
 * running container), so `docker exec -u postgres ... psql` authenticates over
 * the unix socket with no password anywhere.
 */
async function ensureAdminCredentialFile(engine, adminPassword) {
  if (engine !== 'mariadb') return;
  const body = `[client]\nuser=root\npassword=${adminPassword}\nprotocol=socket\n`;
  // The credential travels on stdin. It is a fixed shell string with nothing
  // interpolated into it, so this does not violate the "no user strings in
  // sh -c" rule — the variable part never touches argv at all.
  await dockerExecStdin(
    ['exec', '-i', ENGINES.mariadb.container, 'sh', '-c', 'cat > /root/.my.cnf && chmod 600 /root/.my.cnf'],
    body,
    { timeout: 30000 }
  );
}

/**
 * Prove the root password on record opens this server, before anything uses it.
 *
 * ensureServer() adopts a container that is already running under the expected
 * name, and MariaDB takes its root password from the environment only when its
 * data directory is initialised for the first time. So the password in the row
 * and the one the server accepts can disagree: a container of that name started
 * by something else (another AppCrane on the same Docker host, a test run, a
 * hand-run `docker run`), or a data directory initialised by another install.
 * Before v2.92.3 that surfaced later, mid-provision, as a bare
 * "ERROR 1045 (28000): Access denied for user 'root'@'localhost'", with
 * nothing saying which server or why. Measured with a mariadb:11.4 container
 * of the expected name already running under a different password.
 *
 * Postgres needs no check: its admin path is the unix socket with `trust`, so
 * the password is not consulted. Mongo authenticates in every admin script and
 * reports its own failure there.
 */
async function verifyAdminLogin(engine, { adopted }) {
  if (engine !== 'mariadb') return;
  const { container } = ENGINES.mariadb;
  try {
    await runAdminSql('mariadb', 'SELECT 1;');
  } catch (e) {
    if (!/Access denied|ERROR 1045/i.test(e.message)) throw e;
    throw new Error(
      `managedDb: the MariaDB server in container '${container}' refuses the root password AppCrane has on record, ` +
      'so AppCrane will not use it. ' +
      (adopted
        ? `That container was already running when AppCrane looked for it, and AppCrane did not start it with this password: ` +
          'another AppCrane on the same Docker host, a test run or a manual `docker run` may be using the same name. '
        : `Its data directory (${dataDirFor('mariadb')}) was initialised with a different root password, ` +
          'for example restored from another install; MariaDB ignores the password given at start once data exists. ') +
      `To fix: stop or rename that container if it is not AppCrane's, or restore the database row that matches its data, ` +
      `then retry. (${e.message.trim().split('\n').pop()})`,
    );
  }
}

/**
 * Server-wide hardening, applied on every ensure so a hand-restored volume or a
 * hand-created role cannot leave the server in the pre-hardening state.
 *
 * Postgres only, and it is the single most important statement in this module.
 * A FRESH POSTGRES ROLE CAN CONNECT TO EVERY DATABASE BY DEFAULT — CONNECT is
 * granted to PUBLIC on database creation. Without these revokes, app A's role
 * logs into `postgres` (or template1, or any database provisioned before the
 * revoke shipped) and the per-database grants below are decorative.
 *
 * MariaDB needs no equivalent: its privileges are per-database from the start
 * and a user with no grant on a database cannot USE it.
 *
 * MONGO'S equivalent is not a revoke, it is the replica set. Bringing the set
 * up belongs here for exactly the reason the revokes do: it must be re-asserted
 * on EVERY ensure, so a container recreated after `docker rm` or a data
 * directory restored by hand comes back configured rather than sitting
 * uninitialised until the first app fails to connect. The script is idempotent
 * and refuses loudly if the set is configured for an address that is not the
 * one apps are handed — see managedMongo.initiateScript().
 */
async function hardenServer(engine, port, adminPassword) {
  if (engine === 'mongo') {
    await runAdminMongo(
      mongo.initiateScript({ adminPassword, memberHost: `${DB_HOST_FOR_CONTAINERS}:${port}` }),
      { port, adminPassword },
    );
    return;
  }
  if (engine !== 'postgres') return;
  await runAdminSql('postgres', [
    'REVOKE CONNECT ON DATABASE postgres FROM PUBLIC;',
    'REVOKE CONNECT ON DATABASE template1 FROM PUBLIC;',
    // The group pg_hba keys "TLS + client certificate + password" on. Created
    // here, idempotently, so it exists before any login is granted into it.
    tlsCfg.pgCertGroupSql(),
    tlsCfg.pgTlsGroupSql(),
  ].join('\n'));
}

/** Stop the shared server. The volume, and therefore the data, is untouched. */
export async function stopServer(engine) {
  const cfg = ENGINES[engine];
  if (!cfg) throw new Error(`managedDb: unknown engine '${engine}'`);
  if (cfg.perScope) {
    // Every instance this platform knows about. Same contract as the shared
    // case: the containers go, the volumes under DATA_DIR stay, so a later
    // provision() finds its data where it left it.
    for (const row of getDb().prepare(
      'SELECT container_name FROM managed_databases WHERE engine = ? AND container_name IS NOT NULL'
    ).all(engine)) {
      await dockerExec(['rm', '-f', row.container_name], { timeout: 60000 }).catch(() => {});
    }
    return;
  }
  await dockerExec(['rm', '-f', cfg.container], { timeout: 60000 }).catch(() => {});
}

/**
 * Move the shared MongoDB server from Community to Enterprise in FIPS mode on
 * its existing data (services/fipsMongo.js). Measured on mongo:8.0 data opened
 * by mongodb-enterprise-server 8.0.38-ubi9 with --tlsFIPSMode: the documents
 * and users are there, SCRAM-SHA-256 logins work and SCRAM-SHA-1 is refused
 * ("Received authentication for mechanism SCRAM-SHA-1 which is not enabled").
 * Every app's Mongo connection drops while the server restarts. If the
 * Enterprise server does not come up in FIPS mode, the server is started again
 * on Community on the same data (measured to open it) and the error is thrown.
 */
export async function convertMongoServer(user, { confirm = false } = {}) {
  const cfg = ENGINES.mongo;
  const setup = fipsMongo.enterpriseConfig();
  if (!setup.ready) {
    throw new AppError(`MongoDB Enterprise is not set up yet (missing: ${setup.missing.join(', ')}). Set the pinned image and confirm the subscription first.`, 409, 'FIPS_MONGO_NOT_READY');
  }
  const edition = fipsMongo.serverEdition();
  if (edition !== mongo.MONGO_EDITION_COMMUNITY) {
    throw new AppError(edition ? 'The managed MongoDB server already runs MongoDB Enterprise in FIPS mode.' : 'There is no managed MongoDB server to convert; the first database will be created on Enterprise.', 409, 'FIPS_MONGO_NOTHING_TO_CONVERT');
  }
  if (confirm !== true) {
    throw new AppError(
      'Converting restarts the shared MongoDB server on MongoDB Enterprise in FIPS mode: every app\'s MongoDB connection drops while it restarts,'
      + ' and logins that ask for SCRAM-SHA-1 stop working (SCRAM-SHA-256 keeps working). Pass confirm=true to proceed.',
      400, 'CONFIRM_REQUIRED',
    );
  }
  return withLock('server:mongo', async () => {
    const from = (await containerFacts(cfg.container)).image || serverRow('mongo')?.image || cfg.image;
    logAudit(user.id, null, 'mongo-enterprise-convert', { phase: 'start', from, to: setup.image });
    await dockerExec(['stop', '-t', '60', cfg.container], { timeout: 120000 }).catch(() => {});
    await dockerExec(['rm', '-f', cfg.container], { timeout: 60000 }).catch(() => {});
    fipsMongo.recordServerEdition(mongo.MONGO_EDITION_ENTERPRISE_FIPS, setup.image, user);
    try {
      await ensureServerLocked('mongo', cfg);
      const logs = await execFileAsync('docker', ['logs', cfg.container], { timeout: 30000, maxBuffer: 16 * 1024 * 1024 });
      if (!`${logs.stdout}${logs.stderr}`.includes(mongo.MONGO_FIPS_ACTIVATED)) {
        throw new Error(`the Enterprise server started without logging "${mongo.MONGO_FIPS_ACTIVATED}"`);
      }
    } catch (e) {
      const why = String(e.message || e).slice(0, 600);
      log.error(`managedDb: MongoDB Enterprise conversion failed, starting Community again: ${why}`);
      fipsMongo.recordServerEdition(mongo.MONGO_EDITION_COMMUNITY, null, user);
      getDb().prepare("UPDATE managed_db_servers SET image = ? WHERE engine = 'mongo'").run(cfg.image);
      await dockerExec(['rm', '-f', cfg.container], { timeout: 60000 }).catch(() => {});
      let restored = true;
      let restoreError = null;
      try { await ensureServerLocked('mongo', cfg); } catch (e2) { restored = false; restoreError = String(e2.message || e2).slice(0, 300); }
      logAudit(user.id, null, 'mongo-enterprise-convert', { phase: 'rolled-back', error: why, restored, restore_error: restoreError });
      throw new AppError(
        `MongoDB Enterprise did not start in FIPS mode on the existing data: ${why}. `
        + (restored ? 'The server was started again on Community with the same data.' : `Starting it again on Community also failed: ${restoreError}.`),
        502, 'FIPS_MONGO_CONVERT_FAILED',
      );
    }
    logAudit(user.id, null, 'mongo-enterprise-convert', { phase: 'done', from, to: setup.image });
    return { edition: mongo.MONGO_EDITION_ENTERPRISE_FIPS, image: setup.image };
  });
}

// ---------------------------------------------------------------------------
// Redis: one container per scope
// ---------------------------------------------------------------------------
//
// The SQL half of this file provisions INSIDE a server that is already running.
// Redis provisions the server itself, so the two halves of "create the thing"
// and "create the credential" collapse into one function — but the ordering
// discipline is identical: the SQLite row is written first, and a failure after
// it rolls both back.

/** Each instance keeps its snapshot in its own directory under DATA_DIR. */
function redisDataDir(dbName) {
  return join(dataDirFor('redis'), assertIdent(dbName));
}

/**
 * Where an --env-file lives: OUTSIDE the directory the container mounts.
 *
 * v2.71.1. It used to be written into the data directory itself, which is
 * wrong twice over.
 *
 * The failure that surfaced it is Linux-only, which is why macOS never showed
 * it: the data directory is bind-mounted as the database's own volume, the
 * server writes into it as ITS uid (redis is 999, postgres 999, mongo 999), and
 * the next provision then cannot rewrite `.init-env` in a directory it no
 * longer owns -- `EACCES: permission denied`. Docker Desktop's file sharing
 * remaps ownership to the invoking user, so the same code passed locally and
 * failed on the first real Linux runner.
 *
 * The other half is worse and was silent on both platforms: a file holding the
 * superuser password sat inside the volume the database mounts, so the database
 * process could read its own init credential back off `/data/.init-env` for the
 * lifetime of the container. Nothing needed it there -- `docker run --env-file`
 * reads it on the HOST, before the container exists.
 *
 * So env files live in a sibling `_env` directory, 0700, never mounted.
 */
function envFileFor(engine, dbName = null) {
  // A SIBLING of dataDirFor(engine), never a child of it. `dataDirFor` IS the
  // bind-mounted volume for the three shared engines -- createServerContainer
  // passes that exact directory to `-v ${dir}:${cfg.dataPath}` -- so a `_env`
  // subdirectory would land inside the volume and reproduce both halves of the
  // bug on postgres, mariadb and mongo while looking fixed on redis.
  //
  // It is also outside every per-scope instance directory, which is what makes
  // the Linux EACCES go away: the server takes ownership of what it mounts, and
  // nothing AppCrane has to rewrite may live in there.
  const dir = join(managedDbRoot(), '_env', engine);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  return join(dir, dbName === null ? 'server.env' : `${assertIdent(dbName)}.env`);
}

/**
 * Start (or restart) one scope's Redis and put its ACL user back.
 *
 * Idempotent and self-healing, in the same spirit as ensureServer(): a
 * container that exists but is stopped is started, one that has been removed is
 * recreated against its recorded port, and the ACL user is re-applied every
 * time because Redis holds ACLs in memory only — there is no aclfile, so a
 * restart drops every user except `default`.
 */
async function ensureRedisInstance({ container, dbName, username, password, port, tls = false }) {
  assertIdent(dbName);
  assertIdent(username);
  assertPassword(password);

  // A TLS instance (a deployhub.json login) mounts its OWN server directory:
  // the shared Redis server certificate plus the instance's client CA. A
  // catalogue instance stays plain — see managedRedis.tlsServerFlags.
  const tlsFiles = tls ? await prepareRedisInstanceTls(dbName, await bindAddresses()) : null;
  const wantConfig = tls ? redis.REDIS_TLS_CONFIG_VERSION : '';
  fipsImages.resolveImage('redis');
  const facts = await containerFacts(container);
  let state = facts.state;
  const image = fipsImages.serverImageFor('redis', facts.owner === 'redis' ? facts.image || null : null).image;
  // Converting an existing instance is a recreate: the port mode and the CA
  // file are start-time flags. Same volume (the RDB is untouched), same port,
  // same password. Two conversions take this branch: plain -> TLS, and a TLS
  // instance created before the per-instance CA (label 'tls1', trusting the
  // platform CA) -> one trusting only its own CA. Never TLS -> plain: a
  // catalogue ensure (tls false) does not reach this branch.
  if (state && facts.owner === 'redis' && facts.config !== wantConfig && tls) {
    log.info(`managedDb: ${container} is being recreated with TLS required and its own client CA (${facts.config || 'plain'} -> ${wantConfig})`);
    await dockerExec(['rm', '-f', container], { timeout: 60000 }).catch(() => {});
    state = null;
  }
  if (state && state !== 'running') {
    try {
      await dockerExec(['start', container], { timeout: 60000 });
    } catch (e) {
      // Same recreate-on-unbindable-address branch the shared servers carry:
      // a container CREATED against a host address the daemon cannot provide
      // never starts, and retrying `docker start` repeats the error forever.
      if (!ADDR_UNAVAILABLE.test(e.message)) throw e;
      log.info(`managedDb: ${container} cannot start on its recorded bindings; recreating`);
      await dockerExec(['rm', '-f', container], { timeout: 60000 }).catch(() => {});
      await createRedisContainer({ container, dbName, password, port, tlsDir: tlsFiles?.dir || null, image });
    }
  } else if (!state) {
    if (!facts.state) {
      await admitContainer({ name: container, memoryMb: ENGINES.redis.memoryMb, cpus: ENGINES.redis.cpus, kind: 'db', what: 'database start', subject: `the managed Redis instance ${dbName}` });
    }
    await createRedisContainer({ container, dbName, password, port, tlsDir: tlsFiles?.dir || null, image });
  }

  await waitRedisReady(container, { tls, secrets: [password] });
  if (tlsFiles?.renewed && facts.state === 'running' && facts.config === wantConfig) {
    await reloadServerTls('redis', container);
  }
  // Redacted at the throw: ACL SETUSER carries the password, and redis-cli
  // echoes the failing command back on an error.
  try {
    await dockerExecStdin(redis.cliArgs(container, { tls, interactive: true }), redis.aclScript(username, password), { timeout: 30000 });
  } catch (e) {
    throw new Error(redactSecret(e.message, password));
  }
  return { engine: 'redis', host: DB_HOST_FOR_CONTAINERS, port, container };
}

async function createRedisContainer({ container, dbName, password, port, tlsDir = null, image = ENGINES.redis.image }) {
  const dir = redisDataDir(dbName);
  mkdirSync(dir, { recursive: true });

  // Same --env-file reasoning as createServerContainer(): the credential must
  // not appear in the host's process table, and `docker run ... -e X=secret`
  // puts it there for every local user to read.
  const envFile = envFileFor('redis', dbName);
  writeFileSync(envFile, `${redis.REDIS_PASSWORD_ENV}=${password}\n`, { mode: 0o600 });

  const memoryMb = ENGINES.redis.memoryMb;
  const args = [
    'run', '-d',
    '--name', container,
    '--label', 'appcrane=true',
    '--label', 'appcrane-db=redis',
    '--label', `appcrane-db-name=${dbName}`,
    '--label', `appcrane-db-config=${tlsDir ? redis.REDIS_TLS_CONFIG_VERSION : ''}`,
    '--restart=on-failure:2',
    OOM_DB_FLAG,
    CPU_DB_FLAG,
    `--cpus=${ENGINES.redis.cpus}`,
    `--memory=${memoryMb}m`,
    `--memory-swap=${memoryMb}m`,
    `--memory-reservation=${dbGuarantee(memoryMb).mb}m`,
    '--security-opt', 'no-new-privileges',
    '--cap-drop', 'NET_RAW',
    '--log-opt', 'max-size=10m',
    '--log-opt', 'max-file=3',
    '--env-file', envFile,
    '-v', `${dir}:${ENGINES.redis.dataPath}`,
    ...(tlsDir ? ['-v', tlsCfg.serverMountArg(tlsDir)] : []),
  ];
  // NOT `--network appcrane-apps` — see this file's header. Same publish
  // matrix, same best-effort bridge-gateway address.
  for (const addr of await bindAddresses()) {
    args.push('-p', `${addr}:${port}:${redis.REDIS_CONTAINER_PORT}`);
  }
  args.push(image, ...redis.serverCommand(redis.maxmemoryMbFor(memoryMb), { tls: Boolean(tlsDir) }));

  try {
    await dockerExec(args, { timeout: 180000 });
  } catch (e) {
    if (ADDR_UNAVAILABLE.test(e.message)) {
      log.info(`managedDb: bridge-gateway publish unavailable for ${container}; publishing on loopback only`);
      const loopbackOnly = [];
      for (let i = 0; i < args.length; i++) {
        if (args[i] === '-p' && !args[i + 1].startsWith('127.0.0.1')) { i++; continue; }
        loopbackOnly.push(args[i]);
      }
      await dockerExec(['rm', '-f', container], { timeout: 60000 }).catch(() => {});
      await dockerExec(loopbackOnly, { timeout: 180000 });
    } else {
      throw e;
    }
  } finally {
    try { rmSync(envFile, { force: true }); } catch (_) {}
  }
  log.info(`managedDb: started redis instance ${container} on 127.0.0.1:${port}`);
}

/**
 * Wait until the instance answers PING.
 *
 * Unlike the SQL images there is no two-phase init to outrun — Redis binds TCP
 * once and stays bound — so a plain PING is a real readiness signal. It carries
 * no credential in argv: redis-cli authenticates from REDISCLI_AUTH, which the
 * container already has in its environment.
 */
async function waitRedisReady(container, { tls = false, timeoutMs = 60000, secrets = [] } = {}) {
  const deadline = Date.now() + timeoutMs;
  let last = '';
  while (Date.now() < deadline) {
    try {
      const out = await dockerExec(redis.readyProbeArgs(container, { tls }), { timeout: 15000 });
      if (/PONG/.test(out)) return;
      last = out;
    } catch (e) {
      last = e.message;
      await throwIfExited(container, 'redis', secrets);
    }
    await new Promise(r => setTimeout(r, 500));
  }
  throw new Error(`managedDb: redis instance ${container} did not become ready within ${timeoutMs}ms (last probe: ${last})`);
}

/** Ports this platform has already handed to a Redis instance. */
function usedRedisPorts() {
  return getDb().prepare(
    'SELECT host_port FROM managed_databases WHERE host_port IS NOT NULL'
  ).all().map(r => Number(r.host_port));
}

// ---------------------------------------------------------------------------
// Read-only status
// ---------------------------------------------------------------------------

/**
 * One `docker inspect` per engine, in one call, with the five facts the
 * dashboard needs. Several `-f` invocations would be several round trips to the
 * daemon per engine per poll, and this endpoint is polled.
 *
 * The template is an EXPLICIT field list and must stay one. `{{json .}}` would
 * be shorter and would put .Config.Env — which carries POSTGRES_PASSWORD /
 * MARIADB_ROOT_PASSWORD, the superuser credential — into a string this module
 * hands to an HTTP response.
 *
 * '|' as the separator is safe against every value in the list: Docker's status
 * vocabulary is created/running/paused/restarting/removing/exited/dead, the
 * three numeric/boolean fields cannot contain one, and StartedAt is RFC3339.
 */
const STATUS_FIELDS = [
  '{{.State.Status}}',
  '{{.RestartCount}}',
  '{{.State.ExitCode}}',
  '{{.State.OOMKilled}}',
  '{{.State.StartedAt}}',
  // The cap the RUNNING container actually has, in bytes (0 = unlimited).
  //
  // Reported alongside the configured value rather than instead of it because a
  // container's memory limit is fixed when it is CREATED. Raising
  // MANAGED_DB_*_MEMORY_MB changes what the next container would get and does
  // nothing to the one already running, so a dashboard that showed only the
  // config would tell an operator their raise had taken effect while the live
  // cgroup was unchanged -- and it would say so most confidently in the one
  // situation where it matters, someone reading this page right after an OOM.
  '{{.HostConfig.Memory}}',
  // The CPU cap and weight the running container was created with, for the
  // same live-versus-configured reason (cpu_drift).
  '{{.HostConfig.NanoCpus}}',
  '{{.HostConfig.CpuShares}}',
];
const STATUS_SEP = '|';
const STATUS_FORMAT = STATUS_FIELDS.join(STATUS_SEP);

// "the container is not there", which is a STATE to report, not an error to
// report. Anything else from inspect — daemon unreachable, docker not
// installed, permission denied — is a genuine failure and belongs in `error`.
const NO_SUCH_CONTAINER = /no such (?:object|container)/i;

// Docker's zero value for a container that has never run.
const ZERO_TIME = '0001-01-01T00:00:00Z';

function intOrNull(s) {
  if (s === undefined || s === '') return null;
  const n = Number(s);
  return Number.isFinite(n) ? n : null;
}

/**
 * The shared servers, as the platform dashboard sees them. READ ONLY.
 *
 * This function must never start, create or provision anything — in particular
 * it must never call ensureServer(). It exists to be POLLED by a dashboard, and
 * lazily standing up a Postgres container because somebody opened a browser tab
 * is not a side effect an admin can consent to. `docker inspect` is the only
 * command it issues.
 *
 * It also never decrypts. managed_db_servers carries admin_password_enc; the
 * SELECT below names its columns rather than spreading the row, so the
 * superuser credential cannot reach a caller through a careless `...row`.
 *
 * An engine with no managed_db_servers row has simply never been used. It is
 * still reported — the dashboard needs to say "Postgres: not provisioned"
 * rather than omit it — with what the config says it WOULD be, `databases: 0`,
 * and null docker facts.
 *
 * REDIS IS REPORTED AS ONE ROW WITH AN `instances` ARRAY, because it is one
 * container per app and there is no single server to inspect. The row keeps the
 * same field names so a dashboard written against the shared engines does not
 * have to special-case it; `container` and `host_port` are null on it, which is
 * the truth rather than a placeholder. The aggregate `running` is "there is at
 * least one instance and every one of them is up" — a fleet where one app's
 * Redis is dead must not read as green.
 */

/**
 * One `docker inspect` for one container, parsed. Null when there is no such
 * container, which is a STATE to report and not an error.
 */
async function inspectFacts(container) {
  let raw;
  try {
    raw = await dockerExec(['inspect', '-f', STATUS_FORMAT, container], { timeout: 10000 });
  } catch (e) {
    if (NO_SUCH_CONTAINER.test(e.message)) return { absent: true, error: null };
    return { absent: true, error: e.message };
  }
  const [state, restarts, exitCode, oom, startedAt, memBytes, nanoCpus, cpuShares] = raw.split(STATUS_SEP);
  const bytes = intOrNull(memBytes);
  return {
    absent: false,
    error: null,
    state: state || null,
    running: state === 'running',
    restart_count: intOrNull(restarts),
    last_exit_code: intOrNull(exitCode),
    oom_killed: oom === 'true',
    started_at: startedAt && startedAt !== ZERO_TIME ? startedAt : null,
    // 0 is Docker's "no limit", which is a different fact from "unknown" and
    // must not be rounded into 0 MB.
    memory_mb: bytes === null || bytes === 0 ? null : Math.round(bytes / (1024 * 1024)),
    nano_cpus: intOrNull(nanoCpus),
    cpu_shares: intOrNull(cpuShares),
  };
}

async function perScopeStatus(engine, cfg, count) {
  const rows = getDb().prepare(
    'SELECT app_id, tenant, db_name, container_name, host_port FROM managed_databases WHERE engine = ? ORDER BY id'
  ).all(engine);

  const instances = await Promise.all(rows.map(async (r) => {
    const facts = await inspectFacts(r.container_name);
    return {
      container: r.container_name,
      database: r.db_name,
      host_port: r.host_port,
      scope: { app_id: r.app_id, tenant: r.tenant || null },
      state: facts.absent ? null : facts.state,
      running: facts.absent ? false : facts.running,
      restart_count: facts.absent ? null : facts.restart_count,
      last_exit_code: facts.absent ? null : facts.last_exit_code,
      oom_killed: facts.absent ? null : facts.oom_killed,
      started_at: facts.absent ? null : facts.started_at,
      memory_mb: facts.absent ? null : facts.memory_mb,
      cpu_drift: facts.absent ? null : managedDbCpuDrift(cfg.cpus, facts),
      error: facts.error,
    };
  }));

  const firstError = instances.find(i => i.error)?.error || null;
  return {
    engine,
    container: null,
    image: cfg.image,
    configured: instances.length > 0,
    state: null,
    running: instances.length > 0 && instances.every(i => i.running),
    host_port: null,
    memory_mb: null,
    configured_memory_mb: cfg.memoryMb,
    configured_cpus: cfg.cpus,
    databases: count,
    // Aggregated across instances rather than invented: the maximum restart
    // count and "did ANY of them get OOM-killed", which is the question an
    // operator is actually asking when they open this page.
    restart_count: instances.length ? Math.max(...instances.map(i => i.restart_count ?? 0)) : null,
    last_exit_code: null,
    oom_killed: instances.length ? instances.some(i => i.oom_killed === true) : null,
    started_at: null,
    error: firstError,
    instances,
  };
}

export async function serverStatus() {
  const db = getDb();
  const counts = new Map(
    db.prepare('SELECT engine, COUNT(*) AS n FROM managed_databases GROUP BY engine')
      .all().map(r => [r.engine, r.n])
  );
  const rows = new Map(
    db.prepare('SELECT engine, container_name, image, host_port FROM managed_db_servers')
      .all().map(r => [r.engine, r])
  );

  return Promise.all(SUPPORTED_ENGINES.map(async (engine) => {
    const cfg = ENGINES[engine];
    const count = counts.get(engine) || 0;
    if (cfg.perScope) return perScopeStatus(engine, cfg, count);

    const row = rows.get(engine) || null;
    // The recorded container/image win over the config: they are what actually
    // exists on the host, and are what inspect has to be pointed at. A config
    // change (a new image pin, a renamed prefix) must not make a running server
    // read as absent.
    const container = row?.container_name || cfg.container;

    const out = {
      engine,
      container,
      image: row?.image || cfg.image,
      configured: Boolean(row),
      state: null,
      running: false,
      host_port: row?.host_port ?? cfg.defaultPort,
      memory_mb: null,
      configured_memory_mb: cfg.memoryMb,
      configured_cpus: cfg.cpus,
      cpu_drift: null,
      databases: count,
      restart_count: null,
      last_exit_code: null,
      oom_killed: null,
      started_at: null,
      error: null,
    };
    if (engine === 'mongo') {
      out.edition = fipsMongo.serverEdition();
      const { kernel, status, message } = await dockerHostMongoCompat();
      out.kernel_compat = { kernel, status, message };
    }

    const facts = await inspectFacts(container);
    if (facts.absent) {
      out.error = facts.error;
      return out;
    }
    out.state = facts.state;
    out.running = facts.running;
    out.restart_count = facts.restart_count;
    out.last_exit_code = facts.last_exit_code;
    out.oom_killed = facts.oom_killed;
    out.started_at = facts.started_at;
    out.memory_mb = facts.memory_mb;
    out.cpu_drift = managedDbCpuDrift(cfg.cpus, facts);
    return out;
  }));
}

// ---------------------------------------------------------------------------
// Admin SQL
// ---------------------------------------------------------------------------

/**
 * Run SQL as the engine's superuser, over the container's unix socket. The
 * script goes in on STDIN, never in argv — identifiers are interpolated by the
 * callers (assertIdent'd first; an identifier cannot be a bind parameter in any
 * driver) and passwords are interpolated as literals from an alphabet with no
 * quoting characters in it (assertPassword). Neither ever reaches a shell.
 */
async function runAdminSql(engine, sql, { database, timeout = 60000 } = {}) {
  const cfg = ENGINES[engine];
  if (engine === 'postgres') {
    // track_utility off for AppCrane's own sessions: with pg_stat_statements
    // loaded, a utility statement is recorded VERBATIM, and provisioning's
    // CREATE/ALTER ROLE ... PASSWORD '<app password>' would otherwise sit in
    // the module's query-text file on the data volume. A placeholder setting
    // when the module is not loaded, so it is harmless either way.
    return dockerExecStdin(
      ['exec', '-u', 'postgres', '-e', 'PGOPTIONS=-c pg_stat_statements.track_utility=off', '-i', cfg.container,
        'psql', '-X', '-q', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', database ? assertIdent(database) : 'postgres', '-f', '-'],
      sql,
      { timeout }
    );
  }
  const args = ['exec', '-i', cfg.container, 'mariadb', '--batch'];
  if (database) args.push(assertIdent(database));
  return dockerExecStdin(args, sql, { timeout });
}

/**
 * The superuser coordinates for a shared server, read back from the row.
 *
 * Mongo's administrative path needs the password in a way the SQL engines do
 * not: psql authenticates over the unix socket with `local all all trust` and
 * MariaDB reads the credential file ensureAdminCredentialFile() plants, but
 * mongosh has neither, so every script carries `db.getSiblingDB('admin').auth`
 * as its first line. The value travels on STDIN, never in argv.
 */
function adminCoordsFor(engine) {
  const row = serverRow(engine);
  if (!row) throw new Error(`managedDb: ${engine} has no server row; ensureServer() has never run`);
  return { port: row.host_port, adminPassword: decrypt(row.admin_password_enc) };
}

/**
 * Run an administrative mongosh script, redacting the superuser password from
 * anything it throws.
 *
 * The redaction is not decorative. mongosh echoes the offending SOURCE LINE
 * back on a syntax error, and the first line of every script this module builds
 * is the auth call — so an unredacted failure would put the platform's mongo
 * superuser password into a log line. Generated per-app passwords are redacted
 * by the caller, where they are in scope.
 */
async function runAdminMongo(script, coords) {
  const { port, adminPassword } = coords || adminCoordsFor('mongo');
  try {
    return await dockerExecStdin(
      mongo.adminShellArgs(ENGINES.mongo.container, port),
      script,
      { timeout: 60000 },
    );
  } catch (e) {
    throw new Error(redactSecret(e.message, adminPassword));
  }
}

// ---------------------------------------------------------------------------
// Provisioning
// ---------------------------------------------------------------------------

/**
 * The grants. Requirement 1 in one place: "an app's credentials must reach that
 * app's database and NOTHING else."
 *
 * POSTGRES. Four things have to be true, and three of them are revokes:
 *   - The role is created with every attribute off. NOSUPERUSER is obvious;
 *     NOCREATEDB stops it provisioning around us, NOCREATEROLE stops it minting
 *     a role with different grants, NOREPLICATION stops it streaming the whole
 *     cluster — which would include every other app's database — out of a
 *     replication slot without ever "connecting" to those databases at all.
 *   - REVOKE ALL ... FROM PUBLIC on the new database. CONNECT is granted to
 *     PUBLIC at creation, so without this, every existing and future role on the
 *     server can open this app's database. This is the whole failure mode.
 *   - REVOKE ALL ON SCHEMA public FROM PUBLIC. PG15+ already removes PUBLIC's
 *     CREATE here, but the platform must not depend on a default that differed
 *     in PG14 and could differ again; on an older image the omission lets any
 *     role plant objects in every app's schema.
 *   - The app's role OWNS its database and its public schema, so it can do
 *     everything an application needs (DDL, extensions it is allowed) inside
 *     that one database and has no route out of it.
 *
 * MEASURED, as app A's role against app B's database on postgres:16-alpine:
 *   connect to B's database   FATAL: permission denied for database "crane_a2"
 *   connect to `postgres`     FATAL: permission denied for database "postgres"
 *   connect to `template1`    FATAL: permission denied for database "template1"
 *   CREATE DATABASE           ERROR: permission denied to create database
 *   CREATE ROLE               ERROR: permission denied to create role
 *   SELECT * FROM pg_shadow   ERROR: permission denied for view pg_shadow
 *   COPY TO PROGRAM 'id'      ERROR: permission denied ... pg_execute_server_program
 *
 * KNOWN AND ACCEPTED LEAK, stated rather than glossed: from inside its own
 * database the role can still read pg_database and pg_roles, so it learns the
 * NAMES `crane_a2` / `crane_a2_u` exist. Postgres offers no supported way to
 * hide those — revoking SELECT on pg_database breaks psql, pg_dump and most
 * drivers — and the names are opaque ids, not app slugs. No row of another app's
 * data is reachable. test/managed-db.test.js asserts this boundary explicitly so
 * it cannot quietly widen from "names" to "data".
 *
 * MARIADB is simpler because its grants are per-database by construction:
 * GRANT ALL PRIVILEGES ON `db`.* — no *.*, and no WITH GRANT OPTION, so the role
 * cannot re-grant itself or anyone else. Measured, as app A against app B:
 *   SELECT ... FROM crane_a2.secrets  ERROR 1142 SELECT command denied
 *   USE crane_a2                      ERROR 1044 Access denied
 *   CREATE DATABASE evil              ERROR 1044 Access denied
 *   CREATE USER                       ERROR 1227 need CREATE USER privilege
 *   SELECT * FROM mysql.global_priv   ERROR 1142 SELECT command denied
 *   SHOW DATABASES                    lists only crane_a1 + information_schema
 * MariaDB does not even leak the other database's name, which is the one place
 * it is stricter than Postgres.
 */
function provisionSql(engine, database, username, password) {
  assertIdent(database);
  assertIdent(username);
  assertPassword(password);

  if (engine === 'postgres') {
    return {
      onServer: [
        `CREATE ROLE "${username}" LOGIN PASSWORD '${password}'`,
        '  NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;',
        `CREATE DATABASE "${database}" OWNER "${username}";`,
        `REVOKE ALL ON DATABASE "${database}" FROM PUBLIC;`,
        `GRANT CONNECT, TEMPORARY ON DATABASE "${database}" TO "${username}";`,
      ].join('\n'),
      onDatabase: [
        'REVOKE ALL ON SCHEMA public FROM PUBLIC;',
        `ALTER SCHEMA public OWNER TO "${username}";`,
        `GRANT ALL ON SCHEMA public TO "${username}";`,
      ].join('\n'),
    };
  }

  return {
    onServer: [
      `CREATE USER '${username}'@'%' IDENTIFIED BY '${password}';`,
      `CREATE DATABASE \`${database}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;`,
      `GRANT ALL PRIVILEGES ON \`${database}\`.* TO '${username}'@'%';`,
      'FLUSH PRIVILEGES;',
    ].join('\n'),
    onDatabase: null,
  };
}

/**
 * Create a scope's database objects, whichever engine it is.
 *
 * ONE function, for the same reason dropRow() is one: the create and the drop
 * paths must never disagree about which engines they handle, and a missing
 * branch on this side is a provision that writes a SQLite row pointing at
 * nothing.
 */
async function createInEngine(engine, database, username, password) {
  if (engine === 'mongo') {
    // No CREATE DATABASE: mongo creates one lazily on first write, and
    // createUser against a database that does not exist yet succeeds.
    await runAdminMongo(mongo.createUserScript({
      ...adminCoordsFor('mongo'),
      database: assertIdent(database),
      username: assertIdent(username),
      password: assertPassword(password),
    }));
    return;
  }
  const sql = provisionSql(engine, database, username, password);
  await runAdminSql(engine, sql.onServer);
  if (sql.onDatabase) await runAdminSql(engine, sql.onDatabase, { database });
  // Per-login limits from the first moment the login exists (platform
  // settings; services/managedDbSettings.js). Without a certificate
  // requirement: that is secureLogin()'s decision, made by the deployer for a
  // deployhub.json database, and this path also serves catalogue apps.
  const settings = getManagedDbSettings(getDb());
  await runAdminSql(engine, tlsCfg.loginPolicySql(engine, username, {
    certRequired: false,
    connLimit: settings.conn_limit,
    statementTimeoutS: settings.statement_timeout_s,
  }));
}

function rowFor(scope, engine) {
  const { appId, tenant } = normalizeScope(scope);
  return getDb().prepare(
    'SELECT * FROM managed_databases WHERE app_id = ? AND tenant = ? AND engine = ?'
  ).get(appId, tenant, engine) || null;
}

// The CA alone: a "TLS required" login, or (prepared) a login whose image
// is handed the CA before the engine requires TLS.
function caOnlyTls(prepared) {
  return prepared
    ? { required: false, prepared: true, level: 'prepared', caOnly: true, x509: false, ca: certs.clientFilePaths('').ca }
    : { required: true, level: 'tls', caOnly: true, x509: false, ca: certs.clientFilePaths('').ca };
}

/**
 * TLS facts for a login, as the container sees them: the paths under the
 * client mount, or null for a login that does not require a certificate.
 * `x509` marks Mongo, whose converted logins authenticate by certificate
 * alone (managedMongo.x509UserScript) and must not send a password.
 */
function tlsFor(row) {
  if (row.client_cert_required !== 1) {
    // "TLS required" (migration 315): the CA that verifies the server, and
    // nothing to present. Postgres and MariaDB only (requireTls).
    if (row.tls_required === 1 && tlsCfg.POLICY_ENGINES.includes(row.engine)) return caOnlyTls(false);
    return null;
  }
  // Redis reads its own certificate (redis-client.*, signed by the instance's
  // CA); the other engines keep client.* (dbCerts.js header). ca.crt is the
  // same file for both: it verifies the SERVER.
  const files = certs.clientFilePaths(row.engine === 'redis' ? certs.REDIS_CLIENT_PREFIX : '');
  return { required: true, x509: row.engine === 'mongo', ...files };
}

function connectionFor(row, port) {
  const conn = connectionWithoutTls(row, port);
  const tls = tlsFor(row);
  if (!tls) return conn;
  // The URL a caller of connectionFor() reads directly carries the TLS
  // parameters too; deployer.managedDbUrl() rebuilds it the same way.
  return { ...conn, tls, url: tlsUrl(conn, tls) };
}

/**
 * The connection URL for a certificate-required login. One function, so the
 * engine's own `url` and deployer.managedDbUrl() cannot disagree on spelling.
 *
 *   postgres  sslmode=verify-full + sslrootcert/sslcert/sslkey (libpq names;
 *             node-postgres's connection-string parser reads the same keys)
 *   mariadb   ssl-mode=VERIFY_IDENTITY + ssl-ca/ssl-cert/ssl-key (the MariaDB
 *             and MySQL client option names; mysql2 does NOT read them from a
 *             URL — the docs give the explicit ssl:{} snippet)
 *   mongo     tls=true + tlsCAFile/tlsCertificateKeyFile + MONGODB-X509 from
 *             $external, and NO user:password — an x509 login has no password
 *   redis     rediss:// (TLS); the files come from DB_*_FILE and
 *             REDIS_TLS_*_FILE (deployer.tlsFileEnv), as no Redis URL
 *             convention carries them
 * A "TLS required" login (tls.caOnly) gets the same verification of the
 * server and no client certificate parameters.
 */
export function tlsUrl(conn, tls) {
  const enc = encodeURIComponent;
  const hostPart = `${conn.host}:${conn.port}`;
  if (conn.engine === 'mongo') {
    return `mongodb://${hostPart}/${conn.database}?tls=true&tlsCAFile=${enc(tls.ca)}`
      + `&tlsCertificateKeyFile=${enc(tls.pem)}&authMechanism=MONGODB-X509&authSource=${enc('$external')}`;
  }
  const auth = `${enc(conn.username)}:${enc(conn.password)}`;
  if (conn.engine === 'redis') return `rediss://${auth}@${hostPart}/${conn.database}`;
  const scheme = ENGINES[conn.engine].scheme;
  if (tls.caOnly) {
    const qs = conn.engine === 'postgres'
      ? `sslmode=verify-full&sslrootcert=${enc(tls.ca)}`
      : `ssl-mode=VERIFY_IDENTITY&ssl-ca=${enc(tls.ca)}`;
    return `${scheme}://${auth}@${hostPart}/${conn.database}?${qs}`;
  }
  const q = conn.engine === 'postgres'
    ? `sslmode=verify-full&sslrootcert=${enc(tls.ca)}&sslcert=${enc(tls.cert)}&sslkey=${enc(tls.key)}`
    : `ssl-mode=VERIFY_IDENTITY&ssl-ca=${enc(tls.ca)}&ssl-cert=${enc(tls.cert)}&ssl-key=${enc(tls.key)}`;
  return `${scheme}://${auth}@${hostPart}/${conn.database}?${q}`;
}

function connectionWithoutTls(row, port) {
  const password = decrypt(row.password_enc);
  const scheme = ENGINES[row.engine].scheme;

  // REDIS HAS NO DATABASE NAME, and the one thing a Redis client can do with a
  // `database` field is SELECT an integer — so that is what it gets.
  //
  // `row.db_name` is AppCrane's own handle: it names the container and the
  // volume and it is what migration 085's UNIQUE (engine, db_name) collision
  // guard is computed over. It is never sent to Redis. Returning it here would
  // put REDIS_DB=crane_a42 into an app's environment and every client would
  // fail parsing it as an index.
  // Mongo's URL is built by its own module for the same reason Redis's is: the
  // shape is an engine fact. It is deliberately query-free — see
  // managedMongo.mongoUrl() — and the generic branch below would produce the
  // same string today, which is exactly why the intent has to be written down
  // somewhere a future `?authSource=` cannot be quietly appended. The one
  // exception is a certificate login (connectionFor -> tlsUrl), whose query
  // string deployer.managedDbUrl() rebuilds through the same tlsUrl().
  if (row.engine === 'mongo') {
    return {
      engine: 'mongo',
      host: DB_HOST_FOR_CONTAINERS,
      port,
      database: row.db_name,
      username: row.db_user,
      password,
      url: mongo.mongoUrl({ username: row.db_user, password, host: DB_HOST_FOR_CONTAINERS, port, database: row.db_name }),
    };
  }

  if (row.engine === 'redis') {
    return {
      engine: 'redis',
      host: DB_HOST_FOR_CONTAINERS,
      port,
      database: redis.REDIS_DB_INDEX,
      username: row.db_user,
      password,
      url: redis.redisUrl({ username: row.db_user, password, host: DB_HOST_FOR_CONTAINERS, port }),
    };
  }

  return {
    engine: row.engine,
    host: DB_HOST_FOR_CONTAINERS,
    port,
    database: row.db_name,
    username: row.db_user,
    password,
    // base64url passwords need no percent-encoding, which is the other reason
    // the alphabet is what it is.
    url: `${scheme}://${row.db_user}:${password}@${DB_HOST_FOR_CONTAINERS}:${port}/${row.db_name}`,
  };
}

/**
 * Provision (or return the existing) database for a scope. Returns full
 * connection details INCLUDING the password, for the caller to inject into a
 * container's environment. The password is never logged, here or anywhere.
 */
export async function provision(scope, engine, { ops = null } = {}) {
  if (!ENGINES[engine]) throw new Error(`managedDb: unknown engine '${engine}' (supported: ${SUPPORTED_ENGINES.join(', ')})`);
  if (ENGINES[engine].perScope) return provisionPerScope(scope, engine);
  const { appId, tenant } = normalizeScope(scope);
  // Test seam (the engine calls and the pg_hba sync); production never passes it.
  const o = { ensureServer, createInEngine, dropInEngine, syncPgHba, ...(ops || {}) };
  // A NEW Mongo database under APPCRANE_FIPS (services/fipsMongo.js); an
  // existing one is returned below on whatever server holds it.
  if (engine === 'mongo' && !rowFor(scope, engine)) fipsMongo.assertNewMongoDatabase();

  const server = await o.ensureServer(engine);

  const existing = rowFor(scope, engine);
  if (existing) return connectionFor(existing, server.port);

  const { database, username } = namesForScope(scope);
  const password = generatePassword();

  // The row goes in FIRST. If the INSERT loses a race — two deploys of the same
  // app, or migration 085's (engine, db_name) collision guard firing — we must
  // not have already created a role in the engine that nothing points at.
  const db = getDb();
  try {
    db.prepare(`
      INSERT INTO managed_databases (app_id, tenant, engine, db_name, db_user, password_enc)
      VALUES (?, ?, ?, ?, ?, ?)
    `).run(appId, tenant, engine, database, username, encrypt(password));
  } catch (e) {
    if (/UNIQUE constraint/i.test(e.message)) {
      const raced = rowFor(scope, engine);
      if (raced) return connectionFor(raced, server.port);
      throw new Error(
        `managedDb: identifier '${database}' is already provisioned on ${engine} for a different scope. ` +
        `This is a name-derivation collision and provisioning is refusing rather than handing over ` +
        `another scope's database.`
      );
    }
    throw e;
  }

  // A new Postgres login is password-only until secureLogin() converts it
  // (a catalogue login stays so). A strict pg_hba would refuse it, so it is
  // loosened FIRST, with the row already counted by syncPgHba (so no other
  // sync can re-tighten in between), and a failure fails the provision: an
  // app must not be handed a login the server will not let in.
  if (engine === 'postgres') {
    try {
      await o.syncPgHba({ loosen: true });
    } catch (e) {
      db.prepare('DELETE FROM managed_databases WHERE app_id = ? AND tenant = ? AND engine = ?')
        .run(appId, tenant, engine);
      throw new Error(`managedDb: provisioning postgres database refused: pg_hba.conf could not fall back to scram-sha-256 for the new login (${e.message})`);
    }
  }

  try {
    await o.createInEngine(engine, database, username, password);
  } catch (e) {
    // Engine-side failure with a row already written would leave AppCrane
    // believing in a database that does not exist. Roll both back.
    db.prepare('DELETE FROM managed_databases WHERE app_id = ? AND tenant = ? AND engine = ?')
      .run(appId, tenant, engine);
    await o.dropInEngine(engine, database, username).catch(() => {});
    // Strict again if this was the only password-only login.
    if (engine === 'postgres') await syncPgHbaQuietly(o.syncPgHba);
    // Redacted HERE, where the password is in scope, rather than by the route.
    //
    // The engine can echo a failing statement back in its error, and
    // provisionSql embeds the generated password in CREATE ROLE / CREATE USER.
    // Scrubbing it at the throw is what makes this message safe to log, and
    // until now nothing logged it at all: routes/managedDb.js replaced it with a
    // fixed 502 string and did not even import a logger, so a failed provision
    // left no record of its cause anywhere. Three separate wrong theories were
    // argued about one such failure before anyone noticed the reason was simply
    // never written down.
    throw new Error(`managedDb: provisioning ${engine} database failed: ${redactSecret(e.message, password)}`);
  }

  log.info(`managedDb: provisioned ${engine} database ${database} for app ${appId}${tenant ? ` tenant ${tenant}` : ''}`);
  // Re-evaluated now the role exists: still loose while it is password-only.
  if (engine === 'postgres') await syncPgHbaQuietly(o.syncPgHba);
  return connectionFor(rowFor(scope, engine), server.port);
}

/**
 * Provision a scope's OWN server — today, Redis.
 *
 * The row is written FIRST, exactly as the shared path does and for a stronger
 * reason: the row is where the port and the container name are ALLOCATED, so
 * two concurrent deploys of the same app race on migration 089's UNIQUE index
 * rather than on `docker run --name`, which would leave one of them holding a
 * half-created container nothing points at.
 *
 * A row that already exists is not re-created — it is ensured. That covers the
 * ordinary case (a redeploy) and the interesting one (the host rebooted, or an
 * operator ran `docker rm`): the container comes back on its recorded port with
 * its recorded volume, and the app's credential keeps working.
 */
async function provisionPerScope(scope, engine) {
  const { appId, tenant } = normalizeScope(scope);
  const { database, username } = namesForScope(scope);
  const db = getDb();

  const existing = rowFor(scope, engine);
  if (existing) {
    await ensureRedisInstance({
      container: existing.container_name,
      dbName: existing.db_name,
      username: existing.db_user,
      password: decrypt(existing.password_enc),
      port: existing.host_port,
      tls: existing.client_cert_required === 1,
    });
    return connectionFor(existing, existing.host_port);
  }

  fipsImages.resolveImage('redis');
  const password = generatePassword();
  const container = redis.containerNameFor(CONTAINER_PREFIX, database);
  const port = redis.pickPort(usedRedisPorts());

  try {
    db.prepare(`
      INSERT INTO managed_databases (app_id, tenant, engine, db_name, db_user, password_enc, host_port, container_name)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).run(appId, tenant, engine, database, username, encrypt(password), port, container);
  } catch (e) {
    if (/UNIQUE constraint/i.test(e.message)) {
      const raced = rowFor(scope, engine);
      if (raced) {
        await ensureRedisInstance({
          container: raced.container_name,
          dbName: raced.db_name,
          username: raced.db_user,
          password: decrypt(raced.password_enc),
          port: raced.host_port,
          tls: raced.client_cert_required === 1,
        });
        return connectionFor(raced, raced.host_port);
      }
      throw new Error(
        `managedDb: identifier '${database}' is already provisioned on ${engine} for a different scope. ` +
        `This is a name-derivation collision and provisioning is refusing rather than handing over ` +
        `another scope's database.`
      );
    }
    throw e;
  }

  try {
    await ensureRedisInstance({ container, dbName: database, username, password, port });
  } catch (e) {
    db.prepare('DELETE FROM managed_databases WHERE app_id = ? AND tenant = ? AND engine = ?')
      .run(appId, tenant, engine);
    await destroyRedisInstance(container, database).catch(() => {});
    throw new Error(`managedDb: provisioning ${engine} database failed: ${redactSecret(e.message, password)}`);
  }

  log.info(`managedDb: provisioned redis instance ${container} for app ${appId}${tenant ? ` tenant ${tenant}` : ''}`);
  return connectionFor(rowFor(scope, engine), port);
}

/**
 * Destroy an instance and its data.
 *
 * THE VOLUME GOES TOO, which is the opposite of stopServer(). Deprovisioning is
 * the destructive call — routes/managedDb.js makes the caller confirm with the
 * app's slug — and leaving the RDB snapshot behind would mean a later app that
 * happened to derive the same name inherited a stranger's keyspace. The
 * directory is under DATA_DIR/managed-db/redis and is named by an assertIdent'd
 * identifier this module derived, never by anything a caller supplied.
 */
async function destroyRedisInstance(container, dbName) {
  if (container) await dockerExec(['rm', '-f', container], { timeout: 60000 }).catch(() => {});
  if (dbName) await removeInstanceData(redisDataDir(dbName), container);
}

/**
 * Remove an instance's data directory, which a CONTAINER owns.
 *
 * v2.71.1. `rmSync` alone is not enough on Linux and only ever looked like it
 * was on macOS. The redis image's entrypoint chowns its data directory to uid
 * 999, and a plain unprivileged `rm -rf` cannot unlink inside a directory it has
 * no write bit on:
 *
 *   the data directory survived deprovision:
 *   /tmp/crane-mrds-AQcB3l/managed-db/redis/crane_a1
 *
 * Docker Desktop remaps bind-mount ownership to the invoking user, so on a Mac
 * the directory stayed owned by uid 502 and the same `rm -rf` succeeded. The
 * fallback is a throwaway container, which is root in its own namespace; it uses
 * the redis image, which is on this host by definition because the instance
 * being destroyed was running it.
 *
 * THE DIRECTORY MUST GO. Leaving it would hand a later scope that derived the
 * same identifier a stranger's keyspace, so a surviving directory is reported at
 * ERROR rather than as a warning in passing.
 */
async function removeInstanceData(dir, container) {
  try {
    rmSync(dir, { recursive: true, force: true });
    return;
  } catch (hostErr) {
    try {
      await removeTreeAsRoot({ hostPath: dir, image: redis.REDIS_IMAGE });
      return;
    } catch (e) {
      log.error(
        `managedDb: the data directory for redis instance ${container} SURVIVED deprovision ` +
        `(${dir}). rm failed on the host (${hostErr.message}) and in a throwaway ` +
        `${redis.REDIS_IMAGE} container (${e.message}). A later scope deriving the same ` +
        'identifier would inherit this keyspace: remove it by hand.',
      );
    }
  }
}

/** Existing credentials for a scope, or null. Does not start a server. */
export function credentialsFor(scope, engine) {
  const row = rowFor(scope, engine);
  if (!row) return null;
  // A per-scope engine carries its port on the ROW: there is no server row to
  // read it from, and ENGINES[engine].defaultPort is deliberately null so a
  // missed branch here fails loudly rather than handing out port `null`.
  if (ENGINES[engine].perScope) return connectionFor(row, row.host_port);
  const server = serverRow(engine);
  return connectionFor(row, server?.host_port || ENGINES[engine].defaultPort);
}

/** A fixed catalog query in one app's Postgres database, unaligned output (rowProtection.js). */
export function readCatalog(database, sql) {
  return dockerExecStdin(
    ['exec', '-u', 'postgres', '-i', ENGINES.postgres.container, 'psql', '-X', '-q', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-U', 'postgres', '-d', assertIdent(database), '-f', '-'],
    sql, { timeout: 20_000 },
  );
}

/** Rows for an app, without decrypting anything. Safe to hand to an API. */
export function listForApp(appId) {
  return getDb().prepare(
    'SELECT id, app_id, tenant, engine, db_name, db_user, client_cert_required, tls_required, created_at FROM managed_databases WHERE app_id = ?'
  ).all(Number(appId));
}

/**
 * What the API may say about a login's transport security. Never a key, never
 * a path on the host — the certificate's expiry and the limits only.
 *
 *   tls          'required'  a client certificate AND TLS are enforced by the
 *                            engine (deployhub.json logins)
 *                'tls_required'  TLS and the password are enforced, no client
 *                            certificate (Require TLS, migration 315)
 *                'offered'   the server speaks TLS, the login may use plain
 *                            (catalogue logins on the shared servers)
 *                'none'      the instance does not speak TLS (a catalogue
 *                            per-scope Redis; see managedRedis.tlsServerFlags)
 *   client_cert_expires_at   ISO time, or null
 *   connection_limit         the per-login cap, or null where the engine has
 *                            none (Mongo, Redis — stated in the docs)
 */
export function tlsView(row) {
  const required = row.client_cert_required === 1;
  const settings = getManagedDbSettings(getDb());
  return {
    tls: required ? 'required'
      : (row.tls_required === 1 && tlsCfg.POLICY_ENGINES.includes(row.engine)) ? 'tls_required'
        : (ENGINES[row.engine]?.perScope ? 'none' : 'offered'),
    client_cert_expires_at: required
      ? ((row.engine === 'redis' ? certs.redisClientCertInfo(row.db_name) : certs.clientCertInfo(row.db_user))?.not_after || null)
      : null,
    connection_limit: tlsCfg.POLICY_ENGINES.includes(row.engine) ? settings.conn_limit : null,
    statement_timeout_s: tlsCfg.POLICY_ENGINES.includes(row.engine) ? settings.statement_timeout_s : null,
  };
}

/**
 * Put a scope's login under policy, and — for a login whose database comes
 * from the app's own deployhub.json — convert it to TLS + its own client
 * certificate + its password. Called by the deployer on EVERY deploy and
 * restart (deployer.injectManagedDbForEnv), which is what makes it the upgrade
 * path too: a manifest login provisioned before this release is converted the
 * first time its app is deployed or restarted, and a changed platform limit
 * reaches every existing login the same way.
 *
 * Returns what the container needs: the bind mount (read-only, this login's
 * directory only) and the TLS paths. NEVER the key itself.
 *
 * ORDER, for a conversion:
 *   1. issue (or renew) the client certificate and write its files — so the
 *      container about to start has them;
 *   2. tell the engine to require it;
 *   3. mark the row (sticky).
 * A failure at 2 throws and fails the deploy rather than starting an app with
 * a certificate the engine was never told to demand.
 *
 * `image` is the image the container will run, used to chown the key to its
 * runtime uid (services/dbCerts.js). `resolveOwner` and `ops` are test seams:
 * `ops` replaces the four engine-touching calls so the SQLite, certificate
 * and mount logic can be tested without a daemon. Production never passes it.
 */
export async function secureLogin(scope, engine, { certRequired = false, prepareTls = false, image = null, resolveOwner = certs.resolveImageOwner, ops = null } = {}) {
  const { ensureServer: ensure, runAdminSql: sql, runAdminMongo: mongoScript, ensureRedisInstance: ensureRedis } = ops || {
    ensureServer, runAdminSql, runAdminMongo, ensureRedisInstance,
  };
  const row = rowFor(scope, engine);
  if (!row) return { applied: false, certRequired: false, mounts: [], tls: null };
  const requireCert = certRequired || row.client_cert_required === 1;
  const requireTls = !requireCert && row.tls_required === 1 && tlsCfg.POLICY_ENGINES.includes(engine);
  // "Prepare TLS": a catalogue image that names its CA variable
  // (needs.tls_ca_env) gets the CA on every deploy, before any conversion,
  // so a redeploy is all it takes for its connections to use TLS while the
  // engine still accepts plain ones. The CA is public. Nothing about the
  // login changes; Require TLS is the separate, measured step.
  const prepare = !requireCert && !requireTls && prepareTls && tlsCfg.POLICY_ENGINES.includes(engine);
  const settings = getManagedDbSettings(getDb());

  const files = requireCert ? await writeLoginFiles(row, { image, resolveOwner })
    : (requireTls || prepare) ? writeCaOnlyFiles(row) : null;

  if (ENGINES[engine].perScope) {
    // Redis: the requirement is the instance's own start flags.
    if (requireCert) {
      await ensureRedis({
        container: row.container_name,
        dbName: row.db_name,
        username: row.db_user,
        password: decrypt(row.password_enc),
        port: row.host_port,
        tls: true,
      });
    }
  } else if (engine === 'mongo') {
    if (requireCert) {
      await ensure('mongo');
      await mongoScript(mongo.x509UserScript({
        ...adminCoordsFor('mongo'),
        database: assertIdent(row.db_name),
        username: assertIdent(row.db_user),
      }));
    }
  } else {
    await ensure(engine);
    await sql(engine, tlsCfg.loginPolicySql(engine, assertIdent(row.db_user), {
      certRequired: requireCert,
      tlsRequired: requireTls,
      connLimit: settings.conn_limit,
      statementTimeoutS: settings.statement_timeout_s,
    }));
    // A schema or table made since, and a hand-edited grant. Never fails a deploy.
    await applyReadLogin(row, { runAdminSql: sql, decrypt, redactSecret }).catch((e) => log.warn(`managedDb: ${row.db_name}: ${e.message}`));
  }

  if (requireCert && row.client_cert_required !== 1) {
    getDb().prepare('UPDATE managed_databases SET client_cert_required = 1 WHERE id = ?').run(row.id);
    log.info(`managedDb: ${engine} login ${row.db_user} now requires TLS and its client certificate`);
    if (engine === 'postgres') await syncPgHbaQuietly(ops ? ops.syncPgHba || (async () => null) : syncPgHba);
  }
  const fresh = rowFor(scope, engine);
  return {
    applied: true,
    certRequired: requireCert,
    tlsRequired: requireTls,
    tlsPrepared: prepare,
    tls: requireCert || requireTls ? tlsFor(fresh) : (prepare ? caOnlyTls(true) : null),
    mounts: files ? [clientMountFor(fresh, files.hostDir)] : [],
    keyWarnings: files?.warning ? [files.warning] : [],
  };
}

/**
 * A "TLS required" login's files: ca.crt alone, in the login's own client
 * directory (mounted read-only at CLIENT_MOUNT_PATH, like a certificate
 * login's). The CA certificate is public, so it is world-readable and needs
 * no owner. If the login is converted to a certificate later, writeClientFiles
 * adds client.* next to it; deprovision removes the directory either way
 * (dbCerts.releaseClientCerts).
 */
function writeCaOnlyFiles(row) {
  const dir = certs.clientTlsDir(row.db_user);
  mkdirSync(dir, { recursive: true });
  chmodSync(dir, 0o755);
  const path = join(dir, 'ca.crt');
  const tmp = `${path}.tmp-${process.pid}`;
  writeFileSync(tmp, certs.ensureCa().certPem, { mode: 0o444 });
  chmodSync(tmp, 0o444);
  renameSync(tmp, path);
  return { hostDir: dir };
}

/**
 * A login's client files, for the container that reads them. Redis: a
 * certificate from the INSTANCE's CA, in redis-client.*, so the instance
 * accepts this app's certificate and no other app's.
 */
async function writeLoginFiles(row, { image = null, resolveOwner = certs.resolveImageOwner } = {}) {
  const isRedis = row.engine === 'redis';
  const cert = isRedis ? certs.ensureRedisClientCert(row.db_name, row.db_user) : certs.ensureClientCert(row.db_user);
  const owner = await resolveOwner(image);
  return certs.writeClientFilesForOwner(row.db_user, cert, owner, { prefix: isRedis ? certs.REDIS_CLIENT_PREFIX : '' });
}

/**
 * Does the ENGINE already hold this login to its client certificate? Read
 * only: nothing is granted, altered or recreated.
 *   postgres  a member of the cert group (pg_has_role), so pg_hba sends it
 *             to `hostssl ... clientcert=verify-full`
 *   mariadb   REQUIRE SUBJECT '/CN=<login>' on '<login>'@'%'
 *   mongo     the `$external` x509 user exists and the SCRAM user is gone
 *   redis     the instance runs with the TLS config label
 */
async function engineEnforcesCert(row, o) {
  const user = assertIdent(row.db_user);
  if (row.engine === 'postgres') {
    await o.ensureServer('postgres');
    return String(await o.runAdminSql('postgres', tlsCfg.pgCertMemberSql(user)) || '').trim() === 't';
  }
  if (row.engine === 'mariadb') {
    await o.ensureServer('mariadb');
    const out = String(await o.runAdminSql('mariadb', tlsCfg.mariadbRequireSql(user)) || '');
    return out.split('\n').some((l) => l.trim() === `CERT:SPECIFIED:/CN=${user}`);
  }
  if (row.engine === 'mongo') {
    await o.ensureServer('mongo');
    const { adminPassword } = adminCoordsFor('mongo');
    const out = String(await o.runAdminMongo([
      `db.getSiblingDB('admin').auth(${JSON.stringify(mongo.MONGO_ADMIN_USER)}, ${JSON.stringify(adminPassword)});`,
      `const x = db.getSiblingDB('$external').getUser(${JSON.stringify(mongo.x509Subject(user))});`,
      `const s = db.getSiblingDB(${JSON.stringify(assertIdent(row.db_name))}).getUser(${JSON.stringify(user)});`,
      "print(x && !s ? 'MONGO_CERT_ENFORCED' : 'MONGO_CERT_NOT_ENFORCED');",
    ].join('\n') + '\n') || '');
    return /\bMONGO_CERT_ENFORCED\b/.test(out);
  }
  if (row.engine === 'redis') {
    const facts = await o.containerFacts(row.container_name);
    return facts.owner === 'redis' && facts.config === redis.REDIS_TLS_CONFIG_VERSION;
  }
  return false;
}

/**
 * For an app that declares no database (deployer.mountUndeclaredCertLogins):
 * its row says certificate, AppCrane injects no credential, the app carries
 * its own URL. Unlike secureLogin() this never changes the login: no GRANT,
 * no REQUIRE, no limits, no Redis recreate. It mounts the certificate only
 * when the engine ALREADY enforces it, because a mount is all the app can
 * gain from a deploy; if the engine does not enforce it the app's
 * password-only URL keeps working, and the caller says so.
 */
export async function certMountIfEnforced(scope, engine, { image = null, resolveOwner = certs.resolveImageOwner, ops = null } = {}) {
  const o = ops || { ensureServer, runAdminSql, runAdminMongo, containerFacts };
  const row = rowFor(scope, engine);
  if (!row || row.client_cert_required !== 1) return { required: false, enforced: false, row: row || null, mounts: [], tls: null };
  if (!(await engineEnforcesCert(row, o))) return { required: true, enforced: false, row, mounts: [], tls: null };
  const files = await writeLoginFiles(row, { image, resolveOwner });
  return { required: true, enforced: true, row, mounts: [clientMountFor(row, files.hostDir)], tls: tlsFor(row), keyWarnings: files.warning ? [files.warning] : [] };
}

/**
 * The ONE bind mount a login's container gets: that login's own directory,
 * read-only. Never the parent `_tls/client` (every app's keys) and never
 * another login's directory — test/managed-db-tls.test.js asserts both.
 */
export function clientMountFor(row, hostDir = certs.clientTlsDir(row.db_user)) {
  return { host: hostDir, container: certs.CLIENT_MOUNT_PATH, readOnly: true };
}

// ---------------------------------------------------------------------------
// The second login, extensions, and the sandbox URL for production
// (deployhub.json `app_login`, `extensions`, `sandbox_url_env`)
// ---------------------------------------------------------------------------

/**
 * Create (or re-assert) the scope's DML-only `<login>_app` login, put it under
 * the same policy as the owner login, and return what ITS container needs.
 *
 * Same rules as the owner login, deliberately: the platform limits
 * (connection cap, statement timeout) and — whenever the owner login requires
 * one, which every deployhub.json login does — TLS plus its OWN client
 * certificate (CN = the app login; Postgres checks it with clientcert=
 * verify-full through the cert group, MariaDB with REQUIRE SUBJECT). Its files
 * live in client/<login>_app/ and are mounted read-only at
 * APP_CLIENT_MOUNT_PATH into this scope's container only.
 *
 * The row is written FIRST (as provision() does), so the password exists in
 * exactly one place before any engine sees it, and every later call converges
 * the engine on it. Called on every deploy and restart; idempotent.
 *
 * `enabled: false` with an existing app login disables it (NOLOGIN / ACCOUNT
 * LOCK) rather than dropping it: a dump taken while it existed names it in
 * its GRANTs and would not restore without it.
 */
export async function ensureAppLogin(scope, engine, {
  enabled = true, image = null, resolveOwner = certs.resolveImageOwner, ops = null,
} = {}) {
  const { ensureServer: ensure, runAdminSql: sql } = ops || { ensureServer, runAdminSql };
  const row = rowFor(scope, engine);
  if (!row) return null;
  if (!appLogin.APP_LOGIN_ENGINES.includes(engine)) {
    throw new Error(`managedDb: a second (app) login is supported for ${appLogin.APP_LOGIN_ENGINES.join(' and ')}, not ${engine}`);
  }
  if (!enabled) {
    if (row.app_user && row.app_password_enc) {
      await ensure(engine);
      await sql(engine, appLogin.appLoginDisableSql(engine, assertIdent(row.app_user)));
      // No password on the row = disabled: restores keep it unable to log in
      // (managedDbBackup), and opting back in issues a fresh password.
      getDb().prepare('UPDATE managed_databases SET app_password_enc = NULL WHERE id = ?').run(row.id);
    }
    return null;
  }

  const appUser = appLogin.appLoginName(row.db_user);
  let password = row.app_password_enc ? decrypt(row.app_password_enc) : null;
  if (!password || row.app_user !== appUser) {
    password = generatePassword();
    getDb().prepare('UPDATE managed_databases SET app_user = ?, app_password_enc = ? WHERE id = ?')
      .run(appUser, encrypt(password), row.id);
  }
  assertPassword(password);

  const settings = getManagedDbSettings(getDb());
  const certRequired = row.client_cert_required === 1;
  const server = await ensure(engine);
  try {
    await sql(engine, appLogin.appLoginServerSql(engine, row.db_name, appUser, password));
    if (engine === 'postgres') {
      await sql(engine, appLogin.pgAppGrantsSql(row.db_user, appUser), { database: row.db_name });
    }
    await sql(engine, tlsCfg.loginPolicySql(engine, appUser, {
      certRequired,
      tlsRequired: row.tls_required === 1,
      connLimit: settings.conn_limit,
      statementTimeoutS: settings.statement_timeout_s,
    }));
  } catch (e) {
    // The engine can echo the failing statement, which carries the password.
    throw new Error(`managedDb: setting up the app login failed: ${redactSecret(e.message, password)}`);
  }

  let tls = null;
  const mounts = [];
  const keyWarnings = [];
  if (certRequired) {
    const cert = certs.ensureClientCert(appUser);
    const owner = await resolveOwner(image);
    const files = await certs.writeClientFilesForOwner(appUser, cert, owner, { mountPath: certs.APP_CLIENT_MOUNT_PATH });
    if (files.warning) keyWarnings.push(files.warning);
    tls = { required: true, x509: false, ...files.files };
    mounts.push({ host: files.hostDir, container: certs.APP_CLIENT_MOUNT_PATH, readOnly: true });
  }
  const port = server?.port || serverRow(engine)?.host_port || ENGINES[engine].defaultPort;
  const creds = {
    engine,
    host: DB_HOST_FOR_CONTAINERS,
    port,
    database: row.db_name,
    username: appUser,
    password,
    ...(tls ? { tls } : {}),
  };
  return { creds, mounts, keyWarnings };
}

/**
 * Install (or remove) the extensions a deployhub.json database asked for, as
 * the superuser, in that one database. Today: pg_stat_statements, through
 * managedDbStats.js's filtered functions — never the raw view. The list is
 * recorded on the row so a restore can put the wiring back.
 *
 * Returns { installed, preloaded }: `preloaded` false means the platform
 * switch is off, so the functions exist but Postgres will answer
 * "pg_stat_statements must be loaded via shared_preload_libraries" until a
 * platform admin turns it on (the deployer logs that).
 */
export async function ensurePgExtensions(scope, { extensions = [], ops = null } = {}) {
  const { ensureServer: ensure, runAdminSql: sql } = ops || { ensureServer, runAdminSql };
  const row = rowFor(scope, 'postgres');
  if (!row) return { installed: [], preloaded: null };
  const want = extensions.filter((e) => pgStats.SUPPORTED_EXTENSIONS.postgres.includes(e));
  const had = parseExtensions(row.extensions);
  if (!want.length && !had.length) return { installed: [], preloaded: null };

  await ensure('postgres');
  if (want.includes('pg_stat_statements')) {
    const logins = [assertIdent(row.db_user), ...(row.app_user ? [assertIdent(row.app_user)] : [])];
    await sql('postgres', pgStats.pgStatStatementsSql(logins), { database: row.db_name });
  } else if (had.includes('pg_stat_statements')) {
    await sql('postgres', pgStats.pgStatStatementsDropSql(), { database: row.db_name });
  }
  getDb().prepare('UPDATE managed_databases SET extensions = ? WHERE id = ?')
    .run(want.length ? JSON.stringify(want) : null, row.id);
  const preloaded = getManagedDbSettings(getDb()).pg_stat_statements === 1;
  return { installed: want, preloaded };
}

export function parseExtensions(value) {
  if (!value) return [];
  try {
    const v = JSON.parse(value);
    return Array.isArray(v) ? v.filter((e) => typeof e === 'string') : [];
  } catch (_) { return []; }
}

/**
 * The sandbox database's OWNER credentials for PRODUCTION's container
 * (deployhub.json `sandbox_url_env`): the Supply Hub flow, where production
 * pushes a masked copy of its data down into sandbox. Never the other way:
 * nothing calls this for a sandbox container (deployer.injectManagedDbForEnv
 * gates it on env === 'production'), and no function here hands production's
 * credentials to sandbox.
 *
 * The sandbox login keeps its own certificate requirement. Production gets a
 * PRIVATE copy of that login's certificate (peer/<sandbox login>/, written for
 * production's image owner) mounted at SANDBOX_PEER_MOUNT_PATH; the sandbox
 * container's own files are left exactly as its deploy wrote them.
 *
 * Returns null when the sandbox database does not exist (the caller logs it
 * and injects nothing — no fallback to any other database).
 */
export async function sandboxPeerAccess(appId, engine, {
  image = null, resolveOwner = certs.resolveImageOwner, ops = null,
} = {}) {
  const { ensureServer: ensure, runAdminSql: sql } = ops || { ensureServer, runAdminSql };
  const scope = { appId, tenant: SANDBOX_TENANT };
  const row = rowFor(scope, engine);
  if (!row) return null;
  if (!tlsCfg.POLICY_ENGINES.includes(engine)) {
    throw new Error(`managedDb: the sandbox URL for production is supported for ${tlsCfg.POLICY_ENGINES.join(' and ')}, not ${engine}`);
  }
  // A sandbox database provisioned by this production deploy, before any
  // sandbox deploy converted its login: convert it now, so production never
  // holds a password-only route into it. Same statements secureLogin() runs.
  if (row.client_cert_required !== 1) {
    const settings = getManagedDbSettings(getDb());
    await ensure(engine);
    await sql(engine, tlsCfg.loginPolicySql(engine, assertIdent(row.db_user), {
      certRequired: true, connLimit: settings.conn_limit, statementTimeoutS: settings.statement_timeout_s,
    }));
    getDb().prepare('UPDATE managed_databases SET client_cert_required = 1 WHERE id = ?').run(row.id);
    if (engine === 'postgres') await syncPgHbaQuietly(ops ? ops.syncPgHba || (async () => null) : syncPgHba);
  }
  const fresh = rowFor(scope, engine);
  const cert = certs.ensureClientCert(fresh.db_user);
  const owner = await resolveOwner(image);
  const files = await certs.writeClientFilesForOwner(fresh.db_user, cert, owner, { peer: true, mountPath: certs.SANDBOX_PEER_MOUNT_PATH });
  const conn = connectionWithoutTls(fresh, serverRow(engine)?.host_port || ENGINES[engine].defaultPort);
  return {
    creds: { ...conn, tls: { required: true, x509: false, ...files.files } },
    mounts: [{ host: files.hostDir, container: certs.SANDBOX_PEER_MOUNT_PATH, readOnly: true }],
    keyWarnings: files.warning ? [files.warning] : [],
  };
}

/**
 * The platform admin's "Require certificate" (routes/managedDb.js): convert
 * ONE database row's logins to TLS + own client certificate + password, for a
 * login AppCrane did not convert by itself (a catalogue app, whose
 * third-party image may not speak database TLS — so this is never automatic).
 *
 * secureLogin() does the owner login and marks the row (sticky; every later
 * deploy and restart mounts the certificate and injects the TLS URL). An
 * enabled `_app` login gets the same engine requirement here, at once, so it
 * is never the weaker of the two; its files are written by its next deploy
 * (ensureAppLogin), like the owner's mount.
 *
 * The running container keeps its old URL until it is redeployed or
 * restarted, and the engine refuses its NEW connections from now on: the
 * caller tells the admin so.
 */
export async function requireCertificate(databaseId, { ops = null } = {}) {
  const { ensureServer: ensure, runAdminSql: sql } = ops || { ensureServer, runAdminSql };
  const row = getDb().prepare('SELECT * FROM managed_databases WHERE id = ?').get(Number(databaseId));
  if (!row) return null;
  const already = row.client_cert_required === 1;
  const scope = { appId: row.app_id, tenant: row.tenant || null };
  await secureLogin(scope, row.engine, { certRequired: true, ...(ops ? { ops } : {}) });
  const appActive = Boolean(row.app_user && row.app_password_enc) && appLogin.APP_LOGIN_ENGINES.includes(row.engine);
  if (appActive) {
    const settings = getManagedDbSettings(getDb());
    await ensure(row.engine);
    await sql(row.engine, tlsCfg.loginPolicySql(row.engine, assertIdent(row.app_user), {
      certRequired: true, connLimit: settings.conn_limit, statementTimeoutS: settings.statement_timeout_s,
    }));
    if (row.engine === 'postgres') await syncPgHbaQuietly(ops ? ops.syncPgHba || (async () => null) : syncPgHba);
  }
  return {
    converted: !already,
    engine: row.engine,
    app_id: row.app_id,
    logins: [row.db_user, ...(appActive ? [row.app_user] : [])],
    redeploy_required: true,
  };
}

/**
 * The platform admin's "Require TLS" (routes/managedDb.js): the level between
 * password-only and Require certificate, for a catalogue image that can
 * verify the server over TLS but cannot send a client certificate (BookStack
 * reads only MYSQL_ATTR_SSL_CA). One database row's owner login and its
 * enabled `_app` login:
 *   postgres  GRANT appcrane_tls_required: hostssl + password; plain TCP is
 *             rejected (managedDbTls.pgHbaConf). Counts towards strict pg_hba.
 *   mariadb   REQUIRE SSL.
 * Mongo and Redis have no per-login TLS switch (Mongo's tlsMode is per server,
 * a TLS Redis instance requires a client certificate), so they are refused.
 *
 * A certificate login is already stronger: nothing changes and `level` says
 * so. Sticky (tls_required = 1, migration 315); every later deploy and restart
 * mounts the CA (secureLogin) and injects its path. Only revertTls() undoes it.
 *
 * Phase 2 of two: the engine refuses the login's plain connections from the
 * moment this runs, so it goes ahead only when measureLoginTls() shows every
 * measured connection of the login uses TLS (the app was redeployed with the
 * CA, "Prepare TLS"), or there was nothing to measure and the admin passed
 * confirmNoConnections. Otherwise it throws with the refusal's code.
 */
export async function requireTls(databaseId, { ops = null, confirmNoConnections = false } = {}) {
  const { ensureServer: ensure, runAdminSql: sql } = ops || { ensureServer, runAdminSql };
  const row = getDb().prepare('SELECT * FROM managed_databases WHERE id = ?').get(Number(databaseId));
  if (!row) return null;
  if (!tlsCfg.POLICY_ENGINES.includes(row.engine)) {
    throw Object.assign(new Error(`managedDb: Require TLS is available for ${tlsCfg.POLICY_ENGINES.join(' and ')}, not ${row.engine}`), { code: 'TLS_LEVEL_UNSUPPORTED' });
  }
  const logins = rowLogins(row);
  const base = { engine: row.engine, app_id: row.app_id, logins };
  if (row.client_cert_required === 1) return { ...base, converted: false, level: 'certificate', redeploy_required: false };
  let check = null;
  if (row.tls_required !== 1) {
    check = await measureLoginTls(row.id, { ops });
    const refusal = tlsCheck.requireTlsRefusal(check, { confirmNoConnections });
    if (refusal) throw Object.assign(new Error(`managedDb: ${refusal.message}`), { code: refusal.code, check });
  }
  const settings = getManagedDbSettings(getDb());
  await ensure(row.engine);
  for (const login of logins) {
    await sql(row.engine, tlsCfg.loginPolicySql(row.engine, login, {
      certRequired: false, tlsRequired: true, connLimit: settings.conn_limit, statementTimeoutS: settings.statement_timeout_s,
    }));
  }
  const already = row.tls_required === 1;
  if (!already) {
    getDb().prepare('UPDATE managed_databases SET tls_required = 1 WHERE id = ?').run(row.id);
    log.info(`managedDb: ${row.engine} login(s) ${logins.join(', ')} now require TLS (no client certificate)`);
  }
  if (row.engine === 'postgres') await syncPgHbaQuietly(ops ? ops.syncPgHba || (async () => null) : syncPgHba);
  return { ...base, converted: !already, level: 'tls', redeploy_required: true, check };
}

function rowLogins(row) {
  const appActive = Boolean(row.app_user && row.app_password_enc) && appLogin.APP_LOGIN_ENGINES.includes(row.engine);
  return [row.db_user, ...(appActive ? [row.app_user] : [])].map(assertIdent);
}

/**
 * Whether one database row's logins connect over TLS, measured in the engine
 * (managedDbTlsCheck.js says how, per engine). Postgres: the current
 * connections. MariaDB: the connections since the check started; `reset`
 * (re)starts it, turning user statistics on. Read-only otherwise: no login
 * changes. null for an unknown row; Mongo and Redis are refused like
 * requireTls.
 */
export async function measureLoginTls(databaseId, { ops = null, reset = false } = {}) {
  const { ensureServer: ensure, runAdminSql: sql } = ops || { ensureServer, runAdminSql };
  const row = getDb().prepare('SELECT * FROM managed_databases WHERE id = ?').get(Number(databaseId));
  if (!row) return null;
  if (!tlsCfg.POLICY_ENGINES.includes(row.engine)) {
    throw Object.assign(new Error(`managedDb: the TLS check is available for ${tlsCfg.POLICY_ENGINES.join(' and ')}, not ${row.engine}`), { code: 'TLS_LEVEL_UNSUPPORTED' });
  }
  const logins = rowLogins(row);
  await ensure(row.engine);
  const at = new Date().toISOString();
  if (row.engine === 'postgres') {
    const per = tlsCheck.parsePgConnections(await sql('postgres', tlsCheck.pgConnectionsSql(logins)), logins);
    return { engine: row.engine, measured_at: at, ...tlsCheck.pgVerdict(per, logins) };
  }
  const now = tlsCheck.parseMariadbCounters(await sql('mariadb', tlsCheck.mariadbCountersSql(logins, { reset })), logins);
  let base = null;
  if (reset) {
    base = { at, started: now.started, conn_id: now.conn_id, counters: now.counters };
    getDb().prepare('UPDATE managed_databases SET tls_probe_base = ? WHERE id = ?').run(JSON.stringify(base), row.id);
  } else {
    try { base = row.tls_probe_base ? JSON.parse(row.tls_probe_base) : null; } catch (_) { base = null; }
  }
  return { engine: row.engine, measured_at: at, ...tlsCheck.mariadbVerdict(base, now, logins) };
}

/**
 * The platform admin's "Revert to password": the only way back from Require
 * TLS. Postgres: the logins leave appcrane_tls_required (so pg_hba accepts
 * them with the password alone again, and strict pg_hba loosens if they were
 * the reason it held). MariaDB: REQUIRE NONE, unless the row is also
 * certificate-required, whose REQUIRE SUBJECT/ISSUER is left alone. Clears
 * tls_required and the check's baseline. The CA mount and its variable stay
 * on the next deploy (they are "Prepare TLS"), which a plain login ignores.
 */
export async function revertTls(databaseId, { ops = null } = {}) {
  const { ensureServer: ensure, runAdminSql: sql } = ops || { ensureServer, runAdminSql };
  const row = getDb().prepare('SELECT * FROM managed_databases WHERE id = ?').get(Number(databaseId));
  if (!row) return null;
  if (!tlsCfg.POLICY_ENGINES.includes(row.engine)) {
    throw Object.assign(new Error(`managedDb: Require TLS is available for ${tlsCfg.POLICY_ENGINES.join(' and ')}, not ${row.engine}`), { code: 'TLS_LEVEL_UNSUPPORTED' });
  }
  const logins = rowLogins(row);
  const base = { engine: row.engine, app_id: row.app_id, logins };
  if (row.tls_required !== 1) return { ...base, reverted: false };
  await ensure(row.engine);
  for (const login of logins) {
    const stmt = tlsCfg.tlsRevertSql(row.engine, login, { certRequired: row.client_cert_required === 1 });
    if (stmt) await sql(row.engine, stmt);
  }
  getDb().prepare('UPDATE managed_databases SET tls_required = 0, tls_probe_base = NULL WHERE id = ?').run(row.id);
  log.info(`managedDb: ${row.engine} login(s) ${logins.join(', ')} no longer require TLS (reverted to password)`);
  if (row.engine === 'postgres') await syncPgHbaQuietly(ops ? ops.syncPgHba || (async () => null) : syncPgHba);
  return { ...base, reverted: true };
}

async function dropInEngine(engine, database, username, appUser = null, roUser = null) {
  assertIdent(database);
  assertIdent(username);
  if (appUser) assertIdent(appUser);
  if (engine === 'mongo') {
    await runAdminMongo(mongo.dropScript({ ...adminCoordsFor('mongo'), database, username }));
    return;
  }
  if (engine === 'postgres') {
    // WITH (FORCE) terminates any session the app still holds — without it a
    // container that has not shut down yet keeps the database undroppable, and
    // a delete that half-succeeds is worse than one that fails.
    // The `_app` login after the database (its grants and default
    // privileges live in that database and go with it), before the owner.
    await runAdminSql('postgres', [
      `DROP DATABASE IF EXISTS "${database}" WITH (FORCE);`,
      ...(appUser ? [appLogin.appLoginDropSql('postgres', appUser).trim()] : []),
      ...(roUser ? [readLoginDropSql('postgres', roUser)] : []),
      `DROP ROLE IF EXISTS "${username}";`,
    ].join('\n'));
    return;
  }
  await runAdminSql('mariadb', [
    `DROP DATABASE IF EXISTS \`${database}\`;`,
    `DROP USER IF EXISTS '${username}'@'%';`,
    ...(appUser ? [`DROP USER IF EXISTS '${appUser}'@'%';`] : []),
    ...(roUser ? [readLoginDropSql('mariadb', roUser)] : []),
    'FLUSH PRIVILEGES;',
  ].join('\n'));
}

/**
 * Drop a scope's database and login role, then forget it. Idempotent: a scope
 * that was never provisioned is a no-op.
 */
export async function deprovision(scope, engine) {
  const row = rowFor(scope, engine);
  if (!row) return false;
  await dropRow(row);
  getDb().prepare('DELETE FROM managed_databases WHERE id = ?').run(row.id);
  certs.releaseClientCerts(row);
  log.info(`managedDb: deprovisioned ${engine} database ${row.db_name}`);
  if (engine === 'postgres') await syncPgHbaQuietly();
  return true;
}

/**
 * Remove one row's engine-side objects, whichever engine it is.
 *
 * ONE function, so the two teardown callers below cannot drift into handling
 * different engine sets — which is precisely how an orphaned container holding
 * a deleted app's data would happen.
 */
async function dropRow(row) {
  if (ENGINES[row.engine]?.perScope) {
    // Best-effort ACL drop BEFORE the container goes, so that a container this
    // module fails to remove — a daemon hiccup, a `docker rm` that hangs — is
    // at least no longer answering to the credential AppCrane just forgot.
    if (row.container_name) {
      await dockerExecStdin(
        redis.cliArgs(row.container_name, { tls: row.client_cert_required === 1, interactive: true }),
        redis.aclDropScript(assertIdent(row.db_user)),
        { timeout: 15000 },
      ).catch(() => {});
    }
    await destroyRedisInstance(row.container_name, row.db_name);
    return;
  }
  await ensureServer(row.engine);
  await dropInEngine(row.engine, row.db_name, row.db_user, row.app_user || null, row.ro_user || null);
}

/**
 * Every managed database an app owns, across engines and (later) tenants.
 *
 * THIS MUST BE CALLED BEFORE `DELETE FROM apps`. Migration 085's foreign key
 * cascades the ROW away, and SQLite obviously cannot reach into Postgres to drop
 * the database — so a delete that skips this leaves an orphaned database and a
 * live login role holding the deleted app's data, with nothing in AppCrane
 * pointing at either. See the wiring note in the migration.
 */
export async function deprovisionApp(appId) {
  const rows = getDb().prepare('SELECT * FROM managed_databases WHERE app_id = ?').all(Number(appId));
  let dropped = 0;
  for (const row of rows) {
    try {
      await dropRow(row);
      getDb().prepare('DELETE FROM managed_databases WHERE id = ?').run(row.id);
      certs.releaseClientCerts(row);
      dropped++;
    } catch (e) {
      // Never block an app delete on a database server that is down: report it
      // so the orphan is visible, rather than leaving the app undeletable.
      log.warn(`managedDb: could not deprovision ${row.engine} database ${row.db_name} for app ${appId}: ${e.message}`);
    }
  }
  if (rows.some((r) => r.engine === 'postgres')) await syncPgHbaQuietly();
  return { requested: rows.length, dropped };
}

/**
 * The engine handles services/managedDbBackup.js needs, and nothing more.
 *
 * Backups live in their own module (this file is already the provisioning
 * engine and the isolation boundary, and a dump/restore path is a different
 * job), but a dump has to reach the SAME admin path provisioning uses — the
 * unix-socket psql, the planted /root/.my.cnf, the mongosh auth line read from
 * the server row — or it would need a second copy of the superuser credential
 * handling, which is exactly the kind of drift that leaks one. So the module
 * gets these functions by reference instead of re-implementing them.
 *
 * Frozen so a caller cannot swap one out for everyone; tests pass their own
 * object to managedDbBackup's `ops` parameter instead.
 */
export const backupAccess = Object.freeze({
  ensureServer,
  runAdminSql,
  runAdminMongo,
  adminCoordsFor,
  ensureRedisInstance,
  rowFor,
  containerFor: (engine) => ENGINES[engine]?.container || null,
  redisDataDir,
  redisImage: redis.REDIS_IMAGE,
  assertIdent,
  assertPassword,
  redactSecret,
  decrypt,
  // A restore loads the dump AS the app login, which for a certificate-required
  // login means presenting that login's own client certificate.
  clientCert: (login) => certs.ensureClientCert(assertIdent(login)),
});
