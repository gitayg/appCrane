// Managed database servers that stopped are started again.
//
// They run with --restart=on-failure:2, and Docker does not restart a container
// that exited with code 0 under that policy, the start of Docker itself included.
// Postgres, MariaDB, MongoDB and Redis all exit 0 on SIGTERM, which is what a host
// shutdown sends them, so after a reboot a server could stay down until a deploy
// or a backup next called ensureServer() (measured on Docker 29.9: exit 0 stays
// down, exit 143 and 137 come back).
//
// Runs at the start of every container recovery sweep, before the apps: an app
// started while its database is down fails its health check. Only a container
// AppCrane created (its `appcrane-db` label) that is stopped is touched. A
// removed one is left to the next deploy, which decides with memory admission.

import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { getDb } from '../db.js';
import log from '../utils/logger.js';

const execFileAsync = promisify(execFile);
const STOPPED = new Set(['exited', 'created', 'dead']);

/** Map<name, { state, engine }> of the managed database containers. */
async function listDbContainers() {
  const { stdout } = await execFileAsync('docker',
    ['ps', '-a', '--filter', 'label=appcrane-db', '--format', '{{.Names}}|{{.State}}|{{.Label "appcrane-db"}}'],
    { timeout: 15000 });
  const map = new Map();
  for (const line of stdout.trim().split('\n')) {
    if (!line) continue;
    const [name, state, engine] = line.split('|');
    map.set(name, { state, engine });
  }
  return map;
}

async function defaultDeps() {
  const { ensureServer, provision } = await import('./managedDb.js');
  const { restoreInProgress } = await import('./managedDbRestoreGuard.js');
  const { logAudit } = await import('../middleware/audit.js');
  return { db: getDb(), listDbContainers, ensureServer, provision, restoring: restoreInProgress, logAudit };
}

/** Start every stopped managed database server. Returns [{ container, engine, ok, error? }]. */
export async function startStoppedDatabases(deps) {
  const d = deps || await defaultDeps();
  const shared = d.db.prepare('SELECT engine, container_name FROM managed_db_servers').all();
  const own = d.db.prepare(`SELECT m.app_id, m.tenant, m.engine, m.container_name, a.slug
    FROM managed_databases m JOIN apps a ON a.id = m.app_id WHERE m.container_name IS NOT NULL`).all();
  if (!shared.length && !own.length) return [];
  const containers = await d.listDbContainers();
  const stopped = (r) => {
    const c = containers.get(r.container_name);
    return !!c && c.engine === r.engine && STOPPED.has(c.state);
  };
  const jobs = [
    ...shared.filter(stopped).map(r => ({ r, start: () => d.ensureServer(r.engine) })),
    // A restore stops an app's Redis on purpose and starts it itself. The row
    // exists, so provision() only starts the instance and puts its login back.
    ...own.filter(r => stopped(r) && !d.restoring(r.slug))
      .map(r => ({ r, start: () => d.provision({ appId: r.app_id, tenant: r.tenant }, r.engine) })),
  ];
  return Promise.all(jobs.map(async ({ r, start }) => {
    const out = { container: r.container_name, engine: r.engine };
    try {
      await start();
      log.info(`[container-recovery] database ${r.container_name} was stopped and is started again`);
      d.logAudit(null, r.app_id ?? null, 'database-server-started', out, 'system');
      return { ...out, ok: true };
    } catch (e) {
      log.error(`[container-recovery] database ${r.container_name} is stopped and did not start: ${e.message}`);
      return { ...out, ok: false, error: e.message };
    }
  }));
}
