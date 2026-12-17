// Apply usage-based guarantees (memoryGuarantee.js) to running containers, live.
//
// Once a day, and at boot right after memoryReservationBackfill.js: every
// running app container (appcrane-<slug>-<env>, labelled slug and env,
// production and sandbox alike) gets --memory-reservation = its env's
// guarantee for its current max, and the swap allowance that goes with it
// (hostSwap.appMemorySwapMb: max + the part above the guarantee where the host
// has swap, equal to the max where it has none). Every managed database
// container (label appcrane-db) gets half its cap; its --memory-swap stays
// equal to its cap (no swap for databases). `docker update` only: no restart,
// and the max (--memory) is never changed.
//
// A container whose reservation changes gets an audit row
// ('memory.guarantee.changed': old -> new MB, p95, sample days, source).

import { execFile } from 'child_process';
import { getDb } from '../db.js';
import log from '../utils/logger.js';
import { appGuarantee, dbGuarantee } from './memoryGuarantee.js';
import { invalidateMemoryMeasurement } from './memoryAdmission.js';
import { appMemorySwapMb, hostSwapMb } from './hostSwap.js';
import { jobStarted, trackJob, setJobDetail } from './jobHealth.js';

const MiB = 1024 * 1024;
const DAY_MS = 86_400_000;
const APP_NAME = /^appcrane-([a-z0-9][a-z0-9-]*)-(production|sandbox)$/;
export const INSPECT_FORMAT = '{{.Name}}\t{{.HostConfig.Memory}}\t{{.HostConfig.MemoryReservation}}\t{{.HostConfig.MemorySwap}}\t{{json .Config.Labels}}';

function defaultDocker(args) {
  return new Promise((resolve, reject) => {
    execFile('docker', args, { timeout: 15_000, maxBuffer: 16 * MiB }, (err, stdout, stderr) => {
      if (err) reject(new Error((stderr || err.message).trim().split('\n')[0]));
      else resolve(String(stdout).trim());
    });
  });
}

async function defaultAudit(appId, detail) {
  const { logAudit } = await import('../middleware/audit.js');
  logAudit(null, appId, 'memory.guarantee.changed', detail, 'system');
}

/** `docker inspect` lines in INSPECT_FORMAT -> [{ name, memBytes, resBytes, swapBytes, labels }]. */
export function parseInspect(out) {
  const rows = [];
  for (const line of String(out || '').split('\n')) {
    const p = line.split('\t');
    if (p.length < 5) continue;
    let labels = {};
    try { labels = JSON.parse(p.slice(4).join('\t')) || {}; } catch (_) { labels = {}; }
    rows.push({ name: p[0].replace(/^\//, '').trim(), memBytes: Number(p[1]), resBytes: Number(p[2]) || 0, swapBytes: Number(p[3]), labels });
  }
  return rows;
}

/**
 * The docker updates to make: [{ name, kind, appId, env, oldMb, newMb, swapMb, p95Mb, sampleDays, source }].
 * swapMb is null for a database (its swap is left alone).
 */
export function planGuarantees(db, rows, { swapMb = 0, now = Date.now() } = {}) {
  const plan = [];
  for (const r of rows) {
    if (!Number.isFinite(r.memBytes) || r.memBytes <= 0) continue;
    const maxMb = Math.floor(r.memBytes / MiB);
    const oldMb = Math.floor(r.resBytes / MiB);
    const m = APP_NAME.exec(r.name);
    if (m && r.labels.slug === m[1] && r.labels.env === m[2]) {
      const app = db.prepare('SELECT id FROM apps WHERE slug = ?').get(m[1]);
      if (!app) continue;
      const g = appGuarantee(db, { appId: app.id, env: m[2], maxMb, now });
      if (g.mb <= 0) continue;
      const wantSwap = appMemorySwapMb(maxMb, swapMb, g.mb);
      const swapRight = Number(r.swapBytes) === wantSwap * MiB;
      if (oldMb === g.mb && swapRight) continue;
      plan.push({ name: r.name, kind: 'app', appId: app.id, env: m[2], maxMb, oldMb, newMb: g.mb, swapMb: wantSwap, p95Mb: g.p95Mb, sampleDays: g.sampleDays, source: g.source });
    } else if (r.labels['appcrane-db']) {
      const g = dbGuarantee(maxMb);
      if (g.mb <= 0 || oldMb === g.mb) continue;
      plan.push({ name: r.name, kind: 'db', appId: null, env: null, maxMb, oldMb, newMb: g.mb, swapMb: null, p95Mb: null, sampleDays: 0, source: 'half-cap' });
    }
  }
  return plan;
}

export async function applyGuarantees({ db = getDb(), docker = defaultDocker, swapMb = hostSwapMb(), now = Date.now(), audit = defaultAudit } = {}) {
  const ids = new Set();
  for (const filter of [['--filter', 'label=slug', '--filter', 'label=env'], ['--filter', 'label=appcrane-db']]) {
    for (const id of String(await docker(['ps', '-q', '--no-trunc', ...filter])).split('\n')) if (id.trim()) ids.add(id.trim());
  }
  if (!ids.size) return { updated: [], failed: [] };
  const plan = planGuarantees(db, parseInspect(await docker(['inspect', '--format', INSPECT_FORMAT, ...ids])), { swapMb, now });
  const updated = [];
  const failed = [];
  for (const c of plan) {
    try {
      await docker(['update', `--memory-reservation=${c.newMb}m`, ...(c.swapMb ? [`--memory-swap=${c.swapMb}m`] : []), c.name]);
      updated.push(c);
    } catch (e) {
      failed.push({ name: c.name, error: e.message });
      continue;
    }
    if (c.oldMb !== c.newMb) {
      try {
        await audit(c.appId, {
          container: c.name, kind: c.kind, env: c.env, max_mb: c.maxMb, old_mb: c.oldMb, new_mb: c.newMb,
          p95_mb: c.p95Mb, sample_days: c.sampleDays, source: c.source,
        });
      } catch (e) {
        log.warn(`[memory-guarantee] audit row skipped: ${e.message}`);
      }
    }
  }
  if (updated.length) invalidateMemoryMeasurement();
  return { updated, failed };
}

async function runOnce() {
  const { updated, failed } = await applyGuarantees();
  const changed = updated.filter((c) => c.oldMb !== c.newMb);
  if (changed.length) log.info(`[memory-guarantee] ${changed.map((c) => `${c.name} ${c.oldMb} -> ${c.newMb} MB`).join(', ')}`);
  for (const f of failed) log.warn(`[memory-guarantee] ${f.name}: ${f.error}`);
  setJobDetail('memory-guarantee', { changed: changed.length, failed: failed.length, at: new Date().toISOString() });
}

let timer = null;

/** At boot (after the backfill) and then every day. */
export function startMemoryGuarantees() {
  if (timer) return;
  jobStarted('memory-guarantee', { cadenceMs: DAY_MS });
  const tick = () => trackJob('memory-guarantee', runOnce).catch((e) => log.warn(`[memory-guarantee] pass failed: ${e.message}`));
  tick();
  timer = setInterval(tick, DAY_MS);
  timer.unref?.();
}
