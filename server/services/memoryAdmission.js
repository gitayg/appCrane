// Memory admission control: refuse to start a container whose memory cap would
// push the sum of all caps past what the Docker host can actually back.
//
// capacity  = docker info .MemTotal (the daemon's view: the host on Linux, the
//             VM on Docker Desktop; os.totalmem() only when docker info fails)
//             minus a reserve for the host itself (setting memory_reserve_mb;
//             default max(1 GiB, 10% of RAM): kernel, dockerd/containerd, sshd,
//             Caddy, AppCrane's own Node process and a security agent).
// committed = the sum over every RUNNING container on the daemon, AppCrane's or
//             not, since all of them draw on the same RAM, of what that
//             container is guaranteed: HostConfig.MemoryReservation when it has
//             one (> 0 and not above its limit), otherwise HostConfig.Memory.
//             An app container is started with a reservation from its own
//             memory use (memoryGuarantee.js: p95 of 7 days x 1.25, clamped to
//             [64 MB, half its max]; half its max until it has 3 days of
//             samples), and a managed database with half its cap, so each
//             counts at that; the rest up to its max is burst room it can use
//             while the host has memory free, shared with every other container
//             and promised to none. A reservation above the limit is
//             ignored and the container counts at its limit.
//             A container with no limit (Memory=0) counts at its current usage
//             (docker stats); when that cannot be read, at DEFAULT_UNLIMITED_MB.
//             So does a container AppCrane did not start (no appcrane label):
//             its limit is someone else's choice, often the whole host, and
//             counting it at its cap made 24 unlabelled containers "commit"
//             333,717 MB of a 14,131 MB server (apphub, 30 Oct 2026).
//
// A start is allowed when committed - replaced + new <= capacity, where
// `replaced` is what the running container of the same name counts (the version
// a redeploy swaps out) and `new` is what the new one will be guaranteed:
// memoryGuarantee.startGuaranteeMb for an app or managed database container
// (kinds 'app' and 'db', the kinds started with a reservation), its full max
// for every other kind (coder, crew-coder, auto-patch), which get no reservation. It is also always allowed when new <= replaced: a start
// that does not raise the total cannot make things worse, and refusing it would
// freeze every redeploy and rollback on a host that is already over-committed.
//
// Modes (setting memory_admission_mode): refuse, warn (the default: start anyway,
// tell the platform admins), off (no measurement at all). A measurement that
// fails admits the start: this guards the host, it must never be the reason a
// deploy cannot happen when Docker answers oddly.
//
// A start that does not fit (and raises the total) in refuse or warn mode first
// stops the longest-idle app envs, through Idle reclaim's stop (memoryEviction.js),
// until it fits; only then does it warn or refuse.

import { execFile } from 'child_process';
import { totalmem } from 'os';
import { getDb } from '../db.js';
import { AppError } from '../utils/errors.js';
import log from '../utils/logger.js';
import { recordAdmissionEvent } from './eventStore.js';
import { admitCpu } from './cpuAdmission.js';
import { dockerInfo, runningContainers, invalidateDockerSnapshot, _resetDockerSnapshotForTests } from './dockerSnapshot.js';
import { halfMb, startGuaranteeMb, usageGuaranteeEnabled } from './memoryGuarantee.js';

export const MODE_KEY = 'memory_admission_mode';
export const RESERVE_KEY = 'memory_reserve_mb';
export const MODES = ['refuse', 'warn', 'off'];
export const DEFAULT_MODE = 'warn';
export const DEFAULT_UNLIMITED_MB = 512;
export const CACHE_MS = 15_000;
export const REFUSED_CODE = 'INSUFFICIENT_MEMORY';

const MiB = 1024 * 1024;
const GiB = 1024 * MiB;
const DOCKER_TIMEOUT_MS = 10_000;
// Container kinds started with --memory-reservation (memoryGuarantee.js).
export const RESERVED_KINDS = new Set(['app', 'db']);

let cached = null;
const reservations = new Map();

export function toMb(bytes) {
  return Math.floor(Number(bytes || 0) / MiB);
}

/** Half the max, rounded down: the guarantee of a container with no usage history. */
export function guaranteedMb(maxMb) {
  return halfMb(maxMb);
}

/**
 * What a new start of `kind` with max `memoryMb` counts against capacity, in MB:
 * its reservation (`reservationMb`, else half the max) for a reserved kind,
 * its max for every other kind.
 */
export function countedStartMb(kind, memoryMb, reservationMb = null) {
  const max = Math.max(0, Number(memoryMb) || 0);
  if (!RESERVED_KINDS.has(kind)) return max;
  return reservationMb == null ? guaranteedMb(max) : Math.min(max, Math.max(0, Math.floor(reservationMb)));
}

function setting(db, key) {
  try { return db.prepare('SELECT value FROM settings WHERE key = ?').get(key)?.value ?? null; } catch (_) { return null; }
}

export function getAdmissionSettings(db = getDb()) {
  const rawMode = setting(db, MODE_KEY);
  const mode = MODES.includes(rawMode) ? rawMode : DEFAULT_MODE;
  const rawReserve = setting(db, RESERVE_KEY);
  const n = rawReserve === null || rawReserve === '' ? NaN : Number(rawReserve);
  const reserveMb = Number.isFinite(n) && n >= 0 ? Math.floor(n) : null;
  return { mode, reserveMb, usageGuarantee: usageGuaranteeEnabled(db) };
}

export function defaultReserveBytes(totalBytes) {
  return Math.max(GiB, Math.floor(totalBytes * 0.1));
}

function docker(args) {
  return new Promise((resolve, reject) => {
    execFile('docker', args, { timeout: DOCKER_TIMEOUT_MS, maxBuffer: 16 * MiB }, (err, stdout, stderr) => {
      if (err) { err.message = `${err.message}${stderr ? `: ${String(stderr).trim()}` : ''}`; reject(err); return; }
      resolve(String(stdout));
    });
  });
}

/** "123.4MiB / 7.6GiB" -> bytes of the first figure; null when unreadable. */
export function parseMemUsage(s) {
  const m = /^\s*([\d.]+)\s*([KMGT]?i?B)\b/i.exec(String(s || ''));
  if (!m) return null;
  const unit = m[2].toLowerCase();
  const mult = { b: 1, kib: 1024, mib: MiB, gib: GiB, tib: 1024 * GiB, kb: 1e3, mb: 1e6, gb: 1e9, tb: 1e12 }[unit];
  const v = Number(m[1]);
  return mult && Number.isFinite(v) ? Math.round(v * mult) : null;
}

function describe(name, labels) {
  const l = labels || {};
  if (l.slug && l.env) return { kind: 'app', label: `${l.slug} (${l.env})`, slug: l.slug, env: l.env };
  if (l['appcrane-db']) return { kind: 'db', label: `managed ${l['appcrane-db']}${l['appcrane-db-name'] ? ` ${l['appcrane-db-name']}` : ''}` };
  if (l['app.slug']) {
    const type = l['appcrane.container.type'];
    const kind = type === 'app' ? 'coder' : (type || 'helper');
    return { kind, label: `${kind} for ${l['app.slug']}`, slug: l['app.slug'] };
  }
  if (l['appcrane.gh-mcp']) return { kind: 'helper', label: 'GitHub MCP helper' };
  if (l.appcrane) return { kind: 'helper', label: name };
  return { kind: 'other', label: name };
}

/** dockerSnapshot rows -> memory rows (new objects: the snapshot is shared and must not be written to). */
export function memoryRows(snapshot) {
  const rows = [];
  for (const r of snapshot) {
    const mem = r.memory;
    if (!Number.isFinite(mem) || mem < 0) continue;
    const res = r.memoryReservation;
    const reservedBytes = Number.isFinite(res) && res > 0 && res <= mem ? res : 0;
    rows.push({ name: r.name, image: r.image, capBytes: mem, reservedBytes, unlimited: mem === 0, ...describe(r.name, r.labels) });
  }
  return rows;
}

async function readTotal(fresh) {
  try {
    const n = (await dockerInfo({ fresh })).memTotal;
    if (Number.isFinite(n) && n > 0) return { totalBytes: n, totalSource: 'docker' };
    throw new Error('docker info returned no MemTotal');
  } catch (e) {
    log.warn(`[memory-admission] docker info failed (${e.message.split('\n')[0]}); using this machine's RAM instead`);
    return { totalBytes: totalmem(), totalSource: 'os' };
  }
}

async function readContainers(fresh) {
  const rows = memoryRows(await runningContainers({ fresh }));
  const byUsage = rows.filter((r) => r.unlimited || r.kind === 'other');
  if (byUsage.length) {
    const usage = await readUsage(byUsage.map((r) => r.name));
    for (const r of byUsage) {
      const u = usage.get(r.name);
      r.countedBytes = u ?? DEFAULT_UNLIMITED_MB * MiB;
      r.countedFrom = u != null ? 'usage' : 'default';
    }
  }
  for (const r of rows) {
    if (r.countedFrom) continue;
    if (r.reservedBytes > 0) { r.countedBytes = r.reservedBytes; r.countedFrom = 'reservation'; } else { r.countedBytes = r.capBytes; r.countedFrom = 'cap'; }
  }
  return rows;
}

/** Current memory use per container name, one `docker stats` call. Empty on failure. */
export async function readUsage(names) {
  const map = new Map();
  if (!names.length) return map;
  try {
    const out = await docker(['stats', '--no-stream', '--format', '{{.Name}}\t{{.MemUsage}}', ...names]);
    for (const line of out.split('\n')) {
      const [n, u] = line.split('\t');
      const b = parseMemUsage(u);
      if (n && b != null) map.set(n.trim(), b);
    }
  } catch (e) {
    log.debug?.(`[memory-admission] docker stats failed: ${e.message}`);
  }
  return map;
}

/** One measurement of the host, cached for CACHE_MS. Never throws: `error` is set instead. */
export async function measureMemory({ fresh = false, db = getDb() } = {}) {
  if (!fresh && cached && Date.now() - cached.at < CACHE_MS) return cached.value;
  const { reserveMb } = getAdmissionSettings(db);
  const { totalBytes, totalSource } = await readTotal(fresh);
  const reserveBytes = reserveMb != null ? reserveMb * MiB : defaultReserveBytes(totalBytes);
  let containers = [];
  let error = null;
  try {
    containers = await readContainers(fresh);
  } catch (e) {
    error = `could not list running containers: ${e.message.split('\n')[0]}`;
    log.warn(`[memory-admission] ${error}`);
  }
  const value = {
    totalBytes, totalSource, reserveBytes, reserveSource: reserveMb != null ? 'setting' : 'default',
    capacityBytes: Math.max(0, totalBytes - reserveBytes),
    committedBytes: containers.reduce((s, c) => s + c.countedBytes, 0),
    containers, error, measuredAt: new Date().toISOString(),
  };
  if (!error) cached = { at: Date.now(), value };
  return value;
}

export function invalidateMemoryMeasurement() {
  cached = null;
  invalidateDockerSnapshot();
}

/**
 * Hold `bytes` against `name` while its container is being started, so two
 * starts racing on one stale measurement cannot both fit into the same space.
 */
export function reserveMemory(name, bytes) {
  const token = Symbol(name);
  reservations.set(name, { token, bytes });
  return () => {
    if (reservations.get(name)?.token === token) reservations.delete(name);
    invalidateMemoryMeasurement();
  };
}

/** Pure rule, exported for tests. */
export function decide({ measurement, name, newBytes }) {
  const running = measurement.containers.filter((c) => !reservations.has(c.name));
  const held = [...reservations.entries()].filter(([n]) => n !== name).reduce((s, [, r]) => s + r.bytes, 0);
  const replaced = running.find((c) => c.name === name)?.countedBytes || 0;
  const committedBytes = running.reduce((s, c) => s + c.countedBytes, 0) + held;
  const base = committedBytes - replaced;
  const afterBytes = base + newBytes;
  const fits = afterBytes <= measurement.capacityBytes;
  const notRaising = newBytes <= replaced;
  return {
    allowed: fits || notRaising,
    fits, notRaising,
    newBytes, replacedBytes: replaced, committedBytes, afterBytes,
    capacityBytes: measurement.capacityBytes,
    freeBytes: Math.max(0, measurement.capacityBytes - base),
  };
}

/** "512 MB" or, for a container started with a reservation, "512 MB guaranteed (max 1024 MB)". */
export function needText(verdict) {
  return verdict.guaranteed
    ? `${toMb(verdict.newBytes)} MB guaranteed (max ${toMb(verdict.maxBytes)} MB)`
    : `${toMb(verdict.newBytes)} MB`;
}

// Every committed figure in a message or mail is the one after this start
// (verdict.afterBytes: after any evictions and the start); the figure before it
// is shown only labelled "before".
export function refusalMessage({ subject, what, verdict, replacing }) {
  const tail = replacing
    ? 'Nothing was changed — the current version is still running.'
    : 'Nothing was started.';
  return `Not enough memory on the server for this ${what}: ${subject} needs ${needText(verdict)}, `
    + `${toMb(verdict.freeBytes)} MB is free; committed after this ${what} would be `
    + `${toMb(verdict.afterBytes)}/${toMb(verdict.capacityBytes)} MB. `
    + `${tail} Try again later, or ask a platform admin to free memory.`;
}

export function warningMessage({ subject, what, verdict }) {
  return `Memory warning: this ${what} takes the server past its memory capacity. ${subject} needs `
    + `${needText(verdict)}, ${toMb(verdict.freeBytes)} MB was free; committed after this ${what}: ${toMb(verdict.afterBytes)}/`
    + `${toMb(verdict.capacityBytes)} MB. Started anyway (memory admission is set to warn only).`;
}

/**
 * Decide whether `name` may start with `memoryMb`, and act on the answer:
 * refuse (throws AppError 409 INSUFFICIENT_MEMORY) or warn, notifying people
 * through memoryAdmissionMail.js. Returns { mode, allowed, warned, message, verdict }.
 *
 * ctx: { kind, slug, env, appId, userId, automatic, what ('deploy' | 'coder
 *        start' | ...), subject, onWarn: 'notify' | 'silent', notify (test seam) }
 */
export async function admitContainer({ name, memoryMb, cpus, ...ctx }) {
  const cpu = cpus == null ? null : await admitCpu({ name, cpus, ...ctx });
  const result = await admitMemory({ name, memoryMb, ...ctx });
  return cpu ? { ...result, cpu } : result;
}

async function admitMemory({ name, memoryMb, ...ctx }) {
  const db = getDb();
  const { mode } = getAdmissionSettings(db);
  if (mode === 'off') return { mode, allowed: true, warned: false, skipped: true };
  const measurement = await measureMemory({ db });
  if (measurement.error) return { mode, allowed: true, warned: false, unknown: true, error: measurement.error };

  const maxBytes = Math.max(0, Number(memoryMb) || 0) * MiB;
  const reservationMb = RESERVED_KINDS.has(ctx.kind)
    ? (ctx.reservationMb ?? startGuaranteeMb({ db, kind: ctx.kind, appId: ctx.appId, slug: ctx.slug, env: ctx.env, memoryMb }))
    : null;
  const newBytes = countedStartMb(ctx.kind, memoryMb, reservationMb) * MiB;
  const verdictFor = (m) => ({ ...decide({ measurement: m, name, newBytes }), maxBytes, guaranteed: RESERVED_KINDS.has(ctx.kind) });
  let verdict = verdictFor(measurement);
  const beforeBytes = verdict.committedBytes;
  if (verdict.allowed) return { mode, allowed: true, warned: false, verdict, overCommitted: !verdict.fits };

  const subject = ctx.subject || (ctx.slug ? `${ctx.slug}${ctx.env ? ` (${ctx.env})` : ''}` : name);
  const what = ctx.what || 'deploy';
  const replacing = verdict.replacedBytes > 0;
  const notify = ctx.notify || (await import('./memoryAdmissionMail.js')).notifyMemoryAdmission;

  // Stop the longest-idle app envs until this start fits (memoryEviction.js).
  const evict = ctx.evict || (await import('./memoryEviction.js')).evictForStart;
  let evicted = [];
  let after = measurement;
  try {
    const r = await evict({ db, measurement, verdictFor, name, slug: ctx.slug, env: ctx.env, subject });
    evicted = r.evicted;
    after = r.measurement;
    verdict = r.verdict;
  } catch (e) {
    log.warn(`[memory-admission] eviction skipped: ${e.message}`);
  }
  verdict = { ...verdict, beforeBytes };
  if (evicted.length && verdict.fits) {
    const message = `${subject} needed ${needText(verdict)}; ${evicted.length} idle environment${evicted.length === 1 ? ' was' : 's were'} `
      + `stopped to make room (${evicted.map((e) => `${e.slug} (${e.env})`).join(', ')}); committed after this ${what}: `
      + `${toMb(verdict.afterBytes)}/${toMb(verdict.capacityBytes)} MB.`;
    try { await notify({ db, outcome: 'evicted', message, verdict, measurement: after, name, subject, what, evicted, ...ctx }); } catch (e) { log.warn(`[memory-admission] notify failed: ${e.message}`); }
    log.warn(`[memory-admission] ${message}`);
    recordAdmissionEvent('evicted', ctx, message);
    return { mode, allowed: true, warned: false, verdict, evicted, message, overCommitted: false };
  }

  if (mode === 'warn') {
    const message = warningMessage({ subject, what, verdict });
    if (ctx.onWarn !== 'silent' || evicted.length) {
      try { await notify({ db, outcome: 'warned', message, verdict, measurement: after, name, subject, what, evicted, ...ctx }); } catch (e) { log.warn(`[memory-admission] notify failed: ${e.message}`); }
    }
    log.warn(`[memory-admission] ${message}`);
    recordAdmissionEvent('warned', ctx, message);
    return { mode, allowed: true, warned: true, message, verdict, evicted };
  }

  const message = refusalMessage({ subject, what, verdict, replacing });
  try { await notify({ db, outcome: 'refused', message, verdict, measurement: after, name, subject, what, evicted, ...ctx }); } catch (e) { log.warn(`[memory-admission] notify failed: ${e.message}`); }
  log.warn(`[memory-admission] refused ${name}: ${message}`);
  recordAdmissionEvent('refused', ctx, message);
  const err = new AppError(message, 409, REFUSED_CODE);
  err.admission = { verdict, mode };
  throw err;
}

export function _resetMemoryAdmissionForTests() {
  cached = null;
  reservations.clear();
  _resetDockerSnapshotForTests();
}
