import { openSync, readSync, fstatSync, statSync, closeSync } from 'fs';
import { getDb } from '../db.js';
import log from '../utils/logger.js';
import { noteRequest } from './envActivity.js';
import { visitsLogPath, visitsEmitted, ENV_FIELD, SKIP_FIELD } from './caddyVisits.js';

// Reads Caddy's visits log (caddyVisits.js) and folds each line into
// envActivity's in-memory counts (noteRequest, no user: nothing on these routes
// verified one), which flushActivity writes in its usual batch. Nothing here
// writes the database per request.
//
// The descriptor stays open across Caddy's roll (rename, new file): the old
// file is read to its end before the new one is opened, and a file whose inode
// changed or that shrank is opened again from its start. On the first open in
// a process the file is read from its start too, so requests Caddy logged while
// AppCrane was down still move the clock; lines older than this process count
// for the clock only, not the per-day request counts a previous process may
// already have written.
//
// Not counted: a line without ENV_FIELD, and a line with SKIP_FIELD (answered by
// Caddy's error routes: the wake rewrite to /api/_crashed, a crash page). A
// woken env is counted when the request the wake handler sends back with a 307
// reaches it. AppCrane's own requests to apps (health probes, wake probes,
// cron) go to the loopback port and never pass Caddy.

const POLL_MS = 30_000;
const CHUNK = 1 << 20;
const MAX_LINE = 16 * 1024;
const MEASURED_SETTING = 'caddy_visits_since';
const PROCESS_START = Date.now();

let fd = null, ino = null, pos = 0, carry = '';
let readable = false;
let timer = null;
let pathOverride = null;
let warned = false;
let sinceNoted = false;

function parseLine(line, processStart) {
  if (!line.includes(ENV_FIELD)) return;
  let o;
  try { o = JSON.parse(line); } catch { return; }
  if (o[SKIP_FIELD] != null) return;
  const m = /^(\d+):(sandbox|production)$/.exec(String(o[ENV_FIELD] ?? ''));
  if (!m) return;
  const at = Math.round(Number(o.ts) * 1000);
  if (!Number.isFinite(at) || at <= 0) return;
  noteRequest(Number(m[1]), m[2], null, at, { count: at >= processStart });
}

function closeFd() {
  if (fd != null) { try { closeSync(fd); } catch { /* already gone */ } }
  fd = null; ino = null; pos = 0; carry = '';
}

function drain(processStart) {
  const buf = Buffer.alloc(CHUNK);
  let lines = 0;
  for (;;) {
    const n = readSync(fd, buf, 0, CHUNK, pos);
    if (n <= 0) break;
    pos += n;
    const text = carry + buf.toString('utf8', 0, n);
    const parts = text.split('\n');
    carry = parts.pop();
    if (carry.length > MAX_LINE) carry = '';
    for (const p of parts) { if (p) { parseLine(p, processStart); lines++; } }
  }
  return lines;
}

function noteMeasuredSince(db, now) {
  if (sinceNoted) return;
  try {
    db.prepare("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)").run(MEASURED_SETTING, String(now));
    sinceNoted = true;
  } catch (e) { log.warn(`[visit-log] could not record ${MEASURED_SETTING}: ${e.message}`); }
}

/**
 * Read what Caddy has written since the last call. Returns the lines read, or
 * -1 when the file cannot be read (visits on Caddy-counted routes are then
 * unknown and sleepPolicy keeps those envs awake).
 */
export function pollVisitLog({ db = getDb(), now = Date.now(), processStart = PROCESS_START } = {}) {
  const path = pathOverride || visitsLogPath();
  let lines = 0;
  try {
    if (fd == null) {
      fd = openSync(path, 'r');
      ino = fstatSync(fd).ino;
      pos = 0; carry = '';
    }
    lines += drain(processStart);
    let st = null;
    try { st = statSync(path); } catch { /* rolled, new file not there yet */ }
    if (st && (st.ino !== ino || st.size < pos)) {
      closeFd();
      fd = openSync(path, 'r');
      ino = fstatSync(fd).ino;
      lines += drain(processStart);
    }
    readable = true;
    warned = false;
    if (visitsEmitted()) noteMeasuredSince(db, now);
    return lines;
  } catch (e) {
    closeFd();
    if (readable || !warned) log.warn(`[visit-log] cannot read ${path}: ${e.message}`);
    readable = false;
    warned = true;
    return -1;
  }
}

/** Does AppCrane see the requests on routes without sign-in? */
export function visitsMeasured() {
  return readable && visitsEmitted();
}

/** When counting from Caddy's log first worked on this install (ms), or 0. */
export function visitsMeasuredSince(db = getDb()) {
  const r = db.prepare('SELECT value FROM settings WHERE key = ?').get(MEASURED_SETTING);
  const n = Number(r?.value);
  return Number.isFinite(n) ? n : 0;
}

export function startVisitLogTail() {
  if (timer) return;
  pollVisitLog();
  timer = setInterval(() => { try { pollVisitLog(); } catch (e) { log.warn(`[visit-log] ${e.message}`); } }, POLL_MS);
  timer.unref?.();
}

export function _resetVisitLogForTests({ path = null } = {}) {
  closeFd();
  readable = false;
  warned = false;
  sinceNoted = false;
  pathOverride = path;
  if (timer) { clearInterval(timer); timer = null; }
}
