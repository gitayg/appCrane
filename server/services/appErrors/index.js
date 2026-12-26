// Errors of hosted apps, read from their containers' logs every two minutes.
//
// Nothing to install in the app: `docker logs --since <where the last pass
// ended>` for each app container, through parse.js, into app_errors (migration
// 365), one row per distinct error. Production errors that are new, or that come
// back after someone marked them fixed, are mailed to the app's owners, at most
// one mail an hour per app. Sandbox errors are listed, never mailed.
//
// A log can hold anything the app prints, so what is stored is scrubbed
// (outputScrub.js) and only the app's owner and platform admins read it, like the
// log itself. The app decides what it prints and how much: one pass reads at
// most READ_MAX bytes of the newest TAIL_LINES lines, and an env keeps at most
// KEEP_PER_ENV rows, for RETENTION_DAYS after the last occurrence.

import { spawn } from 'child_process';
import { getDb } from '../../db.js';
import log from '../../utils/logger.js';
import { jobStarted, trackJob } from '../jobHealth.js';
import { envIsSleepingById } from '../envSleepState.js';
import { sendAppAlert, outputBlock } from '../appAlertMail.js';
import { esc } from '../mail/brandedLayout.js';
import { parseErrors, mergeStreams } from './parse.js';

export const SCAN_MS = 2 * 60_000;
export const MAIL_EVERY_MS = 3_600_000;
export const RETENTION_DAYS = 30;
export const KEEP_PER_ENV = 200;
export const APP_ERROR_SOURCE = 'app-errors';
const TAIL_LINES = 20_000;
const READ_MAX = 8 << 20;
const LOOKBACK_MS = 10 * 60_000;
const SETTLE_MS = 3000; // a stack being written right now is left for the next pass
const PARALLEL = 4;
const MAIL_LISTED = 8;
let timer = null;
let scanning = false;

const iso = (ms) => new Date(ms).toISOString();

function docker(args, { limit = READ_MAX, timeoutMs = 20_000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn('docker', args, { stdio: ['ignore', 'pipe', 'pipe'] });
    const parts = { stdout: [], stderr: [] };
    let size = 0;
    let why = null;
    const t = setTimeout(() => { why = 'timed out'; child.kill('SIGKILL'); }, timeoutMs);
    for (const s of ['stdout', 'stderr']) child[s].on('data', (d) => {
      if (size >= limit) return;
      size += d.length;
      parts[s].push(d);
      if (size >= limit) child.kill('SIGKILL');
    });
    child.on('error', (e) => { clearTimeout(t); reject(e); });
    child.on('close', (code) => {
      clearTimeout(t);
      if (why) return reject(new Error(why));
      const text = { stdout: Buffer.concat(parts.stdout).toString('utf8'), stderr: Buffer.concat(parts.stderr).toString('utf8') };
      if (code !== 0 && size < limit) return reject(new Error(text.stderr.trim().slice(0, 200) || `exit ${code}`));
      resolve(text);
    });
  });
}

let run = docker;
/** Tests replace the docker CLI here. */
export function _setDockerForTests(fn) { run = fn || docker; }

/** `docker logs --timestamps` text -> [{ts, text}], after `from`. */
export function splitLog(text, fromMs) {
  const out = [];
  for (const line of String(text).split('\n')) {
    const cut = line.indexOf(' ');
    if (cut < 20 || cut > 40) continue;
    const ts = Date.parse(line.slice(0, cut));
    if (Number.isFinite(ts) && ts > fromMs) out.push({ ts, text: line.slice(cut + 1) });
  }
  return out;
}

function liveVersion(db, appId, env) {
  return db.prepare("SELECT version FROM deployments WHERE app_id = ? AND env = ? AND status = 'live' ORDER BY id DESC LIMIT 1").get(appId, env)?.version || null;
}

/** Fold one pass's errors into the table. */
export function recordErrors(db, appId, env, found) {
  if (!found.length) return;
  const version = liveVersion(db, appId, env);
  const groups = new Map();
  for (const e of found) {
    const g = groups.get(e.fingerprint);
    if (g) { g.count++; g.last = Math.max(g.last, e.at); } else groups.set(e.fingerprint, { ...e, count: 1, first: e.at, last: e.at });
  }
  const upsert = db.prepare(`INSERT INTO app_errors (app_id, env, fingerprint, kind, message, sample, count, first_seen, last_seen, first_version, last_version)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(app_id, env, fingerprint) DO UPDATE SET
      count = count + excluded.count, last_seen = excluded.last_seen, sample = excluded.sample, message = excluded.message, last_version = excluded.last_version,
      reopened = CASE WHEN resolved_at IS NOT NULL THEN 1 ELSE reopened END,
      notified_at = CASE WHEN resolved_at IS NOT NULL THEN NULL ELSE notified_at END,
      resolved_at = NULL`);
  db.transaction(() => {
    for (const g of groups.values()) upsert.run(appId, env, g.fingerprint, g.kind, g.message, g.sample, g.count, iso(g.first), iso(g.last), version, version);
    db.prepare(`DELETE FROM app_errors WHERE app_id = ? AND env = ? AND id NOT IN (
      SELECT id FROM app_errors WHERE app_id = ? AND env = ? ORDER BY muted DESC, last_seen DESC LIMIT ?)`).run(appId, env, appId, env, KEEP_PER_ENV);
  })();
}

/** One mail listing every production error its owners have not heard of yet. */
export function mailNewErrors(db, app, { now = Date.now() } = {}) {
  const cur = db.prepare("SELECT mailed_at FROM app_error_cursors WHERE app_id = ? AND env = 'production'").get(app.id);
  if (cur?.mailed_at && now - Date.parse(cur.mailed_at) < MAIL_EVERY_MS) return 0;
  const rows = db.prepare(`SELECT id, message, sample, count, reopened, first_seen FROM app_errors
    WHERE app_id = ? AND env = 'production' AND notified_at IS NULL AND resolved_at IS NULL AND muted = 0 ORDER BY count DESC, id`).all(app.id);
  if (!rows.length) return 0;
  const at = iso(now);
  db.transaction(() => {
    const mark = db.prepare('UPDATE app_errors SET notified_at = ? WHERE id = ?');
    for (const r of rows) mark.run(at, r.id);
    db.prepare("UPDATE app_error_cursors SET mailed_at = ? WHERE app_id = ? AND env = 'production'").run(at, app.id);
  })();
  const times = (n) => (n === 1 ? 'once' : `${n} times`);
  const line = (r) => `${r.message} (${times(r.count)}${r.reopened ? ', back after it was marked fixed' : ''})`;
  const shown = rows.slice(0, MAIL_LISTED);
  const more = rows.length - shown.length;
  const name = app.name || app.slug;
  const intro = rows.length === 1 ? `${name} logged a new error in production.` : `${name} logged ${rows.length} new errors in production.`;
  const first = rows.length === 1 ? String(rows[0].sample || '').split('\n').slice(0, 12).join('\n').slice(0, 1500) : '';
  const rest = more > 0 ? `${more} more on the Errors tab.` : '';
  return sendAppAlert(db, {
    app, env: 'production', family: 'app_errors', source: APP_ERROR_SOURCE, key: at, tab: 'errors',
    subject: rows.length === 1 ? `[AppCrane] New error in ${app.slug}: ${rows[0].message.slice(0, 80)}` : `[AppCrane] ${rows.length} new errors in ${app.slug}`,
    intro,
    plain: [shown.map((r) => `- ${line(r)}`).join('\n'), rest, first && `From its log:\n\n${first}`, 'Errors you already heard about are not mailed again unless they come back after you mark them fixed.'].filter(Boolean).join('\n\n'),
    bodyHtml: `<ul style="margin:12px 0 0;padding-left:18px;">${shown.map((r) => `<li style="margin:0 0 6px;">${esc(line(r))}</li>`).join('')}</ul>`
      + (rest ? `<p style="margin:8px 0 0;">${rest}</p>` : '') + (first ? outputBlock(first) : '')
      + '<p style="margin:12px 0 0;font-size:13px;">Errors you already heard about are not mailed again unless they come back after you mark them fixed.</p>',
    cta: 'See the errors',
  });
}

async function scanOne(db, app, env, now) {
  const until = now - SETTLE_MS;
  const cur = db.prepare('SELECT read_to FROM app_error_cursors WHERE app_id = ? AND env = ?').get(app.id, env);
  const from = cur ? Date.parse(cur.read_to) : now - LOOKBACK_MS;
  if (from >= until) return;
  const { stdout, stderr } = await run(['logs', '--timestamps', '--since', iso(from), '--until', iso(until), '--tail', String(TAIL_LINES), `appcrane-${app.slug}-${env}`]);
  recordErrors(db, app.id, env, mergeStreams([stdout, stderr].map((s) => parseErrors(splitLog(s, from)))));
  db.prepare('INSERT INTO app_error_cursors (app_id, env, read_to) VALUES (?, ?, ?) ON CONFLICT(app_id, env) DO UPDATE SET read_to = excluded.read_to').run(app.id, env, iso(until));
}

/** One pass over every app container. */
export async function scanAppErrors({ db = getDb(), now = Date.now() } = {}) {
  const { stdout } = await run(['ps', '-a', '--filter', 'name=^appcrane-', '--format', '{{.Names}}']);
  const there = new Set(stdout.split('\n').map((s) => s.trim()).filter(Boolean));
  const work = db.prepare('SELECT id, slug, name FROM apps').all()
    .flatMap((app) => ['production', 'sandbox'].map((env) => ({ app, env })))
    .filter(({ app, env }) => there.has(`appcrane-${app.slug}-${env}`) && !envIsSleepingById(app.id, env, db));
  await Promise.all(Array.from({ length: PARALLEL }, async () => {
    for (let w = work.shift(); w; w = work.shift()) {
      try { await scanOne(db, w.app, w.env, now); } catch (e) { log.debug(`[app-errors] ${w.app.slug}/${w.env}: ${e.message}`); }
      if (w.env === 'production') { try { mailNewErrors(db, w.app, { now }); } catch (e) { log.warn(`[app-errors] mail for ${w.app.slug}: ${e.message}`); } }
    }
  }));
  db.prepare('DELETE FROM app_errors WHERE last_seen < ? AND muted = 0').run(iso(now - RETENTION_DAYS * 86_400_000));
}

export function listAppErrors(db, app, { env = null, resolved = false, limit = 100 } = {}) {
  return db.prepare(`SELECT id, env, kind, message, sample, count, first_seen, last_seen, first_version, last_version, resolved_at, reopened, muted, notified_at
    FROM app_errors WHERE app_id = ? ${env ? 'AND env = ?' : ''} ${resolved ? '' : 'AND resolved_at IS NULL AND muted = 0'}
    ORDER BY (resolved_at IS NOT NULL OR muted), last_seen DESC LIMIT ?`).all(...[app.id, env, limit].filter((v) => v !== null))
    .map((r) => ({ ...r, reopened: !!r.reopened, muted: !!r.muted }));
}

/** action: resolve (fixed, mail again if it returns), mute (never mail), reopen. false when the app has no such error. */
export function setErrorState(db, app, id, action) {
  const set = {
    resolve: 'resolved_at = ?, muted = 0, reopened = 0',
    mute: 'muted = 1, resolved_at = NULL, notified_at = COALESCE(notified_at, ?)',
    reopen: 'resolved_at = NULL, muted = 0, notified_at = COALESCE(notified_at, ?)',
  }[action];
  return db.prepare(`UPDATE app_errors SET ${set} WHERE id = ? AND app_id = ?`).run(iso(Date.now()), id, app.id).changes > 0;
}

export function startAppErrorScan() {
  if (timer) return;
  jobStarted('app-errors');
  timer = setInterval(() => {
    if (scanning) return; // a pass that overran: two at once would count the same lines twice
    scanning = true;
    trackJob('app-errors', () => scanAppErrors()).catch(() => {}).finally(() => { scanning = false; });
  }, SCAN_MS);
  timer.unref?.();
}
export function stopAppErrorScan() { if (timer) { clearInterval(timer); timer = null; } }
