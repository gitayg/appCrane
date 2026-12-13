import { getDb } from '../db.js';
import log from '../utils/logger.js';

// app_vuln_scans gains a row per app env every fleet scan (6 h) and every
// deploy, and nothing else deletes from it. What its readers need:
// - the newest row per (app, env): latestScan, fleetScanSummary (dashboard,
//   digest, governance, MCP reports, release-check baseline);
// - the newest ok/findings row per (app, env): vulnRequests.stillFound,
//   autoPatch findFinding;
// - the newest non-error row per (app, env): platformPolicy last_ok_scan;
// - rows named by vuln_alerts.scan_id and by events (ref_table 'app_vuln_scans');
// - history by date: the evidence pack's dependency-scans.csv, for a period of
//   up to evidencePack MAX_PERIOD_DAYS (400) ending today. That is the longest
//   window any reader uses, so it sets RETAIN_DAYS.
// Everything else older than RETAIN_DAYS is deleted, in batches with a yield in
// between so a large first-run backlog never holds the write lock for long.

export const RETAIN_DAYS = 400;
export const PRUNE_BATCH = 1000;
const MAX_BATCHES = 1000;
const DAY = 86_400_000;
const KEEP = 'temp_vuln_scan_keep';

const sqliteTime = (ms) => new Date(ms).toISOString().replace('T', ' ').slice(0, 19);
const yieldTurn = () => new Promise((r) => setImmediate(r));
const tableExists = (db, name) =>
  !!db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").get(name);

// Same order as latestScan. One index seek per (app, env) on
// idx_app_vuln_scans_app_env_time: a window function over the whole table
// measured 135 ms at 200k rows, this 7 ms.
const newestPer = (where) => `
  SELECT id FROM (
    SELECT (SELECT s.id FROM app_vuln_scans s WHERE s.app_id = g.app_id AND s.env = g.env ${where}
            ORDER BY s.scanned_at DESC, s.id DESC LIMIT 1) AS id
    FROM (SELECT DISTINCT app_id, env FROM app_vuln_scans) g
  ) WHERE id IS NOT NULL`;

let running = false;

/** Delete scan rows no reader needs. Returns the number deleted. */
export async function pruneVulnScans({ now = Date.now(), db = getDb(), batch = PRUNE_BATCH, days = RETAIN_DAYS } = {}) {
  if (running || !tableExists(db, 'app_vuln_scans')) return 0;
  running = true;
  let removed = 0;
  try {
    db.exec(`DROP TABLE IF EXISTS temp.${KEEP}; CREATE TEMP TABLE ${KEEP} (id INTEGER PRIMARY KEY)`);
    const fill = (sql) => db.exec(`INSERT OR IGNORE INTO temp.${KEEP} (id) ${sql}`);
    fill(newestPer(''));
    fill(newestPer("AND s.status IN ('ok', 'findings')"));
    fill(newestPer("AND s.status != 'error'"));
    if (tableExists(db, 'vuln_alerts')) fill('SELECT scan_id FROM vuln_alerts WHERE scan_id IS NOT NULL');
    if (tableExists(db, 'events')) fill("SELECT ref_id FROM events WHERE ref_table = 'app_vuln_scans' AND ref_id IS NOT NULL");

    const del = db.prepare(`
      DELETE FROM app_vuln_scans WHERE id IN (
        SELECT id FROM app_vuln_scans
        WHERE datetime(scanned_at) < datetime(?)
          AND id NOT IN (SELECT id FROM temp.${KEEP})
        ORDER BY id LIMIT ?
      )`);
    const cutoff = sqliteTime(now - days * DAY);
    for (let i = 0; i < MAX_BATCHES; i++) {
      const n = del.run(cutoff, batch).changes;
      removed += n;
      if (n < batch) break;
      await yieldTurn();
    }
  } finally {
    try { db.exec(`DROP TABLE IF EXISTS temp.${KEEP}`); } catch (_) { /* connection closed */ }
    running = false;
  }
  if (removed) log.info(`[vuln-scan] retention removed ${removed} scan row(s) older than ${days} days`);
  return removed;
}
