import { getDb } from '../db.js';
import { _internals } from '../utils/auditRedact.js';
import log from '../utils/logger.js';
import { compareRow, recordAmendment } from './auditChain.js';

// audit_log rows written before v2.28.0 hold MCP tool arguments verbatim, so
// appcrane_set_secret({value}) left app secrets there in plaintext, and every
// backup since carries them. This masks secret-named fields in those rows the
// way redactAuditArgs masks new ones, and changes nothing else in the row.
// Runs once: the settings flag records that the table was scrubbed.

const FLAG = 'audit_legacy_secret_scrub_v1';
const AMEND_FLAG = 'audit_legacy_secret_scrub_amended_v1';
const REASON = 'secret values masked in rows written before audit redaction';

function mask(value, depth = 0) {
  if (!value || typeof value !== 'object' || depth > 8) return { value, changed: false };
  let changed = false;
  const out = Array.isArray(value) ? [] : {};
  for (const [k, v] of Object.entries(value)) {
    if (!Array.isArray(value) && _internals.isSecretKey(k) && typeof v === 'string' && !v.startsWith('[redacted')) {
      out[k] = v.length === 0 ? '[redacted:empty]' : `[redacted:${v.length} chars]`;
      changed = true;
    } else {
      const r = mask(v, depth + 1);
      out[k] = r.value;
      changed ||= r.changed;
    }
  }
  return { value: out, changed };
}

export function scrubLegacyAuditSecrets(db = getDb()) {
  if (db.prepare('SELECT 1 FROM settings WHERE key = ?').get(FLAG)) {
    amendEarlierScrub(db);
    return { skipped: true };
  }
  const update = db.prepare('UPDATE audit_log SET detail = ? WHERE id = ?');
  const sealed = db.prepare("SELECT row_hash, alt_hash FROM audit_chain WHERE src = 'audit_log' AND row_id = ?");
  const amend = [];
  let rows = 0;
  db.transaction(() => {
    for (const r of db.prepare('SELECT * FROM audit_log WHERE detail IS NOT NULL').all()) {
      let parsed;
      try { parsed = JSON.parse(r.detail); } catch { continue; }
      const { value, changed } = mask(parsed);
      if (!changed) continue;
      const entry = sealed.get(r.id);
      // A row that no longer matched its seal before this change stays reported.
      if (entry && compareRow('audit_log', r, entry) !== 'modified') amend.push(r.id);
      update.run(JSON.stringify(value), r.id);
      rows++;
    }
    db.prepare("INSERT INTO settings (key, value, updated_at) VALUES (?, ?, datetime('now'))").run(FLAG, String(rows));
    recordAmendment(db, amend, REASON);
    markAmended(db, amend.length);
  })();
  if (rows) log.warn(`Masked secret values in ${rows} audit_log row(s) written before audit redaction; backups taken before this boot still hold them`);
  return { skipped: false, rows };
}

const markAmended = (db, n) => db.prepare("INSERT OR REPLACE INTO settings (key, value, updated_at) VALUES (?, ?, datetime('now'))").run(AMEND_FLAG, String(n));

function holdsMask(value, depth = 0) {
  if (!value || typeof value !== 'object' || depth > 8) return false;
  return Object.entries(value).some(([k, v]) => (!Array.isArray(value) && _internals.isSecretKey(k) && typeof v === 'string' && /^\[redacted:(empty|\d+ chars)\]$/.test(v))
    || holdsMask(v, depth + 1));
}

/**
 * v2.136.0 to v2.200.0 masked rows that were already sealed and recorded
 * nothing, so every verification since then failed on them. Once: sign an
 * amendment for the rows that scrub changed. A row counts only if it predates
 * the scrub and holds a mask in a secret-named field, and there may not be more
 * of them than the scrub counted; otherwise nothing is signed and the failure
 * stays. What those rows said before cannot be recomputed (the secrets are
 * gone), so this trusts their content as of now.
 */
export function amendEarlierScrub(db = getDb()) {
  if (db.prepare('SELECT 1 FROM settings WHERE key = ?').get(AMEND_FLAG)) return 0;
  const scrub = db.prepare('SELECT value, updated_at FROM settings WHERE key = ?').get(FLAG);
  const candidates = db.prepare(`SELECT l.*, c.row_hash AS _row_hash, c.alt_hash AS _alt_hash
      FROM audit_log l JOIN audit_chain c ON c.src = 'audit_log' AND c.row_id = l.id
     WHERE l.detail LIKE '%[redacted:%' AND l.created_at <= ?`).all(scrub.updated_at);
  const ids = candidates.filter((r) => {
    if (compareRow('audit_log', r, { row_hash: r._row_hash, alt_hash: r._alt_hash }) !== 'modified') return false;
    try { return holdsMask(JSON.parse(r.detail)); } catch { return false; }
  }).map((r) => r.id);
  if (ids.length > Number(scrub.value)) {
    log.warn(`[audit-chain] ${ids.length} masked audit rows differ from their seal, more than the ${scrub.value} AppCrane masked; none were accepted`);
    db.transaction(() => markAmended(db, 0))();
    return 0;
  }
  db.transaction(() => {
    recordAmendment(db, ids, REASON);
    markAmended(db, ids.length);
  })();
  if (ids.length) log.info(`[audit-chain] signed an amendment for ${ids.length} audit row(s) AppCrane masked after they were sealed`);
  return ids.length;
}
