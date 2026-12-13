// Keep the image scanner's vulnerability database at most six hours old.
//
// Measured against the sources on 2026-12-13: trivy-db is rebuilt every six
// hours (.github/workflows/cron.yml, cron "0 */6 * * *") but each build sets
// NextUpdate 24 h ahead (Makefile: `trivy-db build ... --update-interval 24h`),
// and Trivy 0.74.0 skips the download while now is before NextUpdate, or within
// an hour of DownloadedAt (pkg/db/db.go isNewDB). Left alone, a cached database
// can be a day old while three newer ones are published.
//
// So before a scan, a cache downloaded MAX_AGE_MS ago or more whose NextUpdate
// is still ahead gets NextUpdate moved to now, in Trivy's own metadata.json
// (fields from trivy-db pkg/metadata). Trivy then downloads the newest build
// itself, through its usual path. Anything unreadable is left to Trivy.

import { readFileSync, writeFileSync } from 'fs';
import { join } from 'path';

export const MAX_AGE_MS = 6 * 60 * 60 * 1000;

/** @returns {'fresh'|'due'|'refresh'|'none'|'unwritable'} what was done to <cacheDir>/db/metadata.json */
export function freshenTrivyDb(cacheDir, { now = Date.now(), maxAgeMs = MAX_AGE_MS } = {}) {
  const path = join(cacheDir, 'db', 'metadata.json');
  let meta;
  try { meta = JSON.parse(readFileSync(path, 'utf8')); } catch (_) { return 'none'; }
  const downloaded = Date.parse(meta?.DownloadedAt);
  const next = Date.parse(meta?.NextUpdate);
  if (!Number.isFinite(downloaded) || !Number.isFinite(next)) return 'none';
  if (next <= now) return 'due';
  if (now - downloaded < maxAgeMs) return 'fresh';
  try {
    writeFileSync(path, JSON.stringify({ ...meta, NextUpdate: new Date(now).toISOString() }));
  } catch (_) {
    return 'unwritable';
  }
  return 'refresh';
}
