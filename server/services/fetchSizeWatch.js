// git has no size cap for a fetch: receive.maxInputSize covers receive-pack only.
// Measured with git 2.54: a 30 MB fetch completes under receive / transfer /
// fetch.maxInputSize and pack.packSizeLimit of 1 MB. So the directory git writes
// to is measured while it runs, and the caller kills git when it passes the cap.

import { readdirSync, lstatSync } from 'fs';
import { join } from 'path';

const POLL_MS = 100;

/** Bytes of every file under dir. A file git removes meanwhile counts as 0. */
export function dirBytes(dir) {
  let total = 0;
  let entries;
  try { entries = readdirSync(dir, { withFileTypes: true }); } catch (_) { return 0; }
  for (const e of entries) {
    const p = join(dir, e.name);
    if (e.isDirectory()) total += dirBytes(p);
    else { try { total += lstatSync(p).size; } catch (_) { /* removed meanwhile */ } }
  }
  return total;
}

/** Calls onOver once when dir passes maxBytes. Returns stop(). */
export function watchDirBytes({ dir, maxBytes }, onOver) {
  const timer = setInterval(() => {
    if (dirBytes(dir) <= maxBytes) return;
    clearInterval(timer);
    onOver();
  }, POLL_MS);
  return () => clearInterval(timer);
}
