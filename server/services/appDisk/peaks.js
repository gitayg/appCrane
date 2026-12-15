// The 24-hour peak per app env (app_disk_peaks, migration 340), so a burst
// the sweep caught survives the next, lower reading and an AppCrane restart.
// One upsert per env per sweep. A peak older than PEAK_WINDOW_MS is replaced
// by the next reading, whatever its size, and is not shown.

export const PEAK_WINDOW_MS = 24 * 60 * 60_000;

// SQLite evaluates every SET expression against the row as it was, so the
// *_at columns see the old peak.
const peakSql = (b, at) => `
    ${b} = CASE WHEN ${b} IS NULL OR ${at} <= @cutoff OR (excluded.${b} IS NOT NULL AND excluded.${b} >= ${b}) THEN excluded.${b} ELSE ${b} END,
    ${at} = CASE WHEN ${b} IS NULL OR ${at} <= @cutoff OR (excluded.${b} IS NOT NULL AND excluded.${b} >= ${b}) THEN excluded.${at} ELSE ${at} END`;

const UPSERT = `
  INSERT INTO app_disk_peaks (app_id, env, measured_at, peak_used_bytes, peak_used_at, peak_layer_bytes, peak_layer_at)
  VALUES (@app_id, @env, @now, @used, CASE WHEN @used IS NULL THEN NULL ELSE @now END, @layer, CASE WHEN @layer IS NULL THEN NULL ELSE @now END)
  ON CONFLICT (app_id, env) DO UPDATE SET
    measured_at = excluded.measured_at,${peakSql('peak_used_bytes', 'peak_used_at')},${peakSql('peak_layer_bytes', 'peak_layer_at')}
  RETURNING measured_at, peak_used_bytes, peak_used_at, peak_layer_bytes, peak_layer_at`;

const iso = (ms) => (ms == null ? null : new Date(ms).toISOString());

/** The API shape: ISO times, and a peak older than the window as null. */
function view(row, now) {
  const fresh = (at) => at != null && at > now - PEAK_WINDOW_MS;
  return {
    measured_at: iso(row?.measured_at ?? null),
    peak_used_bytes: fresh(row?.peak_used_at) ? row.peak_used_bytes : null,
    peak_used_at: fresh(row?.peak_used_at) ? iso(row.peak_used_at) : null,
    peak_layer_bytes: fresh(row?.peak_layer_at) ? row.peak_layer_bytes : null,
    peak_layer_at: fresh(row?.peak_layer_at) ? iso(row.peak_layer_at) : null,
  };
}

/** Record one sweep reading (bytes or null each); returns the peaks after it. */
export function recordMeasurement(db, appId, env, { used_bytes = null, layer_bytes = null }, now = Date.now()) {
  const row = db.prepare(UPSERT).get({ app_id: appId, env, now, used: used_bytes, layer: layer_bytes, cutoff: now - PEAK_WINDOW_MS });
  return view(row, now);
}

export function readPeaks(db, appId, env, now = Date.now()) {
  return view(db.prepare('SELECT * FROM app_disk_peaks WHERE app_id = ? AND env = ?').get(appId, env), now);
}
