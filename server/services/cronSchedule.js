// The five-field cron expression: parsing and matching, UTC. No imports, so the
// scheduler, the run history and the page can all read it.

const FIELD_RANGES = [
  [0, 59], // minute
  [0, 23], // hour
  [1, 31], // day of month
  [1, 12], // month
  [0, 6],  // day of week (Sunday = 0)
];

/**
 * Parse one cron field into a Set of matching integers. Supports:
 *   `*`              → every value in range
 *   `5`              → exactly 5
 *   `1,3,5`          → 1 or 3 or 5
 *   `1-5`            → 1 through 5
 *   `* /15`          → 0, 15, 30, 45  (every 15)
 *   `0-30/5`         → 0, 5, 10, 15, 20, 25, 30
 *
 * Throws on out-of-range, malformed, or unsupported syntax.
 */
function parseField(token, [lo, hi]) {
  const result = new Set();
  for (const part of String(token).split(',')) {
    const [rangeSpec, stepSpec] = part.split('/');
    const step = stepSpec === undefined ? 1 : parseInt(stepSpec, 10);
    if (!Number.isFinite(step) || step <= 0) throw new Error(`Invalid step in "${part}"`);

    let start, end;
    if (rangeSpec === '*') {
      start = lo; end = hi;
    } else if (rangeSpec.includes('-')) {
      const [a, b] = rangeSpec.split('-').map(s => parseInt(s, 10));
      if (!Number.isFinite(a) || !Number.isFinite(b)) throw new Error(`Invalid range "${rangeSpec}"`);
      start = a; end = b;
    } else {
      const n = parseInt(rangeSpec, 10);
      if (!Number.isFinite(n)) throw new Error(`Invalid number "${rangeSpec}"`);
      start = n; end = n;
    }
    if (start < lo || end > hi || start > end) {
      throw new Error(`"${part}" out of range [${lo}-${hi}]`);
    }
    for (let i = start; i <= end; i += step) result.add(i);
  }
  return result;
}

/** Parse a 5-field cron expression into five Sets. Throws on bad input. */
export function parseCron(expr) {
  const fields = String(expr).trim().split(/\s+/);
  if (fields.length !== 5) {
    throw new Error(`Cron expression must have exactly 5 fields (got ${fields.length})`);
  }
  return fields.map((f, i) => parseField(f, FIELD_RANGES[i]));
}

/** True if `now` matches the parsed cron sets. UTC-based. */
export function matchesAtUtc(parsed, now) {
  const [minute, hour, dom, month, dow] = parsed;
  if (!minute.has(now.getUTCMinutes()))    return false;
  if (!hour.has(now.getUTCHours()))        return false;
  if (!month.has(now.getUTCMonth() + 1))   return false;

  // Standard cron rule: if BOTH dom and dow are constrained (not `*`), match
  // when EITHER hits. If only one is constrained, that one must match.
  const domAll = dom.size === 31;
  const dowAll = dow.size === 7;
  const domHit = dom.has(now.getUTCDate());
  const dowHit = dow.has(now.getUTCDay());
  if (domAll && dowAll) return true;
  if (domAll) return dowHit;
  if (dowAll) return domHit;
  return domHit || dowHit;
}
