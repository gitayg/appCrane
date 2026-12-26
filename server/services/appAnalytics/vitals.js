// The five page speed metrics, their published "good" / "poor" limits (web.dev,
// Core Web Vitals: a value at the limit still belongs to the better side) and
// the histogram buckets p75 is read from.
//
// Both limits of a metric are bucket edges, so a bucket never straddles one:
// the rating of an estimated p75, and the good / needs improvement / poor
// shares, are what the raw measurements would have given. The p75 value itself
// is interpolated inside its bucket.

export const VITALS = Object.freeze({
  LCP: Object.freeze({ good: 2500, poor: 4000, unit: 'ms' }),
  INP: Object.freeze({ good: 200, poor: 500, unit: 'ms' }),
  CLS: Object.freeze({ good: 0.1, poor: 0.25, unit: '' }),
  FCP: Object.freeze({ good: 1800, poor: 3000, unit: 'ms' }),
  TTFB: Object.freeze({ good: 800, poor: 1800, unit: 'ms' }),
});
export const METRICS = Object.freeze(Object.keys(VITALS));

const LOAD_EDGES = Object.freeze([
  0, 50, 100, 150, 200, 300, 400, 500, 600, 700, 800, 900, 1000, 1200, 1400, 1600, 1800, 2000, 2250, 2500, 2750, 3000,
  3500, 4000, 4500, 5000, 6000, 8000, 10_000, 15_000, 20_000, 30_000, 60_000,
]);
/** Upper edge of each bucket; the last one is the largest value accepted. */
export const EDGES = Object.freeze({
  LCP: LOAD_EDGES,
  FCP: LOAD_EDGES,
  TTFB: LOAD_EDGES,
  INP: Object.freeze([0, 16, 24, 32, 40, 48, 64, 80, 100, 125, 150, 175, 200, 250, 300, 350, 400, 450, 500, 600, 800, 1000, 1500, 2000, 3000, 5000, 10_000, 60_000]),
  CLS: Object.freeze([0, 0.005, 0.01, 0.02, 0.03, 0.04, 0.05, 0.06, 0.07, 0.08, 0.09, 0.1, 0.12, 0.15, 0.175, 0.2, 0.225, 0.25, 0.3, 0.4, 0.5, 0.75, 1, 1.5, 2, 5, 10]),
});

/** The bucket (its upper edge) a measurement falls in, or null when it is not a plausible one. */
export function bucketOf(metric, value) {
  const edges = Object.hasOwn(EDGES, metric) ? EDGES[metric] : null;
  if (!edges || typeof value !== 'number' || !Number.isFinite(value) || value < 0) return null;
  for (const e of edges) if (value <= e) return e;
  return null;
}

export function rate(metric, value) {
  const { good, poor } = VITALS[metric];
  return value <= good ? 'good' : value <= poor ? 'needs-improvement' : 'poor';
}

function lowerEdge(metric, le) {
  let lo = 0;
  for (const e of EDGES[metric]) { if (e >= le) break; lo = e; }
  return lo;
}

/**
 * { p75, rating, samples, counts: { good, needs_improvement, poor } } from
 * [{ le, n }] rows (any order, repeats allowed), or null without measurements.
 */
export function summarize(metric, rows) {
  const { good, poor } = VITALS[metric];
  const byLe = new Map();
  const counts = { good: 0, needs_improvement: 0, poor: 0 };
  let samples = 0;
  for (const { le, n } of rows) {
    byLe.set(le, (byLe.get(le) || 0) + n);
    samples += n;
    counts[le <= good ? 'good' : le <= poor ? 'needs_improvement' : 'poor'] += n;
  }
  if (!samples) return null;
  const target = samples * 0.75;
  let before = 0, value = 0;
  for (const [le, n] of [...byLe].sort((a, b) => a[0] - b[0])) {
    if (before + n >= target) {
      const lo = lowerEdge(metric, le);
      value = lo + (le - lo) * ((target - before) / n);
      break;
    }
    before += n;
  }
  return { p75: metric === 'CLS' ? Math.round(value * 1000) / 1000 : Math.round(value), rating: rate(metric, value), samples, counts };
}
