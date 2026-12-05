import { refsFor } from './controlRefs.js';
import { STATUSES } from './wording.js';

/**
 * One measured item. `value` is what was read, as text; `source` names the
 * function or setting it was read from; `detail` says what the value means
 * or, for not_measured, why it could not be read.
 */
export function item({ id, label, value, status, source, detail = null }) {
  if (!STATUSES.includes(status)) throw new Error(`attestation: item '${id}' has unknown status '${status}'`);
  return { id, label, value: value == null ? null : String(value), status, source, detail, controls: refsFor(id) };
}

/** An item that could not be measured, with the reason. */
export function notMeasured({ id, label, source, reason }) {
  return item({ id, label, value: null, status: 'not_measured', source, detail: reason });
}

/** Run a section's reader; a reader that throws becomes not_measured items rather than a failed report. */
export function guarded(ids, fn) {
  try {
    return fn();
  } catch (e) {
    const reason = `could not be read: ${String(e?.message || e).split('\n')[0].slice(0, 200)}`;
    return ids.map(([id, label, source]) => notMeasured({ id, label, source, reason }));
  }
}
